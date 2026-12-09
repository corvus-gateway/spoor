package watch

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/corvus-gateway/spoor/internal/notify"
)

type recSender struct {
	mu    sync.Mutex
	calls int
	fail  bool
	ctxOK []bool
}

func (r *recSender) Send(ctx context.Context, m *notify.Message) []notify.Result {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls++
	r.ctxOK = append(r.ctxOK, ctx.Err() == nil)
	if r.fail {
		return []notify.Result{{Channel: "x", Err: errors.New("down")}}
	}
	return []notify.Result{{Channel: "x"}}
}

// An alert queued just before the watcher is told to stop must still be
// delivered: the finding is already recorded as alerted.
func TestSendSurvivesStop(t *testing.T) {
	rs := &recSender{}
	a := &Alerter{Sender: rs, Log: &Logger{w: &bytes.Buffer{}}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a.Send(ctx, &notify.Message{Kind: notify.KindAlert})
	if !a.WaitFor(5 * time.Second) {
		t.Fatal("send did not finish")
	}
	if rs.calls != 1 || !rs.ctxOK[0] {
		t.Fatalf("calls %d, context usable %v", rs.calls, rs.ctxOK)
	}
}

// While every channel is still down, a retry round stops at the first
// message instead of trying (and timing out on) every queued one.
func TestRetryStopsWhileChannelsDown(t *testing.T) {
	rs := &recSender{fail: true}
	a := &Alerter{Sender: rs, Log: &Logger{w: &bytes.Buffer{}}}
	for i := 0; i < 5; i++ {
		a.Send(context.Background(), &notify.Message{Kind: notify.KindAlert})
	}
	a.Wait()
	if len(a.failed) != 5 {
		t.Fatalf("failed queue %d, want 5", len(a.failed))
	}
	rs.calls = 0
	a.RetryFailed(context.Background())
	a.Wait()
	if rs.calls != 1 || len(a.failed) != 5 {
		t.Fatalf("retry made %d calls and kept %d, want 1 and 5", rs.calls, len(a.failed))
	}
	rs.fail = false
	a.RetryFailed(context.Background())
	a.Wait()
	if rs.calls != 6 || len(a.failed) != 0 {
		t.Fatalf("after recovery: %d calls, %d kept", rs.calls, len(a.failed))
	}
}
