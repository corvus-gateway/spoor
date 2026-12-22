package loginrecords

import (
	"strings"
	"testing"
	"time"
)

// BenchmarkAttackedLog reads a log of a server under constant guessing:
// about 50 MB, 100000 attempts from 5000 addresses.
func BenchmarkAttackedLog(b *testing.B) {
	var sb strings.Builder
	names := []string{"root", "admin", "oracle", "test", "alice", "ubuntu"}
	for i := 0; i < 100000; i++ {
		ip := "203.0." + itoa(i%5000/250) + "." + itoa(i%250+1)
		sb.WriteString(attack(true, "sshd[4000]", day.Add(time.Duration(i)*time.Second), time.Second, 1, ip, names[i%len(names)]))
		sb.WriteString(line(true, day.Add(time.Duration(i)*time.Second), "sshd[4000]", "Connection closed by authenticating user root "+ip+" port 40000 [preauth]"))
		sb.WriteString(line(true, day.Add(time.Duration(i)*time.Second), "CRON[77]", "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)"))
	}
	fs := synthetic(b, "auth.log", sb.String())
	b.SetBytes(int64(sb.Len()))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		run1(b, fs)
	}
}

func itoa(n int) string {
	if n < 10 {
		return string(rune('0' + n))
	}
	return itoa(n/10) + string(rune('0'+n%10))
}
