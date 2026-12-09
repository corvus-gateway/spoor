package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/corvus-gateway/spoor/internal/check"
	"github.com/corvus-gateway/spoor/internal/scan"
	"github.com/corvus-gateway/spoor/internal/state"
)

func cmdAccept(g *globals, args []string) int {
	fset := newFlagSet(g, "accept")
	allInfo := fset.Bool("all-info", false, "accept every info item of the last scan (open ports, login accounts)")
	allReview := fset.Bool("all-review", false, "accept every info and needs-review item of the last scan")
	note := fset.String("note", "", "why the items are normal (kept in the baseline)")
	list := fset.Bool("list", false, "list accepted items")
	revoke := fset.Bool("revoke", false, "remove the given IDs from the baseline")
	reset := fset.Bool("reset", false, "start a new, empty baseline (also after a tamper warning)")
	ids, err := parse(fset, args)
	if err != nil {
		return flagErr(err)
	}
	now := time.Now().UTC()

	bl, err := state.LoadBaseline(g.dirs)
	switch {
	case errors.Is(err, state.ErrTampered) && !*reset:
		fmt.Fprintf(g.stderr, "spoor: %v\nCheck it, then run `sudo spoor accept --reset` to start a new baseline.\n", err)
		return exitSuspicious
	case err != nil && !errors.Is(err, state.ErrTampered):
		fmt.Fprintf(g.stderr, "spoor: %v\n", err)
		return exitError
	}

	var last scan.Result
	lastErr := state.LoadJSON(g.dirs.LastScanPath(), &last)
	if bl == nil || *reset {
		host := last.Host
		if host == "" {
			host, _ = os.Hostname()
		}
		bl = state.NewBaseline(host, now)
	}

	if *list {
		for _, id := range bl.IDs() {
			e := bl.Accepted[id]
			fmt.Fprintf(g.stdout, "%-24s %-10s %s  %s\n", id, e.Severity, e.AcceptedAt.Format("2006-01-02"), e.Title)
		}
		return exitOK
	}
	if *revoke {
		n := bl.Revoke(ids)
		if err := state.SaveBaseline(g.dirs, bl); err != nil {
			fmt.Fprintf(g.stderr, "spoor: %v\n", err)
			return exitError
		}
		fmt.Fprintf(g.stdout, "removed %d of %d IDs from the baseline\n", n, len(ids))
		return exitOK
	}

	if len(ids) == 0 && !*allInfo && !*allReview {
		if *reset {
			if err := state.SaveBaseline(g.dirs, bl); err != nil {
				fmt.Fprintf(g.stderr, "spoor: %v\n", err)
				return exitError
			}
			fmt.Fprintln(g.stdout, "started a new, empty baseline")
			return exitOK
		}
		fmt.Fprintln(g.stderr, "usage: spoor accept ID... | --all-info | --all-review [--note TEXT]")
		return exitError
	}
	if lastErr != nil {
		if errors.Is(lastErr, fs.ErrNotExist) {
			fmt.Fprintln(g.stderr, "spoor: no saved scan; run `sudo spoor scan` first")
		} else {
			fmt.Fprintf(g.stderr, "spoor: %v\n", lastErr)
		}
		return exitError
	}

	byID := map[string]check.Finding{}
	for _, f := range last.Findings {
		byID[f.ID] = f
	}
	var pick []check.Finding
	for _, f := range last.Findings {
		if (*allInfo && f.Severity == check.Info) || (*allReview && f.Severity <= check.Review) {
			pick = append(pick, f)
		}
	}
	missing := 0
	for _, id := range ids {
		f, ok := byID[id]
		if !ok {
			fmt.Fprintf(g.stderr, "spoor: %s is not in the last scan (run `sudo spoor scan` again?)\n", id)
			missing++
			continue
		}
		pick = append(pick, f)
	}
	if len(pick) == 0 {
		fmt.Fprintln(g.stderr, "spoor: nothing to accept")
		return exitError
	}
	bl.Accept(pick, now, *note)
	if err := state.SaveBaseline(g.dirs, bl); err != nil {
		fmt.Fprintf(g.stderr, "spoor: %v\n", err)
		return exitError
	}
	for _, f := range pick {
		if f.Severity >= check.Suspicious {
			fmt.Fprintf(g.stdout, "accepted %s (%s): %s\n", f.ID, f.Severity, f.Title)
		}
	}
	fmt.Fprintf(g.stdout, "accepted %d items; %d in the baseline\n", len(pick), len(bl.Accepted))
	if missing > 0 {
		return exitError
	}
	return exitOK
}
