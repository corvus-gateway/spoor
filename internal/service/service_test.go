package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnitsRender(t *testing.T) {
	p := Plan{Binary: "/usr/local/sbin/spoor", Hour: 3, Minute: 5, Realtime: true}
	files := Units(p)
	if len(files) != 3 {
		t.Fatalf("%d unit files", len(files))
	}
	byName := map[string]string{}
	for _, f := range files {
		byName[filepath.Base(f.Path)] = f.Content
		if f.Mode != 0o644 || !strings.HasPrefix(f.Path, UnitDir+"/") {
			t.Errorf("%s mode %v", f.Path, f.Mode)
		}
	}
	w := byName[WatchUnit]
	for _, want := range []string{
		"ExecStart=/usr/local/sbin/spoor watch\n", "Restart=always", "Nice=10", "IOSchedulingClass=idle",
		"MemoryMax=200M", "NoNewPrivileges=yes", "ProtectSystem=full", "StartLimitIntervalSec=0",
		"WantedBy=multi-user.target",
	} {
		if !strings.Contains(w, want) {
			t.Errorf("watch unit lacks %q", want)
		}
	}
	// Options that would hide traces must never be set.
	for _, content := range byName {
		for _, line := range strings.Split(content, "\n") {
			if strings.HasPrefix(line, "#") {
				continue
			}
			for _, bad := range []string{"PrivateTmp", "ProtectHome", "PrivateDevices", "ProtectSystem=strict", "ProtectKernelModules", "ProtectKernelTunables", "ProtectProc", "ProcSubset", "CapabilityBoundingSet", "User="} {
				if strings.HasPrefix(line, bad) {
					t.Errorf("unit sets %s", line)
				}
			}
		}
	}
	timer := byName[DailyTimer]
	for _, want := range []string{"OnCalendar=*-*-* 03:05:00", "Persistent=true", "RandomizedDelaySec=", "Unit=spoor-daily.service", "WantedBy=timers.target"} {
		if !strings.Contains(timer, want) {
			t.Errorf("timer lacks %q:\n%s", want, timer)
		}
	}
	if d := byName[DailyService]; !strings.Contains(d, "ExecStart=/usr/local/sbin/spoor daily\n") || !strings.Contains(d, "Type=oneshot") {
		t.Errorf("daily service:\n%s", d)
	}

	// Daily only, with extra args.
	p.Realtime = false
	p.Args = []string{"--state-dir", "/srv/spoor"}
	files = Units(p)
	if len(files) != 2 {
		t.Fatalf("daily-only: %d files", len(files))
	}
	if !strings.Contains(files[0].Content, "ExecStart=/usr/local/sbin/spoor daily --state-dir /srv/spoor\n") {
		t.Errorf("args not passed:\n%s", files[0].Content)
	}
}

func TestCronRender(t *testing.T) {
	c := Cron(Plan{Binary: "/usr/bin/spoor", Hour: 23, Minute: 7, Realtime: true})
	if c.Path != CronPath || c.Mode != 0o644 {
		t.Fatalf("%+v", c)
	}
	for _, want := range []string{
		"@reboot root /usr/bin/spoor watch --log syslog --if-not-running >/dev/null 2>&1\n",
		"*/5 * * * * root /usr/bin/spoor watch --log syslog --if-not-running",
		"7 23 * * * root /usr/bin/spoor daily --log syslog >/dev/null 2>&1\n",
	} {
		if !strings.Contains(c.Content, want) {
			t.Errorf("cron lacks %q:\n%s", want, c.Content)
		}
	}
	c = Cron(Plan{Binary: "/usr/bin/spoor", Hour: 3, Realtime: false})
	if strings.Contains(c.Content, " watch ") {
		t.Errorf("daily-only cron runs the watcher:\n%s", c.Content)
	}
}

func TestPlanValidate(t *testing.T) {
	for _, bad := range []Plan{
		{Binary: "spoor"},
		{Binary: "/opt/my spoor/spoor"},
		{Binary: "/opt/%n/spoor"},
		{Binary: "/usr/bin/spoor", Args: []string{"--state-dir", "/a b"}},
		{Binary: "/usr/bin/spoor", Hour: 24},
	} {
		if bad.Validate() == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if err := (Plan{Binary: "/usr/bin/spoor", Hour: 3}).Validate(); err != nil {
		t.Error(err)
	}
}

type fakeSystemctl struct{ calls []string }

func (f *fakeSystemctl) run(name string, args ...string) (string, error) {
	f.calls = append(f.calls, name+" "+strings.Join(args, " "))
	return "", nil
}

func TestInstallRemoveSystemd(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "run/systemd/system"), 0o755)
	os.MkdirAll(filepath.Join(root, "etc/cron.d"), 0o755)
	os.WriteFile(filepath.Join(root, CronPath), []byte("old"), 0o644)
	fs := &fakeSystemctl{}
	s := &System{Root: root, Run: fs.run}
	mode, err := s.Install(Plan{Binary: "/usr/bin/spoor", Hour: 3, Realtime: true})
	if err != nil || mode != "systemd" {
		t.Fatalf("install: %v %v", mode, err)
	}
	for _, u := range []string{WatchUnit, DailyService, DailyTimer} {
		if _, err := os.Stat(filepath.Join(root, UnitDir, u)); err != nil {
			t.Errorf("%s not written", u)
		}
	}
	if _, err := os.Stat(filepath.Join(root, CronPath)); err == nil {
		t.Error("stale cron entry kept")
	}
	got := strings.Join(fs.calls, "\n")
	for _, want := range []string{"systemctl daemon-reload", "systemctl enable spoor-daily.timer", "systemctl restart spoor-daily.timer", "systemctl enable spoor.service", "systemctl restart spoor.service"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing call %q in\n%s", want, got)
		}
	}

	// Switching to daily only removes the watcher unit.
	fs.calls = nil
	if _, err := s.Install(Plan{Binary: "/usr/bin/spoor", Hour: 4, Realtime: false}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, UnitDir, WatchUnit)); err == nil {
		t.Error("watcher unit kept with realtime off")
	}
	if !strings.Contains(strings.Join(fs.calls, "\n"), "systemctl disable --now spoor.service") {
		t.Errorf("watcher not stopped: %v", fs.calls)
	}

	fs.calls = nil
	if err := s.Remove(); err != nil {
		t.Fatal(err)
	}
	if units, cron := s.Installed(); len(units) != 0 || cron {
		t.Errorf("left behind: %v %v", units, cron)
	}
	if !strings.Contains(strings.Join(fs.calls, "\n"), "systemctl disable --now spoor-daily.service spoor-daily.timer") {
		t.Errorf("remove calls: %v", fs.calls)
	}
}

func TestInstallCron(t *testing.T) {
	root := t.TempDir()
	fs := &fakeSystemctl{}
	s := &System{Root: root, Run: fs.run}
	mode, err := s.Install(Plan{Binary: "/usr/bin/spoor", Hour: 3, Realtime: true})
	if err != nil || mode != "cron" {
		t.Fatalf("install: %v %v", mode, err)
	}
	if len(fs.calls) != 0 {
		t.Errorf("systemctl called without systemd: %v", fs.calls)
	}
	st, err := os.Stat(filepath.Join(root, CronPath))
	if err != nil || st.Mode().Perm() != 0o644 {
		t.Fatalf("cron file: %v %v", st, err)
	}
	if err := s.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, CronPath)); err == nil {
		t.Error("cron entry not removed")
	}
}

func TestBinaryProblem(t *testing.T) {
	for _, p := range []string{
		"/tmp/spoor.abc/spoor",
		"/root/.npm/_npx/123/node_modules/spoor-cli-linux-x64/bin/spoor",
		"/var/tmp/x/spoor",
		"/usr/lib/node_modules/spoor-cli/bin/spoor",
	} {
		if BinaryProblem(p) == "" {
			t.Errorf("%s accepted", p)
		}
	}
	// A file owned by a normal user (the test binary itself when not root)
	// is refused.
	exe, _ := os.Executable()
	if os.Geteuid() != 0 && BinaryProblem(exe) == "" {
		t.Errorf("user-owned %s accepted", exe)
	}
	// /bin/sh is root-owned and not writable by others.
	if sh, err := filepath.EvalSymlinks("/bin/sh"); err == nil {
		if prob := BinaryProblem(sh); prob != "" {
			t.Errorf("%s refused: %s", sh, prob)
		}
	}
}

func TestInstallBinary(t *testing.T) {
	d := t.TempDir()
	src := filepath.Join(d, "src")
	dst := filepath.Join(d, "sbin", "spoor")
	os.WriteFile(src, []byte("binary"), 0o600)
	copied, err := InstallBinary(src, dst)
	if err != nil || !copied {
		t.Fatalf("copy: %v %v", copied, err)
	}
	st, _ := os.Stat(dst)
	if st.Mode().Perm() != 0o755 {
		t.Errorf("mode %v", st.Mode())
	}
	if copied, err := InstallBinary(src, dst); err != nil || copied {
		t.Errorf("identical copy repeated: %v %v", copied, err)
	}
}
