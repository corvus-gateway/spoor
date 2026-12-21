// Package all registers every built-in check. Import it for its side
// effect.
package all

import (
	_ "github.com/corvus-gateway/spoor/checks/accounts"
	_ "github.com/corvus-gateway/spoor/checks/cron"
	_ "github.com/corvus-gateway/spoor/checks/deleted-exe"
	_ "github.com/corvus-gateway/spoor/checks/docker-abuse"
	_ "github.com/corvus-gateway/spoor/checks/file-attrs"
	_ "github.com/corvus-gateway/spoor/checks/hidden-proc"
	_ "github.com/corvus-gateway/spoor/checks/init-scripts"
	_ "github.com/corvus-gateway/spoor/checks/kernel-modules"
	_ "github.com/corvus-gateway/spoor/checks/known-malware"
	_ "github.com/corvus-gateway/spoor/checks/ld-preload"
	_ "github.com/corvus-gateway/spoor/checks/listening-ports"
	_ "github.com/corvus-gateway/spoor/checks/outbound-conn"
	_ "github.com/corvus-gateway/spoor/checks/packet-sniffers"
	_ "github.com/corvus-gateway/spoor/checks/pam"
	_ "github.com/corvus-gateway/spoor/checks/pkg-tampered"
	_ "github.com/corvus-gateway/spoor/checks/pkg-unowned"
	_ "github.com/corvus-gateway/spoor/checks/proc-location"
	_ "github.com/corvus-gateway/spoor/checks/redis-abuse"
	_ "github.com/corvus-gateway/spoor/checks/shell-init"
	_ "github.com/corvus-gateway/spoor/checks/ssh-keys"
	_ "github.com/corvus-gateway/spoor/checks/sshd-config"
	_ "github.com/corvus-gateway/spoor/checks/sudoers"
	_ "github.com/corvus-gateway/spoor/checks/suid"
	_ "github.com/corvus-gateway/spoor/checks/systemd-units"
	_ "github.com/corvus-gateway/spoor/checks/temp-files"
	_ "github.com/corvus-gateway/spoor/checks/user-autostart"
	_ "github.com/corvus-gateway/spoor/checks/webshell"
	_ "github.com/corvus-gateway/spoor/checks/writable-exec"
)
