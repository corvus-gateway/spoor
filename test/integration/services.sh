#!/bin/sh
# Starts the daemons of the typical server package set inside a test container, the
# way their systemd units would (there is no systemd in the container). Best effort:
# a daemon that does not start is reported and skipped. Run by run.sh as root:
#   docker exec -i <container> sh -s < services.sh
# Must stay free of anything a check could flag: it is the false-positive baseline.

started=""
skipped=""
try() { # try <name> <command...>
	n=$1
	shift
	if "$@" >/dev/null 2>&1; then started="$started $n"; else skipped="$skipped $n"; fi
}
bg() { # bg <name> <command...>: start in the background, detached from this shell
	n=$1
	shift
	if command -v "$1" >/dev/null 2>&1; then
		setsid "$@" </dev/null >/dev/null 2>&1 &
		started="$started $n"
	else
		skipped="$skipped $n"
	fi
}
first() { # first <candidates...>: print the first executable
	for p in "$@"; do
		if [ -x "$p" ]; then
			echo "$p"
			return 0
		fi
	done
	return 1
}

mkdir -p /run/sshd /run/php /run/php-fpm /run/mysqld /run/fail2ban /var/log/nginx
chown mysql:mysql /run/mysqld 2>/dev/null || true
touch /var/log/auth.log /var/log/secure 2>/dev/null || true

# logging first, like on a real boot
[ -x /usr/sbin/rsyslogd ] && try rsyslog /usr/sbin/rsyslogd
[ -x /usr/sbin/sshd ] && try sshd /usr/sbin/sshd
if [ -x /usr/sbin/cron ]; then try cron /usr/sbin/cron; elif [ -x /usr/sbin/crond ]; then try crond /usr/sbin/crond; fi
[ -x /usr/sbin/nginx ] && try nginx /usr/sbin/nginx
fpm=$(first /usr/sbin/php-fpm /usr/sbin/php-fpm8.3 /usr/sbin/php-fpm8.2 /usr/sbin/php-fpm8.1 /usr/sbin/php-fpm8.0 /usr/sbin/php-fpm7.4) &&
	try php-fpm "$fpm" --daemonize
db=$(first /usr/sbin/mariadbd /usr/libexec/mariadbd /usr/sbin/mysqld /usr/libexec/mysqld) && bg mariadb "$db" --user=mysql
command -v postfix >/dev/null 2>&1 && try postfix postfix start
command -v fail2ban-server >/dev/null 2>&1 && try fail2ban fail2ban-server -b

# give the daemons a moment to open their sockets
i=0
while [ $i -lt 10 ]; do
	[ -S /run/mysqld/mysqld.sock ] || [ -S /var/lib/mysql/mysql.sock ] && break
	sleep 1
	i=$((i + 1))
done
echo "services started:${started:- none}; not started:${skipped:- none}"
