# 백그라운드 감시

[English](../watch.md) · **한국어**

`spoor scan`은 서버를 한 번 점검합니다. `spoor enable`은 침입자가 흔적을 남기는 곳을 계속
지켜보다가 새로운 것이 나타나면 알려 줍니다.

```sh
sudo spoor scan                      # 먼저 살펴보고 정상인 것은 승인:
sudo spoor accept --all-info         #   (또는 sudo spoor accept <ID> ...)
sudo spoor enable --daily 03:00 \
  --notify mail:ops@example.com \
  --notify telegram:<bot-token>@<chat-id>
spoor status                         # 켜짐/꺼짐, 마지막·다음 점검, 알림 채널
sudo spoor notify test               # 모든 채널로 시험 알림 보내기
sudo spoor disable                   # 감시 중지, 설정과 기준값은 유지
sudo spoor uninstall                 # 서비스, 설정, 기준값 삭제
```

## `spoor enable` 옵션

| 옵션 | 기본값 | 뜻 |
| --- | --- | --- |
| `--daily HH:MM` | `03:00` | 매일 전체 점검을 하는 시각(서버 현지 시각) |
| `--realtime` | 켜짐 | 흔적이 남는 곳을 실시간으로 감시. `--realtime=false`는 매일 점검만 |
| `--quick-interval D` | `60s` | 프로세스, 소켓, 커널 모듈 검사 주기(최소 `10s`) |
| `--notify CHANNEL` | 없음 | 알림 채널. 여러 번 쓰거나 쉼표로 구분([notify.md](../notify.md), 영어). 저장된 채널을 대체 |
| `--smtp URL`, `--mail-from ADDR` | 로컬 sendmail | 메일 설정 |
| `--weekly-summary` | 꺼짐 | 일주일에 한 번 짧은 요약도 보냄 |
| `--dry-run` | | 설정과 서비스 파일을 출력만 하고 아무것도 바꾸지 않음 |

빠뜨린 옵션은 저장된 값을 유지하므로 `sudo spoor enable --daily 04:00`은 시각만 바꿉니다.
설정은 `/etc/spoor/config.toml`에 저장됩니다(토큰이 들어갈 수 있어서 권한 0600). 이 파일을 직접
고친 뒤 `sudo spoor enable`을 다시 실행해도 됩니다.

## `enable`이 설치하는 것

systemd가 있으면:

- `/etc/systemd/system/spoor.service`: 실시간 감시기 `spoor watch`를 실행합니다.
- `/etc/systemd/system/spoor-daily.timer`와 `spoor-daily.service`: 정한 시각에 매일
  `spoor daily`를 실행합니다. `Persistent=true`라서 서버가 꺼져 있어 놓친 점검은 다음 부팅
  때 하고, 최대 5분의 무작위 지연이 붙습니다.

systemd가 없으면(`/run/systemd/system`이 없으면) 대신 `/etc/cron.d/spoor`를 씁니다. 이 파일은
부팅할 때 감시기를 시작하고, 멈췄으면 5분 안에 다시 시작하며, 매일 점검을 실행합니다. 감시기는
바로 시작됩니다.

spoor가 임시 위치나 사용자가 쓸 수 있는 위치에서 실행 중이면, `enable`은 spoor를
`/usr/local/sbin/spoor`(권한 0755, 소유자 root)로 복사하고 서비스는 그 사본을 실행합니다.
npx 캐시, `curl | sh` 실행기의 임시 디렉터리, 다른 사용자가 쓸 수 있는 파일이 그런 경우입니다.
복사할 때는 그렇다고 출력하고, `uninstall`이 사본을 지웁니다.

### 서비스를 이렇게 설정한 이유

spoor는 침입자가 건드릴 수 있는 모든 곳을 읽어야 합니다: `/tmp`, `/dev/shm`, 모든 홈
디렉터리, 모든 프로세스의 `/proc`, `/lib/modules`. 쓰는 곳은 `/var/lib/spoor`뿐입니다.
그래서 root로 실행하고, 시스템 일부를 가리는 흔한 샌드박스 옵션은 일부러 쓰지 않습니다.
`PrivateTmp`, `PrivateDevices`, `ProtectHome`, `ProtectKernelModules`,
`ProtectKernelTunables`(`/proc/kallsyms`를 가림), `ProtectProc`, capability 제한이 그렇습니다.
아무것도 가리지 않으면서 피해를 줄이는 옵션은 씁니다.

- `NoNewPrivileges`
- `ProtectSystem=full`: `/usr`, `/boot`, `/etc`는 spoor에게 읽기 전용
- `ProtectControlGroups`, `RestrictSUIDSGID`, `RestrictNamespaces`,
  `RestrictRealtime`, `LockPersonality`, `MemoryDenyWriteExecute`
- `RestrictAddressFamilies`, `UMask=0077`

다른 일을 방해하지 않도록 `Nice=10`과 `IOSchedulingClass=idle`로 돕니다. 감시기에는
`MemoryMax=200M`과 시작 횟수 제한 없는 `Restart=always`가 걸려 있어서, 누군가 멈춰도 systemd가
재시작을 포기하지 않습니다. 매일 점검은 모든 패키지 파일의 해시를 계산하므로 메모리 1GB, 3시간까지
쓸 수 있습니다. 선택마다 이유가 유닛 파일 안의 주석에 적혀 있고,
`sudo spoor enable --dry-run`으로 파일을 쓰지 않고 내용을 볼 수 있습니다.

## 무엇을 지켜보나

| 방법 | 검사 | 지연 |
| --- | --- | --- |
| 각 검사의 감시 경로에 inotify | 계정, cron, systemd 유닛, SSH 키와 sshd 설정, sudoers, PAM, ld.so.preload, init 스크립트, 셸 시작 파일, 사용자 자동 시작, 이벤트 훅(APT·dpkg·dnf 훅, 로그인 메시지 스크립트, 네트워크, 로그 순환, modprobe, 절전·종료 훅 디렉터리), 로그인 기록(`/var/log/wtmp`가 바뀔 때, 곧 터미널 로그인이나 부팅 때 다시 읽습니다. 텍스트 로그는 접속 시도마다 바뀌므로 매일 점검에서 전체를 읽습니다), Redis 흔적(cron과 SSH 키 자리, Redis 설정), Docker 설정과 컨테이너 기록, cron·SSH 키·시작 파일 자리의 잠긴 파일 | 약 2초 |
| `--quick-interval`마다 | 이상한 위치나 지워진 파일에서 실행 중인 프로세스, 숨겨진 프로세스, 열린 포트, 외부 연결, raw·패킷 소켓이나 eBPF 객체를 쥔 프로그램, 커널 모듈 | 1분(가능한 모든 PID를 확인하는 숨은 프로세스 검사처럼 CPU를 많이 쓰는 검사는 감시 전체가 CPU 1% 아래에 머물도록 더 드물게, 최대 15분마다 돕니다) |
| 매일 타이머 | 전부. 패키지 파일 해시, SUID 파일, 패키지에 속하지 않은 파일, 웹셸과 PHP prepend 설정, 알려진 악성코드, 임시 디렉터리의 프로그램, 로그인 로그 전체 포함 | 다음 매일 점검 |

`~/`로 시작하는 감시 경로는 모든 홈 디렉터리에 대해 펼쳐집니다. 상위 디렉터리도 지켜보므로
아직 없는 파일이 생기는 것도 알아챕니다. 새 홈 디렉터리와 새 계정은 자동으로 포함됩니다.

## 알림이 가는 경우

알림은 파일 변경 자체가 아니라 찾은 항목에 관한 것입니다. 변경이 생기면 그곳을 지켜보는 검사만
다시 돌리고, 새 항목만 보냅니다.

- 기준값에 승인되지 않았고 전에 알린 적이 없는 항목이 "새" 항목입니다. 모든 등급에 해당하므로,
  새 SSH 키나 cron 줄(정보 또는 확인 필요)도 알립니다.
- 항목마다 한 번 알립니다. 사라졌다가 다시 나타나거나, 승인한 뒤에 바뀌거나, 등급이 올라갈
  때만 다시 알립니다. 기록은 `/var/lib/spoor/alerts.json`에 있습니다.
- 프로세스, 포트, 연결, 커널 모듈에 관한 항목(빠른 검사)은 저절로 생겼다 사라집니다. 예를
  들어 몇 분마다 `/tmp`의 프로그램을 실행하는 cron 작업이 그렇습니다. 이런 항목은 24시간 동안
  보이지 않아야 사라진 것으로 보므로, 그런 프로그램은 실행할 때마다가 아니라 한 번만 알립니다.
- 감시를 처음 시작할 때 이미 있는 정보·확인 필요 항목은 알리지 않고 기록만 합니다. 점검에서
  이미 보았기 때문입니다. 의심·알려진 악성 항목은 "감시 시작 때 이미 있었음"이라는 메모와 함께
  한 번 알립니다. 검사가 처음 돌 때도(매일만 도는 검사, 업그레이드로 추가된 검사) 같습니다.
  spoor 자체를 업그레이드한 뒤에는 모든 검사를 이렇게 한 번 더 기록하므로, 같은 서버를 더
  자세히 설명하는 새 버전 때문에 정보 알림이 쏟아지지 않습니다.
- 패키지 업데이트는 소음을 만들지 않습니다. apt, apt-get, dpkg, dnf, yum, rpm,
  unattended-upgrade가 도는 동안, 패키지 DB 잠금이 잡혀 있는 동안(PackageKit 등), 그리고 패키지
  DB가 바뀐 뒤 30초 동안 검사는 기다립니다. 그다음 패키지 DB를 다시 읽고 검사를 한 번 돌리므로
  업데이트된 파일은 정상으로 확인됩니다. 컨테이너 안의 패키지 관리자는 무시합니다. 업데이트가
  실제로 추가한 것(예: 새로 설치된 SSH 서버)은 한 번 보고합니다.
- 기준값 서명이 맞지 않게 되면 한 번 알리고, 마지막으로 확인된 기준값을 계속 씁니다.
- 감시를 켜 두었는데 감시기가 돌고 있지 않으면, 매일 점검이 "감시기가 실행 중이 아님"을
  알립니다. 침입자가 감시기를 멈추는 것도 흔적입니다.
- spoor는 root로 돌며 `/var/lib/spoor`(그리고 `enable` 때 `/etc/spoor`)에만 씁니다. 이
  디렉터리나 그 상위 디렉터리를 root가 아닌 사용자가 바꿀 수 있으면 spoor는 거기에 쓰지
  않습니다. 감시기는 한 번 알리고("spoor의 파일을 다른 사용자가 바꿀 수 있음") 권한이 고쳐질
  때까지 기다리며, 매일 점검은 알리고 멈추고, `enable`은 거부합니다. spoor는 자기 파일 자리에
  심어 둔 심볼릭 링크를 따라가지 않습니다.
- 새것이 없으면 매일 점검은 아무것도 보내지 않습니다. `--weekly-summary`를 주면 일주일에 한 번
  짧은 요약을 보냅니다.

어느 채널도 알림을 받지 못하면(예: 네트워크 장애) 감시기는 하루 동안 빠른 검사 주기마다 다시
시도합니다(메모리에만 보관하므로 감시기를 재시작하면 재시도가 사라집니다). 시스템 로그에는 항상
남습니다. 감시기를 멈출 때 보내던 중인 알림은 그대로 전달됩니다(최대 45초 기다림).

inotify가 모든 곳을 감당하지 못하면(`fs.inotify.max_user_watches`나 `max_user_instances`에
도달했거나 디렉터리가 2,000개를 넘으면) 감시기는 경고를 남기고 파일 검사를 5분마다 추가로
돌리므로, 오래 확인하지 않는 곳은 없습니다.

알림에는 셸에 붙여 넣을 "직접 확인" 명령이 들어 있습니다. 침입자가 정한 경로에 셸 문자(`;`,
`$(...)`, 백틱, 공백)가 있으면 인용한 `ls -la -- '<path>'`를 대신 보여 주므로, 붙여 넣어도
침입자의 명령이 실행되지 않습니다.

## 자원 사용

감시기는 시스템 정보를 한 번 만들어 두고, 패키지 DB가 바뀔 때만 패키지 목록을 다시 읽으며,
힙 상한을 둡니다. 측정한 RSS:

| 시스템 | 패키지 | RSS |
| --- | --- | --- |
| Debian 12 컨테이너, root, systemd | 137 | 약 9MB |
| Rocky 9 컨테이너, root | 160 | 약 22MB |
| Ubuntu 24.04 호스트 | 1,540 (파일 208,000개) | 약 38MB |

시작 점검이 끝나면 CPU 사용은 1%의 일부입니다. 모든 빠른 검사를 켠 Debian 12 systemd
컨테이너에서, 숨은 프로세스 검사 사이 5분 동안 0.03%였습니다. 이 검사는 CPU를 약 1초 쓰므로
약 12분마다 돌고, 전체 평균은 약 0.2%입니다. 그때 RSS는 16MB였습니다.

## 문제 해결

- `spoor status`는 서비스와 타이머 상태, 감시기 실행 여부, 마지막·다음 점검, 채널(토큰은
  가림), 기준값 서명을 보여 줍니다.
- 로그는 `journalctl -u spoor -u spoor-daily`에 있습니다. cron을 쓰면 `spoor` 태그로 syslog에
  남습니다.
- `sudo spoor watch --once -v`는 감시기 한 주기를 포그라운드에서 돌립니다.
