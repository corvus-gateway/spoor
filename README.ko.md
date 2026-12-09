# spoor

[English](README.md) · **한국어**

**이 리눅스 서버, 이미 뚫린 건 아닐까?** spoor는 이 질문에 명령 하나로 답합니다.
침입자가 흔적을 남기는 곳(추가된 root 계정, cron 작업, systemd 서비스, SSH 키, PAM, 프리로드
라이브러리, 바뀐 시스템 프로그램, 숨겨지거나 지워진 프로세스, 채굴기, 웹셸)을 살펴보고,
찾은 것마다 쉬운 말로 설명하고, 직접 확인할 수 있는 명령을 알려 줍니다. 그다음에는 같은 곳을
계속 지켜보다가 새로운 것이 나타나면 알려 줄 수 있습니다.

```sh
sudo npx spoor-cli
```

spoor는 서버를 직접 운영하지만 보안 전문가는 아닌 사람을 위한 도구입니다. 무료 오픈소스
(Apache-2.0)이고, 정적 Go 프로그램 하나이며, 알림 채널을 직접 설정하지 않는 한 어디로도
데이터를 보내지 않습니다.

> **상태: 0.1 정식 출시 전.** 아래 명령은 첫 릴리스(v0.1.0)부터 동작합니다. 그 전에는
> 소스에서 빌드하세요([CONTRIBUTING.md](CONTRIBUTING.md) 참고).

## 하는 일과 하지 않는 일

spoor가 **하는 일**:

- 실행 중인 서버에서 22가지 침입 흔적을 한 번 점검합니다.
  [MITRE ATT&CK](https://attack.mitre.org/matrices/enterprise/linux/) 기법에 대응합니다.
- 찾은 항목마다 등급(알려진 악성, 의심, 확인 필요, 정보)을 매기고, 왜 그런지, 직접 확인하는
  방법, 흔한 정상 원인을 알려 줍니다.
- 내 서버에서 정상인 것을 서명된 기준값(baseline)에 승인해 둘 수 있습니다.
- 같은 곳을 백그라운드에서 지켜보다가 **새로운** 항목을 알립니다
  (메일, Telegram, Discord, Slack, ntfy, 웹훅, 시스템 로그).
- 다른 곳에 마운트한 디스크나 스냅숏을 점검합니다(`--root`).

spoor가 **하지 않는 일**:

- **서버가 깨끗하다고 증명하지 않습니다.** "흔적을 찾지 못했음"은 spoor가 아는 흔적을 찾지
  못했다는 뜻일 뿐입니다. spoor는 "깨끗합니다"라고 말하지 않습니다.
- **장악된 커널을 꿰뚫어 보지 못합니다.** 커널 루트킷은 spoor를 포함해 서버의 모든 프로그램을
  속일 수 있습니다. 의심되면 다른 컴퓨터에서 그 디스크를 점검하세요
  ([오프라인 모드](docs/ko/offline.md), `--root`).
- **공격을 막지 않습니다.** 이미 남은 흔적을 찾는 도구입니다. 침입을 막으려면 방화벽, 업데이트,
  좋은 비밀번호나 키를 쓰세요.
- **컨테이너 안을 들여다보지 않습니다.** 0.x에서는 컨테이너를 호스트 쪽에서만 봅니다.
  프로세스와 소켓은 보지만 컨테이너 이미지의 파일은 보지 않습니다.
- **시스템을 바꾸지 않습니다.** 검사는 읽기만 합니다. spoor가 쓰는 곳은 자기 파일뿐입니다
  (`/var/lib/spoor`, 그리고 `spoor enable`을 실행하면 `/etc/spoor`와 서비스 파일).
- **아직 대규모 악성코드 해시 목록을 함께 배포하지 않습니다.** known-malware 검사는 직접 넣은
  목록과 자체 시험용 항목으로 동작하며, MalwareBazaar 목록은 아직 포함되지 않았습니다
  ([자세히](checks/known-malware/README.md)).

## 빠른 시작

어느 방법이든 같은 프로그램을 실행합니다. 모든 계정, 홈 디렉터리, 프로세스를 읽으려면 root
권한이 필요합니다. [FAQ](#faq)를 보세요.

### 설치 없이 한 번: npx

Node.js 16 이상이 있는 서버(x86-64 또는 ARM64)에서:

```sh
sudo npx spoor-cli
sudo npx spoor-cli --json
```

npm 패키지에 CPU에 맞는 spoor 바이너리가 들어 있습니다. 설치 스크립트가 없고, 실행할 때
아무것도 내려받지 않습니다.

### 설치 없이 한 번: curl

Node.js가 없는 서버에서:

```sh
curl -fsSL https://raw.githubusercontent.com/corvus-gateway/spoor/main/scripts/run.sh | sudo sh
curl -fsSL https://raw.githubusercontent.com/corvus-gateway/spoor/main/scripts/run.sh | sudo sh -s -- --json
```

[`run.sh`](scripts/run.sh)는 CPU에 맞는 릴리스를 임시 디렉터리에 내려받고, `checksums.txt`와
SHA-256을 비교하고([cosign](https://docs.sigstore.dev/cosign/system_config/installation/)이
설치되어 있으면 릴리스 서명도 확인), `spoor scan`을 실행한 뒤, 임시 디렉터리를 지우고 spoor의
종료 코드로 끝납니다. 서명 확인 없이는 실행하지 않으려면 `SPOOR_REQUIRE_COSIGN=1`을, 특정
릴리스를 쓰려면 `SPOOR_VERSION=0.1.0`을 설정하세요.

### 패키지 설치 (계속 지켜보려면)

```sh
curl -fsSL https://raw.githubusercontent.com/corvus-gateway/spoor/main/scripts/install.sh | sudo sh
sudo spoor                 # 서버 점검
sudo spoor enable          # 계속 지켜보기
```

[`install.sh`](scripts/install.sh)는 같은 체크섬·서명 확인을 거쳐
[GitHub Releases](https://github.com/corvus-gateway/spoor/releases)의 `.deb` 또는 `.rpm`을
설치합니다. dpkg나 rpm이 없는 시스템에서는 바이너리를 `/usr/local/sbin/spoor`에 설치합니다.
옵션: `sh -s -- --version 0.1.0`, `sh -s -- --binary`. 설치만으로는 아무것도 시작되지 않습니다.
자체 APT·RPM 저장소(`apt upgrade`, `dnf upgrade`로 spoor도 업데이트)는 0.3에서 제공할
예정입니다.

패키지를 직접 내려받아 `sudo apt install ./spoor_<version>_amd64.deb` 또는
`sudo dnf install ./spoor-<version>-1.x86_64.rpm`으로 설치해도 됩니다.

### Docker: 호스트를 읽기 전용으로 점검

```sh
docker run --rm --pid=host -v /:/host:ro ghcr.io/corvus-gateway/spoor
docker run --rm --pid=host -v /:/host:ro ghcr.io/corvus-gateway/spoor scan --root /host --proc /proc --json
```

호스트 파일 시스템을 `/host`에 읽기 전용으로 마운트합니다. `--pid=host`가 있어야 호스트의
프로세스를 볼 수 있고, 없으면 `scan --root /host --proc -`로 프로세스 검사를 건너뛰세요.
호스트에는 아무것도 설치되지 않습니다. 컨테이너에서는 백그라운드 감시를 쓸 수 없습니다.

### 릴리스 바이너리를 직접 검증하기

```sh
V=0.1.0; A=amd64    # 또는 arm64
B=https://github.com/corvus-gateway/spoor/releases/download/v$V
curl -fsSLO "$B/spoor_${V}_linux_$A.tar.gz"
curl -fsSLO "$B/checksums.txt"
curl -fsSLO "$B/checksums.txt.sigstore.json"
sha256sum --ignore-missing -c checksums.txt
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github\.com/corvus-gateway/spoor/\.github/workflows/release\.yml@refs/tags/v' \
  checksums.txt
tar -xzf "spoor_${V}_linux_$A.tar.gz" spoor
sudo ./spoor
```

`checksums.txt`는 릴리스의 모든 아카이브, 패키지, SBOM을 담고 있고, 그 서명은 이 저장소의
릴리스 워크플로가 만들었다는 것을 보여 줍니다. 릴리스에는 GitHub 빌드 출처 증명도 있습니다
(`gh attestation verify spoor_${V}_linux_$A.tar.gz --repo corvus-gateway/spoor`).

## 출력 예

흔적 두 개(UID 0인 두 번째 계정, 스크립트를 내려받아 실행하는 cron 작업)를 심은 Debian 12
테스트 컨테이너입니다. `--lang ko`(또는 한국어 `LANG`)를 주면 spoor 자체의 문구가 한국어로
나옵니다. 항목별 설명 문장은 아직 영어입니다.

```text
$ sudo spoor --lang ko
spoor 0.1.0 — 05d1563c8319 · Debian GNU/Linux 12 (bookworm) · 패키지 DB dpkg
22 검사 · 800ms

  알려진 악성             0
  의심                 2
  확인 필요              0
  정보                 2

의심
  [accounts-3333bf9d] Account "toor" has UID 0 (full root rights) but is not named root  T1136
      이유:       Any account with UID 0 is root. A second root account under another name is a classic backdoor that survives a change of the root password.
      확인:       awk -F: '$3 == 0 {print $1, $3, $6, $7}' /etc/passwd
      정상인 경우:   Very rare: some old appliances add a second root login (for example "toor") on purpose.
  [cron-164d30de] Suspicious cron job in cron file /etc/cron.d/php-update  T1053.003
      이유:       Downloads a script and runs it immediately. Intruders add jobs like this so their program comes back on a schedule or after a reboot.
      확인:       sudo cat /etc/cron.d/php-update
      정상인 경우:   Rarely legitimate; a few install scripts are run this way by hand-written jobs.

정보 항목 2개는 숨겼습니다 (--all로 표시)

정상인 항목은 `sudo spoor accept <ID>`로 승인하면 다음부터 표시하지 않습니다.
찾지 못했다는 것이 깨끗하다는 뜻은 아닙니다. 커널까지 장악된 경우 서버 안에서 도는 도구는 속을 수 있습니다(--root로 떼어 낸 디스크를 점검하세요).
$ echo $?
2
```

새로 설치한 Debian 12, Ubuntu 24.04, Rocky Linux 9, AlmaLinux 9 서버에서는 의심이나 알려진
악성 항목이 없어야 하고, 확인 필요 항목도 거의 없어야 합니다. 정상인 것을 잡았다면
[알려 주세요](#faq).

## 결과 읽는 법

| 등급 | 뜻 | 할 일 |
| --- | --- | --- |
| **알려진 악성** | 알려진 악성 지표(예: 파일의 SHA-256)와 일치합니다. | 서버가 침해당했다고 보고 대응하세요. |
| **의심** | 정상적으로 운영하는 서버에서는 거의 생기지 않습니다. | `확인:` 명령으로 바로 살펴보세요. 설명할 수 없으면 도움을 받으세요. |
| **확인 필요** | 정상일 수도 있지만 사람이 봐야 합니다. | 한 번 확인하고, 내가 한 것이면 승인하세요. |
| **정보** | 판단 없는 목록입니다: 열린 포트, 로그인 계정, cron 작업. `--all`을 주지 않으면 숨깁니다. | 할 일 없음. 감시 기능이 새 항목을 알아채는 데 씁니다. |

각 항목에는 `cron-164d30de` 같은 고정 ID가 있고, 다음을 보여 줍니다.

- **이유**: 왜 흔적일 수 있는지
- **확인**: 직접 살펴보는 명령(침입자가 정한 경로는 셸 인용 처리되어 붙여 넣어도 안전합니다)
- **정상인 경우**: 가장 흔한 정상 원인

**종료 코드**(스크립트와 CI에서 유용): `0` 찾은 것 없음(또는 정보만), `1` 확인 필요,
`2` 의심 또는 알려진 악성, `3` spoor 실행 실패.

**정상인 것 승인하기.** 확인을 마친 항목은 승인하면 이후 점검과 알림에서 숨겨집니다.

```sh
sudo spoor accept cron-164d30de --note "our backup job"
sudo spoor accept --all-info          # 마지막 점검의 정보 항목 전부
sudo spoor accept --all-review        # 정보와 확인 필요 항목 전부
sudo spoor accept --list              # 승인한 항목 보기
sudo spoor accept --revoke cron-164d30de
sudo spoor scan --no-baseline         # 승인한 항목도 함께 보기
```

`accept`는 이 서버의 마지막 점검 결과(`/var/lib/spoor/last-scan.json`)를 기준으로 합니다.
기준값(`/var/lib/spoor/baseline.json`)은 `/etc/spoor/spoor.key`의 키로 서명됩니다. 누군가
spoor 밖에서 이 파일을 고치면 다음 점검에서 의심 항목으로 보고하고 모든 항목을 다시 보여
줍니다. `sudo spoor accept --reset`으로 새 기준값을 시작할 수 있습니다. 승인한 항목도 흔적이
바뀌면(예: 파일 내용) 다시 나타납니다.

`spoor scan`의 유용한 옵션: `--all`(정보 항목 표시), `-v`(메모, 건너뛴 검사, 소요 시간),
`--check cron,ssh-keys` / `--skip webshell`, `--lang ko`, `--no-color`, `--no-save`(`accept`용
결과를 저장하지 않음), `--timeout 10m`(검사당), `--workers N`. `spoor scan -h`를 보세요.

## 백그라운드 감시

```sh
sudo spoor scan                        # 먼저 살펴보고 정상인 것은 승인
sudo spoor accept --all-info
sudo spoor enable --daily 03:00 --notify mail:ops@example.com
spoor status                           # 켜짐/꺼짐, 마지막·다음 점검, 알림 채널
sudo spoor notify test                 # 모든 채널로 시험 알림 보내기
sudo spoor disable                     # 감시 중지, 설정과 기준값은 유지
sudo spoor uninstall                   # 서비스, 설정, 기준값 삭제
```

`enable`은 systemd 서비스(감시기)와 매일 실행되는 타이머를 설치하고, systemd가 없으면 cron
항목을 씁니다. `--dry-run`을 주면 쓸 파일만 보여 줍니다.

- **알림이 가는 경우:** 승인하지 않은 **새** 항목이면 등급과 상관없이 알립니다. 새 SSH 키나 새
  cron 줄은 정보나 확인 필요 등급이어도 알립니다. 항목마다 한 번만 알립니다.
- **얼마나 빨리:** 계정, cron, systemd 유닛, SSH 키와 설정, sudoers, PAM, 프리로드, init
  스크립트, 셸 시작 파일, 사용자 자동 시작의 변화는 약 2초 안에 확인합니다(inotify). 프로세스,
  포트, 외부 연결, 커널 모듈은 1분마다 확인합니다(`--quick-interval`). 무거운 검사(패키지 파일
  해시, SUID, 패키지에 속하지 않은 파일, 웹셸, 알려진 악성코드)는 매일 점검에서 돕니다.
- **패키지 업데이트는 걸러집니다:** apt, dnf, yum, rpm, unattended-upgrade가 도는 동안은
  기다렸다가 패키지 DB를 다시 읽으므로, 업데이트된 파일 때문에 알림이 가지 않습니다.
- **채널:** `mail:ADDR`, `telegram:TOKEN@CHAT`, `discord:URL`, `slack:URL`, `ntfy:TOPIC`,
  `webhook:URL`. 시스템 로그에는 항상 모든 알림이 남습니다. [docs/notify.md](docs/notify.md)를
  보세요.
- **자원 사용:** 감시기는 메모리 약 10–40MB, CPU 평균 1% 훨씬 아래를 씁니다. 낮은 CPU·I/O
  우선순위와 200MB 메모리 상한으로 돕니다.
- 감시를 켜 두었는데 감시기가 멈춰 있으면 매일 점검이 그것도 알립니다.

자세히: [docs/ko/watch.md](docs/ko/watch.md).

## 검사 목록

`spoor checks`로 볼 수 있습니다. 검사마다 무엇을 읽고, 무엇을 보고하고, 알려진 오탐과 직접
확인하는 방법을 적은 README가 있습니다([목록](docs/checks.md), 영어).

| ID | 살펴보는 것 | ATT&CK | 줄 수 있는 등급 |
| --- | --- | --- | --- |
| [accounts](checks/accounts/README.md) | 추가된 UID 0 계정, 빈 비밀번호, 새 로그인 계정 | T1136 | 정보 – 의심 |
| [cron](checks/cron/README.md) | 내려받아 실행하는 cron 작업, base64 페이로드, 임시 경로의 프로그램 | T1053.003 | 정보 – 의심 |
| [deleted-exe](checks/deleted-exe/README.md) | 지워진 파일이나 메모리에서 실행 중인 프로세스(실행 중인 시스템만) | T1070.004 | 확인 필요 – 알려진 악성 |
| [hidden-proc](checks/hidden-proc/README.md) | 프로세스 목록에서 숨겨진 프로세스(실행 중인 시스템만) | T1014 | 의심 – 알려진 악성 |
| [init-scripts](checks/init-scripts/README.md) | `rc.local`과 SysV init 스크립트 | T1037.004 | 정보 – 의심 |
| [kernel-modules](checks/kernel-modules/README.md) | 로드된 커널 모듈과 모듈 로드 설정 | T1547.006, T1014 | 정보 – 알려진 악성 |
| [known-malware](checks/known-malware/README.md) | SHA-256이 알려진 악성코드 목록에 있는 파일 | T1588.001 | 알려진 악성 |
| [ld-preload](checks/ld-preload/README.md) | `/etc/ld.so.preload`, `LD_PRELOAD`, 누구나 쓸 수 있는 라이브러리 경로 | T1574.006 | 정보 – 의심 |
| [listening-ports](checks/listening-ports/README.md) | 열린 포트와 그 뒤의 프로그램(실행 중인 시스템만) | T1205, T1571 | 정보 – 의심 |
| [outbound-conn](checks/outbound-conn/README.md) | 채굴 풀·채굴 포트로의 연결(실행 중인 시스템만) | T1496 | 확인 필요 – 의심 |
| [pam](checks/pam/README.md) | PAM 모듈과 설정 | T1556.003 | 정보 – 의심 |
| [pkg-tampered](checks/pkg-tampered/README.md) | 기록된 해시와 달라진 패키지 파일 | T1554 | 의심 – 알려진 악성 |
| [pkg-unowned](checks/pkg-unowned/README.md) | 어떤 패키지도 설치하지 않은 시스템 경로의 프로그램 | T1036 | 정보 – 알려진 악성 |
| [proc-location](checks/proc-location/README.md) | 임시·숨김 디렉터리에서 실행 중인 프로세스(실행 중인 시스템만) | T1036.005 | 확인 필요 – 의심 |
| [shell-init](checks/shell-init/README.md) | 셸 시작 파일(`.bashrc`, `/etc/profile.d` 등) | T1546.004 | 정보 – 의심 |
| [ssh-keys](checks/ssh-keys/README.md) | 모든 계정의 SSH `authorized_keys` | T1098.004 | 정보 – 의심 |
| [sshd-config](checks/sshd-config/README.md) | SSH 서버 설정 | T1098.004 | 정보 – 의심 |
| [sudoers](checks/sudoers/README.md) | sudo 규칙 | T1548.003 | 정보 – 의심 |
| [suid](checks/suid/README.md) | SUID/SGID 프로그램과 파일 capability | T1548.001 | 정보 – 알려진 악성 |
| [systemd-units](checks/systemd-units/README.md) | 시스템 전체 systemd 서비스, 타이머, drop-in | T1543.002, T1053.006 | 정보 – 의심 |
| [user-autostart](checks/user-autostart/README.md) | 사용자별 systemd 유닛과 데스크톱 자동 시작 항목 | T1543.002, T1547.013 | 정보 – 의심 |
| [webshell](checks/webshell/README.md) | 웹 루트의 웹셸 | T1505.003 | 확인 필요 – 의심 |

"알려진 악성"은 파일의 SHA-256이 알려진 악성코드 목록에 있을 때만 줍니다. "실행 중인
시스템만"인 검사는 실행 중인 프로세스가 필요해서 오프라인 점검에서는 건너뜁니다.

## JSON과 SARIF

```sh
sudo spoor scan --json  > spoor.json     # 스크립트와 모니터링용
sudo spoor scan --sarif > spoor.sarif    # SARIF 2.1.0, 코드 스캐닝 대시보드용
```

JSON에는 점검 정보(`host`, `os`, `root`, `live`, `package_manager`, `version`), 검사별
항목(`status`, `findings`, `notes`), `id`, `severity`, `title`, `reason`, `verify`, `benign`,
`attack`, `path`, `evidence`를 담은 `findings`, 그리고 `counts`가 들어 있습니다. 종료 코드는
텍스트 출력과 같습니다. 필드 설명: [docs/output.md](docs/output.md)(영어).

## 오프라인 모드

커널이 장악되었을 수 있다고 생각되면, 그 서버의 어떤 프로그램도 믿지 마세요. 그 디스크나
스냅숏을 다른 리눅스 컴퓨터에 읽기 전용으로 마운트하고 거기서 점검하세요.

```sh
sudo mount -o ro /dev/sdb1 /mnt/suspect
sudo spoor scan --root /mnt/suspect
```

실행 중인 프로세스가 필요한 검사는 건너뜁니다(22개 중 17개 실행). 파일 검사, 패키지 해시,
SUID 파일, 알려진 악성코드 해시는 모두 동작합니다. 클라우드 스냅숏, LVM, Docker:
[docs/ko/offline.md](docs/ko/offline.md).

## FAQ

**정상인 것을 잡았어요.** 내 서버에서는 `sudo spoor accept <ID>`로 승인하고,
[오탐 제보](https://github.com/corvus-gateway/spoor/issues/new?template=false_positive.yml)를
남겨 주세요(비밀 정보는 지우고). 실제 서버에서 조용한 것이 더 많이 찾는 것보다 중요하며,
제보자는 릴리스 노트에 이름을 올립니다.

**왜 root 권한이 필요한가요?** 침입자는 root만 읽을 수 있는 곳에 숨습니다: `/etc/shadow`, 다른
사용자의 홈 디렉터리와 SSH 키, 다른 사용자 프로세스의 `/proc/<pid>/exe`, root의 crontab.
root가 아니어도 실행은 되지만, 읽지 못한 것은 건너뛰고 그렇다고 알려 줍니다.

**어딘가로 데이터를 보내나요?** 아니요. 직접 설정한 알림 채널(메일 서버, Telegram, Discord,
Slack, ntfy, 내 웹훅) 말고는 네트워크에 연결하지 않습니다. 원격 측정도, 업데이트 확인도
없습니다.

**시스템을 바꾸나요?** 검사는 읽기만 합니다. spoor는 자기 상태를 `/var/lib/spoor`에 쓰고,
`spoor enable`은 `/etc/spoor`, systemd 유닛(또는 `/etc/cron.d/spoor`)을 쓰며, npx 캐시처럼
임시 위치에서 실행 중이면 `/usr/local/sbin/spoor`에 사본을 둡니다. `spoor uninstall`이 이것을
모두 지웁니다.

**어떤 시스템을 지원하나요?** x86-64와 ARM64 리눅스입니다. Debian 12, Ubuntu 24.04, Rocky
Linux 9, AlmaLinux 9는 변경마다 시험합니다. 다른 배포판도 대개 동작하지만, 패키지 DB와
비교하는 검사에는 dpkg나 rpm이 필요합니다(Alpine의 apk는 실험적).

**다른 도구와 무엇이 다른가요?** 관련 있지만 다른 문제를 풉니다.

- **rkhunter**와 **chkrootkit**은 알려진 루트킷을 파일과 문자열로 찾습니다. spoor는 주로
  지속성(침입자가 다시 들어오는 방법)을 보고, 항목마다 설명을 붙입니다.
- **Lynis**는 보안 설정을 감사합니다: 무엇을 더 잘 설정할 수 있는지. spoor는 누군가 이미
  들어와 있는지를 묻습니다.
- **AIDE** 같은 파일 무결성 도구는 서버가 깨끗할 때 만든 DB가 필요합니다. spoor는 그 대신
  패키지 DB를 써서 첫 실행부터 동작하고, 기준값은 모든 파일이 아니라 찾은 항목에 대한
  것입니다.
- **Wazuh**와 **osquery**는 중앙 서버와 자체 질의·규칙 언어를 갖춘, 여러 대를 위한
  플랫폼입니다. spoor는 서버 한 대를 위한 프로그램 하나이며 설정이 필요 없습니다.

함께 써도 됩니다.

## 프로젝트

- **상태:** 0.1 정식 출시 전. 1.0 전까지 인터페이스와 출력이 바뀔 수 있습니다.
- [ROADMAP.md](ROADMAP.md): 계획(영어).
- [CONTRIBUTING.md](CONTRIBUTING.md): 제보, 검사 추가, 수정 보내는 법(영어).
- [SECURITY.md](SECURITY.md): 취약점 비공개 제보.
- [GOVERNANCE.md](GOVERNANCE.md)와 [행동 강령](CODE_OF_CONDUCT.md).
- [AI-DECLARATION.md](AI-DECLARATION.md): spoor는 AI 코딩 도우미와 함께 개발합니다. 어떻게
  쓰고 어떻게 검증하는지 적었습니다.
- 라이선스: [Apache-2.0](LICENSE). spoor는 [Corvus](https://github.com/corvus-gateway/corvus)의
  자매 프로젝트입니다.
