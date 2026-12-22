<div align="center">

[English](../../README.md) · **한국어**

<br>

<h1>
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../../assets/brand/spoor-logo-dark.svg">
  <img src="../../assets/brand/spoor-logo.svg" alt="spoor" width="420">
</picture>
</h1>

**리눅스 서버 침입 흔적 점검 도구**

명령 하나로 서버가 이미 뚫렸는지 확인하고, 그다음에는 침입자가 흔적을 남기는 곳을 계속 지켜봅니다. 정적 바이너리 하나로 동작하며, 에이전트 서버도 클라우드 계정도 LLM도 필요 없습니다.

<a href="https://github.com/corvus-gateway/spoor/releases/latest"><img src="https://img.shields.io/github/v/release/corvus-gateway/spoor?label=version&color=2ea44f&style=for-the-badge" alt="Latest release"></a>
<a href="../../LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg?style=for-the-badge" alt="License: Apache-2.0"></a>
<a href="https://www.npmjs.com/package/spoor-cli"><img src="https://img.shields.io/npm/v/spoor-cli?label=npx%20spoor-cli&color=cb3837&style=for-the-badge&logo=npm&logoColor=white" alt="npm: spoor-cli"></a>
<a href="https://github.com/corvus-gateway/spoor/pkgs/container/spoor"><img src="https://img.shields.io/badge/ghcr.io-corvus--gateway%2Fspoor-24292f.svg?style=for-the-badge&logo=docker&logoColor=white" alt="Container image: ghcr.io/corvus-gateway/spoor"></a>
<a href="https://github.com/corvus-gateway/spoor/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/corvus-gateway/spoor/ci.yml?branch=main&label=CI&style=for-the-badge" alt="CI status"></a>

<br><br>

<img src="../../assets/demo/spoor-scan-ko.svg" alt="Debian 12 시험 서버에서 실행한 spoor --lang ko: UID 0인 두 번째 계정과 내려받아 실행하는 cron 작업은 의심, 추가된 root SSH 키는 확인 필요로 보고하고, 항목마다 이유, 확인 명령, 정상인 경우를 보여 줍니다" width="870">

<a href="#빠른-시작"><b>빠른 시작</b></a> · <a href="#동작-방식">동작 방식</a> · <a href="#검사-목록">검사 목록</a> · <a href="#감시-모드">감시 모드</a> · <a href="#문서">문서</a>

spoor가 서버 관리에 도움이 되었다면 GitHub 스타를 눌러 주세요. 서버를 직접 운영하는 다른 분들이 spoor를 찾는 데 도움이 됩니다.

</div>

| | spoor | rkhunter, chkrootkit | AIDE, Tripwire | Wazuh, OSSEC |
|---|:---:|:---:|:---:|:---:|
| 미리 만들어 둔 기준 없이 첫 실행부터 현재 상태를 판단 | ✅ | ✅ 루트킷 점검은 가능, rkhunter의 파일 속성 점검은 먼저 `--propupd` 필요 | ❌ 깨끗할 때 만든 DB 필요 | ⚠️ 루트킷·정책 점검은 가능, 파일 무결성은 불가 |
| 시스템 파일을 패키지 DB(dpkg, rpm)와 비교 | ✅ | ⚠️ rkhunter는 선택(`PKGMGR`), chkrootkit은 없음 | ❌ 자체 DB 사용 | ❌¹ |
| 계속 지켜보다가 새 항목을 알림 | ✅ 실시간 + 매일 | 🧩 cron + 메일 | 🧩 cron + 메일 | ✅ |
| 떼어 낸 디스크나 스냅숏 점검 | ✅ `--root` | ⚠️ chkrootkit `-r`, rkhunter는 없음 | ⚠️ AIDE `root_prefix` 설정, Tripwire는 없음 | ❌ 실행 중인 호스트에서만 동작 |
| 설치 | 명령 하나 | 배포판 패키지 | 패키지 설치 후 깨끗한 시스템에서 DB 생성 | Wazuh: 관리 서버 + 호스트마다 에이전트, OSSEC은 호스트 하나에서 단독 실행도 가능 |
| 항목마다 설명: 이유, 확인 방법, 흔한 정상 원인 | ✅ | ❌ 로그 경고 | ❌ 바뀐 파일 목록 | ⚠️ 규칙 설명 |

✅ 지원 · 🧩 추가 설정이나 다른 도구 필요 · ⚠️ 일부 · ❌ 미지원.
¹ 다른 도구에 대한 내용은 2026년 12월 기준 각 도구의 문서에 따른 것이며, 그 뒤에 바뀌었을 수 있습니다. 틀린 곳이 있으면 알려 주세요. spoor는 아직 초기 단계(0.x)이고 여러 면에서 하는 일이 적습니다. Wazuh와 OSSEC는 로그 분석, 설정 감사, 여러 호스트의 중앙 관리까지 하고, rkhunter와 chkrootkit은 오래된 특정 루트킷의 파일과 문자열을 많이 알고 있으며, AIDE와 Tripwire는 spoor가 아는 곳뿐 아니라 지정한 모든 파일을 지켜봅니다. spoor와 함께 쓰기 좋은 도구들입니다.

spoor는 서버를 직접 운영하지만 보안 전문가는 아닌 분들을 위한 무료 오픈소스(Apache-2.0)
**침입 흔적 점검 도구**입니다. 침입자가 흔적을 남기는 곳(추가된 root 계정, cron 작업, systemd
서비스, SSH 키, PAM, 프리로드 라이브러리, 바뀐 시스템 프로그램, 숨겨지거나 지워진 프로세스,
채굴기, 웹셸, 로그인 기록에 남은 비밀번호 추측 성공, 포트를 열지 않고 기다리는 백도어)을 살펴보고, 찾은 항목마다 쉬운 말로 설명하고 직접 확인할 수 있는 명령을
알려 줍니다. 그다음에는 같은 곳을 계속 지켜보다가 새로운 것이 나타나면 알려 줍니다. 알림
채널을 직접 설정하지 않는 한 어디로도 데이터를 보내지 않습니다.

<p align="center">
<img src="https://img.shields.io/badge/Go-1.27-00add8?style=flat-square&logo=go&logoColor=white" alt="Go 1.27">
<img src="https://img.shields.io/badge/platform-linux_amd64_|_arm64-555?style=flat-square&logo=linux&logoColor=white" alt="Platforms: Linux amd64 and arm64">
<img src="https://img.shields.io/badge/distros-Debian_|_Ubuntu_|_RHEL_family-a81d33?style=flat-square" alt="Distributions: Debian, Ubuntu, RHEL family">
<img src="https://img.shields.io/badge/MITRE_ATT%26CK-mapped-c0392b?style=flat-square" alt="Findings mapped to MITRE ATT&CK">
<a href="#릴리스-바이너리를-직접-검증하기"><img src="https://img.shields.io/badge/releases-signed_(cosign)-8250df?style=flat-square&logo=sigstore&logoColor=white" alt="Releases signed with cosign"></a>
<img src="https://img.shields.io/badge/SBOM-SPDX-555?style=flat-square" alt="SPDX SBOM for every archive and package">
<a href="https://scorecard.dev/viewer/?uri=github.com/corvus-gateway/spoor"><img src="https://api.scorecard.dev/projects/github.com/corvus-gateway/spoor/badge?style=flat-square" alt="OpenSSF Scorecard"></a>
</p>

## 한계

먼저 읽어 주세요. 이 한계 안에서는 쓸모 있지만, 잊으면 잘못 판단하게 됩니다.

- **커널이 장악되면 서버 안의 어떤 도구든 속을 수 있습니다.** spoor도 마찬가지입니다.
  의심된다면 다른 컴퓨터에서 그 디스크를 점검하세요([오프라인 점검](../ko/offline.md), `--root`).
- **흔적을 찾을 뿐, 아무것도 막지 않습니다.** 침입을 막으려면 업데이트, 방화벽, 비밀번호 대신
  SSH 키를 쓰세요.
- **"흔적을 찾지 못함"은 "깨끗함"이 아닙니다.** spoor가 아는 흔적을 찾지 못했다는 뜻일 뿐이며,
  spoor는 서버가 깨끗하다고 말하지 않습니다.
- **컨테이너는 0.x에서 호스트 쪽에서만 봅니다.** 프로세스와 소켓은 보지만 이미지 안의 파일은
  보지 않습니다.
- **로그인 기록은 고쳐질 수 있습니다.** [login-records](../../checks/login-records/README.md)
  검사는 서버가 적어 둔 기록(`auth.log` 또는 `secure`, 저널, wtmp, btmp)을 읽습니다. root를 얻은
  침입자는 이 기록에서 줄을 지울 수 있습니다. spoor는 지우는 도구가 남긴 손상(비워진 레코드,
  비워진 파일, 로그에 줄이 없는 세션)은 보고하지만, 흔적 없이 지워진 줄은 알 수 없습니다. 여러
  주소에 조금씩 나눠서 한 추측도 추측으로 알아보지 못합니다.
- **eBPF는 그것을 쥐고 있는 프로세스를 통해서만 봅니다.**
  [packet-sniffers](../../checks/packet-sniffers/README.md) 검사는 `/proc`을 읽을 뿐, 커널에 eBPF
  프로그램 목록을 묻지 않습니다. 쥐고 있는 프로세스 없이 커널에 붙어 있는 프로그램은 목록에
  나오지 않습니다.
- **알려진 악성코드 목록은 범위가 좁습니다.** MalwareBazaar의 리눅스 서버 악성코드(Kinsing,
  Kaiji, Tsunami, XorDDoS 같은 채굴기·봇넷·백도어) SHA-256 해시 약 1,600개가 들어 있고 매달
  갱신합니다. 해시는 파일이 정확히 같을 때만 맞으므로, 새로 나왔거나 다시 빌드한 악성코드는
  다른 검사로 잡거나 놓칠 수 있습니다. 직접 만든 목록은 `/etc/spoor/ioc.d/`에 넣으면 됩니다([자세히](../../ioc/data/README.md), 영어).

## 프로젝트 목표

작은 서버는 대개 한 사람이 운영하고, 침입자가 들어와도 알아채기 어렵습니다. 두 번째 root 계정,
추가된 SSH 키, cron이 10분마다 되살리는 채굴기 같은 것들입니다. 이런 흔적을 잡는 도구는 침입
전에 만들어 둔 깨끗한 기준이 필요하거나, 중앙 서버가 필요하거나, 짧은 경고 문구를 해석할 수
있는 지식이 필요합니다. spoor는 '이 서버, 이미 뚫린 건 아닐까?'라는 질문 하나에 첫 실행부터,
비전문가도 바로 행동할 수 있는 말로 답하고, 정상적인 서버에서는 조용히 있는 것을 목표로
합니다. 더 많이 찾는 것보다 조용한 것이 더 중요하며, 오탐 제보 하나하나가 spoor를 더 낫게
만듭니다.

## 주요 기능

**첫 점검**
- 침입자가 머무르는 데 쓰는 곳을 살피는 36가지 검사, [MITRE ATT&CK](https://attack.mitre.org/matrices/enterprise/linux/) 기법에 대응([목록](#검사-목록))
- 흔한 침입 경로 두 가지(열려 있는 Redis 서버와 Docker API)와 침입 뒤에 남는 것도 살핍니다: `/tmp`와 `/dev/shm`에 놓인 프로그램, `chattr +i`로 잠근 파일
- 로그인 기록(`auth.log`, `secure`, 저널, wtmp, btmp)을 읽습니다: 비밀번호 추측 끝에 성공한 로그인, 인터넷 주소에서 비밀번호로 들어온 root, 비워지거나 지워진 기록
- 눈에 덜 띄는 방법도 찾습니다: 어떤 일이 생길 때 root가 실행하는 명령(패키지 관리자, 로그인 메시지, 네트워크, 로그 순환 훅), PHP `auto_prepend_file` 설정, 포트를 열지 않고 네트워크 패킷을 직접 읽는 백도어(BPFDoor 방식의 패킷 소켓, eBPF)
- 첫 실행부터 동작: 미리 찍어 둔 스냅숏이 아니라 패키지 DB(dpkg 또는 rpm)와 시스템 파일을 비교합니다
- 네 가지 등급(알려진 악성, 의심, 확인 필요, 정보). 항목마다 흔적일 수 있는 **이유**, 직접 **확인하는 명령**, **정상인 경우**를 알려 줍니다
- 서로 다른 검사가 같은 파일이나 프로세스를 보고하면 항목끼리 서로를 가리킵니다(`관련:` 줄). 심어 놓은 파일 하나가 살펴볼 것 하나로 읽힙니다
- 스크립트용 종료 코드: `0` 찾은 것 없음, `1` 확인 필요, `2` 의심 또는 알려진 악성, `3` 오류

**승인과 기준값**
- `spoor accept <ID>`로 확인을 마친 정상 항목을 승인하고 메모를 남길 수 있습니다
- 승인한 항목도 흔적이 바뀌면(예: 파일 내용) 다시 나타납니다
- 기준값은 서명되어 있어, 누군가 spoor 밖에서 고치면 다음 점검에서 알리고 모든 항목을 다시 보여 줍니다

**감시 모드와 알림**
- `spoor enable`이 systemd 서비스와 매일 도는 타이머를 설치합니다(systemd가 없으면 cron 항목)
- 계정, cron, systemd, SSH, sudo, PAM, 프리로드, 이벤트 훅, Redis, Docker 변화는 약 2초 안에(inotify), 프로세스, 포트, 패킷을 직접 읽는 프로그램, 커널 모듈은 1분마다 확인합니다
- **새** 항목을 메일, Telegram, Discord, Slack, ntfy, 웹훅으로 알리고, 시스템 로그에는 항상 남깁니다
- apt, dnf, yum, rpm의 패키지 업데이트로는 알림이 가지 않고, 감시기가 멈추면 알림이 갑니다

**출력과 자동화**
- 사람을 위한 텍스트(터미널에서는 색상), 스크립트용 `--json`, 코드 스캐닝 대시보드용 `--sarif`(SARIF 2.1.0)
- 영어 또는 한국어 인터페이스(`--lang ko`, 항목별 설명 문장은 아직 영어)
- `--summary`(`-q`)는 요약 상자만 출력합니다(cron 메일용). `--min-grade suspicious`는 심각한 항목만 보여 줍니다
- `--check` / `--skip`으로 일부 검사만 실행, 검사별 `--timeout`

**오프라인과 컨테이너**
- `--root /mnt/disk`로 떼어 낸 디스크나 마운트한 스냅숏을 점검합니다. 심볼릭 링크는 그 안에서만 따라갑니다
- 호스트에 아무것도 설치하지 않고 읽기 전용으로 점검하는 컨테이너 이미지
- 한 번만 점검할 때 쓰는 `npx spoor-cli`와 curl 실행기

**안전하게 설계**
- 검사는 읽기만 합니다. spoor가 쓰는 곳은 자기 상태(`/var/lib/spoor`, `spoor enable` 뒤에는 `/etc/spoor`와 서비스 파일)뿐입니다
- 침입자가 만든 파일은 조심해서 읽습니다: FIFO나 장치 파일은 읽지 않고, 읽는 양에 상한을 두며, 확인 명령의 경로는 셸 인용 처리합니다
- 텔레메트리도 업데이트 확인도 없고, 직접 설정한 알림 채널 말고는 네트워크에 연결하지 않습니다
- 릴리스는 재현 가능한 빌드이며 SHA-256 체크섬, keyless cosign 서명, SPDX SBOM, GitHub 빌드 출처 증명이 함께 나옵니다. npm 패키지에는 npm 출처 증명이 붙습니다

## 동작 방식

1. **점검.** `sudo spoor`가 모든 검사를 한 번 실행하고, 찾은 것을 심각한 순서로 보여 줍니다.
2. **승인.** 항목마다 `확인:` 명령으로 직접 살펴봅니다. 내 서버에서 정상인 것은 승인하면 이후
   점검과 알림에서 빠집니다.
3. **감시.** `sudo spoor enable`이 같은 곳을 계속 지켜보고, 승인하지 않은 새 항목만 알립니다.

## 빠른 시작

어느 방법이든 같은 프로그램을 실행합니다. 모든 계정, 홈 디렉터리, 프로세스를 읽으려면 root
권한이 필요합니다. root가 아니어도 실행은 되며, 건너뛴 것을 알려 줍니다.

### 한 번만: npx

Node.js 16 이상이 있는 서버에서:

```sh
sudo npx spoor-cli
```

npm 패키지에 CPU에 맞는 spoor 바이너리가 들어 있습니다. 설치 스크립트가 없고, 실행할 때
아무것도 내려받지 않습니다.

### 한 번만: curl

Node.js가 없는 서버에서:

```sh
curl -fsSL https://raw.githubusercontent.com/corvus-gateway/spoor/main/scripts/run.sh | sudo sh
```

[`run.sh`](../../scripts/run.sh)는 CPU에 맞는 릴리스를 임시 디렉터리에 내려받아 `checksums.txt`와
비교하고([cosign](https://docs.sigstore.dev/cosign/system_config/installation/)이 있으면 서명도
확인), `spoor scan`을 실행한 뒤 디렉터리를 지웁니다. `SPOOR_REQUIRE_COSIGN=1`이면 서명 확인
없이는 실행하지 않고, `sudo SPOOR_VERSION=0.1.1 sh`로 릴리스를 고를 수 있으며,
`sudo sh -s -- --json`처럼 `spoor scan`에 옵션을 넘길 수 있습니다.

### 패키지 설치: 계속 지켜보려면

```sh
curl -fsSL https://raw.githubusercontent.com/corvus-gateway/spoor/main/scripts/install.sh | sudo sh
sudo spoor            # 서버 점검
sudo spoor enable     # 계속 지켜보기
```

[`install.sh`](../../scripts/install.sh)는 같은 확인을 거쳐
[GitHub Releases](https://github.com/corvus-gateway/spoor/releases)의 `.deb`나 `.rpm`을 설치하고,
dpkg나 rpm이 없으면 바이너리를 `/usr/local/sbin`에 설치합니다. 옵션(`sudo sh -s --` 뒤에):
`--version 0.1.1`, `--binary`. 설치만으로는 아무것도 시작되지 않습니다.

### Docker: 호스트를 읽기 전용으로 점검

```sh
docker run --rm --pid=host -v /:/host:ro ghcr.io/corvus-gateway/spoor
```

호스트 파일 시스템을 `/host`에 읽기 전용으로 마운트합니다. `--pid=host`가 있어야 호스트의
프로세스를 볼 수 있고, 없으면 `scan --root /host --proc -`를 붙여 프로세스 검사를 건너뛰세요.
컨테이너에서는 감시 모드를 쓸 수 없습니다.

### 릴리스 바이너리를 직접 검증하기

```sh
V=0.1.1; A=amd64    # 또는 arm64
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
릴리스 워크플로가 만들었다는 것을 보여 줍니다. 빌드 출처 증명:
`gh attestation verify spoor_${V}_linux_$A.tar.gz --repo corvus-gateway/spoor`.

## 결과 읽는 법

보고서는 심각한 등급부터 번호를 붙여 항목을 보여 주고, 항목마다 **이유**, 직접 살펴볼 **확인**
명령, **정상인 경우**를 함께 적습니다. 마지막에는 요약 상자(등급별 개수, 한 줄 판정, 다음 할 일)가
나오므로 점검이 끝났을 때 위로 올려 보지 않아도 판정이 화면에 보입니다. 여러 검사가 같은 파일이나
프로세스를 보고하면 항목마다 `관련:` 줄에 나머지 항목을 적습니다. 요약 상자 앞의 짧은 `참고` 블록은
이번 점검이 살펴보지 못한 것(예: root가 아니어서 읽지 못한 파일)을 알려 줍니다.

```text
════════════════════════════════════════════════════════════════════════════════
 요약
   알려진 악성        0
   의심               2
   확인 필요          1
   정보               2

 의심 흔적 2건을 찾았습니다. 원인을 확인하기 전에는 이 서버를 믿지 마세요.

 다음 할 일
   sudo spoor accept <ID>        정상으로 확인한 항목을 승인해 다음부터 숨기기
   sudo spoor scan --all         숨긴 정보 항목 2건도 보기
   sudo spoor scan --root <dir>  깨끗한 다른 서버에서 이 디스크를 점검
════════════════════════════════════════════════════════════════════════════════
```

| 등급 | 뜻 | 할 일 |
|---|---|---|
| ⛔ **알려진 악성** | 알려진 악성 지표(파일의 SHA-256)와 일치 | 서버가 침해당했다고 보고 대응하세요 |
| 🔴 **의심** | 정상적으로 운영하는 서버에서는 거의 생기지 않음 | `확인:` 명령으로 바로 살펴보고, 설명할 수 없으면 도움을 받으세요 |
| 🟡 **확인 필요** | 정상일 수도 있지만 사람이 한 번 봐야 함 | 확인하고, 내가 한 것이면 승인하세요 |
| ℹ️ **정보** | 판단 없는 목록(열린 포트, 로그인 계정, cron 작업). `--all`을 주지 않으면 숨김 | 할 일 없음. 감시 모드가 새 항목을 알아채는 데 씁니다 |

종료 코드: `0` 찾은 것 없음(또는 정보만) · `1` 확인 필요 · `2` 의심 또는 알려진 악성 · `3` spoor 실행 실패.

항목마다 바뀌지 않는 ID가 있습니다. 확인을 마쳤으면 승인하세요.

```sh
sudo spoor accept cron-a01466aa --note "백업 작업"
sudo spoor accept --all-info          # 마지막 점검의 정보 항목 전부
sudo spoor accept --list              # 승인한 항목 보기
sudo spoor accept --revoke cron-a01466aa
sudo spoor scan --no-baseline         # 승인한 항목도 함께 보기
```

자주 쓰는 점검 옵션: `--all`(정보 항목 표시), `-v`(메모, 건너뛴 검사, 소요 시간),
`--summary` 또는 `-q`(머리말과 요약 상자만), `--min-grade suspicious`,
`--check cron,ssh-keys`, `--skip webshell`, `--lang ko`, `--no-color`, `--ascii`(괘선을 `=` `-`로
표시, 로캘이 UTF-8이 아니면 기본값). `spoor scan -h`와 [docs/output.md](../output.md)를 보세요.

## 감시 모드

```sh
sudo spoor enable --daily 03:00 --notify mail:ops@example.com
spoor status                  # 켜짐/꺼짐, 마지막·다음 점검, 알림 채널
sudo spoor notify test        # 모든 채널로 시험 알림 보내기
sudo spoor disable            # 감시 중지, 설정과 기준값은 유지
sudo spoor uninstall          # 서비스, 설정, 기준값 삭제
```

먼저 `sudo spoor`로 살펴보고 정상인 것을 승인한 다음 켜세요. `--dry-run`을 주면 `enable`이
쓸 파일만 보여 줍니다.

| 대상 | 확인 주기 |
|---|---|
| 계정, cron, systemd 유닛, SSH 키와 설정, sudoers, PAM, 프리로드, init 스크립트, 셸 시작 파일, 사용자 자동 시작, 이벤트 훅(패키지 관리자, 로그인 메시지, 네트워크, 로그 순환), 로그인 기록(`/var/log/wtmp`가 바뀔 때), Redis 흔적, Docker 설정과 컨테이너, 잠긴 파일 | 바뀐 뒤 약 2초 안에(inotify) |
| 프로세스, 열린 포트, 외부 연결, raw·패킷 소켓이나 eBPF 객체를 쥔 프로그램, 커널 모듈 | 1분마다(`--quick-interval`) |
| 패키지 파일 해시, SUID 파일, 패키지에 속하지 않은 프로그램, 웹셸과 PHP prepend 설정, 알려진 악성코드, 임시 디렉터리의 프로그램, 로그인 로그 전체 | 매일 전체 점검 |

채널: `mail:ADDR`, `telegram:TOKEN@CHAT`, `discord:URL`, `slack:URL`, `ntfy:TOPIC`,
`webhook:URL`. 시스템 로그에는 항상 모든 알림이 남습니다([docs/notify.md](../notify.md), 영어).
새 항목은 등급과 상관없이 한 번씩 알립니다. 감시기는 낮은 CPU·I/O 우선순위와 200MB 메모리
상한으로 돕니다. 자세히: [감시 모드 문서](../ko/watch.md).

## 검사 목록

`spoor checks`로 볼 수 있습니다. 검사마다 무엇을 읽고, 무엇을 보고하고, 알려진 오탐과 직접
확인하는 방법을 적은 문서가 있습니다([전체 목록](../checks.md), 영어).

| ID | 살펴보는 것 | ATT&CK | 등급 |
|---|---|---|---|
| [accounts](../../checks/accounts/README.md) | 추가된 UID 0 계정, 빈 비밀번호, 새 로그인 계정 | T1136 | 정보 – 의심 |
| [cron](../../checks/cron/README.md) | 내려받아 실행하는 cron 작업과 대기 중인 `at` 작업, base64 페이로드, 임시 경로의 프로그램 | T1053.003, T1053.002 | 정보 – 의심 |
| [deleted-exe](../../checks/deleted-exe/README.md) | 지워진 파일이나 메모리에서 실행 중인 프로세스(실행 중인 시스템만) | T1070.004 | 확인 필요 – 알려진 악성 |
| [docker-abuse](../../checks/docker-abuse/README.md) | 네트워크에 열린 Docker API, 서버를 쥐고 있는 컨테이너(서버 디스크, Docker 소켓, privileged 모드)나 드로퍼·채굴 명령으로 시작된 컨테이너 | T1610, T1611, T1133 | 정보 – 의심 |
| [event-hooks](../../checks/event-hooks/README.md) | 어떤 일이 생길 때 root가 실행하는 스크립트와 명령: 패키지 관리자 훅(APT, dpkg, dnf), 로그인 메시지 스크립트, 네트워크, 로그 순환, 모듈 로드, udev 규칙, D-Bus 시스템 서비스, 절전·종료 훅 | T1546, T1546.016, T1546.017, T1037 | 정보 – 의심 |
| [file-attrs](../../checks/file-attrs/README.md) | 침입자가 흔적을 지키려는 곳에서 `chattr +i`/`+a`로 잠긴 파일, 없어지거나 바뀌거나 이름이 바뀐 `chattr`·`lsattr` | T1222.002, T1562.001 | 정보 – 의심 |
| [git-hooks](../../checks/git-hooks/README.md) | 저장소와 각 계정의 git 설정에서 명령을 실행하는 git 훅과 설정(`core.pager`, `core.sshCommand`, `core.hooksPath`, 별칭, 필터) | T1546, T1059.004 | 확인 필요 – 의심 |
| [hidden-proc](../../checks/hidden-proc/README.md) | 프로세스 목록에서 숨겨진 프로세스(실행 중인 시스템만) | T1014 | 의심 – 알려진 악성 |
| [init-scripts](../../checks/init-scripts/README.md) | `rc.local`과 SysV init 스크립트 | T1037.004 | 정보 – 의심 |
| [kernel-exec](../../checks/kernel-exec/README.md) | 커널이 root로 직접 실행하는 프로그램: 크래시 처리기(`core_pattern`), 모듈 로더, `binfmt_misc` 처리기, 커널 명령줄과 GRUB 설정의 `init=` | T1546, T1542, T1611 | 정보 – 의심 |
| [kernel-modules](../../checks/kernel-modules/README.md) | 로드된 커널 모듈과 모듈 로드 설정 | T1547.006, T1014 | 정보 – 알려진 악성 |
| [known-malware](../../checks/known-malware/README.md) | SHA-256이 알려진 악성코드 목록에 있는 파일 | T1588.001 | 알려진 악성 |
| [ld-preload](../../checks/ld-preload/README.md) | `/etc/ld.so.preload`, `LD_PRELOAD`, 누구나 쓸 수 있는 라이브러리 경로 | T1574.006 | 정보 – 의심 |
| [listening-ports](../../checks/listening-ports/README.md) | 열린 포트와 그 뒤의 프로그램(실행 중인 시스템만) | T1205, T1571 | 정보 – 의심 |
| [login-records](../../checks/login-records/README.md) | 로그인 기록(`auth.log`, `secure`, 저널, wtmp, btmp): 비밀번호 추측 끝에 성공한 로그인, 비밀번호로 로그인한 root나 서비스 계정, 비워지거나 지워지거나 서로 맞지 않는 기록 | T1110, T1078, T1070.002 | 정보 – 의심 |
| [outbound-conn](../../checks/outbound-conn/README.md) | 채굴 풀·채굴 포트로의 연결(실행 중인 시스템만) | T1496 | 확인 필요 – 의심 |
| [packet-sniffers](../../checks/packet-sniffers/README.md) | 패킷 소켓, raw 소켓, eBPF로 네트워크 패킷을 직접 읽는 프로그램. BPFDoor 같은 수동형 백도어가 매직 패킷을 기다리는 방식(실행 중인 시스템만) | T1205.002, T1040 | 정보 – 의심 |
| [pam](../../checks/pam/README.md) | PAM 모듈과 설정 | T1556.003 | 정보 – 의심 |
| [pkg-tampered](../../checks/pkg-tampered/README.md) | 기록된 해시와 달라진 패키지 파일 | T1554 | 의심 – 알려진 악성 |
| [pkg-unowned](../../checks/pkg-unowned/README.md) | 어떤 패키지도 설치하지 않은 시스템 경로의 프로그램 | T1036 | 정보 – 알려진 악성 |
| [polkit](../../checks/polkit/README.md) | 모든 사용자·서비스 계정·관리자가 아닌 계정이 비밀번호 없이 root로 행동하게 하는 polkit 규칙, 옛 `.pkla` 파일, 규칙이 실행하는 프로그램 | T1548, T1098 | 정보 – 의심 |
| [proc-location](../../checks/proc-location/README.md) | 임시·숨김 디렉터리에서 실행 중인 프로세스(실행 중인 시스템만) | T1036.005 | 확인 필요 – 의심 |
| [python-autoexec](../../checks/python-autoexec/README.md) | 파이썬이 시작할 때마다 실행하는 코드: `.pth` 파일의 `import` 줄과 `sitecustomize`/`usercustomize` 모듈 | T1546.018 | 정보 – 의심 |
| [redis-abuse](../../checks/redis-abuse/README.md) | Redis 서버가 파일을 쓰게 만든 흔적: cron 작업이나 SSH 키 자리에 놓인 데이터베이스 덤프, 그곳을 가리키는 설정, 이상한 모듈 | T1190, T1053.003, T1098.004 | 확인 필요 – 의심 |
| [reverse-shell](../../checks/reverse-shell/README.md) | 입출력이 네트워크 연결에 묶인 셸과 스크립트 인터프리터(리버스 셸·바인드 셸), 연결을 셸로 넘기는 netcat·socat(실행 중인 시스템만) | T1059.004, T1071 | 확인 필요 – 의심 |
| [shell-history](../../checks/shell-history/README.md) | `/dev/null`로 연결되거나 덮어쓴 셸 기록, 기록에 남은 침입자의 명령(리버스 셸, 로그 삭제, UID 0 계정 추가, 채굴기), 로그인할 수 없는 서비스 계정의 셸 기록 | T1070.003, T1059.004 | 확인 필요 – 의심 |
| [shell-init](../../checks/shell-init/README.md) | 셸 시작 파일(`.bashrc`, `/etc/profile.d` 등) | T1546.004 | 정보 – 의심 |
| [ssh-keys](../../checks/ssh-keys/README.md) | 모든 계정의 SSH `authorized_keys` | T1098.004 | 정보 – 의심 |
| [sshd-config](../../checks/sshd-config/README.md) | SSH 서버 설정 | T1098.004 | 정보 – 의심 |
| [sudoers](../../checks/sudoers/README.md) | sudo 규칙 | T1548.003 | 정보 – 의심 |
| [suid](../../checks/suid/README.md) | SUID/SGID 프로그램과 파일 capability | T1548.001 | 정보 – 알려진 악성 |
| [systemd-units](../../checks/systemd-units/README.md) | 시스템 전체 systemd 서비스, 타이머, drop-in | T1543.002, T1053.006 | 정보 – 의심 |
| [temp-files](../../checks/temp-files/README.md) | `/tmp`, `/var/tmp`, `/dev/shm`, `/dev`에 놓인 프로그램, 드로퍼 스크립트, 채굴 설정 | T1036.005, T1564.001, T1105 | 확인 필요 – 알려진 악성 |
| [user-autostart](../../checks/user-autostart/README.md) | 사용자별 systemd 유닛과 데스크톱 자동 시작 항목 | T1543.002, T1547.013 | 정보 – 의심 |
| [webshell](../../checks/webshell/README.md) | 웹 루트의 웹셸, 모든 페이지 앞에서 파일을 실행하게 하는 PHP 설정(`php.ini`, `.user.ini`, `.htaccess`의 `auto_prepend_file`) | T1505.003 | 확인 필요 – 의심 |
| [writable-exec](../../checks/writable-exec/README.md) | root가 자동으로 실행하는데 일반 사용자가 바꿀 수 있는 프로그램과 스크립트 | T1574.010, T1574.005 | 정보 – 의심 |

"알려진 악성"은 파일의 SHA-256이 알려진 악성코드 목록에 있을 때만 줍니다. "실행 중인
시스템만"인 검사는 실행 중인 프로세스를 읽기 때문에 오프라인 점검에서는 건너뜁니다.

## JSON, SARIF, 오프라인 점검

```sh
sudo spoor scan --json  > spoor.json      # 스크립트와 모니터링용
sudo spoor scan --sarif > spoor.sarif     # SARIF 2.1.0, 코드 스캐닝 대시보드용
```

종료 코드는 텍스트 출력과 같습니다. 필드 설명: [docs/output.md](../output.md)(영어).

커널이 장악되었을 수 있다면 그 디스크(또는 스냅숏)를 다른 리눅스 컴퓨터에 읽기 전용으로
마운트하고 거기서 점검하세요. 실행 중인 시스템이 필요한 검사는 건너뛰고 36개 중 29개가
실행됩니다.

```sh
sudo mount -o ro /dev/sdb1 /mnt/suspect
sudo spoor scan --root /mnt/suspect
```

클라우드 스냅숏, LVM, Docker: [오프라인 점검 문서](../ko/offline.md).

## FAQ

**정상인 것을 잡았어요.** `sudo spoor accept <ID>`로 승인하고,
[오탐 제보](https://github.com/corvus-gateway/spoor/issues/new?template=false_positive.yml)를
남겨 주세요(비밀 정보는 지우고). 새로 설치한 Debian 12, Ubuntu 24.04, Rocky Linux 9,
AlmaLinux 9 서버에서는 의심이나 알려진 악성 항목이 나오지 않아야 하며, 이 네 배포판은 변경마다
시험합니다.

**왜 root 권한이 필요한가요?** 침입자는 root만 읽을 수 있는 곳에 숨습니다. `/etc/shadow`, 다른
사용자의 SSH 키와 프로세스, root의 crontab 같은 곳입니다.

**어딘가로 데이터를 보내나요?** 아니요. 텔레메트리도 업데이트 확인도 없고, 직접 설정한 알림
채널로만 연결합니다.

**다른 배포판은요?** 대부분 동작합니다. 패키지 DB와 비교하는 검사에는 dpkg나 rpm이 필요합니다.

## 문서

- [검사 목록](../checks.md)(영어): 모든 검사, 실행 시점, 검사별 문서
- [감시 모드](../ko/watch.md)와 [알림 채널](../notify.md)(영어)
- 떼어 낸 디스크와 스냅숏의 [오프라인 점검](../ko/offline.md)
- [JSON과 SARIF 출력](../output.md)(영어)
- [내장 지표 목록](../../ioc/data/README.md)(영어)
- [로드맵](../../ROADMAP.md)(영어)

## 기여하기

버그 제보, 오탐 제보, 새 검사, 수정 모두 환영합니다. [기여 안내](../../CONTRIBUTING.md)(검사
추가 방법, 실제 배포판에서 시험하기, 커밋 서명), [행동 강령](../../CODE_OF_CONDUCT.md),
[GOVERNANCE.md](../../GOVERNANCE.md)를 읽어 주세요(영어).

## 보안

취약점은 비공개로 제보해 주세요. [SECURITY.md](../../SECURITY.md)를 참고하세요.

## AI 사용 선언

spoor는 AI 코딩 도우미의 도움을 받아 개발합니다. 어디에 얼마나 쓰는지, 모든 변경을 어떻게
검증하는지는 [AI-DECLARATION.md](../../AI-DECLARATION.md)에 적어 두었습니다.

## 라이선스

[Apache License 2.0](../../LICENSE) © 2026 Jikwang Moon. [NOTICE](../../NOTICE)를 참고하세요.
spoor는 [Corvus](https://github.com/corvus-gateway/corvus)의 자매 프로젝트입니다.
