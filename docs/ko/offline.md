# 오프라인 모드: 디스크, 스냅숏, 컨테이너 호스트 점검

[English](../offline.md) · **한국어**

서버에서 도는 프로그램은 커널이 보여 주는 것만 볼 수 있습니다. 침입자가 커널을 장악했다면(커널
루트킷), 그 서버의 모든 도구는 spoor를 포함해 속을 수 있습니다. 이럴 때는 서버의 디스크를
**다른** 컴퓨터에서 살펴보세요. spoor는 이것을 오프라인 모드라고 부릅니다.

```sh
sudo spoor scan --root /mnt/suspect
```

`--root DIR`은 `DIR`에 마운트된 파일 시스템을 `/`인 것처럼 읽게 합니다. 출력의 모든 경로는
점검 대상 시스템 기준입니다(`/mnt/suspect/etc/passwd`가 아니라 `/etc/passwd`). 디스크 안의
심볼릭 링크는 `DIR` 안에서 풀리므로, 디스크에 심어 둔 링크로 점검하는 컴퓨터의 파일을 읽게 만들
수 없습니다.

spoor는 점검하는 디스크에 쓰지 않습니다. 그래도 읽기 전용으로 마운트하세요.

## 오프라인에서 되는 것

| 동작함 | 건너뜀 |
| --- | --- |
| 계정, cron, systemd 유닛, init 스크립트, 셸 시작 파일, 사용자 자동 시작, SSH 키와 설정, sudoers, PAM, 프리로드, 커널 모듈의 설정 부분, 패키지 파일 해시, 패키지에 속하지 않은 프로그램, SUID 파일, 웹셸, 알려진 악성코드 해시, root가 실행하는 파일의 쓰기 권한, 파일과 설정에 남은 Redis 흔적, Docker 설정과 컨테이너 기록, 임시 디렉터리의 프로그램, 잠긴 파일, 이벤트 훅, 로그인 기록, 설정 파일에 적힌 커널 실행 프로그램, polkit 규칙, git 훅, 셸 기록, 파이썬 시작 코드(36개 중 29개 검사) | 실행 중인 시스템이 필요한 검사: 숨은 프로세스, 지워진 실행 파일, 프로세스 위치, 열린 포트, 외부 연결, 네트워크 패킷을 직접 읽는 프로그램, 네트워크 연결에 묶인 셸(그리고 다른 검사 중 실행 중인 프로세스를 읽는 부분: 로드된 커널 모듈, 실행 중인 커널의 현재 값, 실행 중인 Redis 서버, 실행 중인 잠긴 프로그램, 로거가 아직 쓰고 있는데 지워진 로그 파일) |

건너뛴 검사는 `-v`로 볼 수 있고, `--json`에서는 `"status": "skipped"`로 나옵니다.

알아 둘 것:

- 점검 대상 디스크의 패키지 DB(dpkg 또는 rpm)를 쓰므로, 패키지 파일 해시는 그 시스템의 패키지가
  설치한 것과 비교합니다.
- 지표 목록은 spoor에 들어 있는 목록과, spoor를 실행하는 컴퓨터의 `/etc/spoor/ioc.d/`입니다.
- spoor를 실행하는 컴퓨터의 기준값이 적용됩니다(보통은 없음). 아무것도 숨기지 않으려면
  `--no-baseline`을 쓰세요.
- 오프라인 결과는 `spoor accept`용으로 저장하지 않습니다.
- 서버에서 쓰던 것과 같거나 더 새 버전의 spoor를 쓰세요.
- `cp`, `rsync`, `tar`로 파일만 복사한 것이 아니라 디스크 자체(또는 그 스냅숏이나 이미지)를
  점검하세요. 복사본에서는 [file-attrs](../../checks/file-attrs/README.md) 검사가 읽는 잠금
  플래그가 사라지고 모든 파일의 변경 시각이 새로 찍혀서,
  [temp-files](../../checks/temp-files/README.md)가 평범한 이름의 프로그램을 방금 생긴 것으로
  봅니다.
- [login-records](../../checks/login-records/README.md) 검사는 그 디스크의 `auth.log` 또는
  `secure`, 저널, wtmp, btmp를 읽으므로, 떼어 낸 디스크에서도 "비밀번호 추측이 성공한 적이
  있는가"에 답합니다. 순환된 로그는 변경 시각이 아니라 파일 이름으로 순서를 정하므로 복사본에서도
  헷갈리지 않습니다.
- `/tmp`와 `/dev/shm`은 보통 메모리 파일 시스템입니다. 떼어 낸 디스크에서는 비어 있고, 거기에
  놓였던 것은 남아 있지 않습니다. `/var/tmp`와 디스크에 있는 `/tmp`는 읽습니다.

## 디스크나 스냅숏을 점검하는 순서

1. **그 서버를 더는 믿지 마세요.** 가능하면 서버를 끄는 대신 디스크 스냅숏을 뜨세요(클라우드
   콘솔, LVM, 하이퍼바이저). 재부팅으로 디스크가 바뀌지 않게 하기 위해서입니다. 다른 곳에서도
   쓰는 비밀번호로 그 서버에 로그인하지 마세요.
2. **스냅숏이나 디스크를 믿을 수 있는 도우미 컴퓨터에 붙이세요**(새로 만든 VM이 가장
   좋습니다). 클라우드라면 스냅숏으로 볼륨을 만들어 도우미 VM에 연결합니다.
3. **파티션을 찾아 읽기 전용으로 마운트하세요.**

   ```sh
   lsblk -f                                         # 루트 파티션 찾기, 예: /dev/sdb1
   sudo mkdir -p /mnt/suspect
   sudo mount -o ro,noload /dev/sdb1 /mnt/suspect   # ext4 (noload: 저널을 재생하지 않음)
   # XFS (Rocky, Alma):  sudo mount -o ro,norecovery,nouuid /dev/sdb1 /mnt/suspect
   ```

   서버에서 `/var`나 `/home`이 별도 파티션이면 `/mnt/suspect/var`, `/mnt/suspect/home`에도
   (읽기 전용으로) 마운트하세요. LVM 볼륨은 `sudo vgchange -ay` 뒤에 나타나며, 논리 볼륨
   (`/dev/<vg>/<lv>`)을 마운트합니다.

4. **점검:**

   ```sh
   sudo spoor scan --root /mnt/suspect --no-baseline
   sudo spoor scan --root /mnt/suspect --no-baseline --json > suspect.json
   ```

5. **마운트 해제:** `sudo umount /mnt/suspect`.

디스크 이미지 파일(`.img`, `.raw`)은 `sudo losetup -r -P -f --show disk.img`로 붙인 뒤, 출력된
`/dev/loopNpM` 파티션을 마운트하면 됩니다. 다른 형식(qcow2, vmdk)은 먼저
`qemu-img convert -O raw`로 바꾸세요.

## 실행 중인 서버의 LVM 스냅숏

커널을 의심하는 것이 아니라 일관된 사본만 원한다면, 서버에서 바로 LVM 스냅숏을 뜨는 것이
빠릅니다(볼륨 그룹에 빈 공간이 필요합니다).

```sh
sudo lvcreate -s -n spoor-snap -L 2G /dev/<vg>/<root-lv>
sudo mkdir -p /mnt/snap && sudo mount -o ro,noload /dev/<vg>/spoor-snap /mnt/snap   # ext4
sudo spoor scan --root /mnt/snap
sudo umount /mnt/snap && sudo lvremove -y /dev/<vg>/spoor-snap
```

이 방법은 커널 루트킷을 막아 주지 **않습니다**. 같은 커널이 스냅숏을 읽기 때문입니다.

## `--proc`과 프로세스

`--root`가 `/`가 아니면 spoor는 프로세스를 읽지 않습니다. 도우미 컴퓨터의 프로세스는 그
디스크와 아무 관계가 없기 때문입니다. `--proc DIR`은 프로세스를 읽을 procfs를 지정하고,
`--proc -`는 프로세스 검사를 명시적으로 끕니다(실행 중인 시스템에서도).

`--proc`은 procfs가 루트와 같은 실행 중인 시스템의 것일 때만 쓰세요. 흔한 경우는 아래의
컨테이너 하나뿐입니다.

## Docker: 컨테이너에서 호스트 점검

```sh
docker run --rm --pid=host -v /:/host:ro ghcr.io/corvus-gateway/spoor
```

이미지의 기본 명령은 `scan --root /host --proc /proc`입니다. `-v /:/host:ro`는 호스트 파일
시스템을 읽기 전용으로 마운트하고, `--pid=host`는 컨테이너의 `/proc`이 호스트의 프로세스를
보여 주게 하므로 36개 검사가 모두 돕니다. `--pid=host` 없이 쓰려면 프로세스 검사를 건너뛰세요.

```sh
docker run --rm -v /:/host:ro ghcr.io/corvus-gateway/spoor scan --root /host --proc -
docker run --rm --pid=host -v /:/host:ro ghcr.io/corvus-gateway/spoor scan --root /host --proc /proc --json
```

`/etc/shadow`, 홈 디렉터리, `/proc/<pid>/exe`를 읽어야 하므로 컨테이너는 root로 돕니다. 추가
capability는 받지 않고, 마운트는 읽기 전용입니다. 커널 루트킷이라는 의미에서의 오프라인 점검은
아닙니다. 호스트와 같은 커널에서 돌기 때문입니다.

이미지는 점검만 합니다. 백그라운드 감시(`spoor enable`)는 호스트에 spoor를 설치해야 합니다.
Docker로 디스크 이미지를 점검하려면 먼저 도우미 컴퓨터에 디스크를 마운트하고 그 디렉터리를
`/host`로 넘기세요.

## 서버의 컨테이너

0.x에서 spoor는 컨테이너를 호스트 쪽에서만 봅니다. 컨테이너의 프로세스와 네트워크 연결은 다른
프로세스처럼 보지만, 컨테이너 이미지의 파일(`/var/lib/docker`, `/var/lib/containers` 등 아래)은
검사하지 않습니다. [docker-abuse](../../checks/docker-abuse/README.md) 검사는 컨테이너 안의
내용이 아니라 각 컨테이너가 어떻게 시작됐는지(무엇을 마운트했고 어떤 권한과 명령으로 떴는지)
적어 둔 Docker의 기록을 읽습니다.

프로세스가 자기 마운트 네임스페이스를 갖고 *또한* 루트 디렉터리(`/proc/PID/root`, 장치와 inode로
비교)가 PID 1의 루트도 점검 대상 루트도 아닐 때만 "컨테이너 안"으로 봅니다. systemd가 격리하는
서비스(`PrivateTmp=`, `ProtectSystem=`, `ProtectHome=`, `ReadOnlyPaths=` 등)도 자기 마운트
네임스페이스에서 돌지만 호스트의 루트 파일 시스템 위에 있으므로, 그 프로그램과 라이브러리는 호스트
파일로 판단합니다(그 프로세스가 가리키는 파일은 `/proc/PID/root`를 거쳐 그 프로세스의 시야로 읽으므로
전용 `/tmp`로 숨길 수 없습니다). 컨테이너 안 프로세스의 경로는 호스트 패키지와 비교하지 않지만,
임시·숨김 경로는 그곳에서도 의심으로 봅니다. 마운트 네임스페이스를 만들 수 있는 사람은 그런
"컨테이너"도 만들 수 있기 때문입니다. root가 아니면 다른 사용자의 네임스페이스를 읽을 수 없으므로
모든 프로세스를 호스트 프로세스로 봅니다.

이렇게 격리된 프로세스는 자기 네임스페이스 안에서 호스트 경로 위에 다른 파일을 마운트할 수도
있습니다(`unshare -m; mount --bind /tmp/x /usr/sbin/cron`). 그래서 어떤 경로의 호스트 파일을
믿는 판단(그 파일의 패키지, 악성코드 목록에 있지만 바뀌지 않은 패키지 파일)을 하기 전에, 그 프로세스가
그 경로에서 보는 파일과 호스트 파일을 장치와 inode로 비교합니다. 프로그램이나 미리 읽히는
라이브러리가 그 경로의 호스트 파일이 아니면 의심으로 보고하고, 패키지 파일로 인정하지 않습니다.
