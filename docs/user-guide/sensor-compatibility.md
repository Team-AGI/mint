# 관리형 PC 센서 호환 범위

관리형 연결과 PC의 추가 관측은 각각 확인한다. Linux의 `mint-kwatch`는 x86-64 eBPF 센서다. Windows는 x64 사용자 모드 프로세스 감시와 Windows 이벤트 로그 수집을 사용한다.

## Linux

설치기는 관리자가 설치한 시스템 Python 3.10 이상을 먼저 확인한다. 오래된 기본 Python이 있는 경우 `/usr/bin`과 `/usr/local/bin`의 `python3.12`, `python3.11`, `python3.10`을 차례로 확인한다. 선택한 인터프리터를 관리 서비스, 센서 실행기, 헤더·연결 헬퍼와 `mint`에 사용한다. 대체 경로를 쓰는 기기는 새 게이트웨이가 같은 경로로 관리형 훅을 구성한다. 운영체제의 기본 Python과 패키지는 유지한다.

| Ubuntu x86-64 | 관리형 키트 | eBPF 센서 |
|---|---|---|
| 16.04 LTS | 관리자 소유 호환 Python과 실행 중인 systemd가 있으면 간편 모드 사전 점검을 통과할 수 있다. 표준 보안 유지보수는 2021년 4월, Ubuntu Pro ESM은 2026년 5월에 종료됐다. | 기본 4.4와 마지막 HWE 4.15는 현재 센서 대상이 아니다. |
| 18.04 LTS | 관리자 소유 호환 Python과 실행 중인 systemd가 있으면 간편 모드 사전 점검을 통과할 수 있다. 표준 보안 유지보수는 2023년 5월에 종료됐다. | 기본 4.15와 마지막 HWE 5.4는 현재 센서 대상이 아니다. |
| 20.04 LTS | 관리자 소유의 기존 호환 Python이 필요하다. 전체 설치 및 하네스 호환은 기기별 확인 대상이다. 표준 보안 유지보수는 2025년 5월에 종료됐다. | 기본 5.4는 현재 센서 대상이 아니다. 5.15 HWE 등에서 BTF·적재·연결을 점검한다. |
| 22.04 LTS | 기존 호환 Python으로 설치한다. 하네스 지원과 실제 관리형 연결은 기기에서 확인한다. | 기본 5.15·마지막 HWE 6.8은 적재·연결 및 필요한 관측 항목을 기기에서 확인한다. |
| 24.04 LTS | 기존 호환 Python으로 설치한다. | 24.04.5의 `7.0.0-44-generic` 시험 기기에서 새 센서의 적재·연결, CPU 4개에 고정한 합성 stdio 쓰기 16건의 중복 없는 관측과 MCP SDK 1.30의 `initialize`·`tools/call` 관측을 확인했다. 같은 기기의 합성 HTTP 관측도 확인했다. |
| 26.04 LTS | 새 배포판에서의 전체 키트 설치는 미검증이다. | Canonical이 안내하는 기본 7.0과 별개로 실제 기기에 설치된 커널에서 검증한다. |
| 그 밖의 Ubuntu 중간 릴리스 또는 다른 아키텍처 | 위 표의 실측을 해당 환경에 적용하지 않는다. | 현재 제공하는 센서 실행 파일은 x86-64용이다. |

16.04와 18.04에서 간편 모드로 연결하려면 관리자 소유의 Python과 동작하는 systemd가 필요하다. 격리 계정 키트를 실행하거나 systemd를 사용할 수 없으면 등록 전에 이유를 표시한다. 하네스 실행과 실제 MCP 호출은 기기별로 확인해야 한다. Claude Code의 공식 Linux 요구 사항은 Ubuntu 20.04 이상이다. [Canonical Ubuntu 릴리스 주기](https://ubuntu.com/about/release-cycle), [Claude Code 시스템 요구 사항](https://code.claude.com/docs/en/setup#system-requirements).

Ubuntu 16.04·18.04·20.04·22.04·24.04·26.04 Docker 이미지에서 `/usr/local/bin/python3.12`의 CPython 3.12.16 선택, `install.sh --help`, `managed-linux.py --help`, `kernel_watch.py --self-check`를 각각 확인했다. 여섯 컨테이너는 하나의 WSL 커널을 공유했다. 배포판별 커널 부팅, systemd 설치, 게이트웨이 등록과 실제 MCP 호출은 별도 검증 항목이다.

커널 번호는 배포판의 기본과 HWE를 구분하는 데 쓴다. 설치기는 BTF와 센서 파일이 있으면 검증기 적재와 시작 시점의 전체 온라인 CPU 연결을 시험한다. 첫 설치에서 센서가 호환되지 않으면 해당 이유를 표시하고 기존 관리형 연결 경로를 설치한다. 이미 센서를 쓰는 관리형 설치는 새 센서의 사전 점검이 실패한 경우 기존 설치를 유지한다. 커널이나 온라인 CPU 구성이 바뀌면 센서 서비스를 다시 시작해 점검과 연결을 갱신한다. [Canonical Ubuntu HWE 커널](https://documentation.ubuntu.com/kteam-docs/public/reference/hwe-kernels.html), [Ubuntu 26.04 변경 사항](https://documentation.ubuntu.com/release-notes/26.04/changes-since-previous-interim/), [Linux libbpf와 CO-RE](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html).

검증기가 승인하고 연결이 성공하면 `--check`가 `KWATCH_PREFLIGHT_V1`을 출력한다. 이 점검은 감시 대상과 보호 대상을 등록하지 않은 채 수행된다. 실제 파이프·소켓의 관측, OpenSSL 평문 검출, 보고는 별도 검증 항목이다. 필요 기능별로 실제 장치에서 합성 stdio와 HTTP를 호출하고 정상 업무가 계속되는지 확인한다.

```bash
sudo ./mint-kwatch --check
```

## Windows

| 기기 | 관리형 센서 동작 |
|---|---|
| Windows 11 x64 | 네이티브 x64 Python과 설치·감시 사전 점검을 통과하면 관리형 키트를 쓸 수 있다. 개발 PC의 빌드 26300에서 확인한 범위는 사전 점검이다. |
| Windows 10 x64 | 같은 기능 요건을 충족하면 설치를 허용한다. 대상 에디션의 전체 설치·관측은 기기 검증이 필요하다. 에디션별 Microsoft 업데이트 기한은 [Windows 10 릴리스 정보](https://learn.microsoft.com/en-us/windows/release-health/release-information)에서 확인한다. |
| Windows Server x64 Desktop Experience | 로컬 직원 계정과 필요한 기능을 제공하는 서버에서 설치를 허용한다. 2016·2019·2022·2025의 전체 설치·관측은 버전별 검증이 필요하다. [Microsoft Server 설치 옵션](https://learn.microsoft.com/windows-server/get-started/install-options-server-core-desktop-experience). |
| Server Core, 로컬 직원 계정을 제공하지 않는 도메인 컨트롤러, ARM64·32비트 | 일반 직원용 GUI 키트의 적용 범위 밖이다. |

설치 전 네이티브 x64 Python과 프로세스 목록·명령줄·계정 SID·이미지·작업 폴더 조회를 확인한다. 설치기에는 Windows PowerShell의 로컬 계정·ACL 관리와 실행 중인 작업 스케줄러가 필요하다. 격리 모드는 계정 생성과 `LocalUser`별 Windows 방화벽 규칙 기능도 확인한다. 일반 GUI 설치는 WinForms와 직원의 로컬 프로필을 사용한다. 하네스와 운영체제 감사 채널은 각각 지원 여부를 확인한다. [Python 3.13 Windows 지원](https://docs.python.org/3.13/using/windows.html), [Microsoft 로컬 계정 cmdlet](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.localaccounts/get-localuser), [Microsoft 작업 스케줄러](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks).

Windows 사용자 모드 감시는 프로세스 이름, 명령줄과 읽을 수 있는 스크립트에서 확인할 수 있는 범위를 다룬다. Linux eBPF처럼 다른 프로세스의 파이프나 TLS 평문을 읽는 기능은 없다. 별도 운영체제 로그 수집은 WFP 5152·5157과 AppLocker의 차단 사건 중 채널이 활성화되어 있고 해당 직원 SID를 확인할 수 있는 기록만 사용한다. 설치 전 점검이 성공해도 이 채널의 존재, 사용 여부와 직원 귀속은 따로 확인한다. [Windows 11 빌드 정보](https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information), [Microsoft WFP 감사](https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/filter-origin-documentation), [Microsoft AppLocker 이벤트](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/using-event-viewer-with-applocker).
