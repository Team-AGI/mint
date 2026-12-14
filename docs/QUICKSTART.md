# MINT Standalone 빠른 시작

[제품 소개](../README.md) · [상세 사용자 안내서](user-guide/README.md)

## 관리자 설치와 첫 로그인

직원 PC에서 접속 가능한 IPv4가 있는 Linux x86-64 서버와 전용 Docker 환경을 준비합니다. Docker Engine 24 이상, Compose v2, Git, OpenSSL, Python 3가 필요합니다. 기본 포트는 HTTPS 443과 모델 프록시 3128입니다.

릴리스 태그를 체크아웃한 뒤 `MINT_BIND_IP`를 서버에서 사용할 IPv4로 바꾸어 실행합니다.

```sh
git clone --branch v1.2.0 https://github.com/Team-AGI/mint.git
cd mint/deploy
MINT_BIND_IP='설치 서버의 IPv4'
./install.sh --bind "$MINT_BIND_IP"
./mint.sh status
```

1. 사설 CA를 쓰는 경우 `deploy/ca/root.crt`의 지문을 별도 경로로 받은 `deploy/ca/root.sha256`과 대조한 뒤 브라우저에 인증서를 등록합니다.
2. 브라우저로 설치한 HTTPS 주소에 접속합니다. 기본 관리자 `root`로 로그인하고, 초기 비밀번호는 설치 서버의 `deploy/initial-admin-password`에서 확인합니다. 콘솔에서 비밀번호를 변경한 뒤 서버의 초기 비밀번호 파일을 삭제합니다.
3. 콘솔의 사용자 관리에서 직원 계정을 준비합니다. 관리자는 도입 심사에서 자동 검사 결과를 보고 신청을 한 번 승인하거나 거절합니다. 승인하면 게이트웨이와 직원 PC에 등록이 이어지고 도구는 기본 허용됩니다.

인증서·설치 옵션과 비밀번호 변경 명령은 [게이트웨이 설치와 운영](../deploy/README.md)에 있습니다.

## 직원 연결, 신청, 첫 호출

1. 콘솔에 로그인하고 PC 연결 설정에서 운영체제에 맞는 키트를 설치합니다. Claude Code나 Codex 등 사용하는 AI 클라이언트에서는 모델 계정으로도 로그인합니다.
2. 새 MCP가 필요하면 콘솔에서 대상 주소와 목적을 제출합니다. 터미널에서 설치 상태와 신청 진행 상황도 볼 수 있습니다.
3. 관리자가 승인한 뒤 `mint servers`에서 사용 가능한 서버를 확인합니다. 이용 동의가 필요한 도구는 콘솔에서 동의합니다.
4. AI 클라이언트에서 연결된 서버의 도구로 읽기 작업을 요청합니다. 결과가 돌아오면 `mint logs 1` 또는 콘솔의 내 호출에서 판정과 응답 상태를 확인합니다.

```sh
mint --check
mint requests
mint servers
mint logs 1
```

키트 설치 방법과 터미널 신청 방법은 [처음 시작하기](user-guide/getting-started.md)와 [간단 사용법](user-guide/quick-use.md)에 있습니다.

## 조직 정책, 업데이트, 복구

기본 실행 정책은 설치에 포함됩니다. 다음 예는 일부 정책 데이터만 바꾸는 방식입니다. 저장소 루트에서 검증하고, 적용하면 OPA와 게이트웨이가 다시 기동합니다.

```sh
./deploy/policy.sh check --mode overlay --source policy/examples/overlay
./deploy/policy.sh apply --mode overlay --source policy/examples/overlay
```

조직 소스로 전체를 교체할 때는 `--mode replace --source '조직 정책 경로'`를 지정합니다. `./deploy/policy.sh apply --mode default`로 기본 정책을 다시 적용합니다. [정책 계약과 예제](../policy/ORGANIZATION.md) · [AI 에이전트 스킬](../skills/README.md)

운영 명령은 설치 서버의 `deploy/`에서 실행합니다. 별도 백업은 `./mint.sh backup`으로 만듭니다. 업그레이드 전 사용할 릴리스 태그를 체크아웃합니다. `upgrade`는 백업을 만들고 해당 판본을 기동합니다.

```sh
./mint.sh upgrade
./mint.sh status
```

복구할 때는 사용할 코드 판본과 백업 시점을 맞춥니다. `./mint.sh restore '백업 디렉터리'`는 현재 데이터베이스를 덮어씁니다. 복구 뒤 `./mint.sh status`에서 빌드 판본과 정책 일치를 보고, 직원 PC에서 승인된 도구가 응답하는지 확인합니다. [백업과 복구](../deploy/README.md#백업과-복구) · [업그레이드와 롤백](../deploy/README.md#업그레이드와-롤백)
