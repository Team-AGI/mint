# 조직별 실행 정책

MINT는 기본으로 `full_stack_lab/opa/`의 Rego와 JSON을 사용합니다. 운영자는 조직 정책을 저장소 밖에서 관리하고 검증된 사본을 적용할 수 있습니다.

| 모드 | 적용 방식 |
| --- | --- |
| `default` | 배포판의 실행 정책을 적용 |
| `overlay` | 같은 이름의 Rego는 교체하고 새 Rego는 추가. JSON은 객체의 키를 재귀적으로 합치고 배열과 단일 값은 조직 값으로 교체 |
| `replace` | 조직 디렉터리 안의 실행 정책만 적용. 최소 파일은 `policy.rego`와 `policy_ledger.json` |

`policy.rego`와 다른 `.rego` 파일을 소스 바로 아래에 놓습니다. 허용하는 정책 데이터 파일은 `data.json`, `policy_ledger.json`, `residency.json`입니다. `policy_ledger.json`에는 `policy_set`과 `policy_ledger` 객체를 둡니다. Rego에서 `data.mcp.authz.decision`을 제공하고, 출력은 [게이트웨이 판정 계약](../full_stack_lab/gateway/app/policy_result_schema.json)에 맞춥니다. `tests/*_test.rego`에 조직의 조건별 정책 테스트를 넣을 수 있습니다.

저장소 루트에서 변경 예제를 검증하고 적용합니다. 검증에는 로컬 OPA 또는 장치에 이미 저장된 배포 OPA 이미지가 필요합니다.

```sh
./deploy/policy.sh check --mode overlay --source policy/examples/overlay
./deploy/policy.sh apply --mode overlay --source policy/examples/overlay
```

전체 교체 예제는 기본 사유를 붙여 모든 호출을 차단하는 골격입니다. 조직의 허용 조건을 작성하고 정상 호출과 차단 조건을 확인한 뒤 적용합니다.

```sh
./deploy/policy.sh check --mode replace --source policy/examples/replace
./deploy/policy.sh apply --mode replace --source /srv/organization/mint-policy
./deploy/policy.sh apply --mode default
```

`check`는 정책 컴파일, 조직 테스트, 게이트웨이 출력 계약을 확인합니다. 조직 정책의 Rego는 판정에 제공된 입력과 번들 데이터로 평가합니다. `apply`는 검증된 사본을 만들고 실행 중인 OPA와 게이트웨이를 재생성합니다. 두 서비스가 같은 정책을 적재했는지 확인한 뒤 다음 기동에도 적용할 정책으로 저장합니다. 적용 단계에 실패하면 직전 정책을 다시 띄웁니다. 배포판으로 돌아갈 때도 같은 적용 경로를 사용합니다.

적용본은 `deploy/policy-runtime/`에 기록되고 `./deploy/mint.sh`가 기동과 업그레이드 때 읽습니다. 같은 스크립트의 백업에는 적용된 조직 정책 사본이 들어갑니다. 콘솔 정책 화면의 고정 정책 설명은 제품의 기본 집행 목록을 보여 줍니다. 조직별 정책 판정은 적용된 관리대장, 정책 ID, 호출 감사 기록에서 확인합니다.
