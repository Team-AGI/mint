# 조직별 실행 정책

MINT는 기본으로 `full_stack_lab/opa/`의 Rego와 JSON을 사용합니다. 운영자는 조직 정책을 저장소 밖에서 관리하고 검증된 사본을 적용할 수 있습니다.

| 모드 | 적용 방식 |
| --- | --- |
| `default` | 배포판의 실행 정책을 적용 |
| `overlay` | 같은 이름의 Rego는 교체하고 새 Rego는 추가. JSON은 객체의 키를 재귀적으로 합치고 배열과 단일 값은 조직 값으로 교체 |
| `replace` | 조직 디렉터리 안의 실행 정책만 적용. 최소 파일은 `policy.rego`와 `policy_ledger.json` |

`policy.rego`와 다른 `.rego` 파일을 소스 바로 아래에 놓습니다. 허용하는 정책 데이터 파일은 `data.json`, `policy_ledger.json`, `residency.json`입니다. `policy_ledger.json`에는 `policy_set`과 `policy_ledger` 객체를 둡니다. Rego에서 `data.mcp.authz.decision`을 제공하고, 출력은 [게이트웨이 판정 계약](../full_stack_lab/gateway/app/policy_result_schema.json)에 맞춥니다. 조직 테스트는 `tests/*_test.rego`에 둡니다. 하위 정책 폴더는 오류로 처리합니다.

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

`check`는 정책 컴파일과 조직 테스트를 실행하고, 기본 호출·미등록 도구·급증 같은 대표 입력으로 게이트웨이 출력 계약을 확인합니다. `apply`는 검증된 사본을 만들고 실행 중인 OPA와 게이트웨이를 재생성합니다. 두 서비스가 같은 정책을 적재했는지 확인한 뒤 다음 기동에도 적용할 정책으로 저장합니다. 적용 단계에 실패하면 직전 정책을 다시 띄웁니다. 배포판으로 돌아갈 때도 같은 적용 경로를 사용합니다.

`default`와 `overlay`는 실행 중인 게이트웨이의 기존 기대 판정 대조와 합성 경보 자체 시험을 수행합니다. `replace`는 대표 입력에 대한 출력 계약을 자체 시험하며, 조직의 판정 기대값은 조직 Rego 테스트에 둡니다.

적용본과 조직 원본은 `deploy/policy-runtime/`에 보관합니다. `./deploy/mint.sh upgrade`는 조직 원본으로 후보를 다시 만듭니다. `overlay`는 새 판본의 배포 정책과 합친 뒤 재검증하고, `replace`는 조직 정책을 새 판정 계약으로 재검증합니다. 검증에 실패하면 새 정책 기동으로 넘어가지 않습니다.

백업은 조직 정책의 적용본, 원본, 모드를 기록합니다. 복구할 코드 판본을 체크아웃한 뒤 `./deploy/mint.sh restore`를 실행하면 그 판본으로 정책을 다시 만들고 검증합니다. 로컬 OPA와 배포 OPA 이미지가 없으면 복구 또는 업그레이드에서 고정된 배포 이미지를 먼저 가져옵니다. 이전 형식의 적용본이나 백업에 조직 원본이 없으면 기존 사본을 교체본으로 유지합니다. 이전 오버레이의 원본이 있다면 `apply --mode overlay`로 다시 등록해 이후 업그레이드에 반영할 수 있습니다.

콘솔 **정책 → 실행 정책**에서 배포 설정, 정책 엔진의 관리대장과 버전, 배포본 일치 여부를 확인합니다. 배포 설정을 확인하지 못하면 기본값으로 추정하지 않습니다. 조직 정책을 적용하면 **집행 규칙**이 먼저 열립니다. **기본 정책 참고**는 제품 설명이며 조직이 적용한 규칙 수에 합산하지 않습니다.

**조직 정책 만들기와 적용**에서 초안 생성, 검증, 적용 명령을 볼 수 있습니다. 수치 조정은 **조정 값**에서 하고, Rego 자체는 배포 서버의 저장소에서 편집합니다. 전체 교체의 범위는 정책 엔진입니다. 제품의 인증, 서버 승인, PC 관리와 감사 기록은 유지됩니다.
