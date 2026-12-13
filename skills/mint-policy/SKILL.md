---
name: mint-policy
description: Draft, review, scaffold, and validate organization execution policies for MINT Standalone. Use for the deploy/policy.sh workflow, OPA/Rego rules, and default, overlay, or replacement policy sources. MCP onboarding uses the mint-intake skill.
---

# MINT Standalone 조직 정책

저장소에 `deploy/policy.sh`와 `full_stack_lab/opa/policy.rego`가 있는지 확인한다. 실제 호출 판정 계약은 [조직별 실행 정책](../../policy/ORGANIZATION.md)과 [출력 스키마](../../full_stack_lab/gateway/app/policy_result_schema.json)를 읽는다. 게이트웨이는 배포 OPA의 `data.mcp.authz.decision`을 질의한다. `policy/pac/`의 검토용 규칙을 바꿔도 게이트웨이의 실행 정책은 바뀌지 않는다.

| 모드 | 선택 기준 |
| --- | --- |
| `default` | 배포판 정책의 동작을 확인하거나 사용하려는 경우 |
| `overlay` | 조직의 변경을 일부 파일로 관리하는 경우. Rego는 같은 이름의 파일을 교체하고, JSON 객체는 키를 합치며 배열은 교체한다. |
| `replace` | 사용자 요청이 조직 자체 정책 전체를 설계하거나 교체하는 경우. 조직의 `policy.rego`와 `policy_ledger.json`을 준비한다. |

부분 변경에는 `overlay`를 사용한다. 정책 변경 요청이 새 도입 절차나 호출 승인 단계의 추가를 포함하지 않았다면, 현행 입구와 승인 흐름을 기준으로 변경한다. 관리대장의 활성 상태·환경·우선순위와 정책 ID를 판정 코드에 맞추고, 요청 범위에 해당하는 허용·차단 사례를 `tests/*_test.rego`에 둔다.

## 후보 생성과 확인

저장소 루트에서 스킬의 스크립트를 실행한다. 스킬이 저장소 밖에 설치됐다면 스크립트 경로를 설치 경로로 바꾸고 `--repo`로 대상 체크아웃을 지정한다.

```sh
python skills/mint-policy/scripts/scaffold.py --mode overlay --output org-policy --copy policy.rego
./deploy/policy.sh check --mode overlay --source org-policy
```

`--copy`는 일부 파일을 편집할 때 배포판에서 필요한 파일만 가져온다. 데이터 키만 바꿀 때는 작은 `data.json`을 편집한다. 전체 교체 후보는 `--mode replace`로 만든 뒤 조직의 허용 조건을 작성한다. 초기 예제의 기본 동작은 차단이다. `--mode default`로는 안내 파일이 생성되고, 기본 정책 자체는 `./deploy/policy.sh check`로 확인한다. 생성기는 기존 디렉터리나 배포 정책을 덮어쓰지 않는다.

`check`가 수행한 OPA 컴파일, 판정 계약과 테스트 결과를 남긴다. 로컬 OPA나 이미 보유한 배포 이미지가 없다면 확인 가능한 파일·JSON·테스트 작성 범위를 기록하고 OPA 실행은 미확인으로 표시한다.

## 적용과 복구

후보 작성이나 검증 요청은 실행 중인 정책을 바꾸지 않는다. 사용자가 적용을 요청한 경우 검증 결과, 적용 모드·소스와 복구할 직전 판본을 확인한다. `./deploy/policy.sh apply`에 선택한 모드와 후보 경로를 넘기면 대상 호스트의 OPA와 게이트웨이가 다시 기동한다. 기본 정책으로 돌릴 때는 `--mode default`만 지정한다.

적용이 실패하면 스크립트가 직전 정책을 다시 띄운다. 적용 또는 복원 뒤 `deploy/`의 `./mint.sh status`에서 정책 일치를 확인하고, 실제 호출 성공은 직원 PC에서 승인된 도구의 응답을 확인한 경우에만 기록한다. 적용 후 정책을 되돌려야 하면 보관한 직전 조직 소스를 같은 적용 경로로 올리거나, 이전 정책이 기본값일 경우 `./deploy/policy.sh apply --mode default`를 실행한다.
