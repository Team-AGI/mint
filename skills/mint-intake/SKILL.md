---
name: mint-intake
description: 단독형 MINT의 직원 PC에서 주소와 사용 목적으로 MCP 도입을 신청하고 내 신청 진행 상태를 조회한다. 사용자가 도입을 신청하라고 하거나 접수·승인 상태를 물을 때 사용한다.
---

# 단독형 MINT 도입 신청

현재 직원 계정에 연결된 단독형 PC CLI를 쓴다. 스크립트는 `mint`의 하위 명령 도움말에서 단독형 신청·조회 기능을 확인한다. 이름이나 배치를 바꾼 설치에서는 `--cli`로 명령 이름이나 실행 파일 경로를 지정한다. 게이트웨이·계정·키는 설치된 PC 키트의 설정을 따른다. 주소는 원격 MCP 또는 GitHub 저장소의 HTTPS 주소다. 목적은 실제 업무를 설명하는 10~1000자 문장이다. 서버 이름은 스크립트가 주소에서 구한다.

- 사용자가 신청을 명시했고 주소와 목적이 있으면 바로 제출한다. 요청 문맥에서 둘을 확인하고 빠진 값만 묻는다. 사용법이나 지원 여부만 물으면 안내한다.
- 사용자가 제공한 주소와 목적만 보낸다. 주소에서 계정 정보, 쿼리·조각, 토큰을 제외하고 목적에는 자격 증명이나 기밀 원문 대신 업무 설명을 넣는다. 대상 도구의 설치·실행, 관리자 계정 전환과 승인은 별도 작업이다.
- 이 스킬 폴더의 `scripts/intake.py`를 사용한다. 실제 인자는 현재 셸에 맞춰 인용한다.

```sh
python -B scripts/intake.py submit --address='https://docs.example.com/mcp' --purpose='사내 문서에서 정책 문장을 검색합니다'
python -B scripts/intake.py status
python -B scripts/intake.py status --address='https://docs.example.com/mcp'
python -B scripts/intake.py --cli='/path/to/standalone-mint' status
```

스크립트는 `mint requests --json`에서 기존 신청을 확인한 뒤 `mint request <주소에서 유추한 이름> --source=<주소> --purpose=<목적>`을 한 번 호출한다. 대기·승인된 같은 이름의 신청이 있으면 해당 건의 상태를 반환한다. PC CLI의 조회 결과에는 신청 번호와 URL 원문이 없어서 이전에 다른 이름으로 낸 신청은 이 조회로 연결할 수 없다. 게이트웨이 공통 중복 처리는 그대로 적용된다. 실패나 타임아웃이면 상태를 확인하고 추가 제출은 사용자가 다시 요청할 때 진행한다.

접수 여부와 현재 상태를 알려 준다. 「접수」는 직원 요청이 들어갔다는 뜻이다. 검토와 승인 진행은 `status`로 확인하고, 승인 뒤 직원의 사용 가능 목록은 `mint servers`에서 확인한다.
