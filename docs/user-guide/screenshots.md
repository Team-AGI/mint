# 화면으로 둘러보기

[안내서 홈](README.md)

실행 중인 MINT `1.1.0` 콘솔을 2026-12-04에 라이트 모드로 캡처했습니다. 로그인한 역할과 조직 설정, 등록된 서버, 브라우저 너비에 따라 메뉴와 내용이 달라집니다. 수치와 목록은 촬영 시점의 실제 조회 결과이며, 사용자 계정·기기 이름, 엔드포인트 ID, IP 주소는 흐리게 가렸습니다.

## 로그인

![라이트 모드의 로그인 화면](../../assets/screenshots/login-light.jpg)

계정 준비와 PC 연결의 시작 화면입니다. 계정이 없으면 가입 요청을 보냅니다. [사용 안내](getting-started.md)

## 콘솔 메뉴

![라이트 모드의 콘솔 메뉴 화면](../../assets/screenshots/navigation-light.jpg)

관리자 메뉴는 홈, 기록, MCP, 사람·엔드포인트, 통제, 관리로 묶입니다. 브라우저 너비가 좁으면 메뉴가 본문 위에 열립니다. [사용 안내](README.md)

## 관리자 홈

![라이트 모드의 관리자 홈 개요 화면](../../assets/screenshots/dashboard-light.jpg)

홈의 개요 탭입니다. 처리할 일, 서버와 엔드포인트 운영 상태, 기간별 도구 호출·차단·경보·제한, 차단·경보 추이, 차단 정책 상위 5, 최근 차단을 한 화면에서 확인합니다. 처리할 일 탭에는 도입 신청, 호출 승인, 정의 변경, 가입 요청, 경보가 용건별로 모입니다. [사용 안내](administrator.md)

## MCP 도입 신청

![라이트 모드의 MCP 도입 신청 화면](../../assets/screenshots/onboarding-light.jpg)

관리자의 도입 심사 › 새 신청 화면입니다. 직원은 내 MCP › 새 신청이나 `mint request` 명령으로 신청합니다. [사용 안내](mcp-onboarding.md)

## MCP 서버

![라이트 모드의 MCP 서버 화면](../../assets/screenshots/connections-light.jpg)

운영 중인 서버의 상태, 정책 점수와 위험도, 허용 도구, 사용 대상, 호출과 차단, 사용 기한을 확인합니다. [사용 안내](mcp-onboarding.md)

## 호출·감사

![라이트 모드의 호출·감사 화면](../../assets/screenshots/call-records-light.jpg)

최근 7일 호출을 조회한 화면입니다. 행은 판정 결과의 색으로 구분되고, 판정마다 근거 정책이 붙습니다. 행을 누르면 근거 정책이 맨 위에 보이는 호출 상세가 열립니다. [사용 안내](call-records.md)

## 내 동의

![라이트 모드의 내 동의 화면](../../assets/screenshots/consent-light.jpg)

내 MCP의 내 동의 탭입니다. 촬영 시점에는 확인할 요청이 없는 상태이며, 관리자 계정으로 촬영했습니다. [사용 안내](employee.md)

## 엔드포인트

![라이트 모드의 엔드포인트 화면](../../assets/screenshots/endpoints-light.jpg)

등록된 직원 PC의 상태, 최근 보고, 통제 점검, AI 클라이언트를 확인합니다. 사용자와 호스트 이름은 가렸습니다. [사용 안내](administrator.md)

## 관제 전달 상태

![라이트 모드의 관제 전달 상태 화면](../../assets/screenshots/security-light.jpg)

호출·감사의 감사 증빙 탭입니다. 감사 기록 무결성 검증, 보존 기간, SIEM 전달(OCSF 1.4)과 증빙 내보내기를 확인합니다. 촬영 시점에는 관제 전달 수신처가 설정되지 않았습니다. [사용 안내](security-operations.md)

## 정책

![라이트 모드의 정책 화면](../../assets/screenshots/policy-light.jpg)

정책 화면의 정책 목록입니다. 상단 한 줄에 집행 모드와 최근 24시간 차단·경보를 두고, 정책마다 집행 방식, 현재 상태, 제품 충족, 위험도, 근거 표준을 보여 줍니다. 충족 현황 탭에서 정책 90개의 충족 분포와 표준별 충족률을 확인합니다. [사용 안내](security-operations.md)

## 종료·폐기

![라이트 모드의 종료·폐기 화면](../../assets/screenshots/termination-light.jpg)

MCP 서버의 종료·폐기 탭입니다. 종료 처리 중이거나 끝난 서버의 단계, 미회수 대상, 기한, 예상 결과와 실제 결과를 확인합니다. 촬영을 위해 종료나 회수 작업을 실행하지 않았습니다. [사용 안내](termination.md)
