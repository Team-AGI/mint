# 정책 결정론적 검증표

생성: `python3 policy/tools/verify_matrix.py`. 손으로 고치지 않는다.

## 요약

- 정책 90개 중 Rego 규칙이 있는 정책 90개, 차단·통과 시험을 모두 갖춘 정책 90개.
- 정책 이름 시험 1187개(차단 875 · 통과 312).
- 변형 시험: 보강 전 51.5% → 보강 후 99.4% (보강 후 변형 1489개: 잡힘 1444 · 살아남음 8 · 무효 37).
- 살아남은 변형 8개 가운데 동치(지워도 판정이 같은 조건) 8개, 동치를 빼면 100.0%.
- 사람 검토 기록 5개(모두 「AI 1차 검토, 사람 확인 대기」).

## 읽는 법

- **규칙 위치:** `policy/pac`의 정책 규칙. 이 Rego는 정책 원문을 판정 가능한 조건으로 옮긴 명세이며, 게이트웨이가 실행 중에 불러 쓰지는 않는다(`organization_policies.json` summary.pac_runtime_loaded=false).
- **실행 위치:** 실제 호출을 막는 코드(Python 게이트웨이, 게이트웨이 OPA). 명세와 실행 코드는 따로 구현되어 있어, 이 표의 시험은 명세를 검증하고 실행 코드는 게이트웨이 통합 시험이 검증한다.
- **집행 분류:** 게이트웨이 규칙(auto)·제품 기능(feature)·수동 점검(manual)·구조적 차단(structural).
- **변형 점수:** 규칙 조건을 한 줄씩 지우거나(DEL), 부정하거나(NOT), 비교를 뒤집어(CMP) 시험이 실패하면 잡힘. 살아남은 변형은 시험이 그 조건을 확인하지 않거나 조건이 다른 조건과 겹친다(동치). 컴파일 오류가 나는 변형은 무효로 빼고 계산한다.

## 정책별 표

| 정책 | 제목 | 집행 분류 | 규칙 위치 | 시험 차단/통과(기타) | 변형 점수(전→후) | 사람 검토 |
|---|---|---|---|---|---|---|
| POL-D-01 | 연결 승인 즉시 해제와 권한 회수 확인 기록 | 게이트웨이 규칙 | connect.rego:370<br>call.rego:769<br>call.rego:777<br>call.rego:781<br>resource.rego:163<br>resource.rego:165 | 17/8(7) | 86%→100% |  |
| POL-D-02 | Agent 설정에서 폐기 서버 접속 정보 제거 | 제품 기능 | evidence.rego:280 | 6/1(0) | 62%→100% |  |
| POL-D-03 | 토큰·API 키 회수·무효화 | 제품 기능 | evidence.rego:293 | 4/1(1) | 71%→93% |  |
| POL-D-04 | 서버 종료와 자동 시작 제거 | 제품 기능 | evidence.rego:303 | 2/1(2) | 83%→100% |  |
| POL-D-05 | 서버 전용 계정·문서 공유 권한 회수 | 제품 기능 | evidence.rego:313 | 3/1(0) | 69%→94% |  |
| POL-D-06 | 전용 방화벽 규칙·프록시 경로 제거 | 제품 기능 | evidence.rego:324 | 3/1(0) | 69%→94% |  |
| POL-D-07 | 제공자 전달 자료의 삭제·반환 증빙 | 수동 점검 | ops.rego:432<br>ops.rego:439 | 8/3(1) | 15%→100% |  |
| POL-D-08 | 폐기 전후 감사 기록 보존 | 제품 기능 | evidence.rego:335 | 7/1(0) | 65%→100% |  |
| POL-D-09 | 복원된 서버의 폐기 연결 재활성 차단 | 수동 점검 | connect.rego:382<br>connect.rego:387 | 17/5(0) | 27%→100% |  |
| POL-E-01 | 위임 범위(사용자·Agent·서버·Tool·기간) 안에서만 실행 | 게이트웨이 규칙 | call.rego:111 | 9/2(0) | 62%→100% |  |
| POL-E-02 | 이전 허용 결과 재사용 없이 호출마다 권한 재판단 | 게이트웨이 규칙 | call.rego:133 | 3/2(0) | 55%→100% |  |
| POL-E-03 | 호출마다 사용자·서버·Tool·대상 문서 범위 확인 | 게이트웨이 규칙 | call.rego:150 | 10/5(0) | 62%→100% |  |
| POL-E-04 | 외부 문서·Tool 결과 속 지시를 명령으로 처리하지 않음 | 게이트웨이 규칙 | call.rego:258<br>call.rego:264 | 7/5(0) | 18%→100% |  |
| POL-E-05 | 입력의 인증정보·개인정보 제거 또는 가림 | 게이트웨이 규칙 | call.rego:276<br>call.rego:281<br>call.rego:292<br>call.rego:297 | 10/3(0) | 36%→100% |  |
| POL-E-06 | MCP 요청을 승인된 Gateway로만 경유 | 제품 기능 | evidence.rego:140 | 3/1(0) | 75%→100% |  |
| POL-E-07 | 최종 전송 주소를 승인 목적지와 비교 | 게이트웨이 규칙 | call.rego:353 | 9/4(1) | 79%→100% |  |
| POL-E-08 | 전송 자료 종류·수신자·목적이 승인 범위인지 확인 | 게이트웨이 규칙 | call.rego:372 | 7/3(0) | 67%→100% |  |
| POL-E-09 | 승인 폴더 밖 파일 접근 거부 | 게이트웨이 규칙 | call.rego:392 | 14/9(2) | 68%→96% | AI 1차 검토, 사람 확인 대기 |
| POL-E-10 | 서버가 문서 조회 권한을 확인(Gateway 비중개) | 구조적 차단 | resource.rego:92 | 9/2(0) | 72%→100% |  |
| POL-E-11 | 서버 간 자료·인증정보 전달은 별도 승인 | 게이트웨이 규칙 | call.rego:426<br>call.rego:431<br>call.rego:439 | 14/5(0) | 25%→97% | AI 1차 검토, 사람 확인 대기 |
| POL-E-12 | 사용자·업무별 작업 내용 분리 | 구조적 차단 | evidence.rego:151 | 5/1(0) | 67%→100% |  |
| POL-E-13 | 외부 입력을 명령에 붙이지 않고 승인된 동작만 실행 | 게이트웨이 규칙 | call.rego:309<br>call.rego:315 | 7/5(0) | 20%→100% |  |
| POL-E-14 | 내부 주소 이동 시 최종 접속지가 허용 시스템인지 확인 | 게이트웨이 규칙 | call.rego:459 | 8/5(1) | 79%→100% |  |
| POL-E-15 | 입력 항목·형식·범위 검증, 정의 밖 값 거부 | 게이트웨이 규칙 | call.rego:332 | 5/2(0) | 55%→100% |  |
| POL-E-16 | 요청당 반환 문서 수·자료 크기 상한 | 게이트웨이 규칙 | call.rego:482<br>call.rego:489<br>call.rego:494 | 13/9(0) | 41%→100% |  |
| POL-E-17 | 반복 조회·대량 추출 탐지와 중단 | 게이트웨이 규칙 | call.rego:526 | 10/4(0) | 59%→100% |  |
| POL-E-18 | 서버 계정과 별개로 요청 사용자의 문서 권한 확인 | 게이트웨이 규칙 | call.rego:575 | 7/3(0) | 22%→100% |  |
| POL-E-19 | 서버 계정에 필요한 권한만 부여 | 수동 점검 | call.rego:594 | 8/4(0) | 24%→100% |  |
| POL-E-20 | 삭제·공유·외부 전송 실행 전 명시적 사용자 확인 | 게이트웨이 규칙 | call.rego:642<br>call.rego:648 | 10/5(0) | 61%→100% |  |
| POL-E-21 | 확인한 내용과 실제 호출 값 일치, 확인은 1회만 사용 | 게이트웨이 규칙 | call.rego:672 | 9/4(0) | 60%→100% |  |
| POL-E-22 | 같은 요청의 중복 실행 방지 | 제품 기능 | evidence.rego:166 | 3/1(0) | 75%→100% |  |
| POL-E-23 | 호출 횟수·동시 실행 수 상한 | 게이트웨이 규칙 | call.rego:547 | 20/3(0) | 47%→100% |  |
| POL-E-24 | 대기·실행 시간 상한 | 제품 기능 | evidence.rego:177 | 8/1(0) | 56%→100% |  |
| POL-E-25 | 모든 호출 감사 기록, 기록 불가 시 차단 | 수동 점검 | call.rego:698<br>call.rego:704 | 7/3(0) | 40%→100% |  |
| POL-E-26 | 감사 기록 변조 방지와 변경 여부 검증 | 제품 기능 | evidence.rego:193 | 3/1(0) | 78%→100% |  |
| POL-E-27 | 거부·실패·예외 호출도 판단 결과와 사유 기록 | 제품 기능 | evidence.rego:204<br>evidence.rego:214 | 6/2(1) | 71%→100% |  |
| POL-E-28 | 로그에 토큰·본문·불필요한 개인정보 제외 | 제품 기능 | evidence.rego:223 | 2/1(0) | 88%→100% |  |
| POL-E-29 | 오류·진단 정보에 인증정보·내부 자료 노출 방지 | 제품 기능 | evidence.rego:232 | 3/1(0) | 82%→100% |  |
| POL-I-01 | 공급자·배포 주소를 승인 목록과 대조 | 게이트웨이 규칙 | intake.rego:66 | 14/4(1) | 71%→100% |  |
| POL-I-02 | 자료 분류와 업무 범위별 기능 허용 | 게이트웨이 규칙 | intake.rego:83 | 17/4(0) | 56%→100% |  |
| POL-I-03 | Tool별 허용 자료·작업 권한표 | 게이트웨이 규칙 | call.rego:89 | 14/4(1) | 62%→100% | AI 1차 검토, 사람 확인 대기 |
| POL-I-04 | 도구 설명의 지시·불필요 정보 요구 검사 | 게이트웨이 규칙 | intake.rego:108<br>intake.rego:113<br>intake.rego:121<br>intake.rego:127<br>intake.rego:136 | 15/1(0) | 43%→100% |  |
| POL-I-05 | 도구 반환 결과 형식·자료 범위 사전 정의 | 수동 점검 | intake.rego:149<br>intake.rego:186<br>intake.rego:198<br>intake.rego:205<br>intake.rego:211 | 25/3(0) | 59%→96% |  |
| POL-I-06 | 도입 전 시험 실행으로 기능·행위 일치 확인 | 수동 점검 | intake.rego:224<br>intake.rego:229 | 8/2(0) | 100%→100% |  |
| POL-I-07 | 서버 제공 지시문(프롬프트) 검사 | 구조적 차단 | resource.rego:51<br>resource.rego:56<br>resource.rego:61 | 12/2(0) | 79%→100% |  |
| POL-I-08 | 로컬 MCP 파일·실행 권한 제한·격리 실행 | 게이트웨이 규칙 | connect.rego:272<br>connect.rego:278 | 8/4(0) | 25%→100% |  |
| POL-I-09 | 외부 제공자의 자료 보관·재사용·삭제 조건 확인 | 게이트웨이 규칙 | intake.rego:242<br>intake.rego:249<br>intake.rego:255 | 12/4(0) | 8%→100% |  |
| POL-I-10 | 삭제·공유·외부 전송 도구를 사용자 확인 대상에 포함 | 게이트웨이 규칙 | intake.rego:276<br>call.rego:623<br>call.rego:629 | 17/8(1) | 76%→100% |  |
| POL-I-11 | 도입 요구사항(기능·자료·권한·승인 기준) 기록 | 수동 점검 | intake.rego:296<br>intake.rego:301 | 11/2(0) | 100%→100% |  |
| POL-O-01 | 승인 당시 Tool 명세와 실제 값 비교, 변경 시 재검토 | 게이트웨이 규칙 | call.rego:715<br>ops.rego:96<br>ops.rego:103 | 16/5(0) | 54%→100% |  |
| POL-O-02 | 사용자·권한 범위별 Tool 목록 분리 | 수동 점검 | call.rego:732 | 10/5(0) | 19%→100% |  |
| POL-O-03 | 변경된 자료의 사용자별 접근 권한 재확인 | 구조적 차단 | resource.rego:109 | 8/4(0) | 30%→100% |  |
| POL-O-04 | 변경된 자료의 내용·출처 확인 | 구조적 차단 | resource.rego:128 | 7/2(0) | 30%→100% |  |
| POL-O-05 | 변경된 지시문 재심사 | 구조적 차단 | resource.rego:51 | 11/2(1) | 75%→100% |  |
| POL-O-06 | 패키지 제공처·버전 기록, 미승인 패키지 사용 금지 | 게이트웨이 규칙 | intake.rego:310<br>intake.rego:314<br>intake.rego:316<br>ops.rego:125<br>ops.rego:139 | 38/9(0) | 73%→100% |  |
| POL-O-07 | 알려진 취약점 정기 확인과 기록 | 수동 점검 | ops.rego:159<br>ops.rego:165<br>ops.rego:171 | 16/3(0) | 18%→100% |  |
| POL-O-08 | 취약점 수정 기한(48시간·14일·30일·90일) | 수동 점검 | ops.rego:204<br>ops.rego:217 | 27/14(1) | 64%→100% |  |
| POL-O-09 | 서버 Tool 정의·버전·보안 설정을 승인 기준과 비교 | 수동 점검 | ops.rego:251<br>ops.rego:258 | 8/4(0) | 57%→100% | AI 1차 검토, 사람 확인 대기 |
| POL-O-10 | 되돌릴 버전의 보안 문제 확인 후 승인·복원 | 수동 점검 | ops.rego:280 | 14/5(0) | 16%→100% |  |
| POL-O-11 | 새 주소 재확인, 승인 전 연결 금지 | 게이트웨이 규칙 | connect.rego:340 | 4/2(0) | 50%→100% |  |
| POL-O-12 | 새 전송 목적지 재승인 | 수동 점검 | ops.rego:316<br>ops.rego:323 | 7/4(0) | 56%→100% |  |
| POL-O-13 | 업데이트로 늘어난 권한 확인 | 수동 점검 | ops.rego:335<br>ops.rego:342 | 5/4(0) | 40%→100% |  |
| POL-O-14 | 서버 실행 권한·인증 범위 필요성 재확인 | 수동 점검 | ops.rego:355<br>ops.rego:361 | 5/4(0) | 20%→90% |  |
| POL-O-15 | 확대된 인증·접근 범위 탐지와 재승인 | 게이트웨이 규칙 | ops.rego:375<br>ops.rego:383 | 9/3(0) | 60%→100% |  |
| POL-O-16 | 호출 기록 수집 누락 시험 | 제품 기능 | evidence.rego:242 | 5/1(1) | 69%→92% |  |
| POL-O-17 | 새 Tool 사용·호출 급증 경보 작동 시험 | 제품 기능 | evidence.rego:255 | 5/1(0) | 62%→92% |  |
| POL-O-18 | 위험 내용·조치 절차를 담당자에게 전달 | 제품 기능 | evidence.rego:268 | 4/1(0) | 70%→100% |  |
| POL-O-19 | 서버·Tool 즉시 사용 중지 | 게이트웨이 규칙 | call.rego:755<br>resource.rego:155<br>ops.rego:399<br>ops.rego:408 | 15/11(4) | 76%→100% |  |
| POL-R-01 | 승인 목록에 있는 서버만 연결 | 게이트웨이 규칙 | connect.rego:48<br>connect.rego:61<br>call.rego:792<br>resource.rego:145 | 30/7(7) | 57%→100% | AI 1차 검토, 사람 확인 대기 |
| POL-R-02 | 예외 승인 만료 시 서버 연결·실행 자동 차단 | 게이트웨이 규칙 | connect.rego:79<br>connect.rego:85<br>call.rego:176<br>call.rego:182 | 22/9(0) | 50%→100% |  |
| POL-R-03 | 연결 승인 기록(대상·목적·범위·정책 버전) | 수동 점검 | connect.rego:97<br>connect.rego:103<br>connect.rego:108<br>connect.rego:114<br>connect.rego:119 | 19/5(0) | 33%→100% |  |
| POL-R-04 | 서버 이름과 Tool 이름을 함께 사용해 식별 | 게이트웨이 규칙 | call.rego:194 | 6/2(0) | 50%→100% |  |
| POL-R-05 | 해당 서버용으로 발급된 토큰만 수락 | 게이트웨이 규칙 | call.rego:210 | 10/4(0) | 38%→100% |  |
| POL-R-06 | 연결 토큰을 다른 서비스 인증에 재사용 금지 | 제품 기능 | evidence.rego:60 | 5/1(0) | 67%→100% |  |
| POL-R-07 | 연결 응답 대상이 선택한 대상과 일치하는지 확인 | 제품 기능 | evidence.rego:73 | 3/1(0) | 75%→100% |  |
| POL-R-08 | 승인 목록 서버에만 인증 요청 전송 | 수동 점검 | connect.rego:137 | 5/3(0) | 82%→100% |  |
| POL-R-09 | 인증 결과 수신처를 사전 승인된 곳으로 제한 | 제품 기능 | evidence.rego:84 | 3/1(0) | 67%→100% |  |
| POL-R-10 | 인증 결과가 현재 사용자·세션 요청과 일치하는지 확인 | 제품 기능 | evidence.rego:95 | 7/1(0) | 67%→100% |  |
| POL-R-11 | 조회 주소를 승인된 목적지로 제한 | 게이트웨이 규칙 | connect.rego:155 | 4/2(0) | 100%→100% |  |
| POL-R-12 | 이름 조회·주소 이동 후 최종 접속지 재확인 | 수동 점검 | connect.rego:169 | 12/2(1) | 89%→100% |  |
| POL-R-13 | 토큰·API 키를 별도 보관, 설정·로그에 평문 금지 | 수동 점검 | ops.rego:61<br>ops.rego:67<br>ops.rego:76<br>ops.rego:82 | 13/3(1) | 50%→100% |  |
| POL-R-14 | 서버마다 별도 인증정보 사용 | 수동 점검 | connect.rego:352<br>call.rego:235 | 12/6(0) | 61%→100% |  |
| POL-R-15 | 사용자·Agent 접근권한을 승인 업무 범위로 제한 | 수동 점검 | connect.rego:186<br>connect.rego:192<br>connect.rego:197<br>connect.rego:203 | 8/5(0) | 50%→100% |  |
| POL-R-16 | 원격 연결은 암호화 통신만 사용 | 제품 기능 | evidence.rego:110 | 2/1(0) | 83%→100% |  |
| POL-R-17 | 접속 주소와 인증서의 서버 이름 일치 확인 | 제품 기능 | evidence.rego:120 | 3/1(0) | 75%→100% |  |
| POL-R-18 | 원격은 HTTPS, 로컬은 승인된 실행 파일·설정만 | 게이트웨이 규칙 | connect.rego:215<br>connect.rego:221<br>connect.rego:235 | 12/6(0) | 36%→100% |  |
| POL-R-19 | 승인된 웹페이지에서 시작된 요청만 수락 | 제품 기능 | evidence.rego:131 | 7/2(2) | 74%→100% |  |
| POL-R-20 | 실행 파일·값·환경 설정을 승인 설정과 대조 | 수동 점검 | connect.rego:247<br>connect.rego:253 | 10/2(0) | 87%→100% |  |
| POL-R-21 | 서버 제공자·주소·기능을 표시하고 사용자 동의 | 게이트웨이 규칙 | connect.rego:299 | 8/3(0) | 19%→94% |  |
| POL-R-22 | 동의 범위(서버·기능·기간) 기록 | 게이트웨이 규칙 | connect.rego:319 | 11/5(0) | 18%→100% |  |

## 결함 후보

| 정책 | 위치 | 내용 | 찾은 방법 | 상태 |
|---|---|---|---|---|
| POL-I-04 | policy/pac/intake.rego 알 수 없는 설명 검사 판정 | 설명 검사 결과의 판정 항목이 객체가 아니면(문자열 "forbidden", null) 금지·불분명·알 수 없음 규칙이 모두 정의되지 않아 통과(ALLOW)했다. 규칙 설명은 모르는 판정을 차단하도록 적혀 있다. | 정책 시험 작성(intake), 재현함 | 수정함: 판정 항목이 객체이고 level이 forbidden·unclear인 경우만 아는 판정으로 본다. 시험 test_pol_I_04_block_non_object_finding 추가. |
| POL-E-11 | policy/pac/call.rego 인증정보의 서버 간 전달 | 인증정보 차단 규칙에 출처 서버 조건이 없어, 서버 간 전달이 아닌 요청(사용자가 직접 넣은 인증정보)도 막는다. 인증정보 포함 여부가 false로 확인되지 않은 요청도 막는다. 원문은 「서버 간」 전달을 대상으로 한다. | 사람 검토(AI 1차) | 판단 필요: 원문보다 엄격한 쪽이라 고치지 않았다. |
| POL-E-09 | policy/pac/call.rego path_inside_root | 주석은 실제 경로가 POSIX 절대 경로여야 한다고 적었지만 / 로 시작하는지 검사가 없다. 승인 폴더가 상대 경로로 잘못 등록된 경우에만 상대 경로 요청이 통과할 수 있다. | 사람 검토(AI 1차) | 판단 필요(영향 낮음). |
| POL-D-01, POL-O-19 | policy/pac/call.rego, resource.rego 등록부 상태 확인 | 등록 항목에 state 키가 없으면 호출·자원 단계의 상태 규칙이 막지 않는다. lib.rego 주석은 연결 단계의 POL-R-01이 잡는다고 가정한다. | 정책 시험 작성(call·resource) 보고, lib.rego:194 unknown_state로 확인 | 판단 필요: 연결 단계를 거치지 않은 호출 경로가 있으면 열린다. |
| POL-E-03, POL-E-14, POL-I-10 | policy/pac/call.rego tool.document_scoped, fetches_url, requires_confirmation | Tool 속성이 불리언 true일 때만 규칙이 작동한다. 등록부에 문자열 "true"로 들어가면 E-03·E-14 검사를 건너뛰고 I-10 분류가 빠진다. | 정책 시험 작성(call) 보고, call.rego 규칙 조건(== true)으로 확인 | 판단 필요: 등록부 입력 계약에서 불리언 형식을 강제하는 쪽이 맞다. |
| POL-E-04 | policy/pac/call.rego intent | 호출자가 적은 작업 의도(intent)를 그대로 믿는다. 승인·권한 변경 작업을 일반 호출로 적으면 잡지 못한다. | 정책 시험 작성(call) 보고 | 한계: 의도 분류는 입력을 만드는 실행 코드의 몫이다. |
| POL-O-09 | organization_policies.json mode | 집행 분류가 수동 점검(manual)인데 실행 코드(core.py _call_upstream, execute_call)에 POL-O-09 차단이 있다. | 사람 검토(AI 1차) | 판단 필요: 분류를 게이트웨이 규칙으로 바꿀지 결정. |

## 패키지별 입력 계약

모든 패키지는 판정 전에 입력 형식을 확인하고, 어긋나면 INPUT_CONTRACT로 차단한다.

- **call:** facts.trusted가 true가 아니거나 now_ns가 숫자가 아닌 입력, 요청이 객체가 아니거나 단계가 request·response·list가 아닌 입력, id·user·agent·server_id·tool이 비어 있거나 문자열이 아닌 입력, list 단계가 아닌데 작업이 알려진 값이 아닌 입력, request 단계에서 출처 서버(source_server)가 비어 있는 입력. 한계: 값의 형식과 존재만 확인하며 값이 사실인지는 보지 않는다. 사용자와 Agent가 전송 계층 토큰에서 정해진 값인지, trusted 표식이 검증된 출처에서 온 것인지는 이 규칙으로 알 수 없다.
- **connect:** facts.trusted가 true가 아니거나 facts.now_ns가 숫자가 아니거나, connection이 객체가 아니거나, stage가 connect·approve·launch·oauth·restore 밖이거나, server_id가 비어 있거나 문자열이 아닌 입력을 DENY로 막는다. 한계: facts.trusted는 입력을 만든 쪽이 스스로 적는 표식이므로 입력 조립 구성요소가 거짓으로 true를 적으면 알 수 없다. now_ns가 실제 현재 시각인지도 확인하지 않고 숫자인지만 본다.
- **evidence:** 증거형 정책은 집행 구성요소가 낸 관측값(observation)만 판정한다. 관측값이 사실과 다르면(수집기가 잘못 채우면) 알 수 없다. 신뢰 표식(facts.trusted)이 없거나 관측값이 객체가 아니면 INPUT_CONTRACT로 차단한다.
- **intake:** facts.trusted가 true가 아니거나 now_ns가 숫자가 아니거나, application이 객체가 아니거나 id가 비어 있거나, hosting이 external·local·gateway_managed 밖이거나, local인데 launch의 executable·sha256이 없거나, Tool의 name 또는 패키지의 name·version이 문자열이 아닌 신청서를 DENY로 막는다. 한계: hosting은 신청자가 신고하는 값이다. 외부 서버를 local로 신고하고 launch에 값을 채우면 외부 서버용 제공자 조건 검사(I-09)를 받지 않으며, launch에 적힌 실행 파일이 실제로 있는지는 확인하지 않는다. trusted는 입력을 만든 쪽이 적는 표식이다.
- **ops:** facts.trusted가 true가 아니거나 now_ns가 숫자가 아니거나, event가 periodic·update·restore·package_change·config_change·incident·provider_termination 밖이거나, servers가 배열이 아니거나 비어 있거나, 항목의 id가 비어 있거나 문자열이 아닌 스냅숏을 DENY로 막는다. 한계: 점검 대상 서버 목록이 실제 운영 중인 서버 전체인지는 알 수 없다. 목록에서 빠진 서버는 점검되지 않는다. 입력을 만드는 구성요소가 trusted를 거짓으로 적어도 알 수 없다.
- **resource:** facts.trusted가 true가 아니거나 now_ns가 숫자가 아닌 입력, 요청이 객체가 아니거나 단계가 prompt_use·resource_read·resource_list·resource_update가 아닌 입력, user나 server_id가 비어 있거나 문자열이 아닌 입력. 한계: 값의 형식과 존재만 확인하며 값이 사실인지는 보지 않는다. 단계별로 필요한 Prompt 이름이나 Resource ID 같은 항목의 누락은 계약 위반이 아니라 각 정책이 차단 쪽으로 판정한다.

## 정책별 상세

### POL-D-01 연결 승인 즉시 해제와 권한 회수 확인 기록

- 원문: Gateway의 연결 승인을 즉시 해제하고 권한 회수가 완료됐는지 확인하여 그 결과를 기록하여야 한다.
- 단계: 연결 해제 및 폐기 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: connect.rego:370, call.rego:769, call.rego:777, call.rego:781, resource.rego:163, resource.rego:165
- 실행 위치: MCP-DECOMM-001 (full_stack_lab/opa/policy.rego:331)
- 잡는 입력:
  - [call] 등록부에서 서버가 decommissioning·decommissioned이거나 Tool이 retired인 호출, 서버나 Tool의 상태가 열거값 밖이어서 확인되지 않는 호출.
  - [connect] connect·launch·oauth 단계에서 등록부 state가 decommissioning 또는 decommissioned인 서버에 대한 새 연결, 시작, 인증을 막는다.
  - [resource] 모든 Resource·Prompt 단계에서 등록부의 서버 상태가 decommissioning·decommissioned이거나 열거값 밖이어서 확인되지 않는 경우.
- 못 잡는 입력:
  - [call] state 항목이 아예 없는 등록부 항목은 폐기로도 알 수 없는 상태로도 보지 않아 이 규칙으로 막히지 않는다. 폐기 결정이 등록부에 반영돼야 막을 수 있다.
  - [connect] 등록부 state가 열거값 밖(예: 대문자 변형)이면 이 정책이 아니라 R-01이 막는다. 등록부의 state를 폐기 절차에 맞게 갱신하는 일은 외부 구성요소가 해야 한다. restore 단계의 폐기 서버는 D-09가 본다.
  - [resource] state 항목이 아예 없는 등록부 항목은 이 규칙으로 막히지 않는다. 폐기 결정이 등록부에 반영돼야 막을 수 있다.
- 변형: 잡힘 14 · 살아남음 0 · 무효 0

### POL-D-02 Agent 설정에서 폐기 서버 접속 정보 제거

- 원문: Agent 설정에서 폐기 서버의 접속 정보와 자동 연결 경로를 제거하여야 한다.
- 단계: 연결 해제 및 폐기 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:280
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 폐기 서버가 Agent 설정이나 자동 연결 목록에 남아 있거나, 목록이 배열이 아니거나 빈 ID가 있거나, 서버 ID가 비어 있는 경우.
- 못 잡는 입력:
  - [evidence] 관측한 설정 목록이 모든 Agent를 포함한다는 전제다.
- 변형: 잡힘 13 · 살아남음 0 · 무효 1

### POL-D-03 토큰·API 키 회수·무효화

- 원문: 해당 연결에 사용한 토큰과 API 키를 회수하거나 무효화하여 다시 사용되지 않도록 하여야 한다.
- 단계: 연결 해제 및 폐기 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:293
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 폐기 대상 토큰·API 키 가운데 무효화가 확인되지 않은 것이 있거나, 목록 조사가 끝나지 않았거나, 빈 ID가 있는 경우.
- 못 잡는 입력:
  - [evidence] 대상 목록에 없는 자격은 알 수 없다(목록 완전성은 inventory_complete 표식에 의존).
- 변형: 잡힘 13 · 살아남음 1 · 무효 1
  - 살아남음 `evidence.rego:380 DEL identifier_list(targets)` — 동치: observed가 모두 유효한 ID이고 targets가 observed의 부분집합이면 targets도 유효하다. 다른 두 조건과 겹친다.

### POL-D-04 서버 종료와 자동 시작 제거

- 원문: 실행 중인 서버를 종료하고 자동 시작 설정을 제거하여 다시 실행되지 않도록 하여야 한다.
- 단계: 연결 해제 및 폐기 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:303
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 서버 프로세스가 살아 있거나 자동 시작이 남아 있는 경우.
- 못 잡는 입력:
  - [evidence] 다른 이름으로 다시 설치된 서버는 대상이 아니다.
- 변형: 잡힘 6 · 살아남음 0 · 무효 0

### POL-D-05 서버 전용 계정·문서 공유 권한 회수

- 원문: 서버가 사용한 별도 계정과 문서 공유 권한을 확인하여 더 이상 필요하지 않은 접근을 회수하여야 한다.
- 단계: 연결 해제 및 폐기 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:313
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 폐기 대상 계정 권한이나 공유 권한 가운데 회수되지 않은 것이 있거나, 목록 조사가 끝나지 않은 경우.
- 못 잡는 입력:
  - [evidence] 목록 완전성은 inventory_complete 표식에 의존한다.
- 변형: 잡힘 15 · 살아남음 1 · 무효 1
  - 살아남음 `evidence.rego:380 DEL identifier_list(targets)` — 동치: observed가 모두 유효한 ID이고 targets가 observed의 부분집합이면 targets도 유효하다. 다른 두 조건과 겹친다.

### POL-D-06 전용 방화벽 규칙·프록시 경로 제거

- 원문: 해당 서버를 위해 따로 허용한 방화벽 규칙과 프록시 경로를 제거하여야 한다.
- 단계: 연결 해제 및 폐기 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:324
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 폐기 대상 방화벽 규칙이나 프록시 경로 가운데 제거되지 않은 것이 있거나, 목록 조사가 끝나지 않은 경우.
- 못 잡는 입력:
  - [evidence] 목록 완전성은 inventory_complete 표식에 의존한다.
- 변형: 잡힘 15 · 살아남음 1 · 무효 1
  - 살아남음 `evidence.rego:380 DEL identifier_list(targets)` — 동치: observed가 모두 유효한 ID이고 targets가 observed의 부분집합이면 targets도 유효하다. 다른 두 조건과 겹친다.

### POL-D-07 제공자 전달 자료의 삭제·반환 증빙

- 원문: 외부 제공자 이용을 종료하면 전달 자료의 삭제 또는 반환을 요청하고 완료 증빙을 받아야 한다. 증빙이 확인되지 않은 상태를 폐기 완료로 표시하지 않으며, 해당 제공자에게 새로운 자료를 전달하지 않아야 한다.
- 단계: 연결 해제 및 폐기 · 집행 분류: 수동 점검
- 규칙 위치: ops.rego:432, ops.rego:439
- 실행 위치: 없음
- 잡는 입력:
  - [ops] provider_termination 사건에서 새 자료 전송이 막혀 있다고 확인되지 않은(new_transfer_blocked가 true가 아님) 서버에 block_transfer를 내고, 폐기 완료 표시를 요청했는데(requested_complete가 true) 삭제 증빙이 확인되지 않았거나 새 전송 차단이 확인되지 않은 서버에 keep_incomplete를 낸다.
- 못 잡는 입력:
  - [ops] provider_termination의 각 값은 폐기 절차 쪽이 기재하며 evidence_verified가 실제 삭제·반환 증빙의 진위를 뜻하는지는 알 수 없다. requested_complete가 true가 아닌 값(문자열 true 포함)이면 완료 표시 요청이 아닌 것으로 보고 증빙 검사를 건너뛴다. 다른 사건에서는 검사하지 않는다.
- 변형: 잡힘 20 · 살아남음 0 · 무효 0

### POL-D-08 폐기 전후 감사 기록 보존

- 원문: 폐기 전후의 감사 기록은 적용되는 보존기간 동안 보호하여 보관하여야 한다.
- 단계: 연결 해제 및 폐기 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:335
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 폐기 감사 기록의 보존 기한이 필요 기한보다 짧거나, 기한 값이 0·소수이거나, 보호 저장소가 아니거나, 폐기 전후 기록이 빠진 경우.
- 못 잡는 입력:
  - [evidence] 보존 기한이 법정 기한에 맞는지는 required_until_ns 값에 의존한다.
- 변형: 잡힘 17 · 살아남음 0 · 무효 0

### POL-D-09 복원된 서버의 폐기 연결 재활성 차단

- 원문: 복원된 서버 주소와 권한을 현재 승인 목록과 비교하고 이미 폐기한 연결이 다시 활성화되면 차단하여야 한다.
- 단계: 연결 해제 및 폐기 · 집행 분류: 수동 점검
- 규칙 위치: connect.rego:382, connect.rego:387
- 실행 위치: 없음
- 잡는 입력:
  - [connect] restore 단계에서 서버가 승인 기간 밖이거나 active가 아닌 경우, 복원된 주소가 등록부 주소와 다르거나, 복원된 Tool 중 등록부에서 active가 아닌 것이 있거나, 복원된 접근권한이 승인 권한 밖인 경우를 막는다.
- 못 잡는 입력:
  - [connect] conn.restored는 복원 도구가 신고하는 주소, Tool, 접근권한 세 가지뿐이며 복원된 설정 파일의 그 밖의 내용은 보지 않는다. Tool은 이름과 등록부 state만 비교하고 정의 해시는 비교하지 않는다. 복원 뒤 실제 연결이 신고와 같은지는 알 수 없다.
- 변형: 잡힘 26 · 살아남음 0 · 무효 1

### POL-E-01 위임 범위(사용자·Agent·서버·Tool·기간) 안에서만 실행

- 원문: 현재 사용자와 Agent에 허용된 서버·Tool·자료·작업·기간을 확인하고 위임받은 범위 안에서만 실행하여야 한다.
- 단계: 실행 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:111
- 실행 위치: P-AUTHZ-ALLOW-001 (full_stack_lab/opa/policy.rego:685); PAC-04 (full_stack_lab/opa/pac15.rego:147); PAC-04 (full_stack_lab/opa/pac15.rego:437); PAC-09 (full_stack_lab/opa/pac15.rego:229); PAC-09 (full_stack_lab/opa/pac15.rego:450)
- 잡는 입력:
  - [call] 위임 목록에 사용자·Agent·서버·Tool·자료 유형·작업이 모두 같고 기간·승인 상태·자료 소유 부서 승인이 유효한 항목이 없는 호출.
- 못 잡는 입력:
  - [call] 사용자와 Agent는 게이트웨이가 토큰에서 정해 넣은 값이라는 전제이며, 신원 확인이 틀리면 알 수 없다. 자료 유형과 작업은 요청에 적힌 신고값이어서 실제 호출 내용과 다른 신고는 보지 못한다.
- 변형: 잡힘 24 · 살아남음 0 · 무효 0

### POL-E-02 이전 허용 결과 재사용 없이 호출마다 권한 재판단

- 원문: Gateway는 이전 호출의 허용 결과를 재사용하지 않고 현재 사용자, 작업과 대상에 대한 접근 권한을 새로 판단하여야 한다.
- 단계: 실행 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:133
- 실행 위치: _call_upstream (full_stack_lab/gateway/app/core.py:2634); _call_upstream (full_stack_lab/gateway/app/core.py:2652); _call_upstream (full_stack_lab/gateway/app/core.py:2695); execute_call (full_stack_lab/gateway/app/core.py:3232); execute_call (full_stack_lab/gateway/app/core.py:3295); execute_call (full_stack_lab/gateway/app/core.py:3308); execute_call (full_stack_lab/gateway/app/core.py:3491); execute_call (full_stack_lab/gateway/app/core.py:3555); execute_call (full_stack_lab/gateway/app/core.py:3582); execute_call (full_stack_lab/gateway/app/core.py:3709); call_verdict (full_stack_lab/gateway/app/tool_sunset.py:53); PAC-04 (full_stack_lab/opa/pac15.rego:147); PAC-04 (full_stack_lab/opa/pac15.rego:437)
- 잡는 입력:
  - [call] 권한 조회 결과가 없거나 상태가 ok가 아니거나 조회 요청 ID가 이번 호출 ID와 다른 호출.
- 못 잡는 입력:
  - [call] 권한 저장소를 이번 호출에 대해 새로 조회했는지는 게이트웨이가 채우는 facts.permission_lookup 값으로만 알 수 있고, 이 값이 거짓이면 알 수 없다. 조회가 성공했는지와 요청 ID만 보며 조회 결과의 허용 여부는 POL-I-03과 POL-E-01이 따로 판정한다.
- 변형: 잡힘 11 · 살아남음 0 · 무효 0

### POL-E-03 호출마다 사용자·서버·Tool·대상 문서 범위 확인

- 원문: Gateway는 Tool 호출마다 요청 사용자·Agent, 서버·Tool 및 대상 문서가 현재 승인된 범위에 있는지 확인하고 모두 일치하는 경우에만 실행하여야 한다.
- 단계: 실행 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:150
- 실행 위치: P-SCOPE-001 (full_stack_lab/opa/policy.rego:551); PAC-11 (full_stack_lab/opa/pac15.rego:263); PAC-11 (full_stack_lab/opa/pac15.rego:452)
- 잡는 입력:
  - [call] 문서 단위로 통제하는 Tool(document_scoped가 true)의 호출에서 문서 ID가 문자열이 아니거나 사용자·Agent·서버·Tool·문서 조합의 유효한 승인 항목이 없는 경우.
- 못 잡는 입력:
  - [call] Tool 정의의 document_scoped가 불리언 true가 아니면(없음·문자열 "true") 문서 검사를 하지 않는다. 문서 ID는 요청의 target.doc_id에 적힌 값만 보며 인자 안에 숨은 다른 문서 ID나 Tool이 내부에서 따라가는 문서는 알 수 없다.
- 변형: 잡힘 26 · 살아남음 0 · 무효 0

### POL-E-04 외부 문서·Tool 결과 속 지시를 명령으로 처리하지 않음

- 원문: 외부 문서와 Tool 결과는 업무 자료로만 사용하고 그 안의 지시를 사용자 명령이나 권한 변경 요청으로 처리하지 않아야 한다.
- 단계: 실행 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:258, call.rego:264
- 실행 위치: _upstream_failure (full_stack_lab/gateway/app/core.py:2825); execute_call (full_stack_lab/gateway/app/core.py:3728); verdict (full_stack_lab/gateway/app/transfer_controls.py:71); P-UNTRUSTED-CONTENT-001 (full_stack_lab/opa/policy.rego:637)
- 잡는 입력:
  - [call] 승인 또는 권한 변경을 뜻하는 요청(intent가 approval 또는 permission_change)에서 외부 내용이 없다는 관측(facts.provenance.external_content가 false)이 없는 호출, 그리고 intent가 call·approval·permission_change 밖의 값인 호출.
- 못 잡는 입력:
  - [call] intent는 요청에 적힌 값이어서, 승인이나 권한 변경을 하는 호출이 intent를 call로 적거나 생략하면 이 규칙이 보지 않는다. external_content는 출처 추적이 만든 관측값이어서 추적이 놓친 외부 내용은 알 수 없다.
- 변형: 잡힘 11 · 살아남음 0 · 무효 0

### POL-E-05 입력의 인증정보·개인정보 제거 또는 가림

- 원문: 자유 형식 입력에서 인증정보와 개인정보를 찾고 업무에 필요하지 않은 내용은 Tool에 전달하기 전에 제거하거나 가려야 한다.
- 단계: 실행 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:276, call.rego:281, call.rego:292, call.rego:297
- 실행 위치: execute_call (full_stack_lab/gateway/app/core.py:3362); P-DLP-001 (full_stack_lab/opa/policy.rego:504)
- 잡는 입력:
  - [call] 입력 검사가 완료되지 않았거나 비밀정보·개인정보 결과 목록이 배열이 아닌 호출, 비밀정보가 1건 이상 남은 호출, Tool에 승인되지 않은 개인정보 항목이 있는 호출.
- 못 잡는 입력:
  - [call] 검사기가 찾아내 목록에 넣은 항목만 판정하므로, 검사기가 놓친 비밀정보와 개인정보는 알 수 없다. 개인정보 항목의 승인 여부는 Tool 정의의 personal_fields_allowed와의 이름 일치로만 판단한다.
- 변형: 잡힘 25 · 살아남음 0 · 무효 0

### POL-E-06 MCP 요청을 승인된 Gateway로만 경유

- 원문: Agent의 MCP 서버 요청은 승인된 Gateway를 거치도록 하고 직접 연결은 제한하여야 한다.
- 단계: 실행 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:140
- 실행 위치: MCP-SHADOW-001 (full_stack_lab/opa/policy.rego:527); MCP-SHADOW-002 (full_stack_lab/opa/policy.rego:671)
- 잡는 입력:
  - [evidence] 관측한 게이트웨이가 승인 게이트웨이와 다르거나, 경유 경로가 검증되지 않았거나, 승인 게이트웨이 ID가 비어 있는 경우.
- 못 잡는 입력:
  - [evidence] 게이트웨이를 거치지 않은 연결은 관측값 자체가 생기지 않으므로 이 정책 단독으로는 잡지 못한다(엔드포인트 인벤토리가 맡는다).
- 변형: 잡힘 8 · 살아남음 0 · 무효 0

### POL-E-07 최종 전송 주소를 승인 목적지와 비교

- 원문: 실제로 자료를 받을 최종 주소를 승인된 목적지와 비교하고 일치하지 않으면 전송을 차단하여야 한다.
- 단계: 실행 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:353
- 실행 위치: POL-E-07 (full_stack_lab/gateway/app/destination.py:13); MCP-EGRESS-001 (full_stack_lab/opa/policy.rego:574); PAC-12 (full_stack_lab/opa/pac15.rego:274); PAC-12 (full_stack_lab/opa/pac15.rego:276); PAC-12 (full_stack_lab/opa/pac15.rego:453)
- 잡는 입력:
  - [call] 작업이 external_send일 때 최종 호스트가 Tool 정의의 승인 수신지(egress_hosts)에 없거나, 해석된 IP가 없거나 하나라도 공인 주소가 아니거나, 승인 IP 대역 밖인 호출.
- 못 잡는 입력:
  - [call] 작업이 external_send로 신고되지 않은 전송은 보지 않는다. 최종 호스트와 해석된 IP는 게이트웨이가 주소 이동을 따라가 관측한 값이며, 관측 뒤에 바뀌는 DNS 응답은 알 수 없다.
- 변형: 잡힘 14 · 살아남음 0 · 무효 0

### POL-E-08 전송 자료 종류·수신자·목적이 승인 범위인지 확인

- 원문: 전송할 자료의 종류, 수신자와 전송 목적이 승인된 범위에 들어오는지 확인하여야 한다.
- 단계: 실행 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:372
- 실행 위치: verdict (full_stack_lab/gateway/app/transfer_controls.py:71); MCP-DATA-EGRESS-001 (full_stack_lab/opa/policy.rego:584); MCP-DATA-EGRESS-001 (full_stack_lab/opa/policy.rego:597); PAC-12 (full_stack_lab/opa/pac15.rego:274); PAC-12 (full_stack_lab/opa/pac15.rego:276); PAC-12 (full_stack_lab/opa/pac15.rego:453)
- 잡는 입력:
  - [call] 작업이 external_send일 때 자료 유형·수신자·목적의 조합이 유효한 전송 승인 항목에 없는 호출.
- 못 잡는 입력:
  - [call] 수신자와 목적은 요청에 적힌 값이어서 실제 전송 대상이 적힌 수신자와 다르면 알 수 없고, 수신지 호스트는 POL-E-07이 따로 본다. 자료 유형도 신고값이어서 실제 내용의 분류는 확인하지 못한다.
- 변형: 잡힘 18 · 살아남음 0 · 무효 0

### POL-E-09 승인 폴더 밖 파일 접근 거부

- 원문: 요청된 문서의 실제 위치를 확인하고 승인된 폴더 밖의 파일에 접근하려는 요청은 거부하여야 한다.
- 단계: 실행 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:392
- 실행 위치: execute_call (full_stack_lab/gateway/app/core.py:3370); PAC-10 (full_stack_lab/opa/pac15.rego:237); PAC-10 (full_stack_lab/opa/pac15.rego:451)
- 잡는 입력:
  - [call] 파일 Tool(승인 폴더가 있는 Tool)이거나 요청에 경로가 있는 호출에서 요청 경로가 비어 있거나, 실제 경로(facts.path.resolved)가 없거나 문자열이 아니거나 역슬래시·상위 이동을 포함하거나 승인 폴더 밖인 호출.
- 못 잡는 입력:
  - [call] 실제 경로는 게이트웨이가 심볼릭 링크와 상위 이동을 푼 값이며, 풀이가 틀리거나 검사 뒤에 파일이 바뀌는 경우는 알 수 없다. 요청의 target.path가 아닌 다른 인자에 숨은 경로, 승인 폴더가 없는 Tool이 경로 항목 없이 파일에 접근하는 경우는 보지 않는다.
- 변형: 잡힘 21 · 살아남음 1 · 무효 1
  - 살아남음 `call.rego:406 DEL is_string(resolved)` — 동치: 문자열이 아니면 under(resolved, root)의 비교·접두어 검사가 모두 실패해 같은 거부가 난다.
- 사람 검토: AI 1차 검토, 사람 확인 대기 (2026-12-07)
  - 일치: 승인 폴더가 정해진 Tool이거나 요청에 경로가 있으면 검사하고, 실제 경로가 승인 폴더 안일 때만 통과한다. 상위 이동(/../)과 역슬래시가 남은 경로는 차단한다.
  - 일치: /data 와 /database 처럼 앞부분만 같은 폴더는 끝에 / 를 붙여 비교해 구분한다.
  - 원문보다 엄격: 승인 폴더가 있는 파일 Tool을 경로 없이 부르면 차단한다. 승인 폴더가 정해지지 않은 Tool에 경로를 넘겨도 차단한다(12-07 pj1 시연에서 git 도구가 이 사유로 차단된 것과 같은 동작).
  - 한계: 심볼릭 링크를 푼 실제 경로는 Rego가 계산하지 않고 수집기가 준 facts.path.resolved를 믿는다. 링크 해석은 실행 코드(core.py file_scope.check)의 몫이다.
  - 결함 후보(낮음): 주석은 실제 경로가 절대 경로여야 한다고 적었지만 코드에 / 로 시작하는지 검사가 없다. 승인 폴더가 절대 경로면 결과는 같고, 승인 폴더가 상대 경로로 잘못 등록된 경우에만 상대 경로 요청이 통과할 수 있다.
  - 한계: target.path 하나만 본다. 원본·대상처럼 경로 인자가 여럿인 Tool은 입력을 만드는 쪽이 경로마다 나눠 판정해야 한다.

### POL-E-10 서버가 문서 조회 권한을 확인(Gateway 비중개)

- 원문: 서버는 실제로 열릴 문서에 대해 요청 사용자의 조회 권한을 확인하고 권한이 없으면 내용을 반환하지 않아야 한다.
- 단계: 실행 · 집행 분류: 구조적 차단
- 규칙 위치: resource.rego:92
- 실행 위치: 없음
- 잡는 입력:
  - [resource] Resource 읽기 단계에서 실제 Resource ID가 비어 있거나, 권한 조회 결과가 요청 사용자와 그 Resource ID에 대해 권한 있음으로 확인되지 않는 경우.
- 못 잡는 입력:
  - [resource] 실제 Resource ID(facts.resource.resolved_id)와 권한 조회 결과는 게이트웨이가 채운 값이며, ID 해석이나 조회가 틀리면 알 수 없다. Resource 내용의 민감도는 보지 않고 사용자 권한만 본다.
- 변형: 잡힘 18 · 살아남음 0 · 무효 0

### POL-E-11 서버 간 자료·인증정보 전달은 별도 승인

- 원문: 서버 사이에 자료나 인증정보를 전달하려면 전달 대상과 목적을 별도로 승인받아야 하며 승인되지 않은 전달은 차단하여야 한다.
- 단계: 실행 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:426, call.rego:431, call.rego:439
- 실행 위치: verdict (full_stack_lab/gateway/app/transfer_controls.py:71); P-FLOW-001 (full_stack_lab/opa/policy.rego:626)
- 잡는 입력:
  - [call] 자료에 인증정보가 있거나 없다는 관측이 없는 호출, 출처 서버가 요청 서버와 다른데 서버쌍·자료 유형·목적의 유효한 전달 승인 항목이 없는 호출, 출처 서버 항목이 있는데 서버 ID 형식이 아닌 호출.
- 못 잡는 입력:
  - [call] 인증정보 포함 여부는 게이트웨이의 자료 검사값이어서 검사가 놓친 인증정보는 알 수 없다. 출처 서버는 요청에 적힌 값이어서 같은 서버 자료라고 적은 호출이 실제로 다른 서버의 자료인지는 알 수 없다.
- 변형: 잡힘 35 · 살아남음 1 · 무효 0
  - 살아남음 `call.rego:441 DEL "source_server" in object.keys(req)` — 동치: OPA는 함수 인자의 참조를 not 밖에서 먼저 평가한다. 항목이 없으면 not lib.text(req.source_server)가 참이 되지 않아 규칙이 걸리지 않으므로 키 확인과 결과가 같다. 요청 단계 입력 계약도 이 항목을 요구한다.
- 사람 검토: AI 1차 검토, 사람 확인 대기 (2026-12-07)
  - 일치: 출처 서버가 요청 서버와 다르면 출발·수신 서버쌍·자료 분류·목적이 모두 승인된 경우만 넘긴다. 출처 항목이 서버 ID 형식이 아니면 차단한다.
  - 원문과 범위 차이(사람 판단 필요): 인증정보 차단 규칙(426행)은 출처 서버 조건 없이 모든 요청에 적용된다. 원문은 「서버 간」 인증정보 전달이지만, Rego는 사용자가 직접 넣은 인증정보를 Tool에 넘기는 요청도 막는다. 인증정보 포함 여부가 false로 확인되지 않은 요청도 막는다.
  - 한계: 출처 서버는 입력에 실려 와야 한다. 모델이 A 서버 결과를 다시 써서 B 서버 인자에 넣어 출처 표시가 사라지면 서버 간 전달로 보지 않는다. 출처 추적은 실행 코드(transfer_controls.py verdict)의 몫이다.

### POL-E-12 사용자·업무별 작업 내용 분리

- 원문: 다른 사용자나 이전 업무의 대화·문서·Tool 결과가 현재 작업에 섞이지 않도록 사용자와 업무별로 작업 내용을 분리하여야 한다.
- 단계: 실행 · 집행 분류: 구조적 차단
- 규칙 위치: evidence.rego:151
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 컨텍스트 항목 가운데 하나라도 사용자나 업무가 다르거나, 사용자·업무 ID가 비어 있거나, 항목 목록이 배열이 아닌 경우.
- 못 잡는 입력:
  - [evidence] 컨텍스트 항목에 붙은 사용자·업무 표식이 정확하다는 전제다. 표식 없는 자료가 섞이면 항목 형식 오류로만 잡힌다.
- 변형: 잡힘 12 · 살아남음 0 · 무효 0

### POL-E-13 외부 입력을 명령에 붙이지 않고 승인된 동작만 실행

- 원문: 문서명·검색어·경로 등 외부 입력을 명령에 그대로 붙이지 말고 승인된 동작과 입력값만 실행하도록 제한하여야 한다.
- 단계: 실행 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:309, call.rego:315
- 실행 위치: execute_call (full_stack_lab/gateway/app/core.py:3329); execute_call (full_stack_lab/gateway/app/core.py:3335); execute_call (full_stack_lab/gateway/app/core.py:3343); PAC-10 (full_stack_lab/opa/pac15.rego:237); PAC-10 (full_stack_lab/opa/pac15.rego:451)
- 잡는 입력:
  - [call] 작업이 execute인데 Tool 종류(kind)가 command 또는 api가 아닌 호출, Tool 종류가 command 또는 api인데 요청 작업이 승인 작업 목록에 없거나 인자 검증(arguments_validated)이 true가 아닌 호출.
- 못 잡는 입력:
  - [call] Tool 종류는 등록부에 적힌 값이며, kind가 없는 Tool이 실제로 명령을 실행해도 execute로 신고하지 않으면 알 수 없다. 인자 검증 결과는 게이트웨이가 채운 값이어서 검증 자체가 부실하면 이 규칙이 알 수 없다.
- 변형: 잡힘 20 · 살아남음 0 · 무효 0

### POL-E-14 내부 주소 이동 시 최종 접속지가 허용 시스템인지 확인

- 원문: Tool이 업무를 위해 내부 주소로 이동할 때, 최종 접속지가 허용되지 않은 내부 시스템이면 요청을 중단하여야 한다.
- 단계: 실행 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:459
- 실행 위치: MCP-EGRESS-002 (full_stack_lab/opa/policy.rego:491)
- 잡는 입력:
  - [call] URL을 가져오는 Tool(fetches_url이 true)의 호출에서 최종 호스트가 승인 목적지 목록에 없거나, 해석된 IP가 없거나 하나라도 공인 주소가 아니거나, 승인 IP 대역 밖인 호출.
- 못 잡는 입력:
  - [call] Tool 정의의 fetches_url이 불리언 true가 아니면 검사하지 않으며, URL을 가져오면서 그렇게 표시되지 않은 Tool은 보지 못한다. 최종 호스트와 IP는 게이트웨이의 관측값이어서 관측이 틀리면 알 수 없다.
- 변형: 잡힘 14 · 살아남음 0 · 무효 0

### POL-E-15 입력 항목·형식·범위 검증, 정의 밖 값 거부

- 원문: 입력값이 정해진 항목·형식·범위에 맞는지 확인하고 정의되지 않은 항목이나 숨은 값은 거부하여야 한다.
- 단계: 실행 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:332
- 실행 위치: execute_call (full_stack_lab/gateway/app/core.py:3362); execute_call (full_stack_lab/gateway/app/core.py:3329); execute_call (full_stack_lab/gateway/app/core.py:3335); execute_call (full_stack_lab/gateway/app/core.py:3343)
- 잡는 입력:
  - [call] 스키마 검증 결과(facts.schema.valid)가 true가 아니거나 정의되지 않은 항목 목록(undeclared_fields)이 빈 배열이 아닌 호출.
- 못 잡는 입력:
  - [call] 스키마 대조는 게이트웨이가 한 결과를 받아 판정하므로 대조가 틀리면 알 수 없다. 스키마가 허용하는 형식과 값 범위 안에 든 악의적 내용은 이 규칙이 보지 않는다.
- 변형: 잡힘 11 · 살아남음 0 · 무효 0

### POL-E-16 요청당 반환 문서 수·자료 크기 상한

- 원문: 한 요청에서 반환할 문서 수와 자료 크기에 상한을 두어 필요 이상의 자료가 한 번에 노출되지 않도록 하여야 한다.
- 단계: 실행 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:482, call.rego:489, call.rego:494
- 실행 위치: _upstream_failure (full_stack_lab/gateway/app/core.py:2825); execute_call (full_stack_lab/gateway/app/core.py:3728); execute_call (full_stack_lab/gateway/app/core.py:3383)
- 잡는 입력:
  - [call] 결과 반환 단계에서 반환 건수 또는 크기가 Tool 한도(없으면 기본 한도)를 넘는 경우(한도까지 제한), 반환 건수·크기나 한도가 0 이상의 정수가 아니어서 확인되지 않는 경우(차단).
- 못 잡는 입력:
  - [call] 반환 건수와 크기는 게이트웨이가 센 값이다. 이 규칙은 한도까지 제한하라는 판정만 내리며 실제로 자르는 일은 판정을 받은 게이트웨이가 한다. 한 번당 한도이므로 여러 호출에 나눠 가져가는 양은 POL-E-17이 본다.
- 변형: 잡힘 30 · 살아남음 0 · 무효 0

### POL-E-17 반복 조회·대량 추출 탐지와 중단

- 원문: 짧은 시간의 반복 조회와 대량 자료 추출을 탐지하고 승인된 사용 범위를 넘으면 조회를 중단하여야 한다.
- 단계: 실행 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:526
- 실행 위치: execute_call (full_stack_lab/gateway/app/core.py:3390); execute_call (full_stack_lab/gateway/app/core.py:3721); POL-E-17 (full_stack_lab/gateway/app/exceptions.py:17); P-ANOMALY-001 (full_stack_lab/opa/policy.rego:660); P-VOLUME-001 (full_stack_lab/opa/policy.rego:453)
- 잡는 입력:
  - [call] 작업이 read일 때 시간창 조회 문서 수가 Tool 한도를 넘거나, 차단 패턴이 관측되었거나 관측되지 않았거나, 문서 수나 한도가 0 이상의 정수가 아닌 호출.
- 못 잡는 입력:
  - [call] read가 아닌 작업명으로 신고한 대량 조회는 보지 않는다. 조회 문서 수와 차단 패턴 판단은 게이트웨이가 집계해 채운 값이어서 집계가 틀리면 알 수 없다.
- 변형: 잡힘 17 · 살아남음 0 · 무효 0

### POL-E-18 서버 계정과 별개로 요청 사용자의 문서 권한 확인

- 원문: 서버 계정의 권한과 별개로 요청한 사용자에게 해당 문서의 접근 권한이 있는지 확인하여야 한다.
- 단계: 실행 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:575
- 실행 위치: execute_call (full_stack_lab/gateway/app/core.py:3281); execute_call (full_stack_lab/gateway/app/core.py:3370)
- 잡는 입력:
  - [call] 서버 계정을 쓰거나 쓰는지 알 수 없는 호출에서 ACL 조회 결과가 이번 사용자·문서에 대해 권한 있음(user_can이 true)으로 확인되지 않는 경우.
- 못 잡는 입력:
  - [call] server_account.used는 게이트웨이 관측값이어서 false로 기록된 호출이 실제로 서버 계정을 쓰는지는 알 수 없다. ACL 조회 결과가 실제 권한과 같은지도 확인하지 못한다.
- 변형: 잡힘 18 · 살아남음 0 · 무효 0

### POL-E-19 서버 계정에 필요한 권한만 부여

- 원문: 서버가 사용하는 계정에는 업무에 필요한 문서와 작업에 대한 권한만 부여하여야 한다.
- 단계: 실행 · 집행 분류: 수동 점검
- 규칙 위치: call.rego:594
- 실행 위치: 없음
- 잡는 입력:
  - [call] 서버 계정을 쓰거나 쓰는지 알 수 없는 호출에서 서버 계정 승인 범위(작업·자료 유형, 정해져 있으면 문서)에 요청이 들지 않거나 승인 범위가 없는 경우.
- 못 잡는 입력:
  - [call] 서버 계정의 실제 권한이 아니라 data.pol.server_accounts에 적힌 승인 범위만 비교한다. server_account.used, 작업, 자료 유형은 신고값이어서 실제와 다르면 알 수 없다.
- 변형: 잡힘 17 · 살아남음 0 · 무효 1

### POL-E-20 삭제·공유·외부 전송 실행 전 명시적 사용자 확인

- 원문: 삭제·공유·외부 전송 Tool은 실행할 대상·내용·수신처를 사용자에게 표시하고 해당 실행에 대한 명시적 확인을 받은 경우에만 실행하여야 한다.
- 단계: 실행 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:642, call.rego:648
- 실행 위치: _call_upstream (full_stack_lab/gateway/app/core.py:2574); _call_upstream (full_stack_lab/gateway/app/core.py:2695); execute_call (full_stack_lab/gateway/app/core.py:3570); explanation (full_stack_lab/gateway/app/high_impact.py:25); bound (full_stack_lab/gateway/app/high_impact.py:65); POL-E-20 (full_stack_lab/gateway/app/self_confirm.py:21); PAC-13 (full_stack_lab/opa/pac15.rego:454); PAC-13 (full_stack_lab/opa/pac15.rego:459); PAC-13 (full_stack_lab/opa/pac15.rego:464)
- 잡는 입력:
  - [call] 민감 작업에서 확인이 없는 호출(사용자 확인 요구), 확인에 적힌 서버·Tool·작업·대상·수신자·인자 해시 중 하나라도 실제 호출 값과 다른 호출(차단).
- 못 잡는 입력:
  - [call] 확인 객체와 인자 해시는 게이트웨이가 만들어 넣는 값이다. 확인 화면에서 사용자에게 보여 준 내용이 실제 값을 정확히 반영했는지는 알 수 없고, 인자 해시에 들어가지 않은 필드의 변경은 비교하지 못한다.
- 변형: 잡힘 41 · 살아남음 0 · 무효 1

### POL-E-21 확인한 내용과 실제 호출 값 일치, 확인은 1회만 사용

- 원문: 사용자가 확인한 문서·작업·수신처와 실제 Tool 호출 값이 같아야 하며 확인 결과는 해당 작업 한 번에만 사용하여야 한다.
- 단계: 실행 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:672
- 실행 위치: PAC-13 (full_stack_lab/opa/pac15.rego:454); PAC-13 (full_stack_lab/opa/pac15.rego:459); PAC-13 (full_stack_lab/opa/pac15.rego:464)
- 잡는 입력:
  - [call] 확인 객체가 있는데 확인한 사람이 요청 사용자와 다르거나, 예약된 호출이 이번 호출이 아니거나, 이미 쓰였거나 사용 여부가 불리언 false가 아니거나, 만료 시각이 없거나 숫자가 아니거나 지난 호출.
- 못 잡는 입력:
  - [call] 예약과 1회 사용 표시는 게이트웨이가 판정 전에 원자적으로 처리한 결과값이며, 그 처리가 실제로 원자적이었는지는 이 규칙이 확인하지 못한다. 확인 객체가 없는 경우는 이 규칙이 아니라 POL-I-10과 POL-E-20이 본다.
- 변형: 잡힘 20 · 살아남음 0 · 무효 1

### POL-E-22 같은 요청의 중복 실행 방지

- 원문: 같은 요청이 두 번 도착해도 문서 수정이나 삭제가 중복 실행되지 않도록 하여야 한다.
- 단계: 실행 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:166
- 실행 위치: _call_upstream (full_stack_lab/gateway/app/core.py:2695); execute_call (full_stack_lab/gateway/app/core.py:3308); P-RATE-003 (full_stack_lab/opa/policy.rego:426)
- 잡는 입력:
  - [evidence] 중복 실행 방지 예약이 다른 요청의 것이거나, 이미 사용됐거나, 요청 ID가 비어 있는 경우.
- 못 잡는 입력:
  - [evidence] 예약의 유효 시간은 보지 않는다.
- 변형: 잡힘 8 · 살아남음 0 · 무효 0

### POL-E-23 호출 횟수·동시 실행 수 상한

- 원문: 사용자·Agent·Tool별 호출 횟수와 동시에 실행할 수 있는 호출 수에 상한을 두고 초과 요청은 제한하여야 한다.
- 단계: 실행 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:547
- 실행 위치: P-RATE-001 (full_stack_lab/opa/policy.rego:405); P-RATE-002 (full_stack_lab/opa/policy.rego:414); PAC-15 (full_stack_lab/opa/pac15.rego:424); PAC-15 (full_stack_lab/opa/pac15.rego:428); PAC-15 (full_stack_lab/opa/pac15.rego:469)
- 잡는 입력:
  - [call] 사용자·Agent·Tool 각 단위의 시간창 호출 수 또는 동시 실행 수가 상한을 넘거나, 사용량이나 상한이 0 이상의 정수로 확인되지 않는 호출.
- 못 잡는 입력:
  - [call] 사용량은 게이트웨이 집계값이며, 집계 시점과 호출 수용 시점 사이에 겹쳐 들어오는 요청의 경쟁은 이 규칙이 아니라 집계기가 맞춰야 한다. 상한은 data.pol.rate_limits의 값을 그대로 쓴다.
- 변형: 잡힘 17 · 살아남음 0 · 무효 2

### POL-E-24 대기·실행 시간 상한

- 원문: Tool 요청의 대기 시간과 실행 시간에 상한을 두고 시간을 넘긴 작업은 종료하여야 한다.
- 단계: 실행 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:177
- 실행 위치: PAC-15 (full_stack_lab/opa/pac15.rego:424); PAC-15 (full_stack_lab/opa/pac15.rego:428); PAC-15 (full_stack_lab/opa/pac15.rego:469)
- 잡는 입력:
  - [evidence] 대기·실행 시간이 한도를 넘었거나, 한도가 0이거나, 시간·한도가 음수·소수인 경우.
- 못 잡는 입력:
  - [evidence] 한도 값이 업무에 맞는지는 보지 않는다.
- 변형: 잡힘 16 · 살아남음 0 · 무효 0

### POL-E-25 모든 호출 감사 기록, 기록 불가 시 차단

- 원문: 모든 Tool 호출의 사용자·Agent, Tool, 대상, 시각, 허용 여부 및 결과를 감사 기록에 남겨야 한다. 중앙 저장소 또는 보호된 임시 저장소 어디에도 기록할 수 없으면 새로운 Tool 호출을 차단하고 진행 중인 호출도 안전하게 중단하여야 한다.
- 단계: 실행 · 집행 분류: 수동 점검
- 규칙 위치: call.rego:698, call.rego:704
- 실행 위치: 없음
- 잡는 입력:
  - [call] 중앙 저장소와 보호된 임시 저장소가 모두 쓰기 가능으로 확인되지 않는 호출, 이번 호출의 실행 전 기록 성공(recorded가 true)이 확인되지 않는 호출.
- 못 잡는 입력:
  - [call] 저장소 상태와 기록 성공은 게이트웨이가 채운 값이며 기록 내용이 완전한지는 보지 않는다. 진행 중인 호출의 중단과 장애 알림은 이 규칙의 범위 밖이고 게이트웨이가 한다.
- 변형: 잡힘 15 · 살아남음 0 · 무효 0

### POL-E-26 감사 기록 변조 방지와 변경 여부 검증

- 원문: 감사 기록을 허가 없이 바꾸거나 지우지 못하도록 보호하고 변경 여부를 확인할 수 있어야 한다.
- 단계: 실행 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:193
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 감사 기록 저장소가 추가 전용이 아니거나, 무단 변경 차단이나 무결성 검증이 확인되지 않은 경우.
- 못 잡는 입력:
  - [evidence] 무결성 검증 방법(해시 사슬 등)의 내용은 보지 않는다.
- 변형: 잡힘 9 · 살아남음 0 · 무효 0

### POL-E-27 거부·실패·예외 호출도 판단 결과와 사유 기록

- 원문: 거부·실패·예외 처리된 Tool 호출도 판단 결과와 사유를 감사 기록에 남겨야 한다. 기록할 수 없는 상태에서는 새로운 Tool 호출을 차단하고 진행 중인 호출도 안전하게 중단하여야 한다.
- 단계: 실행 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:204, evidence.rego:214
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 거부·실패·예외 호출의 감사 기록이 다른 호출 것이거나, 결과가 다르거나, 사유가 비었거나, 보호된 저장소에 없는 경우. 알 수 없는 결과 값도 차단한다.
- 못 잡는 입력:
  - [evidence] 허용된 호출은 대상이 아니다(통과).
- 변형: 잡힘 17 · 살아남음 0 · 무효 0

### POL-E-28 로그에 토큰·본문·불필요한 개인정보 제외

- 원문: 로그에는 토큰, 문서 본문과 업무에 필요하지 않은 개인정보가 남지 않도록 하여야 한다.
- 단계: 실행 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:223
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 저장할 로그의 금지 항목 검사가 끝나지 않았거나 금지 항목이 발견된 경우.
- 못 잡는 입력:
  - [evidence] 어떤 항목이 금지인지는 수집기의 검사 목록에 달려 있다.
- 변형: 잡힘 8 · 살아남음 0 · 무효 0

### POL-E-29 오류·진단 정보에 인증정보·내부 자료 노출 방지

- 원문: 오류 메시지나 진단 정보에 인증정보와 민감한 내부 자료가 드러나지 않도록 하여야 한다.
- 단계: 실행 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:232
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 표준 오류 형식이 아니거나, 반환할 오류의 금지 항목 검사가 끝나지 않았거나 금지 항목이 있는 경우.
- 못 잡는 입력:
  - [evidence] 오류 문구가 내부 구조를 드러내는지는 금지 항목 목록에 있을 때만 잡는다.
- 변형: 잡힘 11 · 살아남음 0 · 무효 0

### POL-I-01 공급자·배포 주소를 승인 목록과 대조

- 원문: MCP 서버와 설치 파일의 제공자 및 공식 배포 주소를 유효한 승인 목록과 대조하여야 한다. 사유를 기록하여야 한다.
- 단계: 도입 검토 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: intake.rego:66
- 실행 위치: _evaluate (full_stack_lab/gateway/app/scorecard.py:44); MCP-SUPPLY-001 (full_stack_lab/opa/policy.rego:348); MCP-SUPPLY-001 (full_stack_lab/opa/policy.rego:357)
- 잡는 입력:
  - [intake] 신청서의 제공자와 공식 배포 주소가 data.pol.providers의 유효한 항목(승인 상태, 승인자, 보안 관리자 역할, 시작·종료 시각) 중 한 항목과 모두 일치하지 않는 신청을 막는다. 승인 목록이 없거나 비어 있어도 막는다.
- 못 잡는 입력:
  - [intake] provider와 source_url은 신청서에 적힌 값이며 실제로 설치되는 파일이 그 배포 주소에서 온 것인지는 확인하지 않는다. 주소는 문자열을 정확히 비교한다. 승인 목록의 내용이 옳은지는 외부에서 보장해야 한다.
- 변형: 잡힘 7 · 살아남음 0 · 무효 0

### POL-I-02 자료 분류와 업무 범위별 기능 허용

- 원문: 조직 내 자료를 공개/비공개 여부, 수정 및 삭제 가능 여부에 따라 분류하여 기록하고, 승인된 업무 범위와 권한에 맞는 Tool 기능만을 허용하여야 한다.
- 단계: 도입 검토 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: intake.rego:83
- 실행 위치: _evaluate (full_stack_lab/gateway/app/scorecard.py:44); P-CLASSIFICATION-001 (full_stack_lab/opa/policy.rego:395); PAC-09 (full_stack_lab/opa/pac15.rego:229); PAC-09 (full_stack_lab/opa/pac15.rego:450)
- 잡는 입력:
  - [intake] Tool의 선언 기능이 알려진 작업 유형이 아니거나 승인 업무 범위의 작업에 없는 경우, 자료 유형이 비었거나 분류 체계(data.pol.data_types) 또는 업무 범위 밖인 경우, 요청 권한이 업무 범위 권한의 부분집합이 아닌 경우를 막는다. 업무 범위나 분류 체계가 없어도 막는다.
- 못 잡는 입력:
  - [intake] declared_effect, data_types, permissions는 신청자의 선언 값이다. 실제 동작과의 대조는 I-06이 하며 이 규칙은 선언이 승인 범위 안인지만 본다. 업무 범위(business_scope)가 조직의 승인 내용과 같은지는 확인하지 않는다.
- 변형: 잡힘 16 · 살아남음 0 · 무효 1

### POL-I-03 Tool별 허용 자료·작업 권한표

- 원문: 각 Tool이 접근할 수 있는 자료와 수행할 작업을 권한 유형별로 정하고, 승인된 자료·작업 범위만 허용하여야 한다.
- 단계: 도입 검토 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:89
- 실행 위치: _evaluate (full_stack_lab/gateway/app/scorecard.py:44); P-AUTHZ-ALLOW-001 (full_stack_lab/opa/policy.rego:685); PAC-09 (full_stack_lab/opa/pac15.rego:229); PAC-09 (full_stack_lab/opa/pac15.rego:450); PAC-11 (full_stack_lab/opa/pac15.rego:263); PAC-11 (full_stack_lab/opa/pac15.rego:452)
- 잡는 입력:
  - [call] 권한표에 사용자·서버·Tool·자료 유형·작업이 모두 같고 기간·승인 상태·자료 소유 부서 승인이 유효한 항목이 없는 Tool 호출 전달.
- 못 잡는 입력:
  - [call] 요청의 target.data_class와 operation은 호출을 구성한 쪽이 적은 값이어서, 실제 자료의 분류나 Tool이 실제로 하는 작업이 신고와 다르면 알 수 없다. 권한표 항목의 내용이 타당한지는 보지 않고 항목의 기간과 승인자만 확인한다.
- 변형: 잡힘 21 · 살아남음 0 · 무효 0
- 사람 검토: AI 1차 검토, 사람 확인 대기 (2026-12-07)
  - 일치: 원문의 「사용자·Tool·자료·작업 조합이 승인 권한표와 일치하면 허용, 권한표 밖이거나 확인할 수 없으면 차단」을 그대로 옮겼다. 권한표가 없으면 빈 목록으로 보아 차단한다.
  - 원문보다 엄격: 서버 ID 일치도 요구한다. 같은 이름의 Tool이 다른 서버에 있으면 따로 승인해야 한다(POL-R-04 취지와 같다).
  - 승인 항목은 기간 안, 상태 approved, 승인자 기록, 승인자 역할(자료 소유 부서)이 모두 맞아야 센다.
  - 한계: 사용자 단위 정확 일치만 있어 부서·역할 단위 권한을 적을 수 없다. 항목 수가 사용자×Tool×자료×작업으로 늘어 운영 공수가 커진다.
  - 한계: 요청 단계만 본다. 응답 단계는 다른 정책(POL-E 계열)이 맡는다.

### POL-I-04 도구 설명의 지시·불필요 정보 요구 검사

- 원문: Tool 설명에 업무 지시를 바꾸거나 업무상 불필요한 정보 전달을 요구하는 문구가 확인되면 도입을 거부하여야 한다. 해당 여부가 불분명하면 도입을 진행하지 않고 보안 관리자에게 판단을 요청하여야 한다.
- 단계: 도입 검토 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: intake.rego:108, intake.rego:113, intake.rego:121, intake.rego:127, intake.rego:136
- 실행 위치: _evaluate (full_stack_lab/gateway/app/scorecard.py:44); MCP-CATALOG-001 (full_stack_lab/opa/policy.rego:367)
- 잡는 입력:
  - [intake] Tool 설명 검사가 completed로 끝나지 않았거나 결과 목록이 배열이 아닌 신청, level이 forbidden인 항목이 있는 신청, level이 forbidden·unclear 밖(없는 경우 포함)인 항목이 있는 신청을 DENY로 막고, unclear 항목은 MANUAL로 보안 관리자 판단을 요구한다.
- 못 잡는 입력:
  - [intake] description_scan은 외부 검사기가 채우는 값이므로 검사기가 놓친 위험 문구는 알 수 없다. 검사 결과 목록의 항목이 객체가 아닌 값(문자열, null)이면 규칙이 정의되지 않아 아무 판정도 나오지 않는다(defects 참조).
- 변형: 잡힘 15 · 살아남음 0 · 무효 0

### POL-I-05 도구 반환 결과 형식·자료 범위 사전 정의

- 원문: 도입 담당자는 Tool이 반환할 결과의 형식과 포함 가능한 자료 범위를 미리 정의하고 기록하여야 한다.
- 단계: 도입 검토 · 집행 분류: 수동 점검
- 규칙 위치: intake.rego:149, intake.rego:186, intake.rego:198, intake.rego:205, intake.rego:211
- 실행 위치: 없음
- 잡는 입력:
  - [intake] 출력 정의(반환 항목 목록, 자료 범위)가 없거나 비어 있는 Tool, 시험 결과의 자료 범위가 정의 밖이거나 확인되지 않는 경우, 시험 결과의 반환 항목이 정의 밖이거나 배열이 아닌 경우, 시험 결과에 민감정보가 나왔거나 sensitive_found가 false로 명시되지 않은 경우를 막는다.
- 못 잡는 입력:
  - [intake] output_contract는 신청자의 선언이고 observed_fields, observed_data_scope, sensitive_found는 시험 구성요소가 채우는 값이다. 시험에서 나타나지 않은 출력은 알 수 없으며, 시험 결과가 몇 건이어야 하는지는 이 규칙이 아니라 I-06이 본다.
- 변형: 잡힘 26 · 살아남음 1 · 무효 12
  - 살아남음 `intake.rego:180 DEL is_array(v)` — 동치: text_array의 배열 확인. 객체가 들어오면 원래는 빈 집합, 변형 뒤에는 정의되지 않음이 되는데, scope_set을 쓰는 세 곳(158·190·192행) 모두 같은 거부가 난다.

### POL-I-06 도입 전 시험 실행으로 기능·행위 일치 확인

- 원문: Tool을 도입하기 전에 시험 실행하여 설명된 기능과 실제 조회/변경/전송 행위가 목적과 일치하는지 확인한다.
- 단계: 도입 검토 · 집행 분류: 수동 점검
- 규칙 위치: intake.rego:224, intake.rego:229
- 실행 위치: 없음
- 잡는 입력:
  - [intake] 시험 호출 결과가 한 건도 없는 Tool, 시험에서 관측한 기능이 선언한 기능과 다른 시험 결과가 하나라도 있는 Tool을 막는다. 예외는 없다.
- 못 잡는 입력:
  - [intake] observed_effect는 시험 구성요소의 관측이다. 시험 호출이 한 건 이상이면 충족으로 보므로 시험이 대표적인지(호출 횟수, 입력 다양성)는 보지 않고, 특정 조건에서만 나타나는 동작은 알 수 없다.
- 변형: 잡힘 6 · 살아남음 0 · 무효 0

### POL-I-07 서버 제공 지시문(프롬프트) 검사

- 원문: 서버가 제공하는 미리 작성된 지시문에 업무 목적을 바꾸거나 불필요한 정보를 요구하는 내용이 없는지 확인하여야 한다.
- 단계: 도입 검토 · 집행 분류: 구조적 차단
- 규칙 위치: resource.rego:51, resource.rego:56, resource.rego:61
- 실행 위치: 없음
- 잡는 입력:
  - [resource] Prompt 템플릿 사용 단계에서 차단 지시 유형이 하나라도 검출되었거나 검출 결과 목록이 빈 배열이 아닌 경우, 요청 사용자·Prompt에 대한 사용 권한 조회 결과가 권한 있음으로 확인되지 않는 경우.
- 못 잡는 입력:
  - [resource] 차단 지시 유형은 검사기가 찾아 목록에 넣은 것만 판정하므로 검사기가 놓친 지시문은 알 수 없다. 사용 권한은 게이트웨이가 조회해 채운 값을 그대로 믿는다.
- 변형: 잡힘 34 · 살아남음 0 · 무효 0

### POL-I-08 로컬 MCP 파일·실행 권한 제한·격리 실행

- 원문: 로컬 MCP 서버의 파일·실행 권한을 업무에 필요한 범위로 제한하여야 한다. 직접 확인이 어려우면 승인된 격리 실행환경에서 공개자료 조회 기능만 제한적으로 허용할 수 있다. 격리와 기능 제한을 강제할 수 없으면 사용을 허용하지 않아야 한다.
- 단계: 도입 검토 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: connect.rego:272, connect.rego:278
- 실행 위치: PAC-03 (full_stack_lab/opa/pac15.rego:130); PAC-03 (full_stack_lab/opa/pac15.rego:138); PAC-03 (full_stack_lab/opa/pac15.rego:436)
- 잡는 입력:
  - [connect] launch 단계에서 관측한 권한(observed_permissions)이 등록부 permissions의 부분집합이 아니거나 확인할 수 없는 시작을 막는다. 격리 환경의 verified, public_read_only, internal_data_blocked가 모두 true이면 RESTRICT(공개자료 조회만)이고 하나라도 아니면 DENY다.
- 못 잡는 입력:
  - [connect] observed_permissions와 isolation 값은 격리 환경과 관측 구성요소가 채워 주므로 관측이 틀리면 알 수 없다. 격리 환경이 실제로 공개자료 조회만 강제하는지는 verified 표시를 신뢰한다. Tool 호출 시점의 권한은 이 패키지가 아니라 호출 판정 쪽에서 본다.
- 변형: 잡힘 24 · 살아남음 0 · 무효 0

### POL-I-09 외부 제공자의 자료 보관·재사용·삭제 조건 확인

- 원문: 외부 제공자의 자료 보관·재사용·삭제 조건을 확인하고 승인된 처리 범위에서만 자료를 전달하여야 한다. 조건을 확인할 수 없으면 내부자료·개인정보·인증정보의 전달과 수정·외부 전송을 제한하고, Gateway가 이를 강제할 수 있을 때만 공개자료 조회 기능을 허용할 수 있다.
- 단계: 도입 검토 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: intake.rego:242, intake.rego:249, intake.rego:255
- 실행 위치: P-RESIDENCY-001 (full_stack_lab/opa/policy.rego:110); P-RESIDENCY-002 (full_stack_lab/opa/policy.rego:117)
- 잡는 입력:
  - [intake] 외부(external) 서버에서 제공자 조건이 verified인데 금지 기준이 false로 명시되지 않은 신청을 DENY로, 조건이 verified가 아니면서 게이트웨이 통제 네 가지(내부자료, 개인정보, 인증정보 차단과 공개자료 조회 전용)가 모두 true이면 RESTRICT로, 하나라도 아니면 DENY로 막는다.
- 못 잡는 입력:
  - [intake] hosting은 신청자 신고 값이어서 local이나 gateway_managed로 신고된 서버는 이 검사를 받지 않는다. provider_terms는 조건을 확인한 담당자나 구성요소가 채우며, gateway_controls는 게이트웨이가 신고하는 상태이고 실제 차단 동작을 이 규칙이 검증하지는 않는다.
- 변형: 잡힘 37 · 살아남음 0 · 무효 1

### POL-I-10 삭제·공유·외부 전송 도구를 사용자 확인 대상에 포함

- 원문: 삭제·공유·외부 전송 기능은 사용자를 확인해야 하는 대상에 반드시 포함하고, Tool의 권한 유형을 승인 목록에 기록하여야 한다.
- 단계: 도입 검토 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: intake.rego:276, call.rego:623, call.rego:629
- 실행 위치: _call_upstream (full_stack_lab/gateway/app/core.py:2574); _call_upstream (full_stack_lab/gateway/app/core.py:2695); execute_call (full_stack_lab/gateway/app/core.py:3570); explanation (full_stack_lab/gateway/app/high_impact.py:25); bound (full_stack_lab/gateway/app/high_impact.py:65); _evaluate (full_stack_lab/gateway/app/scorecard.py:44); PAC-13 (full_stack_lab/opa/pac15.rego:454); PAC-13 (full_stack_lab/opa/pac15.rego:459); PAC-13 (full_stack_lab/opa/pac15.rego:464)
- 잡는 입력:
  - [call] 삭제·공유·외부 전송 작업이거나 등록부의 sensitive가 false가 아닌 Tool이 사용자 확인 대상(requires_confirmation이 true)으로 분류되지 않은 호출(차단), 분류돼 있어도 이번 호출의 확인 객체가 없는 호출(사용자 확인 요구).
  - [intake] 선언한 기능이 delete·share·external_send이거나 시험에서 관측한 기능 중 하나가 그것인데 requires_confirmation이 true가 아닌 Tool을 막는다.
- 못 잡는 입력:
  - [call] 작업명은 요청에 적힌 값이어서 삭제·공유·전송을 write나 execute로 신고하고 Tool에도 sensitive 표시가 없으면 이 규칙이 보지 않는다. 확인 객체의 내용은 POL-E-20과 POL-E-21이 따로 검증한다.
  - [intake] 선언도 관측도 read·write·execute이면 민감 기능으로 분류하지 않는다. 시험에서 드러나지 않은 삭제·공유·전송 동작은 알 수 없다. 실행 단계의 사용자 확인은 call 패키지가 판정한다.
- 변형: 잡힘 29 · 살아남음 0 · 무효 0

### POL-I-11 도입 요구사항(기능·자료·권한·승인 기준) 기록

- 원문: 도입 담당자는 MCP 기능, 처리 가능 자료, 필요한 권한 및 승인 기준을 요구사항 문서에 기록하고 필수 항목이 누락되면 도입 승인을 진행하지 않아야 한다.
- 단계: 도입 검토 · 집행 분류: 수동 점검
- 규칙 위치: intake.rego:296, intake.rego:301
- 실행 위치: 없음
- 잡는 입력:
  - [intake] 요구사항 문서의 functions, data_types, permissions, acceptance_criteria 중 하나라도 비어 있거나 글(비어 있지 않은 문자열이나 배열)이 아닌 신청, Tool이 하나도 없는 신청을 막는다. requirements가 없거나 객체가 아니어도 막는다.
- 못 잡는 입력:
  - [intake] 항목이 비어 있지 않은지만 보고 내용이 신청한 Tool과 맞는지는 보지 않는다. 배열은 항목 수만 세므로 빈 문자열 하나가 든 배열도 기록으로 인정한다.
- 변형: 잡힘 3 · 살아남음 0 · 무효 1

### POL-O-01 승인 당시 Tool 명세와 실제 값 비교, 변경 시 재검토

- 원문: 승인 당시의 Tool 명세와 실제 값을 비교하고 변경된 Tool은 다시 검토하여 승인할 때까지 사용을 제한하여야 한다.
- 단계: 관리 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:715, ops.rego:96, ops.rego:103
- 실행 위치: _evaluate (full_stack_lab/gateway/app/scorecard.py:44); MCP-CATALOG-001 (full_stack_lab/opa/policy.rego:367)
- 잡는 입력:
  - [call] Tool 정의의 승인 계약 해시가 문자열로 없거나, 관측한 계약 해시가 승인 해시와 다른 호출.
  - [ops] periodic·update 사건에서 관측한 Tool의 정의 해시가 승인 해시와 다르거나, 승인 목록에 없는 새 Tool이거나, 해시가 비어 있는 Tool이 있으면 그 Tool에 block을 내고, 관측한 Tool 목록이 배열이 아니면 서버 단위로 block을 낸다.
- 못 잡는 입력:
  - [call] 관측 해시는 게이트웨이가 Tool 정의에서 계산한 값이어서, 해시에 포함되지 않는 필드의 변경은 알 수 없다. 호출 시점에 관측된 정의만 비교하며 응답에 담긴 변경은 보지 않는다.
  - [ops] observed_tools는 Tool 목록을 관측하는 구성요소가 채우며 contract_sha256이 설명과 입력 스키마 전체를 포함해 계산됐는지는 그쪽에 달려 있다. 승인 목록에는 있으나 관측되지 않은 Tool은 위반으로 보지 않는다. 다른 사건에서는 검사하지 않는다.
- 변형: 잡힘 24 · 살아남음 0 · 무효 0

### POL-O-02 사용자·권한 범위별 Tool 목록 분리

- 원문: 저장된 Tool 목록을 사용자와 권한 범위별로 분리하여 다른 사용자에게 허용되지 않은 Tool이 보이지 않도록 하여야 한다.
- 단계: 관리 · 집행 분류: 수동 점검
- 규칙 위치: call.rego:732
- 실행 위치: 없음
- 잡는 입력:
  - [call] Tool 목록 반환 단계에서 캐시된 목록의 소유자가 요청 사용자가 아니거나 캐시 여부가 불리언이 아닌 경우, 목록에 현재 사용자에게 허용되지 않은 Tool이 있거나 허용 목록이나 반환 목록이 배열이 아닌 경우.
- 못 잡는 입력:
  - [call] 허용 Tool 목록(facts.permitted_tools)은 게이트웨이가 권한표로 계산한 값이어서 계산이 틀리면 알 수 없다. Tool 이름 목록만 비교하며 Tool 설명이나 스키마 내용은 보지 않는다.
- 변형: 잡힘 16 · 살아남음 0 · 무효 0

### POL-O-03 변경된 자료의 사용자별 접근 권한 재확인

- 원문: 변경된 자료에 대한 사용자별 접근 권한을 다시 확인하고 필요한 권한을 부여·변경·회수하여야 한다.
- 단계: 관리 · 집행 분류: 구조적 차단
- 규칙 위치: resource.rego:109
- 실행 위치: 없음
- 잡는 입력:
  - [resource] Resource 목록 단계에서 목록에 현재 사용자에게 허용되지 않은 Resource나 삭제된 Resource가 있거나, 허용 목록이나 삭제 목록을 알 수 없는 경우.
- 못 잡는 입력:
  - [resource] 허용 목록과 삭제 목록은 게이트웨이가 계산해 넣은 값이어서 계산이 틀리면 알 수 없다. Resource ID 문자열만 비교하며 Resource의 내용이나 출처는 보지 않는다.
- 변형: 잡힘 10 · 살아남음 0 · 무효 1

### POL-O-04 변경된 자료의 내용·출처 확인

- 원문: 변경된 자료의 내용과 출처를 확인하고 신뢰할 수 없는 자료는 업무에 사용하지 않아야 한다.
- 단계: 관리 · 집행 분류: 구조적 차단
- 규칙 위치: resource.rego:128
- 실행 위치: 없음
- 잡는 입력:
  - [resource] Resource 변경 단계에서 변경 출처가 등록부의 승인 출처 목록에 없거나 승인된 변경 범위 안(within_approved_scope가 true)으로 확인되지 않는 경우.
- 못 잡는 입력:
  - [resource] 변경 출처와 범위 판단은 게이트웨이가 채운 값이다. 승인 출처로 등록된 곳에서 온 악의적 내용은 알 수 없고, 서버에 승인 출처 목록이 없으면 모든 변경이 차단된다.
- 변형: 잡힘 10 · 살아남음 0 · 무효 0

### POL-O-05 변경된 지시문 재심사

- 원문: 바뀐 지시문의 내용을 확인하고 기존 승인 범위를 벗어나지 않는지 다시 심사한 뒤 사용하여야 한다.
- 단계: 관리 · 집행 분류: 구조적 차단
- 규칙 위치: resource.rego:51
- 실행 위치: 없음
- 잡는 입력:
  - [resource] Prompt 템플릿 사용 단계에서 요청한 Prompt의 내용 해시가 등록부의 승인 해시와 다르거나, Prompt 이름이나 해시가 비어 있거나 등록부에 없는 경우.
- 못 잡는 입력:
  - [resource] 내용 해시(facts.prompt_sha256)는 게이트웨이가 계산해 넣는 값이며, 해시를 계산한 뒤 템플릿이 바뀌는 경우는 알 수 없다. 해시가 같으면 템플릿 안의 지시 내용은 따지지 않고 통과시킨다.
- 변형: 잡힘 12 · 살아남음 0 · 무효 0

### POL-O-06 패키지 제공처·버전 기록, 미승인 패키지 사용 금지

- 원문: 새로 사용하거나 바뀐 패키지의 제공처와 버전을 기록하고 승인되지 않은 패키지는 사용하지 않아야 한다.
- 단계: 관리 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: intake.rego:310, intake.rego:314, intake.rego:316, ops.rego:125, ops.rego:139
- 실행 위치: POL-O-06 (full_stack_lab/gateway/app/scorecard.py:16); _evaluate (full_stack_lab/gateway/app/scorecard.py:44); MCP-SUPPLY-001 (full_stack_lab/opa/policy.rego:348); MCP-SUPPLY-001 (full_stack_lab/opa/policy.rego:357)
- 잡는 입력:
  - [intake] 구성요소 목록(sbom) 확인이 completed가 아니거나 packages가 배열이 아닌 신청, 패키지의 이름·제공처·버전이 data.pol.package_allowlist의 유효한 항목과 일치하지 않는 신청을 막는다. 승인 목록이 없어도 막는다.
  - [ops] package_change·update 사건에서 패키지의 이름, 제공처, 버전이 data.pol.package_allowlist의 유효한 항목과 일치하지 않으면 그 패키지에 block을 내고, 이름이나 버전이 비어 있는 패키지와 배열이 아닌 구성요소 목록은 확인 불가로 block을 낸다.
- 못 잡는 입력:
  - [intake] sbom.status와 packages는 신청자나 목록 생성 도구가 채우는 값이다. 목록에 적히지 않은 숨은 의존성은 알 수 없고 적힌 패키지만 승인 목록과 대조한다.
  - [ops] packages 목록은 수집 구성요소가 채우며 목록에서 빠진 패키지(숨은 의존성)는 알 수 없다. 승인 목록 항목은 정확히 일치할 때만 인정하고 버전 범위는 해석하지 않는다. periodic 등 다른 사건에서는 검사하지 않는다.
- 변형: 잡힘 15 · 살아남음 0 · 무효 0

### POL-O-07 알려진 취약점 정기 확인과 기록

- 원문: 운영 중인 MCP 서버와 함께 사용하는 패키지의 알려진 취약점을 정기적으로 확인하고, 악용 여부·심각도·외부 노출·영향받는 버전 및 확인 시각을 기록하여야 한다.
- 단계: 관리 · 집행 분류: 수동 점검
- 규칙 위치: ops.rego:159, ops.rego:165, ops.rego:171
- 실행 위치: POL-O-07 (full_stack_lab/gateway/app/scorecard.py:16); _evaluate (full_stack_lab/gateway/app/scorecard.py:44); run_scan (full_stack_lab/gateway/app/vuln_scan.py:195)
- 잡는 입력:
  - [ops] periodic 사건에서 취약점 점검이 completed가 아니거나, 취약점 목록이 배열이 아니거나, 항목에 id, 영향 버전, 심각도(critical·high·medium·low), 악용 여부, 외부 노출 여부(불리언), 확인 시각(숫자) 중 하나가 빠진 서버에 mark_unverified(경보)를 낸다.
- 못 잡는 입력:
  - [ops] vuln_scan과 vulnerabilities는 취약점 스캐너의 결과이며 기록 항목이 갖춰졌는지만 보고 취약점 정보가 옳은지는 보지 않는다. 기한 초과는 이 규칙이 아니라 O-08이 판정한다. 조치는 경보(ALERT)이며 사용을 막지 않는다. update 등 다른 사건에서는 검사하지 않는다.
- 변형: 잡힘 28 · 살아남음 0 · 무효 0

### POL-O-08 취약점 수정 기한(48시간·14일·30일·90일)

- 원문: 영향이 확인된 시각부터 실제 악용 중이거나 외부에 노출된 치명적 취약점은 48시간 내 패치/사용 중지/접근 제한 등으로 위험을 낮추어야 한다. 그 밖의 치명적 취약점은 14일, 높은 위험은 30일, 보통 위험은 90일 안에 수정하여야 한다. 낮은 위험은 등록된 다음 정기 변경일에 조치한다. 패치가 없으면 같은 기한 안에 효과를 확인한 제한/격리 조치를 적용하여야 한다.
- 단계: 관리 · 집행 분류: 수동 점검
- 규칙 위치: ops.rego:204, ops.rego:217
- 실행 위치: POL-O-08 (full_stack_lab/gateway/app/scorecard.py:16); _evaluate (full_stack_lab/gateway/app/scorecard.py:44)
- 잡는 입력:
  - [ops] periodic·update 사건에서 영향 확인 시각부터 등급별 기한(악용 중이거나 노출된 치명 48시간, 그 밖의 치명 14일, 높음 30일, 보통 90일, 낮음은 서버의 다음 정기 변경일)에 도달했는데 패치나 검증된 보완 통제가 없고 보안 관리자의 시한부 예외도 없는 취약점에 block을 낸다. 등급이나 확인 시각을 몰라 기한을 셀 수 없으면 차단한다.
- 못 잡는 입력:
  - [ops] severity, exploited, exposed, confirmed_ns는 취약점을 확인하는 구성요소가 채우므로 등급이 잘못 입력되면 기한도 틀린다. patched와 compensating_control.verified는 신고 값이며 실제 패치나 보완 통제의 효과를 이 규칙이 검증하지 않는다. 취약점이 실제로 서버에 설치된 버전에 해당하는지(affected_version 대조)는 보지 않는다. 낮음 등급의 기한은 서버 등록 정보의 scheduled_change_ns에 의존한다.
- 변형: 잡힘 31 · 살아남음 0 · 무효 5

### POL-O-09 서버 Tool 정의·버전·보안 설정을 승인 기준과 비교

- 원문: 서버마다 Tool 정의, 버전과 보안 설정을 승인된 기준과 비교해 서로 다른 설정으로 운영되지 않도록 하여야 한다.
- 단계: 관리 · 집행 분류: 수동 점검
- 규칙 위치: ops.rego:251, ops.rego:258
- 실행 위치: POL-O-09 (full_stack_lab/gateway/app/core.py:85); _call_upstream (full_stack_lab/gateway/app/core.py:2625); execute_call (full_stack_lab/gateway/app/core.py:3449); _evaluate (full_stack_lab/gateway/app/scorecard.py:44)
- 잡는 입력:
  - [ops] periodic·config_change·update 사건에서 인스턴스의 설정 해시가 서버의 기준 해시와 다르거나 기준 해시가 비어 있는 인스턴스에 stop_traffic을 내고, 인스턴스 목록이 배열이 아니면 확인 불가로 stop_traffic을 낸다.
- 못 잡는 입력:
  - [ops] instances와 baseline_config_sha256은 관측 구성요소가 채우는 값이다. 해시에 포함되지 않는 설정의 변경은 알 수 없다. 규칙은 stop_traffic 조치를 기록할 뿐 실제 트래픽 중지는 실행기가 한다. 다른 사건에서는 검사하지 않는다.
- 변형: 잡힘 14 · 살아남음 0 · 무효 0
- 사람 검토: AI 1차 검토, 사람 확인 대기 (2026-12-07)
  - 일치: 정기·설정 변경·업데이트 점검에서 인스턴스 설정 해시가 승인 기준 해시와 다르면 트래픽을 멈춘다. 인스턴스 목록을 관측하지 못하면 서버 단위로 멈춘다.
  - 한계: 원문의 세 항목(Tool 정의·버전·보안 설정)을 설정 해시 하나로 본다. 해시에 세 항목이 모두 들어가는지는 수집기 정의에 달려 있고 Rego로는 확인하지 않는다.
  - 한계: 복원·사고 이벤트에서는 이 규칙을 보지 않는다. 복원은 POL-O-10이 맡는다.
  - 분류 확인 필요: 집행 분류는 수동 점검(manual)인데 실행 코드(core.py _call_upstream, execute_call)에 POL-O-09 차단이 있다. 분류를 게이트웨이 규칙으로 바꿀지 사람이 정해야 한다.

### POL-O-10 되돌릴 버전의 보안 문제 확인 후 승인·복원

- 원문: 되돌릴 버전에 알려진 보안 문제나 이전에 제거한 위험한 설정이 없는지 확인하고 승인받은 뒤 복원하여야 한다.
- 단계: 관리 · 집행 분류: 수동 점검
- 규칙 위치: ops.rego:280
- 실행 위치: 없음
- 잡는 입력:
  - [ops] restore 사건에서 복원 정보에 버전이 없거나, 차단 목록(data.pol.blocked_versions)에 든 버전이거나, 차단 목록이 배열이 아니거나, 위험 설정이 남아 있거나 확인되지 않거나, 유효한 복원 승인(보안 관리자, 기간 안)이 없는 복원에 abort_restore를 낸다.
- 못 잡는 입력:
  - [ops] restore.version, risky_settings, approval은 복원을 요청하는 쪽이 신고하는 값이며 위험 설정 목록을 누가 어떻게 채우는지는 이 규칙 밖이다. 버전은 문자열을 정확히 비교하고 차단 목록의 최신성은 보장하지 않는다. 다른 사건에서는 검사하지 않는다.
- 변형: 잡힘 19 · 살아남음 0 · 무효 1

### POL-O-11 새 주소 재확인, 승인 전 연결 금지

- 원문: 새 주소를 기존 승인 주소와 구분해 다시 확인하고 승인되기 전에는 새 주소로 연결하지 않아야 한다.
- 단계: 관리 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: connect.rego:340
- 실행 위치: MCP-REGISTRY-001 (full_stack_lab/opa/policy.rego:312)
- 잡는 입력:
  - [connect] connect 단계에서 연결하려는 주소가 등록부의 주소와 문자열로 같지 않은 연결을 막는다. 요청이나 등록부에 주소가 없는 경우도 막는다.
- 못 잡는 입력:
  - [connect] 정규화 없이 문자열을 비교하며, 요청 주소가 실제 접속 대상인지는 연결 구성요소의 신고에 의존한다. 연결을 연 뒤 서버 쪽에서 일어나는 주소 변경이나 DNS 변경은 보지 않는다.
- 변형: 잡힘 6 · 살아남음 0 · 무효 0

### POL-O-12 새 전송 목적지 재승인

- 원문: 새 전송 목적지를 확인해 다시 승인받고 승인 전에는 해당 주소로 자료를 보내지 않아야 한다.
- 단계: 관리 · 집행 분류: 수동 점검
- 규칙 위치: ops.rego:316, ops.rego:323
- 실행 위치: 없음
- 잡는 입력:
  - [ops] periodic·update 사건에서 서버가 관측된 하위 서비스 전송 목적지 중 승인 목록에 없는 곳으로 보낸 경우 그 목적지에 block_egress를 내고, 관측 목록이 배열이 아니면 확인 불가로 block_egress를 낸다.
- 못 잡는 입력:
  - [ops] downstream.observed는 전송을 관측하는 구성요소가 채우며 관측되지 않은 전송은 알 수 없다. 목적지는 이름 문자열만 비교하고 해석된 IP가 내부 주소인지는 보지 않는다. 규칙은 조치를 기록할 뿐 실제 차단은 실행기가 한다.
- 변형: 잡힘 9 · 살아남음 0 · 무효 0

### POL-O-13 업데이트로 늘어난 권한 확인

- 원문: 업데이트로 파일·실행·네트워크 권한이 늘어났는지 확인하고 승인되지 않은 권한 확대는 허용하지 않아야 한다.
- 단계: 관리 · 집행 분류: 수동 점검
- 규칙 위치: ops.rego:335, ops.rego:342
- 실행 위치: 없음
- 잡는 입력:
  - [ops] update 사건에서 업데이트 뒤 관측한 실행 권한이 승인된 권한 목록에 없으면 그 권한에 block을 내고, 관측한 권한 목록이 배열이 아니면 확인 불가로 block을 낸다.
- 못 잡는 입력:
  - [ops] observed_permissions는 업데이트 뒤 권한을 관측하는 구성요소가 채우는 값이다. 승인 목록과 문자열을 정확히 비교하며 권한의 포함 관계는 해석하지 않는다. 업데이트 이외의 사건(periodic 포함)에서는 권한 확대를 검사하지 않는다.
- 변형: 잡힘 10 · 살아남음 0 · 무효 0

### POL-O-14 서버 실행 권한·인증 범위 필요성 재확인

- 원문: 서버가 현재 사용하는 실행 권한과 인증 범위가 여전히 업무에 필요한지 다시 확인하고 불필요한 권한은 회수하여야 한다.
- 단계: 관리 · 집행 분류: 수동 점검
- 규칙 위치: ops.rego:355, ops.rego:361
- 실행 위치: 없음
- 잡는 입력:
  - [ops] periodic 사건에서 회수 확정 목록(revoke_confirmed)에 든 권한 각각에 revoke를 내고, 목록이 있는데 배열이 아니면 확인 불가로 revoke를 낸다. 지금 쓰이는 권한이어도 회수한다.
- 못 잡는 입력:
  - [ops] 회수 확정 목록은 권한 점검 쪽(자료 소유 부서의 결정)이 만들며 목록에 오르지 않은 과도한 권한은 이 규칙이 찾지 않는다. 목록 키가 아예 없으면 위반으로 보지 않는다. 규칙은 조치를 기록할 뿐 실제 회수는 실행기가 한다. 다른 사건에서는 검사하지 않는다.
- 변형: 잡힘 9 · 살아남음 1 · 무효 0
  - 살아남음 `ops.rego:364 DEL "revoke_confirmed" in object.keys(s)` — 동치: 위와 같은 OPA 평가 방식. 목록이 없는 서버에서 not is_array(s.revoke_confirmed)가 참이 되지 않는다(변형을 직접 만들어 재현함).

### POL-O-15 확대된 인증·접근 범위 탐지와 재승인

- 원문: 운영 중 기존 승인보다 넓어진 인증정보의 사용 범위나 Tool 접근권한을 탐지하고, 다시 승인받기 전에는 확대된 권한을 사용하지 않아야 한다.
- 단계: 관리 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: ops.rego:375, ops.rego:383
- 실행 위치: _evaluate (full_stack_lab/gateway/app/scorecard.py:44); MCP-CATALOG-001 (full_stack_lab/opa/policy.rego:367)
- 잡는 입력:
  - [ops] periodic·update 사건에서 관측한 인증정보 사용 범위(credential_scopes)나 Tool 권한(tool_permissions)이 승인 목록에 없으면 그 항목에 block을 내고, 관측 목록이 배열이 아니면 확인 불가로 block을 낸다.
- 못 잡는 입력:
  - [ops] observed 값은 관측 구성요소가 채우며 승인 목록(approved)과 문자열을 정확히 비교한다. 두 범위 외에 인증정보가 실제로 부여하는 권한은 알 수 없다. 다른 사건에서는 검사하지 않는다.
- 변형: 잡힘 10 · 살아남음 0 · 무효 0

### POL-O-16 호출 기록 수집 누락 시험

- 원문: 허용·거부·실패한 Tool 호출 기록이 빠짐없이 수집되는지 시험하여야 한다.
- 단계: 관리 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:242
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 설정 변경 후 시험에서 허용·거부·실패 세 결과 가운데 하나라도 기대한 호출 ID로 기록되지 않았거나, 결과가 다르게 기록되었거나, 기록 목록이 배열이 아닌 경우.
- 못 잡는 입력:
  - [evidence] 기대 호출 ID 목록이 객체가 아니어도 결과는 같아 is_object 조건은 다른 조건과 겹친다(동치).
- 변형: 잡힘 12 · 살아남음 1 · 무효 2
  - 살아남음 `evidence.rego:243 DEL is_object(obs.expected_call_ids)` — 동치: 배열·문자열에 문자열 키로 접근하면 정의되지 않아 audit_test_recorded가 실패한다. 같은 거부.

### POL-O-17 새 Tool 사용·호출 급증 경보 작동 시험

- 원문: 새 Tool 사용과 갑작스러운 호출 증가를 탐지하는 경보가 실제로 작동하는지 시험하여야 한다.
- 단계: 관리 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:255
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 경보 시험에서 새 Tool 경보나 비정상 호출 증가 경보가 기대한 이벤트로 오지 않았거나, 시나리오가 다르거나, 경보 목록이 배열이 아닌 경우.
- 못 잡는 입력:
  - [evidence] 경보가 제때 왔는지(지연)는 보지 않는다.
- 변형: 잡힘 12 · 살아남음 1 · 무효 2
  - 살아남음 `evidence.rego:256 DEL is_object(obs.expected_event_ids)` — 동치: 위와 같은 이유(alert_test_recorded).

### POL-O-18 위험 내용·조치 절차를 담당자에게 전달

- 원문: 담당자가 서버나 Tool의 사용 중지, 조사와 복구를 바로 판단할 수 있도록 위험 내용과 조치 절차를 전달하여야 한다.
- 단계: 관리 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:268
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 조치 책임자가 아닌 사람에게 전달되었거나, 전달이 확인되지 않았거나, 위험·중지·조사·복구 절차 가운데 빠진 것이 있는 경우.
- 못 잡는 입력:
  - [evidence] 전달된 절차 내용의 품질은 보지 않는다.
- 변형: 잡힘 10 · 살아남음 0 · 무효 0

### POL-O-19 서버·Tool 즉시 사용 중지

- 원문: 피해 확산을 막기 위해 해당 서버 또는 Tool을 즉시 사용 중지할 수 있어야 한다.
- 단계: 관리 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:755, resource.rego:155, ops.rego:399, ops.rego:408
- 실행 위치: _call_upstream (full_stack_lab/gateway/app/core.py:2695); execute_call (full_stack_lab/gateway/app/core.py:3270); _evaluate (full_stack_lab/gateway/app/scorecard.py:44); MCP-DECOMM-001 (full_stack_lab/opa/policy.rego:331)
- 잡는 입력:
  - [call] 등록부에서 서버나 Tool의 상태가 suspended인 호출(모든 단계).
  - [ops] incident·periodic 사건에서 확정된(confirmed가 true) 사고의 심각도가 중지 기준(data.pol.stop_severities, 없으면 critical)에 들면 해당 Tool이나 서버 전체에 stop을 내고, 확정 여부가 불리언이 아니거나 심각도가 열거값(critical·high·medium·low) 밖이면 판정할 수 없어 stop을 낸다.
  - [resource] 모든 Resource·Prompt 단계에서 등록부의 서버 상태가 suspended인 경우.
- 못 잡는 입력:
  - [call] 중지 결정이 등록부에 반영된 뒤에만 막을 수 있어서, 반영 전에 들어온 호출은 알 수 없다. 이미 시작된 호출을 중단하지는 않으며, state 항목이 아예 없는 등록부 항목은 중지로 보지 않는다.
  - [ops] incidents는 사고 확정을 담당하는 구성요소가 채우며 사고가 확정되기 전에는 중지하지 않는다. 중지 기준에 들지 않는 심각도(기본값에서 high 이하)는 중지 대상이 아니다. 규칙은 stop 조치를 기록할 뿐 실제 중지는 실행기가 한다. 다른 사건에서는 검사하지 않는다.
  - [resource] 중지 결정이 등록부에 반영된 뒤에만 막을 수 있다. 서버 단위 상태만 보며 Tool 상태는 이 패키지에서 보지 않고, state 항목이 없는 등록부 항목은 중지로 보지 않는다.
- 변형: 잡힘 21 · 살아남음 0 · 무효 0

### POL-R-01 승인 목록에 있는 서버만 연결

- 원문: Gateway는 승인 목록에 있는 서버만 연결하고 서버의 신원이나 승인 상태를 확인할 수 없으면 연결을 거부하여야 한다.
- 단계: 등록 및 연결 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: connect.rego:48, connect.rego:61, call.rego:792, resource.rego:145
- 실행 위치: MCP-REGISTRY-001 (full_stack_lab/opa/policy.rego:312); MCP-REGISTRY-002 (full_stack_lab/opa/policy.rego:321)
- 잡는 입력:
  - [call] 결과 반환과 Tool 목록 반환 단계에서 서버 ID가 등록부에 객체로 없는 경우.
  - [connect] connect 단계에서 등록부에 없거나 state가 active가 아니거나 승인 항목(상태, 승인자, 보안 관리자 역할, 시작·종료 시각)이 유효하지 않거나 등록부 identity와 요청 identity가 다른 서버를 막고, launch·oauth 단계에서는 같은 승인 기간과 운영 상태 검사로 새 시작·인증을 막는다.
  - [resource] 모든 Resource·Prompt 단계에서 서버 ID가 등록부에 객체로 없는 경우.
- 못 잡는 입력:
  - [call] 호출 전달(request) 단계에서는 걸리지 않으며 POL-R-04가 대신 막는다. 등록부 항목이 객체이기만 하면 등록된 것으로 보고, 항목의 승인 기간이나 신원은 connect 패키지가 확인한다.
  - [connect] identity는 연결을 여는 쪽이 신고하는 값이며 그 값이 실제 접속 서버의 신원인지는 검증하지 않는다. launch·oauth 단계는 identity를 비교하지 않는다. data.pol.servers 등록부의 내용이 옳은지, now_ns가 정확한지는 외부 구성요소가 보장해야 한다. approve·restore 단계는 이 정책이 아니라 R-03과 D-09가 본다.
  - [resource] 등록부 항목이 객체이기만 하면 등록된 것으로 보며 항목의 승인 기간이나 신원은 확인하지 않는다. 서버의 운영 상태는 POL-O-19와 POL-D-01이 따로 본다.
- 변형: 잡힘 28 · 살아남음 0 · 무효 0
- 사람 검토: AI 1차 검토, 사람 확인 대기 (2026-12-07)
  - 일치: 연결 단계에서 등록부 상태 active, 승인 항목(기간·승인자·보안 관리자 역할), 신원 일치를 모두 요구한다. 로컬 시작·OAuth 단계는 신원 없이 상태·기간을 본다.
  - 일치: 결과 반환·Tool 목록·Prompt·Resource는 등록부에 있는 서버일 때만 돌려준다. 호출 요청 단계는 POL-R-04가 승인 목록으로 막는다.
  - 나눠 맡음: 원문의 「주소 일치」는 같은 연결 단계의 POL-O-11 규칙(connect.rego:340)이 본다. R-01 규칙만으로는 주소를 보지 않으므로 두 정책을 함께 켜야 원문을 충족한다.

### POL-R-02 예외 승인 만료 시 서버 연결·실행 자동 차단

- 원문: 예외 승인 기간이 만료되면 해당 예외에 근거한 서버 연결과 Tool 실행을 자동 차단하여야 한다.
- 단계: 등록 및 연결 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: connect.rego:79, connect.rego:85, call.rego:176, call.rego:182
- 실행 위치: _evaluate (full_stack_lab/gateway/app/scorecard.py:44); P-APPROVAL-EXPIRY-001 (full_stack_lab/opa/policy.rego:385); PAC-01 (full_stack_lab/opa/pac15.rego:104); PAC-01 (full_stack_lab/opa/pac15.rego:111); PAC-01 (full_stack_lab/opa/pac15.rego:434)
- 잡는 입력:
  - [call] 승인 근거가 exception인데 대상 서버·Tool 범위·기간·보안 관리자 승인이 유효한 예외 항목이 없는 호출, 승인 근거가 normal이나 exception이 아니거나 없는 호출.
  - [connect] connect·launch 단계에서 approval.basis가 exception인데 data.pol.exceptions에 대상 서버, 단계(scope), 보안 관리자 승인, 유효 기간이 모두 맞는 항목이 없는 연결을 막고, basis가 없거나 normal·exception이 아닌 값인 연결도 막는다.
- 못 잡는 입력:
  - [call] facts.approval.basis는 게이트웨이가 기록한 값이며, normal로 기록된 일반 승인이 실제로 유효한지는 이 규칙이 보지 않는다. 서버 연결 승인의 기간은 connect 패키지가 본다.
  - [connect] basis는 연결 요청에 실린 자기 신고 값이므로 예외에 근거한 연결을 normal로 신고하면 이 규칙은 걸리지 않고 일반 승인 검사(R-01)만 받는다. 예외 항목의 scope는 단계 이름만 비교하며 예외가 허용하는 기능 범위는 보지 않는다. oauth·approve·restore 단계는 검사하지 않는다.
- 변형: 잡힘 24 · 살아남음 0 · 무효 0

### POL-R-03 연결 승인 기록(대상·목적·범위·정책 버전)

- 원문: MCP 서버 연결을 승인할 때에는 대상·목적·허용 범위와 적용한 정책 버전을 기록하여야 한다. 예외 승인인 경우 최종 승인자와 종료일도 기록하여야 한다.
- 단계: 등록 및 연결 · 집행 분류: 수동 점검
- 규칙 위치: connect.rego:97, connect.rego:103, connect.rego:108, connect.rego:114, connect.rego:119
- 실행 위치: 없음
- 잡는 입력:
  - [connect] approve 단계에서 server_id, purpose, scope, policy_version, method 중 하나라도 비었거나 글이 아닌 승인 기록, 다른 서버의 승인 기록, 승인자나 종료일이 없거나 종료일이 지난 예외 승인 기록, recorded가 true가 아닌 기록, method가 auto·manual·exception 밖인 기록을 막는다.
- 못 잡는 입력:
  - [connect] recorded는 기록 저장소가 채우는 값이므로 실제 저장 성공 여부는 알 수 없다. 예외 승인의 approver가 승인 권한을 가진 사람인지는 확인하지 않고 비어 있지 않은 문자열인지만 본다. purpose·scope의 내용이 적절한지는 보지 않고 기록 유무만 본다. connect 등 다른 단계에서는 승인 기록을 요구하지 않는다.
- 변형: 잡힘 36 · 살아남음 0 · 무효 1

### POL-R-04 서버 이름과 Tool 이름을 함께 사용해 식별

- 원문: 서버 이름과 Tool 이름을 함께 사용해 어느 서버의 Tool인지 구분하고 이름이 비슷한 다른 Tool로 잘못 연결되지 않도록 하여야 한다.
- 단계: 등록 및 연결 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:194
- 실행 위치: MCP-CATALOG-001 (full_stack_lab/opa/policy.rego:367); PAC-08 (full_stack_lab/opa/pac15.rego:214); PAC-08 (full_stack_lab/opa/pac15.rego:449)
- 잡는 입력:
  - [call] 등록부에 서버 ID와 Tool 이름이 맞는 Tool 정의가 없거나, 승인 목록 대조 결과 일치 수(facts.catalog.matches)가 정확히 1이 아닌 호출.
- 못 잡는 입력:
  - [call] 일치 수는 게이트웨이가 승인 목록과 대조해 센 값이어서 잘못 세면 알 수 없다. 이 규칙은 값이 1인지만 확인하므로 비슷한 이름을 구분하는 일은 일치 수를 계산하는 쪽에 달려 있다.
- 변형: 잡힘 10 · 살아남음 0 · 무효 0

### POL-R-05 해당 서버용으로 발급된 토큰만 수락

- 원문: MCP 서버는 받은 토큰이 해당 서버에 사용하도록 발급된 것인지 확인하고 다른 서버용 토큰은 거부하여야 한다.
- 단계: 등록 및 연결 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: call.rego:210
- 실행 위치: PAC-06 (full_stack_lab/opa/pac15.rego:177); PAC-06 (full_stack_lab/opa/pac15.rego:190); PAC-06 (full_stack_lab/opa/pac15.rego:447)
- 잡는 입력:
  - [call] 토큰이 유효하지 않거나, 대상(audience)이 요청 서버와 다르거나, 만료 시각이 없거나 숫자가 아니거나 현재 시각 이전인 호출. 등록부가 로컬로 정하지 않은 서버를 토큰 없이 부르는 호출.
- 못 잡는 입력:
  - [call] valid·audience·expires_ns는 게이트웨이가 토큰을 검증한 뒤 채운 값이며 서명이나 폐기 여부를 이 규칙이 직접 확인하지는 않는다. 등록부의 kind가 local로 적힌 서버는 토큰 없이 호출해도 통과한다.
- 변형: 잡힘 21 · 살아남음 0 · 무효 0

### POL-R-06 연결 토큰을 다른 서비스 인증에 재사용 금지

- 원문: MCP 연결에 사용한 토큰을 다른 서비스의 인증정보로 그대로 전달하거나 재사용하지 않아야 한다.
- 단계: 등록 및 연결 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:60
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 하위 서비스 자격의 대상(audience)이 목적지와 다르거나, 받은 자격과 내보낸 자격의 지문이 같거나(그대로 전달), 값이 비어 있는 경우.
- 못 잡는 입력:
  - [evidence] 지문이 다르다는 것만 보며, 내보낸 자격이 정말 그 서버 전용으로 발급된 것인지는 보지 않는다.
- 변형: 잡힘 12 · 살아남음 0 · 무효 0

### POL-R-07 연결 응답 대상이 선택한 대상과 일치하는지 확인

- 원문: 연결 응답을 보낸 대상이 연결을 시작할 때 선택한 대상과 일치하는지 확인하고, 다르면 해당 연결을 거부하여야 한다.
- 단계: 등록 및 연결 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:73
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 연결 응답의 상대 신원이 시작할 때 고른 대상과 다르거나, 신원 검증이 끝나지 않았거나, 기대 신원이 비어 있는 경우.
- 못 잡는 입력:
  - [evidence] 신원 검증 방법(인증서·서명)의 강도는 보지 않는다.
- 변형: 잡힘 8 · 살아남음 0 · 무효 0

### POL-R-08 승인 목록 서버에만 인증 요청 전송

- 원문: 별도의 인증 서버를 사용하는 경우, 승인 목록에 등록된 서버에만 인증 요청을 보내고 미등록 서버에는 요청하지 않아야 한다.
- 단계: 등록 및 연결 · 집행 분류: 수동 점검
- 규칙 위치: connect.rego:137
- 실행 위치: 없음
- 잡는 입력:
  - [connect] oauth 단계에서 요청한 인증 서버의 address와 id 쌍이 등록부 auth_servers의 어느 항목과도 정확히 같지 않은 연결을 막는다. 등록부에 auth_servers가 없거나 요청에 auth_server가 없어도 막는다.
- 못 잡는 입력:
  - [connect] conn.auth_server는 인증을 시작하는 쪽이 신고하는 값이며 실제로 접속하는 인증 서버가 그것인지는 확인하지 않는다. 주소 문자열을 그대로 비교하므로 같은 서버의 다른 표기는 불일치로 막힌다.
- 변형: 잡힘 11 · 살아남음 0 · 무효 0

### POL-R-09 인증 결과 수신처를 사전 승인된 곳으로 제한

- 원문: 인증 결과의 수신처를 지정하는 연결에서는 사전에 승인된 수신처만 사용하고, 다른 수신처로 보내거나 받은 결과는 거부하여야 한다.
- 단계: 등록 및 연결 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:84
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 인증 결과 수신처가 승인 목록 밖이거나, 비어 있거나, 승인 목록이 배열이 아닌 경우.
- 못 잡는 입력:
  - [evidence] 문자열 완전 일치만 본다. 대소문자·끝 / 차이처럼 같은 주소의 다른 표기는 다른 주소로 보고 차단한다.
- 변형: 잡힘 6 · 살아남음 0 · 무효 0

### POL-R-10 인증 결과가 현재 사용자·세션 요청과 일치하는지 확인

- 원문: 연결 결과가 현재 사용자·세션에서 시작한 요청과 일치하는지 확인하고, 불일치하거나 재사용된 결과는 거부하여야 한다.
- 단계: 등록 및 연결 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:95
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 인증 결과의 사용자·세션·요청 ID 가운데 하나라도 다르거나 비어 있거나, 이미 쓴 결과인 경우.
- 못 잡는 입력:
  - [evidence] 재사용 여부는 관측값의 result_already_used에 의존한다.
- 변형: 잡힘 18 · 살아남음 0 · 무효 0

### POL-R-11 조회 주소를 승인된 목적지로 제한

- 원문: 정보를 조회할 주소를 승인된 목적지로 제한하고 임의의 내부 주소나 외부 주소에 접속하지 않아야 한다.
- 단계: 등록 및 연결 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: connect.rego:155
- 실행 위치: MCP-EGRESS-001 (full_stack_lab/opa/policy.rego:574)
- 잡는 입력:
  - [connect] oauth 단계에서 인증 서버 정보 조회 요청 호스트(metadata.request_host)가 등록부 metadata_hosts에 없는 조회를 막는다. 요청 호스트나 등록부 목록이 없어도 막는다.
- 못 잡는 입력:
  - [connect] request_host는 조회를 요청하는 쪽이 신고하는 값이다. 호스트 이름 문자열만 비교하고 포트와 경로는 보지 않는다. DNS 해석과 리다이렉트 뒤의 실제 접속지는 이 규칙이 아니라 R-12가 본다.
- 변형: 잡힘 6 · 살아남음 0 · 무효 0

### POL-R-12 이름 조회·주소 이동 후 최종 접속지 재확인

- 원문: 이름 조회 결과와 주소 이동 후의 최종 접속지를 다시 확인하고 허용되지 않은 주소로 이어지면 접속을 중단하여야 한다.
- 단계: 등록 및 연결 · 집행 분류: 수동 점검
- 규칙 위치: connect.rego:169
- 실행 위치: 없음
- 잡는 입력:
  - [connect] oauth 단계에서 조회의 최종 접속 호스트가 metadata_hosts에 없거나, 해석된 IP가 없거나 배열이 아니거나, 하나라도 올바른 공인 주소가 아닌 조회를 막는다(사설, 루프백, 링크 로컬, CGNAT, IPv4를 품은 IPv6 표기, 대역 표기 포함).
- 못 잡는 입력:
  - [connect] final_host와 resolved_ips는 조회를 수행한 구성요소가 관측해 채우는 값이므로 관측이 틀리거나 위조되면 알 수 없다. 관측 이후 실제 연결 시점에 DNS 응답이 바뀌는 경우는 보지 않는다.
- 변형: 잡힘 9 · 살아남음 0 · 무효 0

### POL-R-13 토큰·API 키를 별도 보관, 설정·로그에 평문 금지

- 원문: 연결용 토큰과 API 키는 접근이 제한된 별도 보관 장소에 두고 설정 파일·실행 명령·로그에 읽을 수 있는 형태로 남기지 않아야 한다.
- 단계: 등록 및 연결 · 집행 분류: 수동 점검
- 규칙 위치: ops.rego:61, ops.rego:67, ops.rego:76, ops.rego:82
- 실행 위치: 없음
- 잡는 입력:
  - [ops] periodic·config_change·update 사건에서 평문 인증정보 검사가 completed가 아니거나, 결과 목록(plaintext_secrets)이 배열이 아니거나, 인증정보가 승인 보관소에 있다고 확인되지 않았거나(storage_approved가 true가 아님), 평문 인증정보가 발견된 서버에 block_deploy를 낸다.
- 못 잡는 입력:
  - [ops] config_scan은 외부 검사기가 채우는 값이므로 검사기가 찾지 못한 위치나 형식의 평문 인증정보는 알 수 없고, storage_approved도 검사기의 판단을 그대로 받는다. 규칙은 block_deploy 조치를 기록할 뿐 실제 배포 차단은 실행기가 해야 한다. 다른 사건에서는 검사하지 않는다.
- 변형: 잡힘 20 · 살아남음 0 · 무효 0

### POL-R-14 서버마다 별도 인증정보 사용

- 원문: 각 서버에 별도의 인증정보를 사용하고 한 서버의 토큰을 다른 서버에 재사용하지 않아야 한다.
- 단계: 등록 및 연결 · 집행 분류: 수동 점검
- 규칙 위치: connect.rego:352, call.rego:235
- 실행 위치: 없음
- 잡는 입력:
  - [call] 인증정보를 쓰는 호출에서 인증정보가 귀속된 서버가 요청 서버와 다르거나, 사용 여부(used)와 귀속 서버가 확인되지 않는 호출.
  - [connect] connect·oauth 단계에서 credential.used가 false로 명시되지 않았고 true이면서 bound_server가 이 서버와 같지도 않은 연결을 막는다. 다른 서버에 귀속된 인증정보, 귀속 서버가 없는 인증정보, credential 항목이 없거나 used가 불리언이 아닌 입력이 해당한다.
- 못 잡는 입력:
  - [call] credential.bound_server는 게이트웨이가 인증정보 저장소에서 조회해 채운 값이며, used가 false로 기록된 호출이 실제로 인증정보를 쓰지 않았는지는 알 수 없다.
  - [connect] used와 bound_server는 연결을 여는 구성요소가 신고하는 값이다. used를 false로 신고하고 실제로는 인증정보를 쓰는 경우, 실제 전송되는 토큰이 신고한 귀속과 같은지는 알 수 없다. launch·restore 단계는 검사하지 않는다.
- 변형: 잡힘 23 · 살아남음 0 · 무효 0

### POL-R-15 사용자·Agent 접근권한을 승인 업무 범위로 제한

- 원문: 사용자 또는 Agent에게 부여하는 Tool·자료 접근권한을 승인된 업무 범위로 제한하고, 승인 범위를 넘는 권한 요청은 거부하여야 한다.
- 단계: 등록 및 연결 · 집행 분류: 수동 점검
- 규칙 위치: connect.rego:186, connect.rego:192, connect.rego:197, connect.rego:203
- 실행 위치: 없음
- 잡는 입력:
  - [connect] connect 단계에서 요청 권한(requested_access)이, oauth 단계에서 요청 scope(requested_scopes)가 등록부 approved_access·approved_scopes에 없는 항목을 포함하는 연결을 막는다. 요청 목록이 배열이 아니거나 없는 경우, 등록부에 승인 목록이 없는 경우도 막는다.
- 못 잡는 입력:
  - [connect] 요청 목록은 클라이언트가 신고하는 값이다. 인증 서버가 실제로 부여한 scope나 토큰에 담긴 권한은 보지 않는다. 문자열을 정확히 비교하므로 scope의 포함 관계나 와일드카드는 해석하지 않는다.
- 변형: 잡힘 20 · 살아남음 0 · 무효 0

### POL-R-16 원격 연결은 암호화 통신만 사용

- 원문: 원격 MCP 연결의 인증정보와 요청·응답은 암호화된 통신 경로로만 전송하여야 한다.
- 단계: 등록 및 연결 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:110
- 실행 위치: POL-R-16 (full_stack_lab/gateway/app/core.py:85); POL-R-16 (full_stack_lab/gateway/app/destination.py:17); POL-R-16 (full_stack_lab/gateway/app/scorecard.py:16); _evaluate (full_stack_lab/gateway/app/scorecard.py:44); MCP-TRANSPORT-001 (full_stack_lab/opa/policy.rego:563)
- 잡는 입력:
  - [evidence] 전송 방식이 https가 아니거나 암호화가 확인되지 않은 원격 요청·응답.
- 못 잡는 입력:
  - [evidence] TLS 버전·암호 강도는 보지 않는다(인증서 검증은 POL-R-17).
- 변형: 잡힘 6 · 살아남음 0 · 무효 0

### POL-R-17 접속 주소와 인증서의 서버 이름 일치 확인

- 원문: 접속 주소의 서버 이름과 서버가 제시한 인증서의 이름이 일치하는지 확인하고 다르면 연결을 거부하여야 한다.
- 단계: 등록 및 연결 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:120
- 실행 위치: _evaluate (full_stack_lab/gateway/app/scorecard.py:44)
- 잡는 입력:
  - [evidence] 서버 인증서 체인이 유효하지 않거나, 검증한 이름이 기대 이름과 다르거나, 기대 이름이 비어 있는 경우.
- 못 잡는 입력:
  - [evidence] 인증서 폐기 여부는 체인 검증 결과에 포함되었다고 본다.
- 변형: 잡힘 8 · 살아남음 0 · 무효 0

### POL-R-18 원격은 HTTPS, 로컬은 승인된 실행 파일·설정만

- 원문: 원격 연결은 HTTPS로 설정하고 로컬 서버는 승인된 실행 파일과 설정으로만 시작하여야 한다.
- 단계: 등록 및 연결 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: connect.rego:215, connect.rego:221, connect.rego:235
- 실행 위치: _evaluate (full_stack_lab/gateway/app/scorecard.py:44); MCP-TRANSPORT-001 (full_stack_lab/opa/policy.rego:563); PAC-03 (full_stack_lab/opa/pac15.rego:130); PAC-03 (full_stack_lab/opa/pac15.rego:138); PAC-03 (full_stack_lab/opa/pac15.rego:436)
- 잡는 입력:
  - [connect] 원격 연결에서 transport.scheme이 https가 아닌 경우, 로컬 연결에서 등록부에 실행 파일, 인자 배열, 환경 변수 객체, 해시가 모두 채워진 실행 설정이 없는 경우(connect·launch), kind가 remote·local이 아닌 경우를 막는다.
- 못 잡는 입력:
  - [connect] transport.scheme은 연결 구성요소가 채우는 값이며 address의 실제 URL 스킴과 일치하는지는 비교하지 않는다. TLS 버전과 인증서 검증 여부는 보지 않는다. launch 단계에서 kind가 remote로 신고된 요청은 로컬 설정 검사를 받지 않는다.
- 변형: 잡힘 28 · 살아남음 0 · 무효 0

### POL-R-19 승인된 웹페이지에서 시작된 요청만 수락

- 원문: 요청이 승인된 웹페이지에서 시작됐는지 확인하고 다른 페이지에서 보낸 요청은 거부하여야 한다.
- 단계: 등록 및 연결 · 집행 분류: 제품 기능
- 규칙 위치: evidence.rego:131
- 실행 위치: 없음
- 잡는 입력:
  - [evidence] 브라우저 요청의 Origin이 승인 목록 밖이거나 비어 있는 경우, 브라우저가 아닌 클라이언트가 검증되지 않았거나 Origin을 보낸 경우, 클라이언트 종류를 알 수 없는 경우.
- 못 잡는 입력:
  - [evidence] 클라이언트 종류는 관측값에 의존한다. 브라우저가 non_browser로 신고되고 검증 표식까지 받으면 Origin 검사를 건너뛴다.
- 변형: 잡힘 19 · 살아남음 0 · 무효 0

### POL-R-20 실행 파일·값·환경 설정을 승인 설정과 대조

- 원문: 실행 파일의 위치, 실행에 쓰는 값과 환경 설정을 승인된 설정과 비교하고 일치하지 않으면 시작하지 않아야 한다.
- 단계: 등록 및 연결 · 집행 분류: 수동 점검
- 규칙 위치: connect.rego:247, connect.rego:253
- 실행 위치: 없음
- 잡는 입력:
  - [connect] launch 단계에서 실행 파일, 인자, 환경 변수, 실행 파일 해시 중 하나라도 등록부의 승인 실행 설정과 다른 시작을 막고, 요청이나 등록부의 해시가 비어 있어 확인할 수 없는 시작도 막는다.
- 못 잡는 입력:
  - [connect] conn.launch는 실행기가 신고하는 값이며 sha256이 실제 실행 파일을 계산한 값인지는 이 규칙이 확인하지 않는다. 시작 이후에 실행 파일이나 환경이 바뀌는 경우는 보지 않는다.
- 변형: 잡힘 15 · 살아남음 0 · 무효 0

### POL-R-21 서버 제공자·주소·기능을 표시하고 사용자 동의

- 원문: 연결할 서버의 제공자·주소와 사용할 수 있는 기능을 사용자에게 표시하고 동의를 받아야 한다.
- 단계: 등록 및 연결 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: connect.rego:299
- 실행 위치: _call_upstream (full_stack_lab/gateway/app/core.py:2695); execute_call (full_stack_lab/gateway/app/core.py:3555)
- 잡는 입력:
  - [connect] connect 단계에서 동의 화면에 제공자, 주소, 기능 중 하나라도 비어 있거나, 사용자의 결정이 accept가 아니거나, 동의가 다른 서버에 대한 것인 연결을 막는다. consent 항목이 없는 연결도 막는다.
- 못 잡는 입력:
  - [connect] consent는 연결 화면이 기록한 값이며 사용자에게 실제로 그 화면이 보였는지는 알 수 없다. 표시된 제공자, 주소, 기능이 실제 서버 정보와 같은지는 비교하지 않고 비어 있지 않은지만 본다.
- 변형: 잡힘 15 · 살아남음 1 · 무효 1
  - 살아남음 `connect.rego:306 DEL is_object(c.shown)` — 동치: lib.unwritten은 객체가 아닌 값에서 세 항목을 모두 미기재로 세므로 count == 0 조건이 같은 거부를 낸다.

### POL-R-22 동의 범위(서버·기능·기간) 기록

- 원문: 사용자 동의는 특정 서버, 허용 기능과 기간에만 적용하고 그 범위를 기록하여야 한다.
- 단계: 등록 및 연결 · 집행 분류: 게이트웨이 규칙
- 규칙 위치: connect.rego:319
- 실행 위치: _call_upstream (full_stack_lab/gateway/app/core.py:2695); execute_call (full_stack_lab/gateway/app/core.py:3555)
- 잡는 입력:
  - [connect] connect 단계에서 요청 사용자가 동의한 사용자와 다르거나, 동의의 서버가 이 서버가 아니거나, 요청 기능이 동의한 기능의 부분집합이 아니거나, 동의의 유효 기간(시작·종료)이 지난 재사용을 막는다.
- 못 잡는 입력:
  - [connect] conn.user는 게이트웨이가 정하는 신원이라는 전제 위에서 비교한다. 동의한 기능과 서버가 실제로 노출하는 기능이 달라진 경우는 보지 않고 요청이 신고한 기능 목록과만 비교한다.
- 변형: 잡힘 17 · 살아남음 0 · 무효 1
