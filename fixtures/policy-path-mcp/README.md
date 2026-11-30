# POL-E-09 경로 인자 시험용 MCP

파일·폴더 경로를 인자로 받는 stdio MCP입니다. 표준 라이브러리만 씁니다.

| 도구 | 동작 |
| --- | --- |
| `read_text` | `path`의 텍스트 파일을 읽습니다. |
| `list_folder` | `folder`의 항목 이름을 돌려줍니다. |
| `server_info` | 경로 인자 없이 서버 이름과 실행 위치를 돌려줍니다. |

서버는 받은 경로를 그대로 엽니다. 승인 폴더 밖 경로를 게이트웨이가 호출 전에 막는지(POL-E-09)는 차단된 호출이 서버에 도착하지 않았는지로 확인합니다. 저장소 도입 신청에는 `https://github.com/Team-AGI/mint/tree/main/fixtures/policy-path-mcp`를 넣습니다.
