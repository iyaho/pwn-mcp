# pwn-panel

CTF pwn 풀이(pwn-run 스킬 + pwn-mcp) 진행을 Claude Code 옆 패널에 보여 주는 mod.

- `/pwn solve <바이너리> target=<host:port> goal=<flag|shell|leak|analyze> mode=<auto|step>`:
  패널을 열고 pwn-run 스킬로 풀이를 시작한다. 호스트가 바로 보내기를 막으면 입력창에
  `/pwn-run ...`을 채워 두니 Enter만 누르면 된다.
- `/pwn panel`: 패널 열기, `/pwn clear`: 끝난 카드 지우기.
- 패널 카드: 상태 배지(진행 중/성공/실패/중단), 플래그(복사 버튼, exploit_run이 감지한 값만, 원격/로컬 출처 표시),
  소요 시간, 1~8단계 타임라인(누르면 그 단계 브리핑), 가설 목록, 산출물(익스플로잇 스크립트,
  writeup, 핵심 디컴파일 코드). 실행마다 카드가 쌓이고 세션이 바뀌어도 남는다(최근 30개).
- 갱신: `tool.call` 훅이 pwn-mcp 결과의 `_pwn {run_id, stage}`와 run_* 도구의 run 스냅샷을 읽는다.
  결과는 Claude Code를 거쳐 오므로 pwn-mcp가 VM에 있어도 패널용 네트워크를 따로 열지 않는다.
- 확인: 실제 호스트에 닿는 호출은 권한 모드와 상관없이 매번 사람에게 묻는다. `exploit_run`의 target이 local이
  아닐 때와 `exec_command network=true`일 때다. pwn-mcp가 네트워크 격리를 못 하는 환경(`_pwn.net`이
  `unisolated`)이면 접속하는 것처럼 보이는 `exec_command`도 묻고, 카드에 경고가 뜬다. 설정이 이미 거부한
  호출은 거부로 둔다.
- 서버 고정: 패널은 pwn-mcp 도구 이름을 가진 한 서버의 결과만 읽는다. 기본은 세션에서 처음 응답한 서버이고,
  설정의 `server`에 MCP 서버 이름을 적으면 그 서버만 읽는다. 다른 MCP 서버의 출력으로는 카드가 생기지 않는다.
- 카드 저장은 세션 사이에 병합된다(세션 두 개를 같이 써도 서로의 카드를 지우지 않는다).
