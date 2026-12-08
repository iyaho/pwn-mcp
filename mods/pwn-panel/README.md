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
- 원격 실행 확인: `exploit_run`의 target이 local이 아니면 `tool.check` 훅이 매번 사람에게 묻는다
  (권한 모드와 상관없이). 설정이 이미 거부한 호출은 거부로 둔다.

pwn-mcp 서버 이름은 상관없다(`mcp__<아무 이름>__exploit_run` 등을 모두 인식).
