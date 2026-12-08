# pwn-mcp (프로토타입)

CTF pwn 도구를 샌드박스(Docker 컨테이너) 안에서 실행해주는 MCP 서버.
기법 판단은 Claude 쪽 스킬(`ctf-pwn`, `heap-exploitation` 등)이 맡고, 이 서버는 실제 실행만 맡는다.

## 문서

- [튜토리얼](docs/tutorial.md): 예제 문제 하나를 빌드부터 플래그까지 따라 하기
- [매뉴얼](docs/manual.md): 설치, 도구 인자 전체, run과 단계, 네트워크 규칙, 문제 해결

## 도구

| 그룹 | 도구 |
|---|---|
| 파일 | `upload_url` (일회용 업로드 URL, HTTP 전용), `upload_file` (작은 파일), `read_file` (텍스트), `download_file`, `list_files` |
| 정적 분석 | `binary_info` (checksec·심볼·위험 import), `rop_search`, `strings_search` |
| 동적 실행 | `run_binary`, `crash_offset` (cyclic + gdb로 RIP 오프셋), `gdb_start` / `gdb_cmd` / `gdb_stop` |
| 익스플로잇 | `exploit_template` (ret2win · ret2libc · fmtstr · shellcode), `exploit_run` (플래그 자동 감지) |
| 디컴파일 (`pwn-mcp:ghidra`만) | `re_analyze`, `re_functions`, `re_decompile`, `re_xrefs`, `re_strings`, `re_imports` |
| 풀이 진행 | `run_start`, `run_stage`, `run_hypothesis`, `run_finish` |
| 예외 처리용 | `exec_command` — 컨테이너 안 셸, 작업 폴더에서 실행 |

모든 경로는 작업 폴더(`/work`) 안으로만 풀린다. 실행에는 타임아웃이 걸리고 시간 초과 시 프로세스 그룹째 종료된다.

## 풀이 흐름 (pwn-run)

세 부분으로 나뉜다.

| 부분 | 위치 | 하는 일 |
|---|---|---|
| pwn-run 스킬 | `skills/pwn-run/SKILL.md` | 요청 형식, 8단계 진행, 브리핑 규칙, 결과·writeup 형식 |
| 진행 패널 mod | `mods/pwn-panel/` | `/pwn` 명령, 결과 카드 패널, 원격 실행 전 확인 |
| 이 서버 | `runs.py` + 도구 래퍼 | run_id 발급, 결과마다 `_pwn` 메타데이터 |

```
/pwn solve ./vuln target=chal.example:31337 goal=flag mode=auto
```

- `run_start`가 run_id를 발급하고, 이후 모든 도구에 `run_id`를 넘긴다. 결과마다
  `_pwn: {run_id, stage, stage_name, tool, ok, elapsed_ms, run_elapsed_s, over_budget}`가 붙는다
  (에러면 메시지 끝에 `_pwn={...}` 한 줄). stage는 도구별 기본값이 있고 `stage=` 인자로 바꿀 수 있다.
- `run_finish`는 이 run에서 `exploit_run`이 감지하지 않은 플래그를 거부하고, writeup을
  `work/<문제명>/writeup.md`, 핵심 디컴파일 코드를 `work/<문제명>/key_decompile.c`에 저장한다.
- 결과의 `flag_source`는 플래그가 감지된 곳(`remote`/`local`)이다. 로컬 값은 로컬 플래그 파일 내용이라 따로 표시한다.
- 실패/중단으로 끝낼 때 `blocked_stage`를 안 주면 열려 있던 마지막 단계를 막힌 단계로 표시한다.
- run 상태는 `work/<문제명>/run-<run_id>.json`에 남아서 서버가 재시작돼도 이어진다.
- run_start에서 `allow_remote=false`면 그 run의 원격 `exploit_run`은 서버가 막는다. `run_id`를 빼고 불러도,
  같은 대상을 금지한 run이 열려 있으면 막는다.

설치(호스트의 Claude Code 쪽):

```bash
mkdir -p ~/.claude/skills && cp -r skills/pwn-run ~/.claude/skills/
```

```bash
claude --plugin-dir ./mods/pwn-panel
```

## 빌드

```bash
docker build -t pwn-mcp .
```

```bash
docker build -t pwn-mcp:ghidra --build-arg WITH_GHIDRA=1 .   # Ghidra 12.1.4 + ReVa 포함
```

TLS를 가로채는 프록시 뒤에서 빌드할 때만 `extra-ca/`에 루트 인증서(`*.crt`)를 넣는다. 보통은 비워둔다.

## 실행 방식

### A. VM 안의 Claude Code에서 (stdio)

```bash
claude mcp add --scope user pwn -- docker run -i --rm --cap-add=SYS_PTRACE --security-opt seccomp=unconfined --memory 2g --pids-limit 512 -v "$HOME/ctf:/work" pwn-mcp
```

### B. 호스트의 Claude Code에서 VM으로 (HTTP)

VM에서 (`192.168.56.10`은 VM의 host-only 네트워크 IP로 바꾼다. `0.0.0.0`으로 열지 말 것):

```bash
export PWN_MCP_TOKEN=$(openssl rand -hex 24)
```

```bash
docker run -d --name pwn-mcp --restart unless-stopped --cap-add=SYS_PTRACE --security-opt seccomp=unconfined --memory 2g --pids-limit 512 -p 192.168.56.10:8765:8765 -e PWN_MCP_TOKEN -e PWN_MCP_ALLOWED_TARGETS="chall.example.com" -v "$HOME/ctf:/work" pwn-mcp --transport http --host 0.0.0.0
```

호스트에서:

```bash
claude mcp add --scope user --transport http pwn http://192.168.56.10:8765/mcp --header "Authorization: Bearer <토큰>"
```

### 디컴파일 (ReVa)

`pwn-mcp:ghidra` 이미지로 띄우면 pwn-mcp가 ReVa(Ghidra MCP)를 자식 프로세스로 돌리고 `re_*` 도구로 노출한다.
그래서 A(stdio)와 B(HTTP) 모두 서버 하나로 디컴파일까지 된다. 첫 호출은 Ghidra 기동 때문에 수십 초 걸린다.

ReVa의 전체 도구(86개)가 필요하면 따로 두 번째 서버로 붙일 수도 있다(stdio 전용):

```bash
claude mcp add --scope user reva -- docker run -i --rm -v "$HOME/ctf:/work" --entrypoint mcp-reva pwn-mcp:ghidra
```

## 환경 변수

| 이름 | 기본값 | 설명 |
|---|---|---|
| `PWN_MCP_WORKDIR` | `./work` (이미지: `/work`) | 작업 폴더 |
| `PWN_MCP_TOKEN` | — | HTTP 모드 Bearer 토큰 (16자 이상 필수) |
| `PWN_MCP_ALLOWED_TARGETS` | 비어 있음 | `exploit_run` 원격 대상 허용 목록 (`host` 또는 `host:port`, 쉼표 구분) |
| `PWN_MCP_FLAG_RE` | `xxx{...}` 형태 | 플래그 감지 정규식 |
| `PWN_MCP_MAX_TIMEOUT` | `300` | 도구 실행 최대 시간(초) |
| `PWN_MCP_MAX_OUTPUT` | `20000` | 출력 최대 길이(문자) |
| `PWN_MCP_MAX_UPLOAD` | `536870912` | `upload_url`로 받는 파일 최대 크기(바이트) |
| `PWN_MCP_PUBLIC_URL` | 요청의 Host 헤더 | 업로드 URL에 쓸 서버 주소(프록시 뒤에 있을 때 지정) |
| `PWN_MCP_NET_ISOLATION` | `auto` | `auto`: 되면 격리 · `off`: 끔 · `require`: 격리 못 하면 로컬 실행 거부 |
| `PWN_MCP_REVA` | `auto` | `off`면 `re_*` 도구를 끈다 |
| `PWN_MCP_REVA_CMD` | `mcp-reva --tool-group core-analysis` | ReVa 실행 명령 |

## 네트워크 격리

로컬 실행(`run_binary`, `crash_offset`, `gdb_*`, `exploit_run` local, `exec_command`)은 루프백만 있는 네트워크
네임스페이스에서 돈다. 실제 호스트에 닿는 길은 인자로 드러나는 두 가지뿐이다:
`exploit_run target=host:port`와 `exec_command network=true`. 그래서 스크립트에 주소를 직접 적거나
`exec_command`로 접속해서 원격 실행 확인을 건너뛸 수 없다(패널 mod는 이 두 호출을 매번 사람에게 묻는다).

- 비특권 user namespace가 필요하다. Docker에서는 `--security-opt seccomp=unconfined`(아래 실행 명령에 이미 있음).
- 만들 수 없는 환경이면 격리 없이 실행하고 결과의 `_pwn.net`이 `unisolated`가 된다(패널 카드에 경고).
  `PWN_MCP_NET_ISOLATION=require`면 이때 실행을 거부한다.
- 컨테이너 안의 `127.0.0.1`도 격리된 쪽에서는 따로다. 같은 컨테이너에 띄운 문제 서버에는
  `PWN_MCP_ALLOWED_TARGETS`에 넣고 `target=127.0.0.1:<port>`로 접속한다.
- `_pwn.net` 값: `off`(네트워크 없이 실행) · `on`(요청해서 켬) · `unisolated`(격리 불가).

## 보안 메모

- 격리는 컨테이너가 맡는다. 작업 폴더 외의 호스트 경로와 Docker 소켓은 절대 마운트하지 않는다.
- `PWN_MCP_ALLOWED_TARGETS`는 `exploit_run`의 대상 인자만 검사한다. 네트워크 격리가 켜져 있으면 다른 로컬 실행은
  외부에 닿지 못하지만, `exploit_run` 원격 실행과 `exec_command network=true`는 그 호출 동안 네트워크 전체를 쓴다.
  대상 하나로만 좁히려면 컨테이너 네트워크 설정(방화벽, 전용 네트워크)으로 해야 한다.
- HTTP 모드는 Bearer 토큰으로 보호한다. 토큰 없이는 401. 포트는 host-only IP에만 연다.
- 파일 업로드는 `upload_url`이 주는 일회용 URL(`PUT /upload/<티켓>`)로 한다. 티켓이 곧 권한이라 Bearer 없이 받고,
  한 번 쓰면 사라지며 10분 뒤 만료된다. 바이너리 바이트가 모델을 거치지 않는다.

## 테스트

```bash
gcc -w -fno-stack-protector -no-pie -o tests/vuln tests/vuln.c
```

```bash
python3 tests/e2e.py tests/vuln stdio docker run -i --rm --cap-add=SYS_PTRACE --security-opt seccomp=unconfined -v "$PWD/work-e2e:/work" pwn-mcp
```

run_start → 업로드 → `binary_info` → `crash_offset`(=40) → gdb 세션 → ret2win 템플릿 → `exploit_run`에서 `flag{test}` 감지 →
`run_finish`(추측한 플래그 거부 포함), 결과의 `_pwn` stage 값, 원격 허용 목록과 경로 탈출 차단, Ghidra 이미지면 `re_*`까지 확인한다.
패널 mod 테스트는 `claude plugin test mods/pwn-panel`. HTTP 모드는 `tests/e2e.py tests/vuln http <URL> <TOKEN>`.
`tests/serve.py <바이너리> [포트]`는 원격 실행을 연습할 때 쓰는 대상 서버다(튜토리얼 7절).
