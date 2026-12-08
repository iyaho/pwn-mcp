# pwn-mcp 매뉴얼

pwn-mcp의 구성, 설치, 도구 인자, 규칙을 찾아보는 문서다. 처음이면 [튜토리얼](tutorial.md)부터 본다.

목차:
[1. 구성](#1-구성) ·
[2. 설치와 실행](#2-설치와-실행) ·
[3. 환경 변수](#3-환경-변수) ·
[4. 공통 규칙](#4-공통-규칙) ·
[5. 도구 레퍼런스](#5-도구-레퍼런스) ·
[6. run과 단계](#6-run과-단계) ·
[7. 네트워크와 원격 실행](#7-네트워크와-원격-실행) ·
[8. pwn-run 스킬](#8-pwn-run-스킬) ·
[9. pwn-panel mod](#9-pwn-panel-mod) ·
[10. 테스트](#10-테스트) ·
[11. 문제 해결](#11-문제-해결) ·
[12. 알려진 한계](#12-알려진-한계)

## 1. 구성

```
 Claude Code (호스트 또는 VM)                     컨테이너 (pwn-mcp 이미지)
┌──────────────────────────────┐              ┌───────────────────────────────────┐
│ pwn-run 스킬   진행 절차        │   MCP        │ server.py   도구 20개 (+ re_* 6개)  │
│ 플레이북 스킬  기법 판단         │◄────────────►│ runs.py     run · 단계 · 플래그 기록 │
│ pwn-panel mod 패널 · 실행 전 확인│ stdio / HTTP │ ReVa        Ghidra 디컴파일 (선택)   │
└──────────────────────────────┘              │ /work       문제 파일 · 산출물        │
                                              └───────────────────────────────────┘
```

| 부분 | 위치 | 맡는 일 |
|---|---|---|
| 서버 | `server.py`, `runs.py`, `reva_bridge.py` | 도구 실행, 격리, run 기록 |
| pwn-run 스킬 | `skills/pwn-run/SKILL.md` | 요청 형식, 8단계 진행, 브리핑과 결과 형식 |
| pwn-panel mod | `mods/pwn-panel/` | `/pwn` 명령, 결과 카드 패널, 원격 실행 전 확인 |
| 플레이북 스킬 | 별도 설치 | 취약점 종류별 익스플로잇 기법 |

서버는 실행만 맡는다. 무엇을 실행할지는 Claude 쪽 스킬이 정한다.
패널은 서버에 따로 접속하지 않는다. Claude Code가 받은 도구 결과의 `_pwn` 블록을 읽는다.

## 2. 설치와 실행

### 2-1. 빌드

```bash
docker build -t pwn-mcp .
```

```bash
docker build -t pwn-mcp:ghidra --build-arg WITH_GHIDRA=1 .
```

| 이미지 | 들어 있는 것 |
|---|---|
| `pwn-mcp` | pwntools, gdb, gdb-multiarch, ROPgadget, one_gadget, seccomp-tools, patchelf, qemu-user, strace, ltrace, gcc |
| `pwn-mcp:ghidra` | 위 + Ghidra 12.1.4 + ReVa(`re_*` 도구). 2GB쯤 더 크다 |

TLS를 가로채는 프록시 뒤에서 빌드할 때만 `extra-ca/`에 루트 인증서(`*.crt`)를 넣는다.
서버 코드를 고쳤으면 이미지를 다시 빌드하고 컨테이너를 다시 띄운다.

### 2-2. stdio: Claude Code와 같은 머신

```bash
claude mcp add --scope user pwn -- docker run -i --rm --cap-add=SYS_PTRACE --security-opt seccomp=unconfined --memory 2g --pids-limit 512 -v "$HOME/ctf:/work" pwn-mcp
```

- Claude Code 세션마다 컨테이너가 새로 뜨고 세션이 끝나면 사라진다. 파일과 run 기록은 마운트한 `~/ctf`에 남는다.
- `upload_url`은 쓸 수 없다. 문제 파일은 `~/ctf/<문제명>/`에 직접 복사한다.

### 2-3. HTTP: Claude Code는 호스트, 서버는 VM

VM에서 실행한다. `192.168.56.10`은 VM의 host-only 네트워크 IP로 바꾼다.

```bash
export PWN_MCP_TOKEN=$(openssl rand -hex 24)
```

```bash
docker run -d --name pwn-mcp --restart unless-stopped --cap-add=SYS_PTRACE --security-opt seccomp=unconfined --memory 2g --pids-limit 512 -p 192.168.56.10:8765:8765 -e PWN_MCP_TOKEN -e PWN_MCP_ALLOWED_TARGETS="chall.example.com" -v "$HOME/ctf:/work" pwn-mcp --transport http --host 0.0.0.0
```

호스트에서 실행한다.

```bash
claude mcp add --scope user --transport http pwn http://192.168.56.10:8765/mcp --header "Authorization: Bearer <토큰>"
```

- 포트는 `-p <IP>:8765:8765`로 특정 IP에만 연다. `-p 8765:8765`처럼 IP를 빼면 모든 인터페이스에 열린다.
- 토큰이 없거나 16자보다 짧으면 서버가 시작하지 않는다. 토큰 없는 요청은 `401`을 받는다.
- 한 머신에서 연습할 때는 IP를 `127.0.0.1`로 쓴다([튜토리얼 2절](tutorial.md#2-서버-띄우기)).

### 2-4. docker run 옵션

| 옵션 | 이유 |
|---|---|
| `--cap-add=SYS_PTRACE` | gdb가 프로세스에 붙는다 |
| `--security-opt seccomp=unconfined` | gdb의 ASLR 끄기, 네트워크 격리에 쓰는 user namespace |
| `--memory 2g --pids-limit 512` | 폭주한 익스플로잇이 머신을 잡아먹지 않게 한다 |
| `-v "$HOME/ctf:/work"` | 작업 폴더. 이 폴더 말고는 호스트 경로를 마운트하지 않는다 |

### 2-5. 서버 실행 인자

`python3 server.py [--transport stdio|http] [--host 127.0.0.1] [--port 8765]`

HTTP의 MCP 주소는 `http://<host>:<port>/mcp`다. 컨테이너 안에서는 `--host 0.0.0.0`으로 받고,
바깥에서 닿는 범위는 `docker run -p`의 IP로 정한다.

### 2-6. 스킬과 mod

```bash
mkdir -p ~/.claude/skills && cp -r skills/pwn-run ~/.claude/skills/
```

```bash
claude --plugin-dir ./mods/pwn-panel
```

둘 다 Claude Code가 도는 머신에 넣는다. 서버가 VM에 있어도 마찬가지다.

## 3. 환경 변수

`docker run -e 이름=값`으로 준다.

| 이름 | 기본값 | 설명 |
|---|---|---|
| `PWN_MCP_WORKDIR` | `./work` (이미지: `/work`) | 작업 폴더 |
| `PWN_MCP_TOKEN` | 없음 | HTTP Bearer 토큰. 16자 이상 |
| `PWN_MCP_ALLOWED_TARGETS` | 비어 있음 | 원격 실행 허용 대상. `host` 또는 `host:port`, 쉼표로 구분 |
| `PWN_MCP_FLAG_RE` | `[A-Za-z0-9_]{2,24}\{[^}\n]{1,200}\}` | 플래그를 찾는 정규식 |
| `PWN_MCP_MAX_TIMEOUT` | `300` | 도구 실행 시간 상한(초) |
| `PWN_MCP_MAX_OUTPUT` | `20000` | 출력 길이 상한(문자) |
| `PWN_MCP_MAX_UPLOAD` | `536870912` | `upload_url`로 받는 파일 크기 상한(바이트) |
| `PWN_MCP_PUBLIC_URL` | 요청의 Host 헤더 | 업로드 주소에 쓸 서버 주소. 프록시 뒤에 있을 때 지정 |
| `PWN_MCP_NET_ISOLATION` | `auto` | `auto` 되면 격리 · `off` 끔 · `require` 격리 못 하면 로컬 실행 거부 |
| `PWN_MCP_REVA` | `auto` | `off`면 `re_*` 도구를 끈다 |
| `PWN_MCP_REVA_CMD` | `mcp-reva --tool-group core-analysis` | ReVa 실행 명령 |
| `PWN_MCP_REVA_START_TIMEOUT` | `300` | Ghidra 기동 대기(초) |
| `PWN_MCP_REVA_ANALYZE_TIMEOUT` | `600` | 바이너리 분석 대기(초) |

대회 플래그 형식이 정해져 있으면 `PWN_MCP_FLAG_RE`를 좁힌다(예: `DH\{[^}]+\}`). 기본값은 `단어{…}` 모양을
다 잡아서 무관한 문자열이 섞일 수 있다.

## 4. 공통 규칙

### 경로

모든 경로 인자는 작업 폴더(`/work`) 기준 상대 경로다. 폴더 밖으로 나가는 경로는 거부한다.

```
ValueError: path '../../etc/passwd' is outside the work directory
```

### 시간과 출력

- `timeout`은 1초에서 `PWN_MCP_MAX_TIMEOUT` 사이로 맞춰진다. 넘기면 프로세스 그룹 전체를 종료하고 `timed_out: true`를 돌려준다.
- 출력이 `PWN_MCP_MAX_OUTPUT`을 넘으면 가운데를 잘라 앞뒤만 남긴다.
- 도구가 실행한 프로세스는 코어 덤프를 만들지 않고, 파일 하나를 256MB까지만 쓴다(gdb 세션은 예외).

### run_id와 stage 인자

`run_start`를 뺀 모든 도구가 두 인자를 더 받는다.

| 인자 | 기본값 | 뜻 |
|---|---|---|
| `run_id` | `""` | `run_start`가 준 값. 넘기면 호출이 그 run에 기록된다 |
| `stage` | `0` | 1~8. 0이면 도구의 기본 단계([6절](#6-run과-단계)) |

### `_pwn` 메타데이터

성공한 결과는 모두 `_pwn` 키를 가진다.

```json
"_pwn": { "run_id": "f98cd812dc88", "stage": 4, "stage_name": "프리미티브 검증", "tool": "crash_offset",
          "ok": true, "elapsed_ms": 135, "run_elapsed_s": 12, "net": "off" }
```

| 키 | 뜻 |
|---|---|
| `run_id` | 호출에 넘긴 run. 안 넘겼으면 `null` |
| `stage`, `stage_name` | 이 호출이 속한 단계 |
| `tool`, `ok`, `elapsed_ms` | 도구 이름, 성공 여부, 걸린 시간 |
| `run_elapsed_s` | run을 연 뒤 지난 시간(초). `run_id`가 있을 때만 |
| `over_budget` | 시간 예산을 넘겼는지. run에 `time_budget_min`을 줬을 때만 |
| `net` | 프로세스를 실행한 도구만. `off` 네트워크 없이 · `on` 요청해서 켬 · `unisolated` 격리 불가 |

실패하면 오류 메시지 마지막 줄에 같은 내용이 붙는다.

```
PermissionError: run f98cd812dc88 does not allow remote execution (allow_remote=false)
_pwn={"run_id": "f98cd812dc88", "stage": 7, "stage_name": "원격 실행", "tool": "exploit_run", "ok": false, "elapsed_ms": 0, "run_elapsed_s": 12}
```

## 5. 도구 레퍼런스

표의 "기본값"이 `필수`인 인자는 반드시 줘야 한다. 공통 인자 `run_id`, `stage`는 표에서 뺐다.

### 5-1. 파일

#### `upload_url` — 일회용 업로드 주소 (HTTP 전용)

| 인자 | 기본값 | 뜻 |
|---|---|---|
| `name` | 필수 | 저장할 경로 (예: `vuln/vuln`) |
| `executable` | `true` | 실행 권한을 줄지 |

결과: `url`, `method`(`PUT`), `path`, `expires_s`(600), `max_bytes`, `curl`(실행할 명령 예).

Claude Code 쪽 셸에서 파일을 보낸다. 응답은 `{"path": …, "size": …}`다.

```bash
curl -sS -T <로컬 파일> '<url>'
```

- 주소는 한 번만 쓸 수 있고 10분 뒤 만료된다. 파일마다 새로 받는다.
- 주소 안의 티켓이 권한이라 Bearer 토큰 없이 받는다. 주소를 남에게 보여 주지 않는다.
- 파일 내용이 대화를 지나가지 않는다. 바이너리와 libc는 이 방법으로 올린다.

#### `upload_file` — 작은 파일 쓰기

| 인자 | 기본값 | 뜻 |
|---|---|---|
| `name` | 필수 | 저장할 경로 |
| `content_b64` | 필수 | base64로 인코딩한 내용 |
| `executable` | `true` | 실행 권한을 줄지 |

결과: `path`, `size`. 내용이 대화를 지나가므로 몇 KB짜리 스크립트나 패치에만 쓴다.

#### `read_file` — 텍스트 파일 읽기

| 인자 | 기본값 | 뜻 |
|---|---|---|
| `path` | 필수 | 읽을 파일 |
| `offset` | `0` | 시작 위치(문자) |
| `max_chars` | `20000` | 한 번에 읽을 길이. `PWN_MCP_MAX_OUTPUT`까지 |

결과: `path`, `total_chars`, `offset`, `truncated`, `content`. `truncated`가 `true`면 `offset`을 올려 이어 읽는다.
8MB가 넘는 파일은 거부한다.

#### `download_file` — 파일을 base64로 받기

| 인자 | 기본값 | 뜻 |
|---|---|---|
| `path` | 필수 | 받을 파일 |
| `max_bytes` | `1048576` | 이 크기까지만 |

결과: `path`, `size`, `truncated`, `content_b64`. 텍스트는 `read_file`이 낫다.

#### `list_files` — 파일 목록

| 인자 | 기본값 | 뜻 |
|---|---|---|
| `subdir` | `.` | 볼 폴더 |

결과: `files: [{path, size, exec}]`. 하위 폴더까지 500개까지.

### 5-2. 정적 분석

#### `binary_info` — ELF 요약

| 인자 | 기본값 | 뜻 |
|---|---|---|
| `path` | 필수 | 바이너리 |

결과: `file`, `arch`, `bits`, `endian`, `static`, `protections {pie, nx, canary, relro, rwx_segments}`,
`needed_libs`, `entry`, `risky_imports`, `interesting_symbols`, `writable_sections`. 바이너리를 실행하지 않는다.

- `risky_imports`: `gets`, `strcpy`, `printf`, `system`, `malloc`/`free` 등 눈여겨볼 import.
- `interesting_symbols`: 이름에 `win`, `flag`, `shell`, `backdoor`, `system`, `vuln` 등이 든 심볼과 주소.

#### `rop_search` — ROP 가젯 찾기

| 인자 | 기본값 | 뜻 |
|---|---|---|
| `path` | 필수 | 바이너리 또는 libc |
| `pattern` | `pop rdi ; ret\|^ret$\|syscall` | 명령어 문자열에 거는 정규식 |
| `limit` | `40` | 돌려줄 개수 |

결과: `total_gadgets`, `matches`, `gadgets`(`"0x000000000040101a : ret"` 형태). 파일별로 결과를 캐시한다.

#### `strings_search` — 문자열 찾기

| 인자 | 기본값 | 뜻 |
|---|---|---|
| `path` | 필수 | 파일 |
| `pattern` | `""` | 정규식. 비우면 전부 |
| `min_len` | `4` | 최소 길이 |
| `limit` | `100` | 돌려줄 개수 |

결과: `strings`(`"<16진 오프셋> <문자열>"`).

### 5-3. 동적 실행

모두 네트워크 없이 실행된다([7절](#7-네트워크와-원격-실행)).

#### `run_binary` — 한 번 실행

| 인자 | 기본값 | 뜻 |
|---|---|---|
| `path` | 필수 | 바이너리 |
| `stdin_text` | `""` | 표준 입력(텍스트) |
| `stdin_hex` | `""` | 표준 입력(16진수 바이트열). 주면 이쪽을 쓴다 |
| `args` | 없음 | 명령행 인자 목록 |
| `timeout` | `5` | 초 |

결과: `returncode`, `signal`(예: `SIGSEGV`), `timed_out`, `stdout`, `stderr`.

#### `crash_offset` — 리턴 주소 오프셋 찾기

| 인자 | 기본값 | 뜻 |
|---|---|---|
| `path` | 필수 | 바이너리 |
| `length` | `512` | cyclic 패턴 길이 |
| `prefix_text` | `""` | 패턴 앞에 보낼 입력(메뉴 선택 등) |
| `timeout` | `15` | 초 |

결과: `signal`, `pc`, `offset`, `found_in`(`PC` 또는 `TOP`), `prefix_len`, `note`, `gdb_tail`.

- `offset`은 패턴 시작부터 센 값이다. 못 찾으면 `-1`이다.
- 표준 입력으로 받는 x86/x86-64 스택 오버플로에 쓴다.

#### `gdb_start` / `gdb_cmd` / `gdb_stop` — gdb 세션

| 도구 | 인자 | 결과 |
|---|---|---|
| `gdb_start` | `path` 필수, `args` 없음 | `session_id`, `banner` |
| `gdb_cmd` | `session_id` 필수, `command` 필수, `timeout` `15` | `output`, `timed_out` |
| `gdb_stop` | `session_id` 필수 | `stopped` |

- 동시에 4개까지 열 수 있다. 다 쓴 세션은 `gdb_stop`으로 닫는다.
- `gdb_cmd`가 시간을 넘기면 실행 중인 프로그램에 인터럽트를 보내고 `timed_out: true`를 돌려준다. 세션은 계속 쓸 수 있다.
- 입력은 파일로 준다: `run < input.bin`. 세션은 서버 프로세스 안에 있어서 서버를 다시 띄우면 사라진다.

### 5-4. 익스플로잇

#### `exploit_template` — pwntools 뼈대 쓰기

| 인자 | 기본값 | 뜻 |
|---|---|---|
| `kind` | 필수 | `ret2win` · `ret2libc` · `fmtstr` · `shellcode` |
| `binary` | 필수 | 대상 바이너리 |
| `offset` | `0` | `crash_offset`에서 얻은 값 |
| `name` | `exploit_<kind>.py` | 저장할 경로 (예: `vuln/exploit.py`) |

결과: `path`, `content`. 스크립트의 `TODO`를 채운 뒤 `exploit_run`으로 돌린다.
스크립트는 `EXE=`, `REMOTE=1 HOST= PORT=`, `GDB=1`, `LIBC=`(ret2libc) 인자를 받는다.

#### `exploit_run` — 익스플로잇 실행

| 인자 | 기본값 | 뜻 |
|---|---|---|
| `script` | 필수 | 실행할 파이썬 스크립트 |
| `target` | `local` | `local` 또는 `host:port` |
| `exe` | `""` | 스크립트에 `EXE=<경로>`로 넘길 바이너리 |
| `timeout` | `30` | 초 |
| `extra_args` | 없음 | 스크립트에 넘길 인자. `LIBC=libc.so.6` 같은 `대문자=값`이나 `대문자` 꼴만 통과한다 |

결과: `returncode`, `signal`, `timed_out`, `stdout`, `stderr`, `flags`.

- `target`이 `host:port`면 스크립트를 `REMOTE=1 HOST=<host> PORT=<port>`로 실행한다.
- `flags`는 출력에서 `PWN_MCP_FLAG_RE`에 맞는 문자열을 모은 것이다. 풀이 결과에 쓸 수 있는 플래그는 이것뿐이다.
- 원격 실행이 통과해야 하는 조건은 [7절](#7-네트워크와-원격-실행)에 있다.

### 5-5. 풀이 진행 (run)

#### `run_start` — run 열기

| 인자 | 기본값 | 뜻 |
|---|---|---|
| `name` | 필수 | 문제명. 산출물이 `work/<name>/`에 간다. 영숫자와 `._-` 외에는 `_`로 바뀐다 |
| `binary` | 필수 | 바이너리 경로 |
| `goal` | `flag` | `flag` · `shell` · `leak` · `analyze` |
| `mode` | `auto` | `auto` · `step` |
| `target` | `""` | 원격 주소 `host:port` |
| `libc` | `""` | libc 경로 |
| `time_budget_min` | `0` | 시간 예산(분). 0이면 없음 |
| `allow_remote` | `false` | 이 run에서 원격 실행을 허용할지. `target`이 없으면 항상 `false` |

결과: `run_id`, `dir`, `run`(run 전체 상태).

#### `run_stage` — 단계 상태 남기기

| 인자 | 기본값 | 뜻 |
|---|---|---|
| `run_id` | 필수 | |
| `stage` | 필수 | 1~8 |
| `status` | `done` | `active` · `done` · `failed` · `skipped` |
| `briefing` | `""` | 그 단계의 브리핑. 패널에서 단계를 누르면 보인다 |

결과: `run`. 도구 호출마다가 아니라 단계가 끝날 때 부른다.

#### `run_hypothesis` — 가설 기록

| 인자 | 기본값 | 뜻 |
|---|---|---|
| `run_id` | 필수 | |
| `text` | 필수 | 가설 (예: `vuln()의 gets로 스택 버퍼 오버플로`) |
| `status` | `testing` | `testing` · `failed` · `confirmed` |
| `reason` | `""` | 실패했거나 맞은 이유 |
| `skill` | `""` | 쓴 플레이북 스킬 |
| `evidence` | `""` | 근거 코드 줄 |

결과: `run`. 같은 `text`로 다시 부르면 그 가설을 고친다.

#### `run_finish` — run 닫기

| 인자 | 기본값 | 뜻 |
|---|---|---|
| `run_id` | 필수 | |
| `status` | 필수 | `success` · `failed` · `aborted` |
| `writeup_md` | `""` | `work/<name>/writeup.md`로 저장 |
| `flag` | `""` | 보고할 플래그. 비우면 감지된 값 중에서 고른다 |
| `summary` | 없음 | `{vuln, protections, technique, key_values, local, remote}` |
| `key_code` | `""` | 핵심 디컴파일 줄. `work/<name>/key_decompile.c`로 저장 |
| `blocked_stage` | `0` | 실패·중단일 때 막힌 단계 |
| `next_steps` | `""` | 실패일 때 다음에 시도할 것 |

결과: `run`. 처리 규칙은 [6절](#6-run과-단계)에 있다.

### 5-6. 디컴파일 (`pwn-mcp:ghidra` 이미지)

Ghidra와 ReVa가 설치된 이미지에서만 등록된다. 바이너리를 처음 다룰 때 가져오기와 자동 분석을 하고,
파일이 바뀌기 전까지 그 결과를 다시 쓴다. 첫 호출은 Ghidra를 띄우느라 10초 넘게 걸린다.

| 도구 | 인자 (기본값) | 하는 일 |
|---|---|---|
| `re_analyze` | `path` 필수 | 미리 가져오기와 분석을 해 둔다. 다른 `re_*` 도구가 알아서 하므로 꼭 부를 필요는 없다 |
| `re_functions` | `path` 필수, `named_only` `true`, `start` `0`, `limit` `100` | 함수 목록(이름, 주소, 크기, 호출 수). `named_only`는 `FUN_xxx` 이름을 숨긴다 |
| `re_decompile` | `path` 필수, `function` 필수, `offset` `1`, `limit` `80`, `with_callees` `false`, `with_disassembly` `false` | 함수 하나를 C로. `function`은 이름이나 주소. 길면 `offset`을 올려 이어 읽는다 |
| `re_xrefs` | `path` 필수, `location` 필수, `direction` `to`, `limit` `50` | 주소·심볼·함수의 참조. `direction`은 `to` · `from` · `both` |
| `re_strings` | `path` 필수, `regex` `""`, `limit` `100`, `with_functions` `true` | 문자열과 그걸 쓰는 함수 |
| `re_imports` | `path` 필수, `library` `""` | 라이브러리별 import |

ReVa의 도구 전체가 필요하면 stdio로 두 번째 서버를 붙일 수 있다.

```bash
claude mcp add --scope user reva -- docker run -i --rm -v "$HOME/ctf:/work" --entrypoint mcp-reva pwn-mcp:ghidra
```

### 5-7. `exec_command` — 셸 명령

| 인자 | 기본값 | 뜻 |
|---|---|---|
| `command` | 필수 | `bash -c`로 실행할 명령. 작업 폴더에서 돈다 |
| `timeout` | `30` | 초 |
| `network` | `false` | `true`면 네트워크를 쓴다 |

결과: `returncode`, `signal`, `timed_out`, `stdout`, `stderr`.

- 전용 도구가 없는 일에 쓴다(`objdump`, `patchelf`, `one_gadget`, `seccomp-tools`, 스크립트 수정).
- `network=true`는 설치와 내려받기용이다(`pip install`, libc 받기).
- 문제 서버에는 여기서 접속하지 않는다. 열려 있는 run의 원격 호스트 이름이 명령에 들어 있으면 `network=true` 호출을 거부한다.

## 6. run과 단계

### 수명

`run_start` → (도구 호출에 `run_id` 전달, 단계마다 `run_stage`) → `run_finish`.

run 상태는 호출마다 `work/<name>/run-<run_id>.json`에 저장된다. 서버를 다시 띄워도 같은 `run_id`로 이어 쓸 수 있다.
run의 `status`는 `running` → `success` · `failed` · `aborted`다.

### 단계와 기본 도구

| # | 단계 | 이 단계가 기본인 도구 |
|---|---|---|
| 1 | 접수 | `run_start`, `upload_url`, `upload_file`, `binary_info` |
| 2 | 리버싱 | `re_*` |
| 3 | 취약점 가설 | `run_hypothesis`(`testing`으로 기록할 때) |
| 4 | 프리미티브 검증 | `run_binary`, `crash_offset`, `gdb_*` |
| 5 | 익스플로잇 작성 | `exploit_template` |
| 6 | 로컬 실행 | `exploit_run` (`target=local`) |
| 7 | 원격 실행 | `exploit_run` (`target=host:port`) |
| 8 | 정리 | `run_finish` |

기본 단계가 없는 도구(`rop_search`, `strings_search`, `read_file`, `list_files`, `download_file`, `exec_command`)는
run의 현재 단계로 기록된다. 다른 단계로 남기려면 `stage=<n>`을 준다(예: 5단계에서 `rop_search` → `stage=5`).

### 단계 상태

| 상태 | 뜻 | 패널 기호 |
|---|---|---|
| `pending` | 아직 안 함 | · |
| `active` | 진행 중 | ▶ |
| `done` | 완료 | ✔ |
| `failed` | 실패 | ✘ |
| `skipped` | 건너뜀 | – |
| `stopped` | 여기서 중단함 | ■ |

- 성공한 도구 호출이 그 단계를 `active`로 만든다. 거부되거나 실패한 호출은 단계를 열지 않는다.
- `run_stage`로 `done` · `failed` · `skipped`를 남긴다.
- `failed`나 `skipped`인 단계는 그 단계의 도구가 다시 성공하면 `active`로 돌아간다. `done`은 그대로다.

### 플래그 규칙

- run의 플래그 목록에는 `exploit_run`의 `flags`에 나온 값만 들어간다. 어디서 나왔는지(`local` 또는 원격 주소)도 같이 남는다.
- `run_finish`의 `flag`에 목록에 없는 값을 주면 거부한다.

```
ValueError: flag was not detected by exploit_run in this run; report only a detected flag (detected: ['flag{test}'])
```

- `flag`를 비우고 `success`로 닫으면 감지된 값 중 하나를 고른다. 원격에서 나온 값이 먼저다.
- 결과의 `flag_source`는 `remote`(원격 실행에서 나온 적이 있음) 또는 `local`(로컬 실행에서만 나옴)이다.
  `local`이면 로컬 플래그 파일의 내용이라 실제 플래그가 아닐 수 있다.

### run_finish가 하는 일

1. `writeup_md`를 `work/<name>/writeup.md`에, `key_code`를 `work/<name>/key_decompile.c`에 쓴다.
   writeup에 다섯 절(문제 정보, 분석, 익스플로잇 전략, 최종 익스플로잇, 실패한 시도) 중 빠진 게 있으면 `warnings`에 적는다.
2. `active`인 단계는 `done`, `pending`인 단계는 `skipped`가 된다.
3. `failed`나 `aborted`로 닫으면 막힌 단계를 표시한다. `blocked_stage`를 안 주면 열려 있었거나 실패한 단계 중
   가장 뒤의 것을 고른다. `failed`면 그 단계가 `failed`, `aborted`면 `stopped`가 된다.
4. `result`를 채운다: `local`, `remote`(그쪽 실행에서 플래그가 나왔는지. `summary`에 값을 주면 그 값),
   `attempts`(`exploit_run` 횟수), `hypotheses`, `confirmed_hypothesis`. `elapsed_s`는 걸린 시간(초)이다.

같은 문제명으로 다시 풀면 `writeup.md`와 `key_decompile.c`는 덮어쓴다. run 기록 파일은 `run_id`별로 남는다.

## 7. 네트워크와 원격 실행

### 로컬 실행은 네트워크가 없다

`run_binary`, `crash_offset`, `gdb_*`, `exploit_run`(local), `exec_command`는 루프백만 있는 네트워크 네임스페이스에서 돈다.
실제 호스트에 닿는 호출은 인자에 드러나는 두 가지뿐이다.

| 호출 | 용도 |
|---|---|
| `exploit_run target=host:port` | 문제 서버에 익스플로잇 실행 |
| `exec_command network=true` | 설치와 내려받기 |

스크립트에 주소를 직접 적어 두고 로컬로 실행하면 연결이 되지 않는다.

- 격리에는 비특권 user namespace가 필요하다. Docker에서는 `--security-opt seccomp=unconfined`다.
- 격리를 못 만드는 환경이면 그냥 실행하고 `_pwn.net`이 `unisolated`가 된다. `PWN_MCP_NET_ISOLATION=require`면 이때 실행을 거부한다.
- 격리된 쪽의 `127.0.0.1`은 컨테이너의 `127.0.0.1`과 다르다. 컨테이너 안에 띄운 문제 서버에는
  `target=127.0.0.1:<port>`로만 닿는다([튜토리얼 7절](tutorial.md#7-원격-대상으로-풀기)).

### 원격 실행이 통과해야 하는 것

`exploit_run target=host:port`는 아래를 차례로 통과해야 실행된다.

| 검사 | 어디서 | 막힐 때 나오는 말 |
|---|---|---|
| run이 원격을 허용하는가 | 서버 | `run <id> does not allow remote execution (allow_remote=false)` |
| run의 target과 같은가 | 서버 | `run <id> targets A, not B` |
| `run_id` 없이 불렀는데, 그 호스트를 금지한 run이 열려 있는가 | 서버 | `run <id> forbids remote execution against …` |
| 허용 목록에 있는가 | 서버 | `<target> is not in PWN_MCP_ALLOWED_TARGETS` |
| 사람이 실행을 허락했는가 | pwn-run 스킬(채팅), pwn-panel mod(확인 창) | — |

- 허용 목록은 `host:port` 전체나 `host`만으로 맞춘다. 비어 있으면 원격 실행은 전부 막힌다.
- 사람의 확인은 `mode`나 권한 모드와 상관없이 실행 때마다 받는다. mod가 없으면 확인 창은 뜨지 않고 스킬의 채팅 확인만 남는다.
- 통과한 호출은 실행되는 동안 네트워크 전체를 쓴다. 대상 하나로만 좁히려면 컨테이너나 VM의 방화벽으로 막는다.

### HTTP 접속 보호

- MCP 요청은 `Authorization: Bearer <토큰>`이 맞아야 한다. 아니면 `401`.
- `/upload/<티켓>`만 토큰 없이 받는다. 티켓은 `upload_url`이 만든 일회용 값이다.
- 포트는 host-only IP나 `127.0.0.1`에만 연다. 통신은 평문 HTTP라 공개 네트워크에 내놓지 않는다.
- 작업 폴더 말고는 호스트 경로를 마운트하지 않는다. Docker 소켓도 마운트하지 않는다.

## 8. pwn-run 스킬

전문은 [`skills/pwn-run/SKILL.md`](../skills/pwn-run/SKILL.md)다.

### 요청 형식

```
/pwn solve <바이너리> [libc=<파일>] [target=<host:port>] [goal=<flag|shell|leak|analyze>]
           [mode=<auto|step>] [budget=<분>] [remote=<allow|deny>] [name=<문제명>]
```

| 인자 | 기본값 | 뜻 |
|---|---|---|
| 바이너리 | 필수 | Claude Code 쪽의 파일 경로 |
| `libc` | 없음 | 같이 받은 libc |
| `target` | 없음 | 원격 주소. 없으면 7단계를 건너뛴다 |
| `goal` | `flag` | `flag` 플래그 읽기 · `shell` 셸 획득 확인 · `leak` 릭까지 · `analyze` 3단계까지 |
| `mode` | `auto` | `auto` 끝까지 진행 · `step` 단계마다 멈추고 묻기 |
| `budget` | 없음 | 시간 예산(분). 넘기면 현재 단계를 마치고 계속할지 묻는다 |
| `remote` | target이 있으면 `allow` | `deny`면 원격 실행을 하지 않는다 |
| `name` | 바이너리 파일명 | 문제명 |

`/pwn`은 패널 mod의 명령이다. mod 없이 쓸 때는 `/pwn-run solve …`로 스킬을 직접 부른다.

### 정해 둔 것

- **브리핑**: 단계가 넘어갈 때만 한다. 진행 표, 2~3줄 요약, 다음 할 일.
- **가설 전환**: 가설이 틀리면 `⚠ 가설 실패 → 다른 가설로 전환: …` 한 줄을 따로 알린다. 같은 가설로 3번 실패하면 버린다.
- **원격 실행**: 실행 직전에 대상 주소와 스크립트 이름을 보여 주고 확인받는다.
- **플래그**: `exploit_run`이 감지한 값만 쓴다. 출처를 `(원격)` 또는 `(로컬 실행 값 — 실제 플래그가 아닐 수 있음)`으로 붙인다.
- **결과**: 채팅에는 요약 한 번(결론, 플래그, 표, writeup 경로). 세부는 패널과 `writeup.md`.
- **writeup**: 문제 정보 · 분석 · 익스플로잇 전략 · 최종 익스플로잇 코드 · 실패한 시도와 배운 점.

### 플레이북 스킬

3단계에서 취약점 종류에 맞는 스킬을 불러 쓴다. 설치는 선택이다. 없으면 그 단계는 스킬 없이 진행된다.

| 상황 | 스킬 | 출처 |
|---|---|---|
| 스택 오버플로, ROP, ret2libc, SROP | `stack-overflow-and-rop` | [yaklang/hack-skills](https://github.com/yaklang/hack-skills) |
| printf 계열에 사용자 입력 | `format-string-exploitation` | 〃 |
| malloc/free, UAF, tcache | `heap-exploitation` | 〃 |
| 카나리, PIE, RELRO 우회 | `binary-protection-bypass` | 〃 |
| 임의 쓰기를 코드 실행으로 | `arbitrary-write-to-rce` | 〃 |
| 그 밖의 경우, 개요 | `ctf-pwn` | [ljagiello/ctf-skills](https://github.com/ljagiello/ctf-skills) |

각 저장소의 스킬 폴더를 `~/.claude/skills/`에 복사한다.

## 9. pwn-panel mod

### 명령

| 명령 | 하는 일 |
|---|---|
| `/pwn solve <바이너리> …` | 패널을 열고 pwn-run 스킬로 풀이를 시작한다 |
| `/pwn panel` | 패널을 연다 |
| `/pwn clear` | 끝난 카드를 지운다 |

`/pwn solve`가 바로 시작되지 않으면 입력창에 `/pwn-run …`이 채워진다. Enter를 누르면 시작한다.

### 카드

run마다 카드가 하나 생긴다.

| 부분 | 내용 |
|---|---|
| 상태 배지 | 진행 중 · 성공 · 실패 · 중단 |
| 플래그 | `exploit_run`이 감지한 값, 출처(원격/로컬), 복사 버튼. 로컬 값이면 경고 문구 |
| 소요 시간 | run을 연 뒤 지난 시간 |
| 단계 타임라인 | 1~8단계의 상태. 누르면 그 단계의 브리핑 |
| 가설 | 가설 목록과 상태 |
| 산출물 | 익스플로잇 스크립트, writeup, 핵심 디컴파일 코드. 경로 복사 |

카드는 최근 30개까지 남고 세션이 바뀌어도 유지된다. 세션 두 개를 같이 써도 서로의 카드를 지우지 않는다.

### 확인 창

실제 호스트에 닿는 호출은 권한 모드와 상관없이 사람에게 묻는다.

- `exploit_run`의 `target`이 `local`이 아닐 때
- `exec_command`가 `network=true`일 때
- 서버가 격리를 못 하는 환경(`_pwn.net`이 `unisolated`)에서, 접속하는 것으로 보이는 `exec_command`. 이때 카드에도 경고가 뜬다

설정이 이미 거부한 호출은 거부로 둔다.

### 서버 고정

패널은 pwn-mcp 도구 이름을 가진 서버 하나의 결과만 읽는다. 기본은 세션에서 처음 응답한 서버다.
플러그인 설정의 `server`에 MCP 서버 이름(`mcp__<이름>__run_start`의 `<이름>`, 이 문서에서는 `pwn`)을 적으면 그 서버만 읽는다.

## 10. 테스트

예제 바이너리를 만든다.

```bash
gcc -w -fno-stack-protector -no-pie -o tests/vuln tests/vuln.c
```

서버를 컨테이너로 띄워 끝에서 끝까지 확인한다(stdio).

```bash
python3 tests/e2e.py tests/vuln stdio docker run -i --rm --cap-add=SYS_PTRACE --security-opt seccomp=unconfined -v "$PWD/work-e2e:/work" pwn-mcp
```

떠 있는 HTTP 서버에 확인한다.

```bash
python3 tests/e2e.py tests/vuln http http://127.0.0.1:8765/mcp "$PWN_MCP_TOKEN"
```

패널 mod를 확인한다.

```bash
claude plugin test mods/pwn-panel
```

`tests/e2e.py`는 호스트에 `pip install mcp==2.3.0`이 필요하다. 마지막 줄이 `E2E OK`면 통과다.
`tests/serve.py <바이너리> [포트]`는 바이너리를 TCP로 내주는 연습용 대상이다.

## 11. 문제 해결

| 증상 | 원인과 조치 |
|---|---|
| 서버가 `http transport needs PWN_MCP_TOKEN (16+ chars)`로 끝난다 | 토큰이 없거나 짧다. `export`한 셸에서 `-e PWN_MCP_TOKEN`으로 넘겼는지 본다 |
| Claude Code에서 서버 연결 실패, `401` | `--header "Authorization: Bearer <토큰>"`의 토큰이 서버와 다르다. `claude mcp remove pwn` 후 다시 추가한다 |
| `upload_url needs the http transport` | stdio 연결이다. 파일을 마운트한 작업 폴더에 직접 복사한다 |
| `the server does not know its own address yet; set PWN_MCP_PUBLIC_URL` | 서버가 자기 주소를 모른다. `-e PWN_MCP_PUBLIC_URL=http://<IP>:8765`를 준다 |
| 업로드가 `404 unknown or expired upload URL` | 주소를 이미 썼거나 10분이 지났다. `upload_url`을 다시 부른다 |
| 업로드가 `413` | `PWN_MCP_MAX_UPLOAD`보다 크다 |
| 업로드 주소가 호스트에서 닿지 않는다 | 서버가 프록시 뒤에 있다. `PWN_MCP_PUBLIC_URL`을 바깥에서 보이는 주소로 지정한다 |
| `… is not in PWN_MCP_ALLOWED_TARGETS` | 허용 목록에 대상을 넣고 컨테이너를 다시 띄운다 |
| `run … does not allow remote execution` | `target` 없이 열었거나 `remote=deny`다. `target`을 주고 다시 시작한다 |
| `… is a run's remote target; reach it with exploit_run` | `exec_command`로 문제 서버에 접속하려 했다. `exploit_run target=`을 쓴다 |
| `exec_command`에서 `pip install`이나 `curl`이 실패한다 | 기본이 네트워크 없음이다. `network=true`로 부른다 |
| `_pwn.net`이 `unisolated` | user namespace를 못 만든다. `--security-opt seccomp=unconfined`를 줬는지 본다 |
| `network isolation is required but unavailable` | `PWN_MCP_NET_ISOLATION=require`인데 격리를 못 만든다. 위와 같다 |
| `re_*` 도구가 목록에 없다 | 기본 이미지다. `pwn-mcp:ghidra`로 띄운다. `PWN_MCP_REVA=off`가 아닌지도 본다 |
| 첫 `re_*` 호출이 오래 걸린다 | Ghidra 기동과 분석 때문이다. 큰 바이너리는 더 걸린다(상한은 `PWN_MCP_REVA_ANALYZE_TIMEOUT`) |
| `crash_offset`의 `offset`이 `-1` | 패턴이 리턴 주소에 닿지 않았다. `length`를 늘리거나 `prefix_text`로 입력 지점까지 간다. 카나리가 있으면 이 방법으로는 안 된다 |
| `at most 4 gdb sessions` | 안 쓰는 세션을 `gdb_stop`으로 닫는다 |
| gdb가 프로그램을 실행하지 못한다 | `--cap-add=SYS_PTRACE`와 `--security-opt seccomp=unconfined`를 줬는지 본다 |
| `unknown run_id …` | 그 run의 기록 파일이 작업 폴더에 없다. `run_start`로 새로 연다 |
| `flag was not detected by exploit_run in this run` | 감지되지 않은 플래그를 넘겼다. `flag`를 비우거나 `exploit_run`의 `flags`에 나온 값을 쓴다 |
| `flags`에 엉뚱한 문자열이 섞인다 | `PWN_MCP_FLAG_RE`를 대회 형식으로 좁힌다 |
| `~/ctf`의 파일을 지우거나 고칠 수 없다 | 컨테이너가 root로 만든 파일이다. `sudo`를 쓴다 |
| 패널에 카드가 안 생긴다 | 도구 호출에 `run_id`를 넘겼는지, 플러그인 설정의 `server`가 실제 서버 이름과 같은지 본다 |

## 12. 알려진 한계

- **실제 세션 검증**: 서버 도구는 컨테이너에서 끝에서 끝까지 확인했다. `/pwn solve`와 패널은 mod 테스트로만 확인했고,
  pwn-mcp를 붙인 실제 Claude Code 세션에서는 아직 돌려 보지 않았다.
- **격리 범위**: 네트워크 격리는 user namespace가 되는 환경에서만 된다. 원격 실행과 `network=true` 호출은 실행 동안 네트워크 전체를 쓴다.
- **확인 창**: mod가 없으면 원격 실행 전 확인은 스킬의 채팅 확인과 서버 규칙만 남는다.
- **산출물 덮어쓰기**: 같은 문제명으로 다시 풀면 `writeup.md`와 `key_decompile.c`가 덮인다.
- **stdio의 큰 파일**: 작업 폴더를 마운트하지 않은 stdio 연결에는 큰 파일을 넣을 방법이 `upload_file`뿐이다. 폴더를 마운트해서 쓴다.
- **패널의 스크립트 표시**: 카드에 보이는 익스플로잇 코드는 `exploit_template`이 만든 뼈대다. 고친 뒤의 내용은 파일에서 본다.
- **`crash_offset`**: 표준 입력으로 받는 x86/x86-64 스택 오버플로만 다룬다.
- **템플릿**: `ret2win`, `ret2libc`, `fmtstr`, `shellcode` 네 가지다. 힙이나 커널 문제는 스크립트를 직접 쓴다.
