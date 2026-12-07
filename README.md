# pwn-mcp (프로토타입)

CTF pwn 도구를 샌드박스(Docker 컨테이너) 안에서 실행해주는 MCP 서버.
기법 판단은 Claude 쪽 스킬(`ctf-pwn`, `heap-exploitation` 등)이 맡고, 이 서버는 실제 실행만 맡는다.

## 도구

| 그룹 | 도구 |
|---|---|
| 파일 | `upload_file`, `download_file`, `list_files` |
| 정적 분석 | `binary_info` (checksec·심볼·위험 import), `rop_search`, `strings_search` |
| 동적 실행 | `run_binary`, `crash_offset` (cyclic + gdb로 RIP 오프셋), `gdb_start` / `gdb_cmd` / `gdb_stop` |
| 익스플로잇 | `exploit_template` (ret2win · ret2libc · fmtstr · shellcode), `exploit_run` (플래그 자동 감지) |
| 예외 처리용 | `exec_command` — 컨테이너 안 셸, 작업 폴더에서 실행 |

모든 경로는 작업 폴더(`/work`) 안으로만 풀린다. 실행에는 타임아웃이 걸리고 시간 초과 시 프로세스 그룹째 종료된다.
디컴파일은 ReVa(Ghidra MCP)를 두 번째 서버로 붙여서 쓴다 (아래 참고).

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

### ReVa (디컴파일) 붙이기

`pwn-mcp:ghidra` 이미지로, 같은 작업 폴더를 마운트해서 두 번째 서버로 등록한다.
`--tool-group core-analysis`로 필요한 도구만 켜서 컨텍스트를 아낀다.

```bash
claude mcp add --scope user reva -- docker run -i --rm -v "$HOME/ctf:/work" --entrypoint mcp-reva pwn-mcp:ghidra --tool-group core-analysis
```

현재 ReVa는 stdio만 지원해서 B 방식(HTTP)으로는 아직 붙일 수 없다. 다음 단계 과제.

## 환경 변수

| 이름 | 기본값 | 설명 |
|---|---|---|
| `PWN_MCP_WORKDIR` | `./work` (이미지: `/work`) | 작업 폴더 |
| `PWN_MCP_TOKEN` | — | HTTP 모드 Bearer 토큰 (16자 이상 필수) |
| `PWN_MCP_ALLOWED_TARGETS` | 비어 있음 | `exploit_run` 원격 대상 허용 목록 (`host` 또는 `host:port`, 쉼표 구분) |
| `PWN_MCP_FLAG_RE` | `xxx{...}` 형태 | 플래그 감지 정규식 |
| `PWN_MCP_MAX_TIMEOUT` | `300` | 도구 실행 최대 시간(초) |
| `PWN_MCP_MAX_OUTPUT` | `20000` | 출력 최대 길이(문자) |

## 보안 메모

- 격리는 컨테이너가 맡는다. 작업 폴더 외의 호스트 경로와 Docker 소켓은 절대 마운트하지 않는다.
- `PWN_MCP_ALLOWED_TARGETS`는 `exploit_run`의 대상 인자만 검사한다. 스크립트나 `exec_command`가 직접 다른 곳으로 접속하는 건
  막지 못하므로, 실제 차단은 컨테이너 네트워크 설정(방화벽, 전용 네트워크)으로 해야 한다.
- HTTP 모드는 Bearer 토큰으로 보호한다. 토큰 없이는 401. 포트는 host-only IP에만 연다.

## 테스트

```bash
gcc -w -fno-stack-protector -no-pie -o tests/vuln tests/vuln.c
```

```bash
python3 tests/e2e.py tests/vuln stdio docker run -i --rm --cap-add=SYS_PTRACE --security-opt seccomp=unconfined -v "$PWD/work-e2e:/work" pwn-mcp
```

업로드 → `binary_info` → `crash_offset`(=40) → gdb 세션 → ret2win 템플릿 → `exploit_run`에서 `flag{test}` 감지,
원격 허용 목록과 경로 탈출 차단까지 확인한다. HTTP 모드는 `tests/e2e.py tests/vuln http <URL> <TOKEN>`.
