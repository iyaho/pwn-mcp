---
name: pwn-run
description: CTF pwn 문제를 pwn-mcp 도구로 처음부터 끝까지 푸는 진행 절차. "/pwn solve <바이너리> ...", "/pwn-run solve ...", 또는 pwn 문제를 풀어 달라는 요청(바이너리 + 선택적 libc·원격 주소)에서 사용. 8단계 진행, 단계 전환 때만 브리핑, 원격 실행 전 확인, 감지된 플래그만 보고, writeup 저장까지 정한다.
---

# pwn-run: CTF pwn 풀이 흐름

pwn-mcp(MCP 서버, 도구 이름은 `mcp__<서버명>__<도구>`)로 문제 하나를 푼다. 서버 이름은 설치마다 다르니
`run_start`가 있는 서버를 쓴다. 기법 세부는 이 스킬이 아니라 3단계에서 고른 플레이북 스킬이 맡는다.

## 1. 요청 형식

```
/pwn solve <바이너리> [libc=<파일>] [target=<host:port>] [goal=<flag|shell|leak|analyze>]
           [mode=<auto|step>] [budget=<분>] [remote=<allow|deny>] [name=<문제명>]
```

| 인자 | 기본값 | 뜻 |
|---|---|---|
| 바이너리 | (필수) | 로컬 경로. 업로드 대상 |
| libc | 없음 | 같이 받은 libc. 있으면 업로드하고 ret2libc 계산에 쓴다 |
| target | 없음 | 원격 주소. 없으면 7단계는 건너뜀 |
| goal | flag | flag = 플래그 읽기, shell = 셸 획득 확인, leak = 주소/카나리 릭까지만, analyze = 3단계까지만 |
| mode | auto | auto = 끝까지 진행, step = 단계마다 멈추고 확인받기 |
| budget | 없음 | 시간 예산(분). `_pwn.over_budget`이 true가 되면 현재 단계를 마치고 멈춰서 계속할지 묻는다 |
| remote | target이 있으면 allow | deny면 원격 실행을 아예 하지 않는다. allow여도 **실행 전 확인은 매번** 받는다 |
| name | 바이너리 파일명 | 문제명. 산출물은 VM의 `work/<문제명>/` |

빠진 필수 값이 있으면 그것만 묻는다. 나머지는 기본값으로 진행하고 첫 브리핑에 적는다.

## 2. run_id와 stage

- 요청을 받으면 가장 먼저 `run_start(name, binary, goal, mode, target, libc, time_budget_min, allow_remote)`를
  호출해 `run_id`를 받는다.
- **이후 모든 pwn-mcp 도구 호출에 `run_id`를 넘긴다.** 결과마다 `_pwn {run_id, stage, tool, ok, ...}`가 붙고,
  진행 패널이 이걸 읽어 갱신한다. stage는 도구별 기본값이 있다(아래 표). 기본값과 다른 단계에서 쓰면
  `stage=<n>`을 같이 넘긴다(예: 5단계에서 rop_search → `stage=5`).
- 단계가 끝날 때 `run_stage(run_id, stage, status, briefing)`로 상태(done/failed/skipped)와 브리핑을 남긴다.
  채팅 브리핑과 같은 내용을 넣는다. 실패로 남긴 단계는 그 단계의 도구를 다시 쓰면 자동으로 다시 열리니,
  재시도가 끝나면 `run_stage`로 결과를 다시 남긴다.
- 가설은 `run_hypothesis(run_id, text, status, reason, skill, evidence)`로 기록한다(testing → failed/confirmed).

## 3. 진행 단계

| # | 단계 | 도구 (기본 stage) | 끝날 때 확인할 것 |
|---|---|---|---|
| 1 | 접수 | run_start, upload_url (또는 마운트된 작업 폴더), binary_info | 아키텍처, 보호기법(NX·PIE·Canary·RELRO), 위험 import |
| 2 | 리버싱 | re_functions, re_decompile, re_xrefs, re_strings (Ghidra 없는 이미지면 strings_search·exec_command의 objdump) | 핵심 함수, 입력이 들어오는 경로 |
| 3 | 취약점 가설 | run_hypothesis + 플레이북 스킬 선택 | 취약점 종류와 근거 코드 줄 |
| 4 | 프리미티브 검증 | crash_offset, run_binary, gdb_start/gdb_cmd/gdb_stop | 오프셋, 릭 성공 여부 |
| 5 | 익스플로잇 작성 | exploit_template (+ rop_search, exec_command로 스크립트 수정) | 사용한 기법과 체인 구성 |
| 6 | 로컬 실행 | exploit_run target=local | 성공/실패와 원인 |
| 7 | 원격 실행 | exploit_run target=<host:port> | 플래그 |
| 8 | 정리 | run_finish | 결과 출력, writeup 저장 |

### 단계별 규칙

1. **접수**: `run_start` 결과의 `dir`(= `<문제명>`) 아래에 파일을 둔다. 바이너리와 libc는 **절대 base64로
   붙여 넣지 않는다**(내용이 대화를 통째로 지나가서 실제 문제 파일 크기에서는 불가능하다).
   - HTTP 연결: `upload_url(name="<dir>/<파일명>")`로 일회용 URL을 받고, 로컬에서 Bash로
     `curl -sS -T <로컬 파일> '<url>'`을 실행한다. 파일마다 URL을 새로 받는다(1회용, 10분).
   - stdio 연결(작업 폴더 마운트): 마운트된 폴더의 `<dir>/`에 파일을 복사한다. `upload_url`이
     "http transport"가 필요하다고 답하면 이 경우다.
   - `upload_file`은 몇 KB짜리 텍스트(패치한 스크립트 등)에만 쓴다.
2. **리버싱**: main부터 입력 함수(read/gets/scanf/fgets/printf)를 따라간다. 핵심 함수의 디컴파일 몇 줄은
   8단계 `key_code`에 쓰니 기억해 둔다.
3. **취약점 가설**: 근거 코드 줄을 짚고 가설을 하나씩 세운다. 맞는 플레이북을 Skill로 불러 쓴다:
   - 스택 버퍼 오버플로, ROP, ret2libc, SROP → `stack-overflow-and-rop`
   - printf 계열에 사용자 입력 → `format-string-exploitation`
   - malloc/free, UAF, double free, tcache → `heap-exploitation`
   - 보호기법 우회(카나리, PIE, RELRO) → `binary-protection-bypass`
   - 임의 쓰기를 코드 실행으로 → `arbitrary-write-to-rce`
   - 그 밖의 경우나 개요 → `ctf-pwn`
   goal=analyze면 여기서 8단계로 넘어간다.
4. **프리미티브 검증**: 오프셋·릭을 실제 실행으로 확인한다. 추측한 값으로 5단계에 가지 않는다.
   goal=leak이면 릭 확인 후 8단계로 간다.
5. **익스플로잇 작성**: `exploit_template(..., name="<dir>/exploit.py")`로 뼈대를 만들고 TODO를 채운다.
   스크립트도 `<dir>/` 아래에 둬야 다른 문제의 파일과 섞이지 않는다.
6. **로컬 실행**: `exploit_run`(local). 실패하면 원인을 출력에서 찾아 4~5단계로 돌아간다.
   같은 가설로 3번 실패하면 가설을 버린다.
7. **원격 실행**: target이 없거나 remote=deny면 `run_stage(..., 7, "skipped")`.
   **mode와 상관없이 실행 직전에 반드시 사용자에게 확인을 받는다**(대상 주소와 스크립트 이름을 보여 주고
   예/아니오). 거절하면 건너뛴다. 진행 패널 mod가 있으면 이 호출에 확인 창도 따로 뜬다.
8. **정리**: writeup을 쓰고 `run_finish`를 호출한 뒤 결과를 출력한다(아래 4·5절).

### 네트워크

- pwn-mcp의 로컬 실행(run_binary, gdb, exploit_run local, exec_command)은 네트워크 없이 돈다(루프백만 됨).
  실제 호스트에 닿는 방법은 두 가지뿐이고, 둘 다 사용자 확인 대상이다:
  `exploit_run target=<host:port>`(7단계)와 `exec_command network=true`(pip install, libc 내려받기 같은 설치·다운로드 전용).
- 문제 서버에는 `exploit_run`의 target으로만 접속한다. 스크립트에 주소를 직접 적거나 `exec_command`로
  nc·스크립트를 돌려 접속하지 않는다(로컬 실행에서는 연결 자체가 안 된다).
- 결과의 `_pwn.net`이 `unisolated`면 그 서버는 격리를 못 하는 환경이다. 첫 브리핑에 한 줄로 알리고,
  위 규칙을 더 엄격히 지킨다.

### mode

- **auto**: 7단계 확인을 빼고 멈추지 않는다. 브리핑만 남기고 다음 단계로 간다.
- **step**: 단계 브리핑 뒤에 멈추고 "다음 단계로 갈까?"를 묻는다. 답이 오면 이어간다.

## 4. 브리핑 규칙

- 도구 호출마다가 아니라 **단계가 넘어갈 때만** 브리핑한다. 같은 단계 안의 도구 호출은 조용히 진행한다.
- 형식(status-update 스타일): 진행 표 + 2~3줄 요약 + 다음 할 일.

```
| 1 접수 | 2 리버싱 | 3 가설 | 4 검증 | 5 작성 | 6 로컬 | 7 원격 | 8 정리 |
|---|---|---|---|---|---|---|---|
| ✔ | ✔ | ▶ | · | · | · | · | · |

vuln()이 gets로 32바이트 버퍼에 입력을 받음. NX만 켜져 있고 PIE·카나리 없음.
win() 함수가 flag를 출력함.
다음: crash_offset으로 리턴 주소 오프셋 확인
```

  기호: ✔ 완료, ✘ 실패, ▶ 진행 중, – 건너뜀, · 대기.
- 가설이 틀리면 브리핑과 별도로 한 줄 알린다:
  `⚠ 가설 실패 → 다른 가설로 전환: <이전 가설> (<실패 이유>) → <새 가설>`
  그리고 `run_hypothesis(..., status="failed", reason=...)` 후 새 가설을 `testing`으로 기록한다.

## 5. 결과 형식

### writeup (8단계, run_finish의 writeup_md)

`work/<문제명>/writeup.md`로 저장된다. 다음 다섯 절을 이 제목 그대로 쓴다:

```markdown
# <문제명> writeup
## 1. 문제 정보
바이너리, 보호기법, 대상(로컬/원격 주소)
## 2. 분석
핵심 디컴파일 코드 몇 줄(코드 블록) + 취약점 설명
## 3. 익스플로잇 전략
이 기법을 고른 이유
## 4. 최종 익스플로잇 코드
(스크립트 전체, read_file로 읽어서. download_file은 base64라 쓰지 않는다)
## 5. 실패한 시도와 배운 점
가설별 실패 이유, 다음에 쓸 교훈
```

`run_finish(run_id, status, writeup_md, flag, summary, key_code, blocked_stage, next_steps)`:
- status: success / failed / aborted(사용자가 멈춤)
- flag: **exploit_run 결과의 `flags`에 실제로 나온 값만**. 비워 두면 서버가 감지된 값을 고른다(원격에서
  나온 값 우선). 감지되지 않은 값은 서버가 거부한다. 추측한 플래그는 어디에도 쓰지 않는다.
- 결과의 `flag_source`가 `local`이면 그 값은 로컬 플래그 파일 내용이라 실제 플래그가 아닐 수 있다.
  요약에 반드시 그렇게 표시한다.
- summary: `{vuln, protections, technique, key_values, local, remote}` (goal이 shell/leak이면 local/remote 성공 여부를 직접 넣는다)
- key_code: 2단계에서 짚은 핵심 디컴파일 줄
- 실패면 blocked_stage(막힌 단계 번호)와 next_steps. blocked_stage를 비우면 서버가 열려 있던 마지막
  단계를 막힌 단계로 본다. 중단(aborted)이면 그 단계가 "중단"으로 표시된다.

### 채팅 요약 (끝날 때 한 번만)

성공:

```
✅ <문제명> — 풀이 성공 (로컬 ✔ / 원격 ✔)   소요 <시간>
플래그: <exploit_run이 감지한 값> (원격)

| 항목 | 내용 |
|---|---|
| 취약점 | 종류와 위치 |
| 보호기법 | NX · PIE · Canary · RELRO |
| 기법 | 사용한 익스플로잇 기법 |
| 핵심 값 | offset, 주요 주소, 가젯 |
| 시도 | 가설 n개 중 m번째에 성공, 실행 k회 |

다음: work/<문제명>/writeup.md
```

- 로컬/원격 표시는 run_finish 결과의 `result.local`/`result.remote`를 따른다. 원격을 건너뛰었으면 `원격 –`.
- 소요 시간은 `elapsed_s`, 시도는 `result.hypotheses`·`result.confirmed_hypothesis`·`result.attempts`.
- 플래그 줄 끝에 출처를 쓴다: `flag_source`가 remote면 `(원격)`, local이면
  `(로컬 실행 값 — 실제 플래그가 아닐 수 있음)`.
- 플래그가 감지되지 않았으면(goal=shell/leak/analyze 등) 플래그 줄에 `(감지 안 됨)`이라고 쓴다.

실패:

```
❌ 실패 (<n>단계에서 막힘) — <문제명>   소요 <시간>
(위 표)
시도한 가설:
1. <가설> — <실패 이유>
2. ...
마지막으로 확인된 사실: <검증된 값·관찰>
다음에 시도할 것: <next_steps>
다음: work/<문제명>/writeup.md
```

- 채팅에는 결론과 핵심 값만 짧게 쓴다. 세부 과정은 run_stage 브리핑(패널)과 writeup 파일에 둔다.
