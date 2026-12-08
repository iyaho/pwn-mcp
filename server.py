#!/usr/bin/env python3
"""pwn-mcp: an MCP server that runs CTF pwn tooling inside a sandbox (container or VM).

Transports:
  stdio  - for a Claude Code running on the same machine (docker run -i ...)
  http   - for a Claude Code on another machine; requires PWN_MCP_TOKEN (Bearer auth)

Every file argument is resolved inside PWN_MCP_WORKDIR; nothing outside it is read or written.
"""
from __future__ import annotations

import argparse
import base64
import hmac
import os
import re
import secrets
import shlex
import signal
import subprocess
import threading
import time
import uuid
from pathlib import Path

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

import runs

WORK = Path(os.environ.get("PWN_MCP_WORKDIR", "./work")).resolve()
WORK.mkdir(parents=True, exist_ok=True)
MAX_OUT = int(os.environ.get("PWN_MCP_MAX_OUTPUT", "20000"))
MAX_TIMEOUT = int(os.environ.get("PWN_MCP_MAX_TIMEOUT", "300"))
FLAG_RE = re.compile(os.environ.get("PWN_MCP_FLAG_RE", r"[A-Za-z0-9_]{2,24}\{[^}\n]{1,200}\}"))
ALLOWED_TARGETS = {t.strip() for t in os.environ.get("PWN_MCP_ALLOWED_TARGETS", "").split(",") if t.strip()}
MAX_GDB_SESSIONS = 4
MAX_UPLOAD = int(os.environ.get("PWN_MCP_MAX_UPLOAD", str(512 << 20)))
UPLOAD_TTL = 600  # seconds an upload URL stays valid
RUNS = runs.RunStore(WORK)

mcp = MCPServer(
    "pwn-mcp",
    instructions=(
        "CTF binary exploitation tools running in a sandbox. Get challenge files in with upload_url "
        "(curl from the client; never paste a binary as base64), "
        "triage with binary_info, read code with the re_* decompiler tools (when Ghidra is installed), "
        "find offsets with crash_offset, debug with gdb_*, then write an exploit "
        "(exploit_template) and run it with exploit_run. Use exec only for what no other tool covers. "
        "Paths are relative to the sandbox work directory. For a whole solve, open a run with run_start and "
        "pass its run_id to every call; results then carry _pwn {run_id, stage} for progress tracking."
    ),
)


# ---------------------------------------------------------------- helpers
def tool(fn):
    """Register fn as an MCP tool that also takes run_id/stage and tags its result with `_pwn`.

    run_id ties the call to a run from run_start; stage (1-8) overrides the tool's default stage.
    Failures go back to the model with their reason, and carry the same `_pwn` block as text."""
    import functools
    import inspect
    import json
    import time

    name = fn.__name__
    sig = inspect.signature(fn, eval_str=True)
    own = {"run_id", "stage"} & set(sig.parameters)  # run_* tools take these as their own arguments
    params = [p for p in sig.parameters.values() if p.name not in ("run_id", "stage")]
    params += [sig.parameters[n] if n in own else inspect.Parameter(n, inspect.Parameter.KEYWORD_ONLY,
                                                                    default=d, annotation=t)
               for n, d, t in (("run_id", "", str), ("stage", 0, int)) if name != "run_start"]
    params.sort(key=lambda p: p.default is not inspect.Parameter.empty)  # required ones first

    @functools.wraps(fn)
    def wrapper(**kw):
        t0 = time.monotonic()
        run_id, stage = kw.get("run_id") or None, kw.get("stage") or 0
        args = {k: v for k, v in kw.items() if k in sig.parameters}
        cur, result, err = None, None, None
        _call.net = None
        try:
            if run_id:
                cur = RUNS.get(run_id)["stage"]
            if name == "exploit_run" and args.get("target", "local") != "local":
                RUNS.check_remote(run_id, args["target"])
            result = fn(**args)
        except ToolError as e:
            err = e
        except Exception as e:  # noqa: BLE001 - every failure goes back to the model as text
            err = ToolError(f"{type(e).__name__}: {e}")
        st = stage or runs.stage_for(name, args, cur)
        if isinstance(result, dict) and result.get("run_id"):  # run_start made the run
            run_id = run_id or result["run_id"]
            st = st if name != "run_start" else 1
        ms = int((time.monotonic() - t0) * 1000)
        if run_id and not own and not (err and cur is None):
            RUNS.record(run_id, name, st, err is None, ms, args, result)
        try:
            meta = RUNS.meta(run_id, name, st, err is None, ms)
        except (KeyError, ValueError):
            meta = RUNS.meta(None, name, st, err is None, ms)
        if _call.net:  # off: ran without network; on: had it by request; unisolated: could not be cut off
            meta["net"] = _call.net
        if err is not None:
            raise ToolError(f"{err}\n_pwn={json.dumps(meta, ensure_ascii=False)}") from err
        if not isinstance(result, dict):
            result = {"result": result}
        return {**result, "_pwn": meta}

    params = [p.replace(kind=inspect.Parameter.KEYWORD_ONLY) for p in params]
    wrapper.__signature__ = sig.replace(parameters=params, return_annotation=dict)
    wrapper.__annotations__ = {**{p.name: p.annotation for p in params}, "return": dict}
    return mcp.tool()(wrapper)


def wpath(p: str, must_exist: bool = True) -> Path:
    """Resolve p inside WORK; refuse anything that escapes it."""
    path = (WORK / p).resolve() if not os.path.isabs(p) else Path(p).resolve()
    if path != WORK and WORK not in path.parents:
        raise ValueError(f"path {p!r} is outside the work directory")
    if must_exist and not path.exists():
        raise FileNotFoundError(f"{p} does not exist in the work directory")
    return path


def rel(path: Path) -> str:
    return str(path.relative_to(WORK))


def clip(data: bytes | str) -> str:
    text = data.decode("utf-8", "backslashreplace") if isinstance(data, bytes) else data
    if len(text) <= MAX_OUT:
        return text
    half = MAX_OUT // 2
    return f"{text[:half]}\n... [{len(text) - MAX_OUT} chars cut] ...\n{text[-half:]}"


def _limits() -> None:
    import resource
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_FSIZE, (256 << 20, 256 << 20))


# ---------------------------------------------------------------- network isolation
# Everything pwn-mcp runs locally (binaries, gdb, local exploit runs, exec_command) runs in one shared
# network namespace that has only a loopback interface. Reaching a real host then takes a call that asks
# for the network in its arguments (exploit_run target=host:port, exec_command network=true), which a
# client can see and put to a person. Needs unprivileged user namespaces (in Docker:
# --security-opt seccomp=unconfined); where they are missing, calls run with the network and say so.
NET_ISOLATION = os.environ.get("PWN_MCP_NET_ISOLATION", "auto")  # auto | off | require
_HOLDER_SRC = (
    "import fcntl,socket,struct,signal\n"
    "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n"
    "f=struct.unpack('16sH22x',fcntl.ioctl(s,0x8913,struct.pack('16sH22x',b'lo',0)))[1]\n"  # SIOCGIFFLAGS
    "fcntl.ioctl(s,0x8914,struct.pack('16sH22x',b'lo',f|1))\n"                              # SIOCSIFFLAGS: lo up
    "print('ok',flush=True)\nsignal.pause()\n"
)
_holder: subprocess.Popen | None = None
_holder_lock = threading.Lock()
_isolation_off: str | None = None if NET_ISOLATION != "off" else "PWN_MCP_NET_ISOLATION=off"
_call = threading.local()  # .net: what network the current tool call's processes had


def offline_prefix() -> list[str]:
    """The argv prefix that runs a command in the no-network namespace; [] where it cannot be made."""
    global _holder, _isolation_off
    with _holder_lock:
        if _isolation_off:
            return []
        if _holder is None or _holder.poll() is not None:
            try:
                h = subprocess.Popen(["unshare", "-rn", "python3", "-c", _HOLDER_SRC], stdin=subprocess.DEVNULL,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
                import select
                ready = select.select([h.stdout], [], [], 15)[0] and h.stdout.readline().strip() == b"ok"
                prefix = ["nsenter", "-t", str(h.pid), "-U", "-n", "--preserve-credentials", "--"]
                if not ready or subprocess.run([*prefix, "true"], capture_output=True, timeout=15).returncode != 0:
                    h.kill()
                    raise OSError((h.stderr.read() or b"namespace not usable").decode(errors="replace").strip()[:200])
                _holder = h
            except (OSError, subprocess.SubprocessError) as e:
                _isolation_off = f"no network namespace: {e}"
                return []
        return ["nsenter", "-t", str(_holder.pid), "-U", "-n", "--preserve-credentials", "--"]


def sandboxed(argv: list[str], network: bool) -> list[str]:
    """argv as it should run: offline unless network is asked for. Notes the outcome for `_pwn.net`."""
    if network:
        _call.net = "on"
        return argv
    prefix = offline_prefix()
    if not prefix and NET_ISOLATION == "require":
        raise RuntimeError(f"network isolation is required but unavailable ({_isolation_off})")
    _call.net = "off" if prefix else "unisolated"
    return prefix + argv


def run_proc(argv: list[str], *, stdin: bytes | None = None, timeout: int = 10, env: dict | None = None,
             network: bool = False) -> dict:
    """Run argv in WORK with a timeout, offline unless network; kill the whole process group on timeout."""
    timeout = max(1, min(timeout, MAX_TIMEOUT))
    proc = subprocess.Popen(
        sandboxed(argv, network), cwd=WORK, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        start_new_session=True, preexec_fn=_limits, env={**os.environ, **(env or {})},
    )
    timed_out = False
    try:
        out, err = proc.communicate(stdin, timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(proc.pid, signal.SIGKILL)
        out, err = proc.communicate()
    rc = proc.returncode
    return {
        "returncode": rc,
        "signal": signal.Signals(-rc).name if rc is not None and rc < 0 else None,
        "timed_out": timed_out,
        "stdout": clip(out),
        "stderr": clip(err),
    }


def input_bytes(text: str | None, hex_data: str | None) -> bytes:
    if hex_data:
        return bytes.fromhex(hex_data)
    return (text or "").encode("latin-1", "backslashreplace")


# ---------------------------------------------------------------- files
@tool
def upload_file(name: str, content_b64: str, executable: bool = True) -> dict:
    """Write a small file (base64 content) into the work directory. The content passes through the
    conversation, so keep it to a few KB (a script, a patch). For binaries and libcs use upload_url
    (http transport) or put the file in the mounted work folder (stdio)."""
    path = wpath(name, must_exist=False)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(base64.b64decode(content_b64))
    if executable:
        path.chmod(0o755)
    return {"path": rel(path), "size": path.stat().st_size}


# One-time upload URLs: the client machine sends the file straight to this server with curl, so a
# binary's bytes never pass through the model. The ticket in the URL is the credential (no Bearer).
HTTP = {"on": False, "base": os.environ.get("PWN_MCP_PUBLIC_URL", "").rstrip("/")}
_tickets: dict[str, dict] = {}
_tickets_lock = threading.Lock()


@tool
def upload_url(name: str, executable: bool = True) -> dict:
    """Get a one-time URL for uploading a file (challenge binary, libc) from the client machine straight
    into the work directory as `name`. Then run on the client: curl -sS -T <local file> '<url>'
    The URL works once and expires in 10 minutes. http transport only."""
    if not HTTP["on"]:
        raise RuntimeError("upload_url needs the http transport; in stdio mode put the file in the mounted "
                           "work folder, or use upload_file for a small file")
    if not HTTP["base"]:
        raise RuntimeError("the server does not know its own address yet; set PWN_MCP_PUBLIC_URL")
    path = wpath(name, must_exist=False)
    ticket = secrets.token_urlsafe(32)
    now = time.time()
    with _tickets_lock:
        for k in [k for k, t in _tickets.items() if t["expires"] < now]:
            del _tickets[k]
        _tickets[ticket] = {"path": str(path), "executable": executable, "expires": now + UPLOAD_TTL}
    url = f"{HTTP['base']}/upload/{ticket}"
    return {"url": url, "method": "PUT", "path": rel(path), "expires_s": UPLOAD_TTL, "max_bytes": MAX_UPLOAD,
            "curl": f"curl -sS -T <local file> '{url}'"}


async def upload_endpoint(scope, receive, send):
    """PUT /upload/<ticket>: stream the request body into the ticket's file."""
    from starlette.requests import Request
    from starlette.responses import JSONResponse

    async def reply(status: int, body: dict):
        await JSONResponse(body, status_code=status)(scope, receive, send)

    if scope["method"] not in ("PUT", "POST"):
        return await reply(405, {"error": "use PUT"})
    with _tickets_lock:
        t = _tickets.pop(scope["path"].rsplit("/", 1)[-1], None)
    if not t or t["expires"] < time.time():
        return await reply(404, {"error": "unknown or expired upload URL; ask for a new one with upload_url"})
    dest = Path(t["path"])
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(dest.name + ".part")
    size = 0
    with open(tmp, "wb") as f:
        async for chunk in Request(scope, receive).stream():
            size += len(chunk)
            if size > MAX_UPLOAD:
                break
            f.write(chunk)
    if size > MAX_UPLOAD:
        tmp.unlink(missing_ok=True)
        return await reply(413, {"error": f"file is larger than {MAX_UPLOAD} bytes"})
    tmp.replace(dest)
    if t["executable"]:
        dest.chmod(0o755)
    await reply(200, {"path": rel(dest), "size": size})


@tool
def read_file(path: str, offset: int = 0, max_chars: int = 20000) -> dict:
    """Read a text file from the work directory as text (an exploit script, a writeup, a log).
    A long file comes in pages: raise offset to read on."""
    p = wpath(path)
    if p.stat().st_size > 8 << 20:
        raise ValueError("file is larger than 8 MB; read part of it with exec_command (head, sed -n)")
    text = p.read_text(errors="backslashreplace")
    chunk = text[max(0, offset):max(0, offset) + max(1, min(max_chars, MAX_OUT))]
    return {"path": rel(p), "total_chars": len(text), "offset": max(0, offset),
            "truncated": max(0, offset) + len(chunk) < len(text), "content": chunk}


@tool
def download_file(path: str, max_bytes: int = 1 << 20) -> dict:
    """Read a file from the work directory as base64 (truncated to max_bytes). For a text file use
    read_file, which returns text."""
    p = wpath(path)
    data = p.read_bytes()
    return {"path": rel(p), "size": len(data), "truncated": len(data) > max_bytes,
            "content_b64": base64.b64encode(data[:max_bytes]).decode()}


@tool
def list_files(subdir: str = ".") -> dict:
    """List files under a work-directory folder."""
    base = wpath(subdir)
    return {"files": [{"path": rel(p), "size": p.stat().st_size, "exec": os.access(p, os.X_OK)}
                      for p in sorted(base.rglob("*")) if p.is_file()][:500]}


# ---------------------------------------------------------------- static analysis
DANGEROUS = ["gets", "strcpy", "strcat", "sprintf", "vsprintf", "scanf", "__isoc99_scanf", "printf",
             "fprintf", "read", "memcpy", "strncpy", "system", "execve", "popen", "mprotect", "free", "malloc"]
INTERESTING = re.compile(r"win|flag|shell|backdoor|secret|admin|system|exec|vuln", re.I)


@tool
def binary_info(path: str) -> dict:
    """Triage an ELF: arch, protections (checksec), libraries, interesting symbols and risky imports.
    Static only: the binary is not executed."""
    from pwn import ELF, context
    context.log_level = "error"
    p = wpath(path)
    elf = ELF(str(p), checksec=False)
    needed = run_proc(["readelf", "-d", str(p)])["stdout"]
    return {
        "file": run_proc(["file", "-b", str(p)])["stdout"].strip(),
        "arch": elf.arch, "bits": elf.bits, "endian": elf.endian, "static": elf.statically_linked,
        "protections": {"pie": elf.pie, "nx": elf.nx, "canary": elf.canary, "relro": elf.relro or "No",
                        "rwx_segments": bool(elf.rwx_segments)},
        "needed_libs": re.findall(r"Shared library: \[(.+?)\]", needed),
        "entry": hex(elf.entry),
        "risky_imports": sorted(f for f in DANGEROUS if f in elf.plt or f in elf.got),
        "interesting_symbols": {n: hex(a) for n, a in elf.symbols.items()
                                if a and INTERESTING.search(n) and not n.startswith(("got.", "plt."))},
        "writable_sections": {s.name: hex(s.header.sh_addr) for s in elf.sections
                              if s.name in (".bss", ".data", ".got", ".got.plt", ".fini_array")},
    }


_rop_cache: dict[str, list[str]] = {}


@tool
def rop_search(path: str, pattern: str = r"pop rdi ; ret|^ret$|syscall", limit: int = 40) -> dict:
    """Search ROP gadgets (ROPgadget) with a regex over the instruction text."""
    p = wpath(path)
    key = f"{p}:{p.stat().st_mtime}"
    if key not in _rop_cache:
        out = run_proc(["ROPgadget", "--binary", str(p)], timeout=120)["stdout"]
        _rop_cache[key] = [ln for ln in out.splitlines() if ln.startswith("0x")]
    rx = re.compile(pattern)
    hits = [ln for ln in _rop_cache[key] if rx.search(ln.split(" : ", 1)[-1])]
    return {"total_gadgets": len(_rop_cache[key]), "matches": len(hits), "gadgets": hits[:limit]}


@tool
def strings_search(path: str, pattern: str = "", min_len: int = 4, limit: int = 100) -> dict:
    """Printable strings in a file, optionally filtered by regex (offsets in hex)."""
    out = run_proc(["strings", "-a", "-t", "x", "-n", str(min_len), str(wpath(path))])["stdout"]
    rx = re.compile(pattern) if pattern else None
    return {"strings": [ln.strip() for ln in out.splitlines() if not rx or rx.search(ln)][:limit]}


# ---------------------------------------------------------------- dynamic
@tool
def run_binary(path: str, stdin_text: str = "", stdin_hex: str = "", args: list[str] | None = None,
               timeout: int = 5) -> dict:
    """Run a binary once with the given stdin (text, or raw bytes as hex) and report output and signal."""
    p = wpath(path)
    return run_proc([str(p), *(args or [])], stdin=input_bytes(stdin_text, stdin_hex), timeout=timeout)


@tool
def crash_offset(path: str, length: int = 512, prefix_text: str = "", timeout: int = 15) -> dict:
    """Send a cyclic pattern (after an optional prefix) and locate the saved-return-address offset.
    Uses gdb in batch mode; works for x86/x86-64 stack overflows."""
    from pwn import ELF, context, cyclic, cyclic_find
    context.log_level = "error"
    p = wpath(path)
    elf = ELF(str(p), checksec=False)
    inp = WORK / f".cyclic_{uuid.uuid4().hex[:8]}"
    inp.write_bytes(prefix_text.encode("latin-1") + cyclic(length) + b"\n")
    pc, sp = ("$rip", "$rsp") if elf.bits == 64 else ("$eip", "$esp")
    res = run_proc(["gdb", "-q", "-nx", "-batch", "-ex", "set pagination off",
                    "-ex", f"run < {shlex.quote(str(inp))}",
                    "-ex", f"printf \"PC=%#lx\\n\", {pc}",
                    "-ex", f"printf \"TOP=%#lx\\n\", *(unsigned long *){sp}", str(p)], timeout=timeout)
    inp.unlink(missing_ok=True)
    text = res["stdout"]
    sig = re.search(r"Program received signal (\w+)", text)
    vals = {k: int(v, 16) for k, v in re.findall(r"(PC|TOP)=(0x[0-9a-f]+)", text)}
    offset, source = -1, None
    for k in ("PC", "TOP"):  # x86-64 faults on `ret`, so the pattern sits at the stack top
        if k in vals:
            off = cyclic_find(vals[k] & 0xFFFFFFFF)
            if off >= 0:
                offset, source = off, k
                break
    return {"signal": sig.group(1) if sig else None, "pc": hex(vals["PC"]) if "PC" in vals else None,
            "offset": offset, "found_in": source, "prefix_len": len(prefix_text),
            "note": "offset counts from the start of the cyclic pattern (after the prefix)",
            "gdb_tail": text[-1500:]}


# ---------------------------------------------------------------- gdb sessions
_gdb: dict[str, object] = {}
GDB_PROMPT = r"\(gdb\) $"


@tool
def gdb_start(path: str, args: list[str] | None = None) -> dict:
    """Start a persistent gdb session on a binary. Then use gdb_cmd, e.g. 'break vuln', 'run < input.bin',
    'info registers', 'x/20gx $rsp'. Stop it with gdb_stop."""
    import pexpect
    if len(_gdb) >= MAX_GDB_SESSIONS:
        raise RuntimeError(f"at most {MAX_GDB_SESSIONS} gdb sessions; stop one first")
    p = wpath(path)
    argv = sandboxed(["gdb", "-q", "-nx", "--args", str(p), *(args or [])], network=False)
    child = pexpect.spawn(argv[0], argv[1:], cwd=str(WORK),
                          encoding="utf-8", codec_errors="backslashreplace", timeout=30, echo=False,
                          env={**os.environ, "TERM": "dumb"})
    child.expect(GDB_PROMPT)
    for c in ("set style enabled off", "set pagination off", "set confirm off", "set width 0", "set disassembly-flavor intel"):
        child.sendline(c)
        child.expect(GDB_PROMPT)
    sid = uuid.uuid4().hex[:8]
    _gdb[sid] = child
    return {"session_id": sid, "banner": clip(child.before)}


@tool
def gdb_cmd(session_id: str, command: str, timeout: int = 15) -> dict:
    """Run one gdb command in a session and return its output."""
    import pexpect
    child = _gdb.get(session_id)
    if child is None:
        raise KeyError(f"no gdb session {session_id}")
    child.sendline(command)
    try:
        child.expect(GDB_PROMPT, timeout=max(1, min(timeout, MAX_TIMEOUT)))
        return {"output": clip(child.before), "timed_out": False}
    except pexpect.TIMEOUT:
        child.sendintr()  # interrupt the inferior so the session stays usable
        try:
            child.expect(GDB_PROMPT, timeout=5)
        except pexpect.TIMEOUT:
            pass
        return {"output": clip(child.before or ""), "timed_out": True}


@tool
def gdb_stop(session_id: str) -> dict:
    """Kill a gdb session and its inferior."""
    child = _gdb.pop(session_id, None)
    if child is not None:
        child.terminate(force=True)
    return {"stopped": child is not None}


# ---------------------------------------------------------------- exploit loop
TEMPLATE_HEAD = '''#!/usr/bin/env python3
# usage: python3 {name} [EXE=./vuln] [REMOTE=1 HOST=x PORT=y] [GDB=1]
from pwn import *

exe = context.binary = ELF(args.EXE or {binary!r}, checksec=False)
context.log_level = "info"

def start():
    if args.REMOTE:
        return remote(args.HOST, int(args.PORT))
    if args.GDB:
        return gdb.debug([exe.path], gdbscript="break main\\ncontinue")
    return process([exe.path])

OFFSET = {offset}  # from crash_offset
io = start()
'''
TEMPLATES = {
    "ret2win": '''rop = ROP(exe)
ret = rop.find_gadget(["ret"])[0]          # stack alignment for movaps
win = exe.symbols.get("win")               # TODO: set the target function
io.sendline(flat({OFFSET: [ret, win]}))
io.sendline(b"cat flag*; cat /flag*")
print(io.recvall(timeout=2).decode(errors="replace"))
''',
    "ret2libc": '''libc = ELF(args.LIBC or exe.libc.path, checksec=False)
rop = ROP(exe)
pop_rdi = rop.find_gadget(["pop rdi", "ret"])[0]
ret = rop.find_gadget(["ret"])[0]
io.sendline(flat({OFFSET: [pop_rdi, exe.got["puts"], exe.plt["puts"], exe.symbols["main"]]}))
leak = u64(io.recvline_contains(b"\\x7f", timeout=3).strip()[-6:].ljust(8, b"\\0"))  # TODO: adjust parsing
libc.address = leak - libc.symbols["puts"]
log.success(f"libc @ {hex(libc.address)}")
binsh = next(libc.search(b"/bin/sh\\0"))
io.sendline(flat({OFFSET: [ret, pop_rdi, binsh, libc.symbols["system"]]}))
io.sendline(b"cat flag*; cat /flag*")
print(io.recvall(timeout=2).decode(errors="replace"))
''',
    "fmtstr": '''FMT_OFFSET = 6                              # TODO: find with %p probes or FmtStr
target, value = exe.got["puts"], exe.symbols.get("win", 0)
io.sendline(fmtstr_payload(FMT_OFFSET, {target: value}, write_size="short"))
io.sendline(b"cat flag*; cat /flag*")
print(io.recvall(timeout=2).decode(errors="replace"))
''',
    "shellcode": '''sc = asm(shellcraft.sh())
buf_addr = 0x0                              # TODO: address of the buffer (needs NX off)
io.sendline(flat({0: sc, OFFSET: buf_addr}))
io.sendline(b"cat flag*; cat /flag*")
print(io.recvall(timeout=2).decode(errors="replace"))
''',
}


@tool
def exploit_template(kind: str, binary: str, offset: int = 0, name: str = "") -> dict:
    """Write a pwntools exploit skeleton (kind: ret2win | ret2libc | fmtstr | shellcode) next to the binary.
    Fill in the TODOs, then run it with exploit_run."""
    if kind not in TEMPLATES:
        raise ValueError(f"kind must be one of {sorted(TEMPLATES)}")
    b = wpath(binary)
    out = wpath(name or f"exploit_{kind}.py", must_exist=False)
    out.write_text(TEMPLATE_HEAD.format(name=rel(out), binary="./" + rel(b), offset=offset) + TEMPLATES[kind])
    return {"path": rel(out), "content": out.read_text()}


@tool
def exploit_run(script: str, target: str = "local", exe: str = "", timeout: int = 30,
                extra_args: list[str] | None = None) -> dict:
    """Run a pwntools exploit script. target is 'local' or 'host:port' (remote targets must be listed in
    PWN_MCP_ALLOWED_TARGETS). A local run has no network: a script reaches a host only through target.
    Reports output and any flag-looking strings."""
    s = wpath(script)
    argv = ["python3", str(s)]
    if exe:
        argv.append(f"EXE={wpath(exe)}")
    if target != "local":
        host, _, port = target.rpartition(":")
        if not host or not port.isdigit():
            raise ValueError("target must be 'local' or 'host:port'")
        if target not in ALLOWED_TARGETS and host not in ALLOWED_TARGETS:
            raise PermissionError(f"{target} is not in PWN_MCP_ALLOWED_TARGETS")
        argv += ["REMOTE=1", f"HOST={host}", f"PORT={port}"]
    argv += [a for a in (extra_args or []) if re.fullmatch(r"[A-Z_]+=[^\s]*|[A-Z_]+", a)]
    res = run_proc(argv, stdin=b"", timeout=timeout, env={"PWNLIB_NOTERM": "1"}, network=target != "local")
    res["flags"] = sorted(set(FLAG_RE.findall(res["stdout"] + res["stderr"])))
    return res


# ---------------------------------------------------------------- runs (the pwn-run flow)
@tool
def run_start(name: str, binary: str, goal: str = "flag", mode: str = "auto", target: str = "",
              libc: str = "", time_budget_min: int = 0, allow_remote: bool = False) -> dict:
    """Open a solve run and get its run_id; pass run_id to every later tool call of this solve.
    name: challenge name (files go to work/<name>/). goal: flag | shell | leak | analyze.
    mode: auto (run to the end) | step (stop after each stage). target: host:port, if remote.
    allow_remote: whether exploit_run may hit target at all in this run (still confirm each time)."""
    run = RUNS.start(name, binary, goal, mode, target, libc, time_budget_min, allow_remote)
    return {"run_id": run["run_id"], "dir": run["name"], "run": run}


@tool
def run_stage(run_id: str, stage: int, status: str = "done", briefing: str = "") -> dict:
    """Mark a stage of a run (1 접수, 2 리버싱, 3 취약점 가설, 4 프리미티브 검증, 5 익스플로잇 작성,
    6 로컬 실행, 7 원격 실행, 8 정리) as active | done | failed | skipped, with the briefing shown for it.
    Call it when a stage ends, not after every tool call."""
    return {"run": RUNS.stage(run_id, stage, status, briefing)}


@tool
def run_hypothesis(run_id: str, text: str, status: str = "testing", reason: str = "", skill: str = "",
                   evidence: str = "") -> dict:
    """Record a vulnerability hypothesis of a run: testing | failed | confirmed. text names it
    (e.g. 'stack BOF in vuln() via gets'); evidence is the code line; skill the playbook used;
    reason says why it failed or held. Calling again with the same text updates it."""
    return {"run": RUNS.hypothesis(run_id, text, status, reason, skill, evidence)}


@tool
def run_finish(run_id: str, status: str, writeup_md: str = "", flag: str = "", summary: dict | None = None,
               key_code: str = "", blocked_stage: int = 0, next_steps: str = "") -> dict:
    """Close a run: status success | failed | aborted. Saves writeup_md to work/<name>/writeup.md and
    key_code (the key decompiled lines) to work/<name>/key_decompile.c. flag must be one that
    exploit_run detected in this run (left empty, the detected one is used); a guessed flag is refused.
    summary: {vuln, protections, technique, key_values, local, remote}. blocked_stage/next_steps: on failure."""
    return {"run": RUNS.finish(run_id, status, writeup_md, flag, summary or {}, key_code, blocked_stage,
                               next_steps)}


# ---------------------------------------------------------------- decompiler (ReVa / Ghidra)
# Registered only where ReVa is installed (the pwn-mcp:ghidra image). pwn-mcp runs ReVa as a child
# process, so its decompiler is reachable over pwn-mcp's own transport, HTTP included.
REVA_CMD = os.environ.get("PWN_MCP_REVA_CMD", "mcp-reva --tool-group core-analysis")
_reva = None


def reva():
    global _reva
    if _reva is None:
        from reva_bridge import RevaBridge
        _reva = RevaBridge(REVA_CMD)
    return _reva


def reva_available() -> bool:
    import shutil
    return (os.environ.get("PWN_MCP_REVA", "auto") != "off" and bool(os.environ.get("GHIDRA_INSTALL_DIR"))
            and shutil.which(shlex.split(REVA_CMD)[0]) is not None)


def _prog(path: str) -> str:
    return reva().program(wpath(path), WORK)["programPath"]


def re_analyze(path: str) -> dict:
    """Load a binary into Ghidra (import + auto-analysis) and return a summary. The other re_* tools
    do this on their own; call it first only to pay the start-up cost up front. The first call
    starts Ghidra and can take a minute; later calls reuse it."""
    info = reva().program(wpath(path), WORK)
    count = reva().call("get-function-count", {"programPath": info["programPath"], "filterDefaultNames": False})
    return {**info, "functions": count.get("count", count) if isinstance(count, dict) else count}


def re_functions(path: str, named_only: bool = True, start: int = 0, limit: int = 100) -> dict:
    """List functions (name, address, size). named_only hides Ghidra's FUN_xxx placeholder names."""
    return reva().call("get-functions", {"programPath": _prog(path), "filterDefaultNames": named_only,
                                         "startIndex": start, "maxCount": limit})


def re_decompile(path: str, function: str, offset: int = 1, limit: int = 80,
                 with_callees: bool = False, with_disassembly: bool = False) -> dict:
    """Decompile one function (name or address) to C. Long functions come in chunks: raise offset to read on."""
    res = reva().call("get-decompilation", {
        "programPath": _prog(path), "functionNameOrAddress": function, "offset": offset, "limit": limit,
        "includeCallees": with_callees, "includeDisassembly": with_disassembly,
        "includeIncomingReferences": False})
    if not isinstance(res, dict):
        return {"result": clip(str(res))}
    keep = ("functionName", "address", "decompSignature", "totalLines", "offset", "decompilation",
            "callees", "disassembly")
    return {k: res[k] for k in keep if k in res}


def re_xrefs(path: str, location: str, direction: str = "to", limit: int = 50) -> dict:
    """Cross-references to/from an address, symbol or function ('to', 'from' or 'both'),
    with a line of decompiled context for code references."""
    return reva().call("find-cross-references", {
        "programPath": _prog(path), "location": location, "direction": direction, "limit": limit,
        "includeContext": True, "contextLines": 1})


def re_strings(path: str, regex: str = "", limit: int = 100, with_functions: bool = True) -> dict:
    """Defined strings, optionally filtered by regex, with the functions that use each one."""
    args = {"programPath": _prog(path), "maxCount": limit, "includeReferencingFunctions": with_functions}
    if regex:
        args["regexPattern"] = regex
    return reva().call("get-strings", args)


def re_imports(path: str, library: str = "") -> dict:
    """Imported functions grouped by library."""
    args = {"programPath": _prog(path)}
    if library:
        args["libraryFilter"] = library
    return reva().call("list-imports", args)


if reva_available():
    for _fn in (re_analyze, re_functions, re_decompile, re_xrefs, re_strings, re_imports):
        tool(_fn)


# ---------------------------------------------------------------- escape hatch
@tool
def exec_command(command: str, timeout: int = 30, network: bool = False) -> dict:
    """Run a shell command in the work directory (inside the sandbox). Prefer the dedicated tools;
    use this for anything they do not cover (quick scripts, objdump, patchelf, ...). It runs offline;
    network=true gives it the network for installs and downloads (pip install, a libc lookup).
    Never reach a challenge target from here: that is exploit_run with target=host:port."""
    if network:
        hit = RUNS.guarded_host_in(command)
        if hit:
            raise PermissionError(f"{hit} is a run's remote target; reach it with exploit_run target=host:port")
    return run_proc(["bash", "-c", command], timeout=timeout, network=network)


# ---------------------------------------------------------------- entry point
def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--transport", choices=["stdio", "http"], default="stdio")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    a = ap.parse_args()
    if a.transport == "stdio":
        mcp.run("stdio")
        return

    token = os.environ.get("PWN_MCP_TOKEN", "")
    if len(token) < 16:
        raise SystemExit("http transport needs PWN_MCP_TOKEN (16+ chars)")
    import uvicorn
    from mcp.server.transport_security import TransportSecuritySettings
    from starlette.responses import JSONResponse

    # Bearer auth replaces Host-header checks: a DNS-rebinding page cannot add the Authorization header.
    app = mcp.streamable_http_app(
        max_request_body_size=64 << 20,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )
    expected = f"Bearer {token}".encode()

    HTTP["on"] = True
    fixed_base = bool(HTTP["base"])

    async def auth(scope, receive, send):
        if scope["type"] == "http":
            if scope["path"].startswith("/upload/"):
                return await upload_endpoint(scope, receive, send)
            headers = dict(scope["headers"])
            if not hmac.compare_digest(headers.get(b"authorization", b""), expected):
                return await JSONResponse({"error": "unauthorized"}, status_code=401)(scope, receive, send)
            if not fixed_base and headers.get(b"host"):
                # The address this client reaches us by: what its upload URLs must point at.
                proto = headers.get(b"x-forwarded-proto", b"http").decode("latin-1")
                HTTP["base"] = f"{proto}://{headers[b'host'].decode('latin-1')}"
        return await app(scope, receive, send)

    uvicorn.run(auth, host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
