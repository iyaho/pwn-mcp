"""End-to-end check: drive pwn-mcp over stdio or http against a ret2win test binary.

usage: python3 tests/e2e.py <binary> [stdio [SERVER CMD...] | http URL TOKEN]
"""
import asyncio
import base64
import json
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

HERE = Path(__file__).resolve().parent.parent


def body(res):
    if res.structured_content is not None:
        return res.structured_content.get("result", res.structured_content)
    text = "\n".join(getattr(c, "text", "") for c in res.content)
    try:
        return json.loads(text)
    except ValueError:
        return text


async def scenario(s: ClientSession, binary: Path):
    async def call(tool, /, **args):
        res = await s.call_tool(tool, args)
        out = body(res)
        if res.is_error:
            raise RuntimeError(f"{tool} failed: {out}")
        return out

    tools = [t.name for t in (await s.list_tools()).tools]
    print("tools:", tools)
    rs = await call("run_start", name="vuln-e2e", binary="vuln", goal="flag", mode="auto")
    rid = rs["run_id"]
    print("run_start:", rid, rs["_pwn"])
    assert rs["_pwn"]["stage"] == 1 and rs["_pwn"]["run_id"] == rid
    try:  # http: a one-time URL, the bytes go straight to the server; stdio: no such URL
        tk = await call("upload_url", name="vuln", run_id=rid)
        import urllib.request
        put = urllib.request.Request(tk["url"], data=binary.read_bytes(), method="PUT")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        print("upload_url PUT:", (await asyncio.to_thread(lambda: opener.open(put).read())).decode())
        try:
            await asyncio.to_thread(lambda: opener.open(put).read())
            raise AssertionError("upload URL worked twice")
        except urllib.error.HTTPError as e:
            print("upload URL reuse:", e.code)
            assert e.code == 404
    except RuntimeError as e:
        print("upload_url (stdio):", str(e)[:90])
        assert "http transport" in str(e)
        up = await call("upload_file", name="vuln", content_b64=base64.b64encode(binary.read_bytes()).decode(), run_id=rid)
        print("upload:", up)
    info = await call("binary_info", path="vuln", run_id=rid)
    assert info["_pwn"] == {**info["_pwn"], "run_id": rid, "stage": 1, "tool": "binary_info", "ok": True}
    await call("run_stage", run_id=rid, stage=1, briefing="amd64, NX on, no PIE, no canary")
    print("binary_info:", json.dumps(info, indent=1))
    print("rop_search:", (await call("rop_search", path="vuln", pattern=r"^ret$|pop rdi"))["gadgets"][:5])
    print("run_binary:", await call("run_binary", path="vuln", stdin_text="%p.%p.%p\n"))
    await call("run_hypothesis", run_id=rid, text="stack BOF in vuln() via gets", evidence="gets(buf)")
    off = await call("crash_offset", path="vuln", run_id=rid)
    assert off["_pwn"]["stage"] == 4
    print("crash_offset:", {k: off[k] for k in ("signal", "pc", "offset", "found_in")})

    sid = (await call("gdb_start", path="vuln"))["session_id"]
    print("gdb break:", (await call("gdb_cmd", session_id=sid, command="break vuln"))["output"].strip())
    print("gdb run:", (await call("gdb_cmd", session_id=sid, command="run < /dev/null"))["output"].strip()[-200:])
    print("gdb rip:", (await call("gdb_cmd", session_id=sid, command="info registers rip"))["output"].strip())
    print("gdb stop:", await call("gdb_stop", session_id=sid))

    await call("run_hypothesis", run_id=rid, text="stack BOF in vuln() via gets", status="confirmed")
    tpl = await call("exploit_template", kind="ret2win", binary="vuln", offset=off["offset"], run_id=rid)
    print("template:", tpl["path"], tpl["_pwn"]["stage"])
    src = await call("read_file", path=tpl["path"])
    assert src["content"] == tpl["content"] and not src["truncated"]
    # a stage marked failed opens again when a later call lands in it
    await call("run_stage", run_id=rid, stage=6, status="failed", briefing="first try")
    run = await call("exploit_run", script=tpl["path"], run_id=rid)
    print("exploit_run flags:", run["flags"], "| rc", run["returncode"], "| stage", run["_pwn"]["stage"])
    assert run["_pwn"]["stage"] == 6
    try:
        await call("exploit_run", script=tpl["path"], target="evil.example:1337")
    except RuntimeError as e:
        print("remote allowlist:", str(e)[:120])
    try:
        await call("exploit_run", script=tpl["path"], target="evil.example:1337", run_id=rid)
    except RuntimeError as e:
        print("remote not allowed in run:", str(e)[:160])
        assert "_pwn=" in str(e) and '"stage": 7' in str(e)
    try:
        await call("run_finish", run_id=rid, status="success", flag="flag{guess}")
        raise AssertionError("guessed flag accepted")
    except RuntimeError as e:
        print("guessed flag refused:", str(e)[:120])
    fin = (await call("run_finish", run_id=rid, status="success", writeup_md="# vuln\n## 1. 문제 정보\n",
                      key_code="gets(buf);", summary={"vuln": "BOF"}))["run"]
    print("run_finish:", fin["status"], fin["flag"], fin["result"], fin["warnings"],
          {n: s["status"] for n, s in fin["stages"].items()})
    assert fin["flag"] == "flag{test}" and fin["result"]["local"] and fin["artifacts"]["writeup"]
    assert fin["flag_source"] == "local" and fin["stages"]["6"]["status"] == "done", fin["stages"]["6"]
    # a failed run with no blocked_stage: the stage it was in is the failed one
    r2 = (await call("run_start", name="vuln-e2e", binary="vuln"))["run_id"]
    await call("crash_offset", path="vuln", run_id=r2)
    f2 = (await call("run_finish", run_id=r2, status="failed"))["run"]
    a2 = (await call("run_finish", run_id=(await call("run_start", name="vuln-e2e", binary="vuln"))["run_id"],
                     status="aborted"))["run"]
    print("failed run:", {n: s["status"] for n, s in f2["stages"].items()}, "| aborted:", a2["stages"]["1"]["status"])
    assert f2["stages"]["4"]["status"] == "failed" and f2["blocked_stage"] == 4 and a2["stages"]["1"]["status"] == "stopped"
    try:
        await call("download_file", path="../../etc/passwd")
    except RuntimeError as e:
        print("path escape:", str(e)[:120])
    print("exec:", (await call("exec_command", command="uname -m; ls"))["stdout"])
    # network: local execution is offline (where the kernel allows a namespace); loopback still works
    probe = ("python3 -c \"import socket;s=socket.socket();s.settimeout(3);s.connect(('192.0.2.1',80))\" 2>&1 | tail -1;"
             "python3 -c \"import socket;a=socket.socket();a.bind(('127.0.0.1',0));a.listen();"
             "c=socket.create_connection(a.getsockname());print('loopback ok')\"")
    off = await call("exec_command", command=probe)
    print("exec offline:", off["_pwn"]["net"], "|", off["stdout"].strip().replace("\n", " | "))
    assert "loopback ok" in off["stdout"]
    if off["_pwn"]["net"] == "off":
        assert "unreachable" in off["stdout"], off
    else:
        assert off["_pwn"]["net"] == "unisolated"
    assert (await call("exec_command", command="true", network=True))["_pwn"]["net"] == "on"
    # an open run that forbids remote holds calls that leave its run_id out, and exec_command too
    r3 = (await call("run_start", name="vuln-e2e", binary="vuln", target="chal.example:31337"))["run_id"]
    for attempt in (dict(tool="exploit_run", script=tpl["path"], target="chal.example:31337"),
                    dict(tool="exec_command", command="nc chal.example 31337", network=True)):
        try:
            await call(attempt.pop("tool"), **attempt)
            raise AssertionError("remote reached past a run that forbids it")
        except RuntimeError as e:
            print("run forbids remote:", str(e).split("\n")[0][-110:])
            assert "forbids remote" in str(e) or "run's remote target" in str(e)
    await call("run_finish", run_id=r3, status="aborted")
    assert "_pwn" in (await call("list_files"))

    if "re_decompile" in tools:  # only in images with Ghidra + ReVa
        print("re_analyze:", await call("re_analyze", path="vuln"))
        funcs = await call("re_functions", path="vuln")
        names = {f.get("name") for f in funcs.get("functions", [])} if isinstance(funcs, dict) else set()
        print("re_functions has vuln/win:", {"vuln", "win"} <= names)
        dec = await call("re_decompile", path="vuln", function="vuln")
        print("re_decompile:\n" + dec["decompilation"])
        xr = await call("re_xrefs", path="vuln", location="win", direction="to")
        print("re_xrefs(win):", str(xr)[:200])
        st = await call("re_strings", path="vuln", regex="flag")
        print("re_strings(flag):", str(st)[:200])
        assert "gets(" in dec["decompilation"] and {"vuln", "win"} <= names
        print("DECOMPILER OK")
    assert run["flags"] == ["flag{test}"], run
    print("E2E OK")


async def main():
    binary = Path(sys.argv[1]).resolve()
    mode = sys.argv[2] if len(sys.argv) > 2 else "stdio"
    if mode == "stdio":
        # optional: a server command after "stdio", e.g. stdio docker run -i --rm pwn-mcp
        cmd = sys.argv[3:] or [sys.executable, str(HERE / "server.py")]
        params = StdioServerParameters(command=cmd[0], args=cmd[1:],
                                       env={"PWN_MCP_WORKDIR": str(HERE / "work-e2e"), "PATH": "/usr/local/bin:/usr/bin:/bin"})
        async with stdio_client(params) as (r, w), ClientSession(r, w) as s:
            await s.initialize()
            await scenario(s, binary)
    else:
        import httpx2 as httpx
        from mcp.client.streamable_http import streamable_http_client
        url, token = sys.argv[3], sys.argv[4]
        async with httpx.AsyncClient(headers={"Authorization": f"Bearer {token}"}, timeout=120) as hc:
            async with streamable_http_client(url, http_client=hc) as (r, w), ClientSession(r, w) as s:
                await s.initialize()
                await scenario(s, binary)


asyncio.run(main())
