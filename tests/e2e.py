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
    print("upload:", await call("upload_file", name="vuln", content_b64=base64.b64encode(binary.read_bytes()).decode()))
    info = await call("binary_info", path="vuln")
    print("binary_info:", json.dumps(info, indent=1))
    print("rop_search:", (await call("rop_search", path="vuln", pattern=r"^ret$|pop rdi"))["gadgets"][:5])
    print("run_binary:", await call("run_binary", path="vuln", stdin_text="%p.%p.%p\n"))
    off = await call("crash_offset", path="vuln")
    print("crash_offset:", {k: off[k] for k in ("signal", "pc", "offset", "found_in")})

    sid = (await call("gdb_start", path="vuln"))["session_id"]
    print("gdb break:", (await call("gdb_cmd", session_id=sid, command="break vuln"))["output"].strip())
    print("gdb run:", (await call("gdb_cmd", session_id=sid, command="run < /dev/null"))["output"].strip()[-200:])
    print("gdb rip:", (await call("gdb_cmd", session_id=sid, command="info registers rip"))["output"].strip())
    print("gdb stop:", await call("gdb_stop", session_id=sid))

    tpl = await call("exploit_template", kind="ret2win", binary="vuln", offset=off["offset"])
    print("template:", tpl["path"])
    run = await call("exploit_run", script=tpl["path"])
    print("exploit_run flags:", run["flags"], "| rc", run["returncode"])
    try:
        await call("exploit_run", script=tpl["path"], target="evil.example:1337")
    except RuntimeError as e:
        print("remote allowlist:", str(e)[:120])
    try:
        await call("download_file", path="../../etc/passwd")
    except RuntimeError as e:
        print("path escape:", str(e)[:120])
    print("exec:", (await call("exec_command", command="uname -m; ls"))["stdout"])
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
