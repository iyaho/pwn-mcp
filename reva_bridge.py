"""Keep one ReVa (Ghidra MCP) child process alive and call its tools from synchronous code.

ReVa speaks only stdio, so pwn-mcp runs it as a child process and re-exposes a few of its tools.
That lets a Claude Code on another machine reach the decompiler through pwn-mcp's HTTP endpoint.

The MCP client session lives on a private event loop in a daemon thread; tool functions (which
MCPServer runs in worker threads) hand coroutines to that loop and wait for the result.
"""
from __future__ import annotations

import asyncio
import json
import os
import shlex
import shutil
import tempfile
import threading
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

START_TIMEOUT = int(os.environ.get("PWN_MCP_REVA_START_TIMEOUT", "300"))
ANALYZE_TIMEOUT = int(os.environ.get("PWN_MCP_REVA_ANALYZE_TIMEOUT", "600"))


class RevaError(RuntimeError):
    pass


class RevaBridge:
    def __init__(self, command: str):
        self.argv = shlex.split(command)
        self._lock = threading.Lock()      # guards start/stop
        self._open_lock = threading.Lock()  # one import+analysis at a time
        self._loop: asyncio.AbstractEventLoop | None = None
        self._session: ClientSession | None = None
        self._stop: asyncio.Event | None = None
        self._thread: threading.Thread | None = None
        self._programs: dict[tuple[str, int], str] = {}  # (file, mtime_ns) -> Ghidra program path
        self._imports = 0
        self._staging: Path | None = None

    # ------------------------------------------------------------ lifecycle
    def _alive(self) -> bool:
        return self._session is not None and self._thread is not None and self._thread.is_alive()

    def _ensure(self) -> None:
        with self._lock:
            if self._alive():
                return
            self._programs.clear()  # a new ReVa process starts with an empty project
            ready = threading.Event()
            failure: list[BaseException] = []

            def runner() -> None:
                loop = asyncio.new_event_loop()
                self._loop = loop
                try:
                    loop.run_until_complete(self._serve(ready))
                except BaseException as e:  # noqa: BLE001 - reported to the waiting caller
                    failure.append(e)
                finally:
                    self._session = None
                    ready.set()
                    loop.close()

            self._thread = threading.Thread(target=runner, name="reva-bridge", daemon=True)
            self._thread.start()
            if not ready.wait(START_TIMEOUT):
                raise RevaError(f"ReVa did not start within {START_TIMEOUT}s")
            if failure or self._session is None:
                raise RevaError(f"ReVa failed to start: {failure[0] if failure else 'exited early'}")

    async def _serve(self, ready: threading.Event) -> None:
        params = StdioServerParameters(command=self.argv[0], args=self.argv[1:], env=dict(os.environ))
        with open(os.devnull, "w") as quiet:  # ReVa/PyGhidra log noisily to stderr
            async with stdio_client(params, errlog=quiet) as (r, w), ClientSession(r, w) as session:
                await session.initialize()
                self._stop = asyncio.Event()
                self._session = session
                ready.set()
                await self._stop.wait()

    def close(self) -> None:
        with self._lock:
            if self._loop and self._stop and self._alive():
                self._loop.call_soon_threadsafe(self._stop.set)
                self._thread.join(timeout=30)
            self._session = None

    # ------------------------------------------------------------ calls
    def call(self, tool: str, args: dict, timeout: int = 120):
        """Call a ReVa tool; return its JSON result (or text when it is not JSON)."""
        self._ensure()
        fut = asyncio.run_coroutine_threadsafe(self._session.call_tool(tool, args), self._loop)
        try:
            res = fut.result(timeout)
        except TimeoutError:
            fut.cancel()
            raise RevaError(f"ReVa {tool} timed out after {timeout}s") from None
        text = "\n".join(getattr(c, "text", "") for c in res.content)
        if res.is_error:
            raise RevaError(f"ReVa {tool}: {text[:2000]}")
        try:
            return json.loads(text)
        except ValueError:
            return text

    def program(self, path: Path, work: Path) -> dict:
        """Import and analyze path once (again after it changes); return its Ghidra program path."""
        key = (str(path), path.stat().st_mtime_ns)
        with self._open_lock:
            if key in self._programs:
                return {"programPath": self._programs[key], "cached": True}
            # Import a uniquely named copy: re-uploading a changed file must not clash with the old program.
            self._imports += 1
            if self._staging is None:
                self._staging = Path(tempfile.mkdtemp(prefix="pwn-mcp-reva-"))
            staged = self._staging / f"{self._imports}_{path.name}"
            shutil.copy2(path, staged)
            res = self.call("import-file", {"path": str(staged)}, timeout=ANALYZE_TIMEOUT)
            progs = res.get("importedPrograms") if isinstance(res, dict) else None
            if not progs:
                raise RevaError(f"import failed: {str(res)[:1000]}")
            pp = progs[0]
            an = self.call("analyze-program", {"programPath": pp, "waitSeconds": ANALYZE_TIMEOUT},
                           timeout=ANALYZE_TIMEOUT + 30)
            if isinstance(an, dict) and not an.get("analyzed") and an.get("jobId"):
                an = self._wait_job(an["jobId"])
            self._programs[key] = pp
            return {"programPath": pp, "cached": False, "file": str(path.relative_to(work)),
                    "analyzed": an.get("analyzed", an.get("status")) if isinstance(an, dict) else an,
                    "durationMs": an.get("durationMs") if isinstance(an, dict) else None}

    def _wait_job(self, job_id: str) -> dict:
        import time
        deadline = time.monotonic() + ANALYZE_TIMEOUT
        while time.monotonic() < deadline:
            st = self.call("analysis-status", {"jobId": job_id})
            if isinstance(st, dict) and st.get("status") in ("completed", "failed", "cancelled"):
                if st["status"] != "completed":
                    raise RevaError(f"analysis {st['status']}: {str(st)[:1000]}")
                return {"analyzed": True, **{k: st.get(k) for k in ("functionCount",)}}
            time.sleep(2)
        raise RevaError(f"analysis did not finish within {ANALYZE_TIMEOUT}s")
