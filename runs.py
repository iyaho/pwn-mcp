"""Run tracking for the pwn-run flow: one run per solve request, its 8 stages, hypotheses and results.

A run is created by run_start and named by its run_id; every pwn-mcp tool takes that run_id and
tags its result with a small `_pwn` block ({run_id, stage, tool, ok, ...}) that a client (the
Claude Code progress panel) reads to draw progress. State is kept in memory and written to
work/<name>/run-<run_id>.json so a restarted server picks a run back up.
"""
from __future__ import annotations

import json
import re
import threading
import time
import uuid
from pathlib import Path

STAGES = {1: "접수", 2: "리버싱", 3: "취약점 가설", 4: "프리미티브 검증",
          5: "익스플로잇 작성", 6: "로컬 실행", 7: "원격 실행", 8: "정리"}
STAGE_STATUS = ("pending", "active", "done", "failed", "skipped", "stopped")
GOALS = ("flag", "shell", "leak", "analyze")
MODES = ("auto", "step")
WRITEUP_SECTIONS = ("문제 정보", "분석", "익스플로잇 전략", "최종 익스플로잇", "실패한 시도")

# Default stage of each tool; exploit_run depends on its target and is decided in stage_for().
TOOL_STAGE = {
    "run_start": 1, "upload_file": 1, "upload_url": 1, "binary_info": 1,
    "re_analyze": 2, "re_functions": 2, "re_decompile": 2, "re_xrefs": 2, "re_strings": 2, "re_imports": 2,
    "run_binary": 4, "crash_offset": 4, "gdb_start": 4, "gdb_cmd": 4, "gdb_stop": 4,
    "exploit_template": 5, "run_finish": 8,
}


def stage_for(tool: str, kwargs: dict, current: int | None) -> int | None:
    if tool == "exploit_run":
        return 6 if kwargs.get("target", "local") == "local" else 7
    return TOOL_STAGE.get(tool, current)


def safe_name(name: str) -> str:
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name.strip()).strip("._") or "challenge"
    return name[:64]


class RunStore:
    def __init__(self, work: Path):
        self.work = work
        self.lock = threading.RLock()
        self.runs: dict[str, dict] = {}

    # ------------------------------------------------------------ storage
    def _file(self, run: dict) -> Path:
        return self.work / run["name"] / f"run-{run['run_id']}.json"

    def _save(self, run: dict) -> None:
        f = self._file(run)
        f.parent.mkdir(parents=True, exist_ok=True)
        tmp = f.with_suffix(".tmp")
        tmp.write_text(json.dumps(run, ensure_ascii=False, indent=1))
        tmp.replace(f)

    def get(self, run_id: str) -> dict:
        if not re.fullmatch(r"[0-9a-f]{8,32}", run_id or ""):
            raise ValueError(f"bad run_id {run_id!r}")
        with self.lock:
            if run_id not in self.runs:
                hits = list(self.work.glob(f"*/run-{run_id}.json"))
                if not hits:
                    raise KeyError(f"unknown run_id {run_id}; start one with run_start")
                self.runs[run_id] = json.loads(hits[0].read_text())
            return self.runs[run_id]

    # ------------------------------------------------------------ lifecycle
    def start(self, name: str, binary: str, goal: str, mode: str, target: str, libc: str,
              time_budget_min: int, allow_remote: bool) -> dict:
        if goal not in GOALS:
            raise ValueError(f"goal must be one of {GOALS}")
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        now = time.time()
        run = {
            "run_id": uuid.uuid4().hex[:12], "name": safe_name(name), "binary": binary, "libc": libc or None,
            "target": target or None, "goal": goal, "mode": mode,
            "allow_remote": bool(allow_remote and target), "time_budget_min": time_budget_min or None,
            "status": "running", "started_at": now, "finished_at": None, "stage": 1,
            "stages": {str(n): {"name": STAGES[n], "status": "pending", "briefing": None, "calls": 0,
                                "started_at": None, "ended_at": None} for n in STAGES},
            "hypotheses": [], "exploit_runs": [], "flags": [], "calls": 0,
            "artifacts": {"dir": safe_name(name)},
        }
        with self.lock:
            self.runs[run["run_id"]] = run
            self._touch(run, 1)
            self._save(run)
        return run

    def _touch(self, run: dict, stage: int) -> None:
        st = run["stages"][str(stage)]
        if st["status"] != "done":  # a stage that failed or was skipped earlier is open again
            st.update(status="active", started_at=st["started_at"] or time.time(), ended_at=None)
        run["stage"] = stage

    def record(self, run_id: str, tool: str, stage: int | None, ok: bool, elapsed_ms: int,
               kwargs: dict, result) -> None:
        """Note one tool call of a run (called by the tool wrapper after the tool returns)."""
        with self.lock:
            run = self.get(run_id)
            run["calls"] += 1
            if stage and ok and run["status"] == "running":  # a refused or failed call opens no stage
                self._touch(run, stage)
                run["stages"][str(stage)]["calls"] += 1
            if tool == "exploit_run" and isinstance(result, dict) and ok:
                target = kwargs.get("target", "local")
                entry = {"target": target, "script": kwargs.get("script"), "flags": result.get("flags", []),
                         "returncode": result.get("returncode"), "timed_out": result.get("timed_out"),
                         "at": time.time()}
                run["exploit_runs"].append(entry)
                run["artifacts"]["exploit"] = kwargs.get("script")
                for f in entry["flags"]:  # once per place it was seen: a flag seen locally can show up remotely too
                    if (f, target) not in {(x["flag"], x["target"]) for x in run["flags"]}:
                        run["flags"].append({"flag": f, "target": target, "at": entry["at"]})
            elif tool == "exploit_template" and ok and isinstance(result, dict):
                run["artifacts"]["exploit"] = result.get("path")
            self._save(run)

    def meta(self, run_id: str | None, tool: str, stage: int | None, ok: bool, elapsed_ms: int) -> dict:
        """The `_pwn` block attached to a tool result: flat, so a client can find it with a regex too."""
        m = {"run_id": run_id, "stage": stage, "stage_name": STAGES.get(stage), "tool": tool, "ok": ok,
             "elapsed_ms": elapsed_ms}
        if run_id:
            with self.lock:
                run = self.get(run_id)
                spent = time.time() - run["started_at"]
                m["run_elapsed_s"] = int(spent)
                if run["time_budget_min"]:
                    m["over_budget"] = spent > run["time_budget_min"] * 60
        return m

    def _open_runs(self) -> list[dict]:
        """Every run still running, those of an earlier server process included."""
        with self.lock:
            for f in self.work.glob("*/run-*.json"):
                rid = f.stem[4:]
                if rid not in self.runs:
                    try:
                        self.runs[rid] = json.loads(f.read_text())
                    except (OSError, ValueError):
                        continue
            return [r for r in self.runs.values() if r.get("status") == "running"]

    def check_remote(self, run_id: str | None, target: str) -> None:
        """Refuse a remote exploit run its run does not allow. Called without a run_id too: a call that
        leaves it out is still held to any open run that names this target and forbids remote."""
        host = target.rpartition(":")[0]
        if run_id:
            run = self.get(run_id)
            if not run["allow_remote"]:
                raise PermissionError(f"run {run_id} does not allow remote execution (allow_remote=false)")
            if run["target"] and target != run["target"]:
                raise PermissionError(f"run {run_id} targets {run['target']}, not {target}")
            return
        for run in self._open_runs():
            if run["target"] and not run["allow_remote"] and run["target"].rpartition(":")[0] == host:
                raise PermissionError(f"run {run['run_id']} forbids remote execution against {run['target']}; "
                                      "a call without run_id does not lift that")

    def guarded_host_in(self, text: str) -> str | None:
        """The remote host of an open run that text mentions, if any (loopback names aside)."""
        for run in self._open_runs():
            host = (run["target"] or "").rpartition(":")[0]
            if host and host not in ("localhost", "127.0.0.1", "::1", "0.0.0.0") and host in text:
                return host
        return None

    def stage(self, run_id: str, stage: int, status: str, briefing: str) -> dict:
        if stage not in STAGES:
            raise ValueError("stage must be 1..8")
        if status not in STAGE_STATUS[1:5]:
            raise ValueError(f"status must be one of {STAGE_STATUS[1:5]}")
        with self.lock:
            run = self.get(run_id)
            st = run["stages"][str(stage)]
            if st["status"] == "pending":
                st["started_at"] = time.time()
            st["status"] = status
            if briefing:
                st["briefing"] = briefing
            if status in ("done", "failed", "skipped"):
                st["ended_at"] = time.time()
            else:
                run["stage"] = stage
            self._save(run)
            return run

    def hypothesis(self, run_id: str, text: str, status: str, reason: str, skill: str, evidence: str) -> dict:
        if status not in ("testing", "failed", "confirmed"):
            raise ValueError("status must be testing | failed | confirmed")
        with self.lock:
            run = self.get(run_id)
            hs = run["hypotheses"]
            h = next((x for x in hs if x["text"] == text), None)
            if h is None:
                h = {"n": len(hs) + 1, "text": text, "skill": skill or None, "evidence": evidence or None,
                     "status": status, "reason": reason or None, "at": time.time()}
                hs.append(h)
            else:
                h.update(status=status, reason=reason or h["reason"], skill=skill or h["skill"],
                         evidence=evidence or h["evidence"])
            if status == "testing":
                self._touch(run, 3)
            self._save(run)
            return run

    def finish(self, run_id: str, status: str, writeup_md: str, flag: str, summary: dict,
               key_code: str, blocked_stage: int, next_steps: str) -> dict:
        if status not in ("success", "failed", "aborted"):
            raise ValueError("status must be success | failed | aborted")
        with self.lock:
            run = self.get(run_id)
            detected = list(dict.fromkeys(x["flag"] for x in run["flags"]))
            if flag and flag not in detected:
                raise ValueError("flag was not detected by exploit_run in this run; report only a detected flag "
                                 f"(detected: {detected or 'none'})")
            if not flag and detected and status == "success":
                remote = [x["flag"] for x in run["flags"] if x["target"] != "local"]
                flag = (remote or detected)[-1]
            # Where the reported flag was seen. A local one is whatever the local flag file held,
            # usually a placeholder, so clients must label it.
            flag_source = None
            if flag:
                seen_at = {x["target"] for x in run["flags"] if x["flag"] == flag}
                flag_source = "remote" if seen_at - {"local"} else "local"
            d = self.work / run["name"]
            d.mkdir(parents=True, exist_ok=True)
            warnings = []
            if writeup_md:
                (d / "writeup.md").write_text(writeup_md)
                run["artifacts"]["writeup"] = f"{run['name']}/writeup.md"
                missing = [s for s in WRITEUP_SECTIONS if s not in writeup_md]
                if missing:
                    warnings.append(f"writeup is missing sections: {missing}")
            if key_code:
                (d / "key_decompile.c").write_text(key_code)
                run["artifacts"]["key_code"] = f"{run['name']}/key_decompile.c"
            now = time.time()
            if status != "success" and blocked_stage not in STAGES:
                # Not told where it stopped: the furthest stage that was open or had failed.
                open_ = [int(n) for n, st in run["stages"].items() if n != "8" and st["status"] in ("active", "failed")]
                blocked_stage = max(open_, default=0)
            for n, st in run["stages"].items():
                if st["status"] == "active":
                    st.update(status="done", ended_at=now)
                elif st["status"] == "pending" and n != "8":
                    st["status"] = "skipped"
            if blocked_stage in STAGES and blocked_stage != 8 and status != "success":
                run["stages"][str(blocked_stage)].update(status="failed" if status == "failed" else "stopped",
                                                         ended_at=now)
            run["stages"]["8"].update(status="done", ended_at=now, started_at=run["stages"]["8"]["started_at"] or now)
            # local/remote success: a detected flag, unless the summary says otherwise (goal shell/leak)
            summary = summary or {}
            local_ok = summary.get("local", any(x["target"] == "local" and x.get("flags") for x in run["exploit_runs"]))
            remote_ok = summary.get("remote", any(x["target"] != "local" and x.get("flags") for x in run["exploit_runs"]))
            run.update(status=status, finished_at=now, stage=8, flag=flag or None, flag_source=flag_source,
                       summary=summary, blocked_stage=blocked_stage or None, next_steps=next_steps or None,
                       result={"local": local_ok, "remote": remote_ok,
                               "attempts": len(run["exploit_runs"]),
                               "hypotheses": len(run["hypotheses"]),
                               "confirmed_hypothesis": next((h["n"] for h in run["hypotheses"]
                                                             if h["status"] == "confirmed"), None)},
                       elapsed_s=int(now - run["started_at"]), warnings=warnings)
            self._save(run)
            return run
