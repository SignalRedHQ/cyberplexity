"""Read-only local viewer attachment to an existing report writer."""
import json
import math
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time


def wave_progress(log, areas):
    wave = total = 0
    for line in log.splitlines():
        match = re.match(r"^Wave (\d+): (\d+) areas?\b", line)
        if match:
            wave, total = map(int, match.groups())
    latest = max((row.get("wave", 0) for row in areas), default=0)
    if latest > wave:
        wave, total = latest, 0
    attempts = [row for row in areas if row.get("wave") == wave]
    return dict(wave=wave, total=total, done=len(attempts),
                failed=sum(row.get("state") == "failed" for row in attempts))


def output_paths(pid):
    result = subprocess.run(["lsof", "-a", "-p", str(pid), "-d", "1,2", "-Ffn"],
                            capture_output=True, text=True, timeout=3)
    return dict(re.findall(r"^f([12])\nn(/[^\n]+)", result.stdout, re.M))


def recorded_spend(baseline, events):
    """Add reported campaign charges once to the pre-campaign baseline."""
    billing = baseline.get("billing", {}) if isinstance(baseline, dict) else {}
    base = billing.get("reported_usd", 0)
    base = base if isinstance(base, (int, float)) and math.isfinite(base) and base >= 0 else 0
    total = float(base)
    unpriced = billing.get("unpriced_requests", 0)
    unpriced = unpriced if isinstance(unpriced, int) and unpriced >= 0 else 0
    for event in events:
        usage = event.get("usage") or {}
        cost = usage.get("cost") or {}
        value = cost.get("total_cost") if isinstance(cost, dict) else None
        if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0:
            total += value
        else:
            unpriced += 1
    return round(total, 6), unpriced


class Watch:
    def __init__(self, pid, root, output=None):
        """Attach to a writer by PID, or to OUTPUT when the viewer started that PID itself."""
        self.pid = pid
        paths = ({"1": str(output), "2": str(output.with_suffix(".stderr.txt"))}
                 if output else output_paths(pid))
        self.output = Path(paths["1"])
        relative = self.output.relative_to(root.resolve())
        if len(relative.parts) != 2 or self.output.suffix != ".json" or self.output.resolve() != self.output:
            raise ValueError("Expected stdout under reports/<project>/<name>.json")
        self.key = relative.as_posix()
        self.log = self.output.with_suffix(".stderr.txt")
        if str(self.log) != paths.get("2") or self.log.is_symlink():
            raise ValueError("Expected a matching .stderr.txt log")
        self.identity = self.output.stat().st_ino
        try:
            self.start, ended = time.time() - self.elapsed(), None
        except (subprocess.CalledProcessError, ValueError):
            if not output:
                raise
            self.start = ended = time.time()  # it exited before the first look
        self.baseline = self.report = self.state = None
        self.baseline_billing = {}
        self.finished = ended
        self.discover()

    def elapsed(self):
        line = subprocess.check_output(["ps", "-p", str(self.pid), "-o", "etime=,comm="],
                                       text=True, timeout=3).strip()
        duration, command = line.split(None, 1)
        if Path(command).name != "cyberplexity":
            raise ValueError("Expected a Cyberplexity process")
        days, _, duration = duration.rpartition("-")
        return int(days or 0)*86400 + sum(int(v)*60**i for i,v in enumerate(reversed(duration.split(":"))))

    def resumed_state(self):
        """The --audit-resume ledger of this process, when it continues an earlier campaign."""
        try:
            line = subprocess.run(["ps", "-ww", "-o", "command=", "-p", str(self.pid)],
                                  capture_output=True, text=True, timeout=2).stdout.split()
        except (OSError, subprocess.SubprocessError):
            return None
        for index, word in enumerate(line):
            value = (word.partition("=")[2] if word.startswith("--audit-resume=")
                     else line[index + 1] if word == "--audit-resume" and index + 1 < len(line) else None)
            if value:
                state = Path(value)
                if state.name.endswith("-state.json") and state.parent.name.startswith("cyberplexity-"):
                    return state
        return None

    def discover(self):
        if self.report:
            return
        found = [(folder, folder.name.removeprefix(f"cyberplexity-{self.pid}-"), False)
                 for folder in Path(tempfile.gettempdir()).glob(f"cyberplexity-{self.pid}-*-source-audit-*")]
        resumed = self.resumed_state()
        if resumed:
            # A resumed campaign keeps writing into the folder of the run it continues.
            found.insert(0, (resumed.parent, resumed.name.removesuffix("-state.json"), True))
        for folder, prefix, is_resume in found:
            if folder.is_symlink() or not folder.is_dir() or folder.stat().st_uid != os.getuid():
                continue
            if not is_resume and folder.stat().st_ctime < self.start - 3:
                continue
            self.baseline, self.report, self.state = [
                folder / f"{prefix}-{suffix}.json" for suffix in ("baseline", "report", "state")]
            if self.baseline.is_file() and not self.baseline.is_symlink():
                with self.baseline.open("rb") as stream:
                    self.baseline_billing = json.loads(stream.read(64*1024*1024))
            return

    def snapshot(self):
        self.discover()
        for path in (self.output, self.report, self.baseline):
            if path and path.is_file() and not path.is_symlink() and path.stat().st_size:
                return path
        return None

    def progress(self):
        now = time.time()
        tools = []
        status = "running"
        if self.finished is None:
            try:
                self.elapsed()
                if self.output.stat().st_ino != self.identity:
                    raise ValueError("Output replaced")
                tools.append("Cyberplexity")
                children = subprocess.run(["pgrep", "-P", str(self.pid), "-l"],
                                          capture_output=True, text=True, timeout=2)
                for line in children.stdout.splitlines():
                    name = Path(line.split(maxsplit=1)[-1]).name.lower()
                    if name.startswith("python") and self.state and self.state.exists():
                        tools.append("Campaign worker")
                    elif name in {"semgrep", "codeql", "snyk", "npm", "cargo", "git"}:
                        tools.append(name)
            except (subprocess.CalledProcessError, ValueError):
                self.finished = now
            except (OSError, subprocess.TimeoutExpired):
                status = "unknown"
        path = self.snapshot()
        if self.finished:
            status = "output ready" if path == self.output else "stopped"
        state = {}
        if self.state and self.state.is_file() and not self.state.is_symlink():
            with self.state.open("rb") as stream:
                state = json.loads(stream.read(64*1024*1024))
        with self.log.open("rb") as stream:
            stream.seek(max(0, os.fstat(stream.fileno()).st_size - 131072))
            log = stream.read().decode(errors="replace")
        areas = state.get("areas", [])
        events = state.get("api_events", [])
        spend, unpriced = recorded_spend(self.baseline_billing, events)
        latest = events[-1] if events else {}
        stage = latest.get("stage", "").partition(":")[0]
        return dict(status=status, last_stage=stage, last_model=latest.get("model"),
                    reported_usd=spend, unpriced_requests=unpriced,
                    elapsed=int((self.finished or now)-self.start),
                    tools=tools, updated=int(self.state.stat().st_mtime if state else self.log.stat().st_mtime),
                    snapshot=str(path.stat().st_mtime_ns) if path else None,
                    events=len(state.get("api_events", [])), passes=len(areas),
                    errors=len(state.get("errors", [])), **wave_progress(log, areas))
