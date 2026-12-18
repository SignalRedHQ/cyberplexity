"""Read-only local viewer attachment to an existing report writer."""
import json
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


class Watch:
    def __init__(self, pid, root):
        self.pid = pid
        paths = output_paths(pid)
        self.output = Path(paths["1"])
        relative = self.output.relative_to(root.resolve())
        if len(relative.parts) != 2 or self.output.suffix != ".json" or self.output.resolve() != self.output:
            raise ValueError("Expected stdout under reports/<project>/<name>.json")
        self.key = relative.as_posix()
        self.log = self.output.with_suffix(".stderr.txt")
        if str(self.log) != paths.get("2") or self.log.is_symlink():
            raise ValueError("Expected a matching .stderr.txt log")
        self.identity = self.output.stat().st_ino
        self.start = time.time() - self.elapsed()
        self.baseline = self.report = self.state = None
        self.finished = None
        self.discover()

    def elapsed(self):
        line = subprocess.check_output(["ps", "-p", str(self.pid), "-o", "etime=,comm="],
                                       text=True, timeout=3).strip()
        duration, command = line.split(None, 1)
        if Path(command).name != "cyberplexity":
            raise ValueError("Expected a Cyberplexity process")
        days, _, duration = duration.rpartition("-")
        return int(days or 0)*86400 + sum(int(v)*60**i for i,v in enumerate(reversed(duration.split(":"))))

    def discover(self):
        if self.report:
            return
        for folder in Path(tempfile.gettempdir()).glob(f"cyberplexity-{self.pid}-*-source-audit-*"):
            if folder.is_symlink() or not folder.is_dir() or folder.stat().st_uid != os.getuid():
                continue
            prefix = folder.name.removeprefix(f"cyberplexity-{self.pid}-")
            if folder.stat().st_ctime < self.start - 3:
                continue
            self.baseline, self.report, self.state = [
                folder / f"{prefix}-{suffix}.json" for suffix in ("baseline", "report", "state")]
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
        latest = events[-1] if events else {}
        stage = latest.get("stage", "").partition(":")[0]
        return dict(status=status, last_stage=stage, last_model=latest.get("model"),
                    elapsed=int((self.finished or now)-self.start),
                    tools=tools, updated=int(self.state.stat().st_mtime if state else self.log.stat().st_mtime),
                    snapshot=str(path.stat().st_mtime_ns) if path else None,
                    events=len(state.get("api_events", [])), passes=len(areas),
                    errors=len(state.get("errors", [])), **wave_progress(log, areas))
