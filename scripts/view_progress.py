"""Read-only local viewer attachment to an existing report writer."""
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time

from spend import billing_summary


MAX_REPORT_BYTES = 64 * 1024 * 1024


class ReportTooLarge(Exception):
    """An uncompressed viewer input exceeds the configured size budget."""


def read_bounded(stream):
    data = stream.read(MAX_REPORT_BYTES + 1)
    if len(data) > MAX_REPORT_BYTES:
        raise ReportTooLarge()
    return data


def too_large(path):
    try:
        return bool(path and not path.is_symlink() and path.stat().st_size > MAX_REPORT_BYTES)
    except OSError:
        return False


def wave_progress(log, areas):
    wave = total = offset = 0
    for line in log.splitlines():
        match = re.match(r"^Wave (\d+): (\d+) areas?\b", line)
        if match:
            wave, total = map(int, match.groups())
            marker = re.search(r"; pass offset: (\d+)$", line)
            offset = int(marker[1]) if marker else 0
    latest = max((row.get("wave", 0) for row in areas), default=0)
    if latest > wave:
        wave, total, offset = latest, 0, 0
    attempts = [row for row in areas[offset:] if row.get("wave") == wave]
    if len(attempts) > total:
        total = 0  # Older logs may combine attempts without a recorded start offset.
    return dict(wave=wave, total=total, done=len(attempts),
                failed=sum(row.get("state") == "failed" for row in attempts))


def output_paths(pid):
    result = subprocess.run(["lsof", "-a", "-p", str(pid), "-d", "1,2", "-Ffn"],
                            capture_output=True, text=True, timeout=3)
    return dict(re.findall(r"^f([12])\nn(/[^\n]+)", result.stdout, re.M))


def recorded_spend(baseline, events):
    """Compatibility interface for consumers of the original progress counters."""
    totals = billing_fields(baseline, {"api_events": events})
    return round(totals["reported_usd"], 6), totals["unpriced_requests"]


def billing_fields(baseline, state):
    """Use the same price sources, estimates and resume accounting as the final report."""
    billing = baseline.get("billing") if isinstance(baseline, dict) else None
    billing = billing if isinstance(billing, dict) else {}
    missing = billing.get("unpriced_requests", 0)
    if type(missing) is not int or missing < 0:
        billing = {**billing, "unpriced_requests": 0}
    totals = billing_summary({"billing": billing}, state)
    return {key: totals[key] for key in ("reported_usd", "estimated_usd", "known_usd", "unpriced_requests")}


def read_checkpoint(path):
    """Retry incomplete or missing files on the next poll."""
    if not path or path.is_symlink() or not path.is_file():
        return None
    try:
        with path.open("rb") as stream:
            if os.fstat(stream.fileno()).st_size > MAX_REPORT_BYTES:
                return None
            data = json.loads(read_bounded(stream))
    except (OSError, ValueError, ReportTooLarge, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def read_billing(path):
    """Only retain the billing section of the report."""
    data = read_checkpoint(path)
    if data is None:
        return None
    billing = data.get("billing")
    return {"billing": billing if isinstance(billing, dict) else {}}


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
        self.baseline_billing = None
        self.output_billing = None
        self.counter_cache = None
        self.wave_header = ""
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
                                  capture_output=True, text=True, timeout=2).stdout
        except (OSError, subprocess.SubprocessError):
            return None
        # ps prints a flat command line, including unquoted spaces in paths.
        match = re.search(r"(?<!\S)--audit-resume(?:=|\s+)(.+?-state\.json)(?=\s|$)", line)
        if match:
            state = Path(match[1])
            if state.parent.name.startswith("cyberplexity-") and state.name != "-state.json":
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
            return

    def snapshot(self):
        self.discover()
        if self.baseline and self.baseline_billing is None:
            self.baseline_billing = read_billing(self.baseline)
        for path in (self.output, self.report, self.baseline if self.baseline_billing is not None else None):
            if path and path.is_file() and not path.is_symlink() and path.stat().st_size:
                return path
        return None

    def counters(self, updated):
        """Keep only the last readable totals, never the full checkpoint or its events."""
        stamp = None
        if self.state and not self.state.is_symlink():
            try:
                info = self.state.stat()
                stamp = (info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_size)
            except OSError:
                pass
        key = (stamp, self.wave_header, self.baseline_billing is not None)
        cached = self.counter_cache
        if cached and cached[0] == key:
            return dict(cached[1])
        state = read_checkpoint(self.state) if stamp else None
        if state is None and cached:
            return dict(cached[1], stale=True)
        areas = (state or {}).get("areas") or []
        events = (state or {}).get("api_events") or []
        latest = events[-1] if events else {}
        result = dict(last_stage=(latest.get("stage") or "").partition(":")[0],
                      last_model=latest.get("model"), last_endpoint=latest.get("endpoint"),
                      updated=int(info.st_mtime if state is not None else updated),
                      passes=len(areas), events=len(events), errors=len((state or {}).get("errors") or []),
                      stale=bool(stamp and state is None), **wave_progress(self.wave_header, areas))
        if (self.baseline_billing or {}).get("billing") or state:
            result.update(billing_fields(self.baseline_billing or {}, {**(state or {}), "api_events": events}))
        else:
            result.update(reported_usd=None, unpriced_requests=0)
        if state is not None:
            self.counter_cache = (key, dict(result))
        return result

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
        limited = too_large(self.state) or too_large(self.baseline) or too_large(path)
        updated = self.finished or self.start
        try:
            with self.log.open("rb") as stream:
                info = os.fstat(stream.fileno())
                updated = info.st_mtime
                stream.seek(max(0, info.st_size - 131072))
                log = stream.read().decode(errors="replace")
            for line in reversed(log.splitlines()):
                if re.match(r"^Wave \d+: \d+ areas?\b", line):
                    self.wave_header = line
                    break
        except OSError:
            pass  # Checkpoints can outlive their console logs.
        counters = self.counters(updated)
        if self.finished and path == self.output and self.output_billing is None:
            self.output_billing = read_billing(self.output)
        if self.output_billing and self.output_billing["billing"]:
            # The final bill already includes campaign charges.
            counters.update(billing_fields(self.output_billing, {"api_events": []}))
        elif limited:
            counters.update(known_usd=None, reported_usd=None, estimated_usd=None, unpriced_requests=0)
        snapshot = None
        if path:
            info = path.stat()
            snapshot = f"{info.st_ino}-{info.st_mtime_ns}-{info.st_size}"
            if self.finished and path == self.output and not counters["stale"]:
                counters["updated"] = int(info.st_mtime)
        return dict(status=status, size_limit_bytes=MAX_REPORT_BYTES if limited else None, **counters,
                    elapsed=max(0, int((self.finished or now)-self.start)), tools=tools, snapshot=snapshot)
