"""Start, follow and stop Cyberplexity reviews for the local viewer.

A run is the release binary with stdout and stderr redirected into the project
folder, which is exactly what view_progress.Watch follows. No agent or other
service is involved; Perplexity calls are made by the binary itself.
"""
from __future__ import annotations

import json
import math
import os
import platform
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

from deep_audit import project_file_key
from view_progress import Watch, billing_fields, read_billing

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "target/release/cyberplexity"
CHECKOUTS = ROOT / ".cache/checkouts"
MODES = {"offline": None, "online": "--online", "agent": "--agent", "full": "--full", "decider": "--decider"}
RUN_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}")
BRIEF_BYTES = 8 * 1024
FULL, AGENT, API = ["full"], ["agent"], ["agent", "full"]
LENSES = ["", "auth", "input", "state", "secrets", "business", "cross_service"]


def _o(flag, kind, label, group, help="", **extra):
    return {"flag": flag, "kind": kind, "label": label, "group": group, "help": help, **extra}


def _n(flag, label, group, low, high, default=None, help="", **extra):
    return _o(flag, "int", label, group, help, min=low, max=high, default=default, **extra)


BIG = 1_000_000
AUDIT, THREAT, RESEARCH = "Source audit", "Threat analysis", "Perplexity research"
SECTIONS, EVIDENCE, OUTPUTS = "Specialist sections", "Imported evidence", "Extra outputs"
HANDOFF, REWORK = "Breachloom handoff and results", "Rework a saved report"
# One entry per CLI flag in src/cli.rs. `modes` and `needs` mirror its clap rules.
OPTIONS = [
    _o("project-description", "text", "Public project description", "", max=500, basic=True,
       help="Sent to Perplexity to research comparable public products."),
    _o("threat-analysis", "bool", "Threat analysis", "", basic=True, default=True,
       help="Run the bundled Semgrep threat queries; Agent and Full modes add threat modeling."),
    _n("audit-max-minutes", "Source-audit minutes", "", 0, BIG, 60, "0 means no time limit.", modes=FULL, basic=True),
    _o("audit-max-usd", "usd", "Perplexity spend limit (USD)", "", modes=("full", "agent", "online", "decider"), basic=True,
       default=20, min=0, max=BIG, step=0.01,
       help="Stops new requests at the known cost, including prior spend on resume. In-flight and unpriced calls can add charges. Zero blocks requests."),
    _n("audit-max-waves", "Source-audit waves", "", 0, BIG, 6,
       "0 continues until another budget or no progress.", modes=FULL, basic=True),
    _o("audit-validation", "choice", "Validation after each wave", "",
       "auto and local run the reviewed project's own tests on this computer. none never executes project code.",
       choices=["auto", "none", "local", "sandbox", "breachloom"], default="auto", modes=FULL, basic=True),

    _o("audit-quick", "bool", "Skip the iterative source audit", AUDIT, modes=FULL),
    _o("audit-resume", "path", "Resume a campaign ledger", AUDIT,
       "Uses a local <prefix>-state.json file and its matching baseline. Earlier launcher steps may still run.", modes=FULL),
    _n("audit-areas-per-wave", "Source areas per wave", AUDIT, 1, BIG, 12, modes=FULL),
    _n("audit-max-requests", "Perplexity request cap", AUDIT, 0, BIG, 0, "0 means no cap.", modes=FULL),
    _o("audit-initial-lens", "choice", "Initial lens", AUDIT, "Later waves rotate through the others.",
       choices=LENSES, modes=FULL),
    _n("audit-validation-seconds", "Validation seconds", AUDIT, 0, BIG, 180, modes=FULL),
    _o("audit-perplexity-tools", "text", "Perplexity context tools", AUDIT,
       "all, none, or a comma list of embeddings, search, research, semgrep, decisions, routing, cache.", modes=FULL),
    _n("audit-parallel-areas", "Areas audited at once", AUDIT, 1, 16, 4, modes=FULL),
    _o("audit-model", "text", "Main source-audit model", AUDIT,
       "Challenges and reviews each area. Defaults to openai/gpt-6-luna.", modes=FULL),
    _o("audit-scout-model", "text", "Scout model for discovery", AUDIT,
       "Discovery passes run on this model. Defaults to anthropic/claude-haiku-5-5; a request that would cross Haiku's 100k price tier switches to the main model.", modes=FULL),
    _o("audit-final-model", "text", "Final-review model", AUDIT,
       "Last significance review; defaults to --audit-model.", modes=FULL),
    _o("audit-challenge-model", "text", "Challenge/verification model", AUDIT,
       "Challenge pass that promotes or rejects candidates; defaults to --audit-model. A separate, less strict model here avoids a strong wave model also over-rejecting.", modes=FULL),
    _o("audit-trim-history", "bool", "Trim tool-loop history", AUDIT,
       "Drop re-billed assistant reasoning/text from each tool-loop round, keeping tool calls and outputs. On a fixed budget the cheaper rounds buy more coverage; measured: higher recall, not lower total cost.", modes=FULL),
    _o("audit-focus-prefix", "list", "Focus on paths", AUDIT,
       "Limits iterative area selection. Other stages can still read and share files outside these paths.", modes=FULL),
    _o("audit-exclude-prefix", "list", "Exclude paths", AUDIT,
       "Excludes paths from iterative source selection. Other stages can still read and share these files.", modes=FULL),
    _o("audit-github-repo", "text", "Sandbox repository (owner/name)", AUDIT, modes=FULL),
    _o("audit-github-ref", "text", "Sandbox pinned commit", AUDIT, modes=FULL),
    _o("audit-breachloom-project-id", "text", "Breachloom project ID", AUDIT,
       "Authorized validation only.", modes=FULL),
    _o("audit-breachloom-payload", "path", "Breachloom launch payload", AUDIT, modes=FULL),
    _o("audit-breachloom-base-url", "text", "Breachloom API base URL", AUDIT, modes=FULL),

    _o("agent-code-context", "bool", "Share bounded source excerpts and README text", THREAT,
       modes=API, needs="threat-analysis"),
    _o("agent-repository-tools", "bool", "Let the Agent read selected files with read-only tools", THREAT,
       modes=API, needs="threat-analysis"),
    _o("agent-threat-queries", "bool", "Agent query planning (compatibility flag)", THREAT,
       modes=API, needs="threat-analysis"),
    _o("agent-threat-synthesis", "bool", "Agent hypothesis synthesis (compatibility flag)", THREAT,
       modes=API, needs="threat-analysis"),
    _o("threat-query-plan", "path", "Reviewed Semgrep query plan", THREAT,
       "Runs without a Perplexity call.", needs="threat-analysis"),
    _o("threat-context-preview", "output", "Save the selected source excerpts for review", THREAT,
       suffix=".threat-context.json"),

    _n("search-batches", "Search requests", RESEARCH, 1, 8, 3, "Up to 20 results each."),
    _n("context-limit", "Documentation pages", RESEARCH, 1, 10, modes=FULL),
    _o("refresh-context", "bool", "Bypass documentation caches", RESEARCH, modes=FULL),
    _o("embed-source", "bool", "Send raw source windows to Embeddings", RESEARCH, modes=FULL),
    _o("github-connector", "bool", "Use the API Project's GitHub connector", RESEARCH,
       "Needs the repository below.", modes=API),
    _o("github-repo", "text", "Connector repository (owner/name)", RESEARCH, modes=API, needs="github-connector"),
    _o("local-research", "path", "Local retrieval JSON", RESEARCH, "From scripts/local_sources.py query."),
    _o("skills", "path", "Uploaded skill manifest", RESEARCH, "Replaces the bundled inline skills.", modes=API),
    _o("perplexity-env-file", "path", "Perplexity .env file", RESEARCH,
       "Overrides an inherited key for this run."),

    _o("section", "multi", "Force sections", SECTIONS),
    _o("skip-section", "multi", "Skip sections", SECTIONS),

    _o("semgrep", "paths", "Semgrep JSON or SARIF", EVIDENCE),
    _o("codeql", "paths", "CodeQL SARIF", EVIDENCE),
    _o("codeql-database", "path", "CodeQL database folder", EVIDENCE, "Needs query files.", dir=True),
    _o("codeql-query", "paths", "CodeQL .ql or .qls files", EVIDENCE, "Needs a database."),
    _o("snyk", "paths", "Snyk JSON or SARIF", EVIDENCE),
    _o("npm-audit", "paths", "npm audit JSON", EVIDENCE),
    _o("pnpm-audit", "paths", "pnpm audit JSON", EVIDENCE),
    _o("cargo-audit", "paths", "cargo audit JSON", EVIDENCE),
    _o("scanner-execution", "path", "Scanner execution receipts", EVIDENCE),
    _o("clippy", "path", "Cargo Clippy JSON", EVIDENCE),
    _o("ruff", "path", "Ruff JSON", EVIDENCE),
    _o("cargo-metadata", "path", "Cargo metadata JSON", EVIDENCE),
    _o("results", "path", "Test evidence JSON", EVIDENCE),
    _o("history", "path", "Previous JSON export", EVIDENCE, "Carries review actions forward."),
    _o("allow-license", "list", "Approved license expressions", EVIDENCE),
    _o("include-extension", "list", "Extra source extensions", EVIDENCE),

    _o("sbom", "output", "CycloneDX 1.6 inventory", OUTPUTS, suffix=".sbom.json"),
    _o("dashboard", "output", "Standalone HTML report", OUTPUTS,
       "Rendered from the finished report.", suffix=".html"),

    _o("breachloom-context", "output", "Write partner context for Breachloom", HANDOFF,
       suffix=".breachloom.json"),
    _o("breachloom-scope", "text", "Scope version ID", HANDOFF, needs="breachloom-context"),
    _o("breachloom-url", "text", "Authorized primary URL", HANDOFF, max=2048, needs="breachloom-context"),
    _o("breachloom-credential-set-id", "list", "Credential set IDs", HANDOFF, needs="breachloom-context"),
    _o("breachloom-results", "path", "Breachloom validation export", HANDOFF),

    _o("threat-context-from-report", "report", "Re-select threat source excerpts", REWORK,
       "Also tick the excerpt output under Threat analysis."),
    _o("threat-synthesis-from-report", "report", "Refresh Agent threat hypotheses", REWORK, modes=AGENT),
    _o("research-refresh-from-report", "report", "Refresh public write-up sources", REWORK),
    _o("research-query", "list", "Focused Search queries", REWORK),
    _o("source-trace-from-report", "report", "Trace attack hypotheses through source", REWORK, modes=AGENT),
    _n("source-trace-idea-index", "Hypothesis index to trace", REWORK, 0, 19),
    _o("breachloom-from-report", "report", "Build Breachloom context from", REWORK),
    _o("breachloom-results-from-report", "report", "Attach Breachloom results to", REWORK),
    _o("dashboard-from-report", "report", "Render standalone HTML from", REWORK,
       "Also tick Standalone HTML report."),
]


def validate_key_file(path):
    """An explicit file must stand on its own, even if a shell key exists."""
    try:
        if not project_file_key(path):
            raise ValueError("The selected Perplexity env file has no valid API key.")
    except (OSError, UnicodeError) as exc:
        raise ValueError("Cannot read the selected Perplexity env file as UTF-8.") from exc


def key_source():
    """Where the binary will take its Perplexity key from; never the key itself."""
    try:
        if project_file_key(ROOT / ".env"):
            return {"source": "env_file"}
    except (OSError, ValueError):
        return {"source": None}
    return {"source": "environment" if os.environ.get("PERPLEXITY_API_KEY") else None}


def has_key():
    return key_source()["source"] is not None


def scanner_tools():
    """What the scanner step can run on this computer, by the same checks it makes itself."""
    def row(name, ready, note):
        return {"name": name, "ready": bool(ready), "note": note}
    which = shutil.which
    pnpm = which("pnpm") or which("corepack") or which("npx")
    cargo_audit = which("cargo-audit") or (ROOT / ".cache/tools/cargo-audit/bin/cargo-audit").is_file()
    snyk = which("snyk") and os.environ.get("SNYK_TOKEN")
    linux = platform.system() == "Linux" and platform.machine() in ("x86_64", "AMD64")
    return [
        row("npm audit", which("npm"), "" if which("npm") else "npm not found"),
        row("pnpm audit", pnpm, "" if pnpm else "pnpm not found"),
        row("cargo audit", cargo_audit or which("cargo"),
            "" if cargo_audit else "built on first use" if which("cargo") else "cargo not found"),
        row("Snyk", snyk, "" if snyk else "SNYK_TOKEN not set" if which("snyk") else "Snyk CLI not found"),
        row("Semgrep smart-contract rules", which(os.environ.get("CYBERPLEXITY_SEMGREP_BIN") or "semgrep"),
            "for Solidity, Cairo and on-chain Rust; rules fetched on first use"
            if which(os.environ.get("CYBERPLEXITY_SEMGREP_BIN") or "semgrep") else "Semgrep not found"),
        row("CodeQL", which("codeql") or linux,
            "runs by default on eligible source" if which("codeql")
            else "downloaded on first use for eligible source" if linux else "CodeQL CLI not found"),
    ]


def git(folder, *args):
    try:
        result = subprocess.run(["git", "-C", str(folder), *args], stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout if result.returncode == 0 else None


def source_state(project):
    """Describe what a run of this project would read, so the form can say it before the run."""
    source = project["repository"]
    if not source.startswith(("/", "~/")):
        return {"kind": "url"}
    folder = Path(source).expanduser()
    if not folder.is_dir():
        return {"kind": "folder", "missing": True}
    commit = git(folder, "rev-parse", "--short=12", "HEAD")
    if commit is None:
        return {"kind": "folder", "git": False}
    state = {"kind": "folder", "git": True, "commit": commit.strip()}
    status = git(folder, "status", "--porcelain", "--ignored")
    if status is not None:
        lines = status.splitlines()
        state.update(untracked=sum(line.startswith("??") for line in lines),
                     ignored=sum(line.startswith("!!") for line in lines),
                     modified=sum(not line.startswith(("??", "!!")) for line in lines))
    return state


def schema():
    ids = []
    for path in sorted((ROOT / "skills").glob("*/section.json")):
        try:
            ids.append(str(json.loads(path.read_text())["id"]))
        except (OSError, ValueError, KeyError, TypeError):
            continue
    semgrep = shutil.which(os.environ.get("CYBERPLEXITY_SEMGREP_BIN") or "semgrep") is not None
    return {"modes": list(MODES), "binary": BINARY.is_file(), "key": has_key(), "key_source": key_source(),
            "cloud": shutil.which("perplexity") is not None,
            "codeql_disabled": os.environ.get("CYBERPLEXITY_CODEQL_DISABLED") == "1",
            "semgrep": semgrep, "scanners": scanner_tools(),
            "options": [dict(o, choices=ids) if o["kind"] == "multi" else o for o in OPTIONS]}


def convert(spec, raw, base, report_file):
    """Turn one validated form value into argv items for its flag."""
    flag, kind, label = "--" + spec["flag"], spec["kind"], spec["label"]
    bad = ValueError(f"{label}: invalid value.")

    def text(value, limit=None):
        limit = limit or spec.get("max", 300)
        if not isinstance(value, str) or not value.strip() or len(value) > limit or not value.isprintable():
            raise bad
        return value.strip()

    def path(value):
        found = Path(text(value, 2048)).expanduser()
        kind_ok = found.is_dir() if spec.get("dir") else found.is_file()
        if not found.is_absolute() or not kind_ok:
            raise ValueError(f"{label}: use an absolute path to an existing {'folder' if spec.get('dir') else 'file'}.")
        return str(found)

    if kind in ("bool", "output"):
        if not isinstance(raw, bool):
            raise bad
        return [] if not raw else [flag] if kind == "bool" else [f"{flag}={base}{spec['suffix']}"]
    if kind == "usd":
        if type(raw) not in (int, float) or not spec["min"] <= raw <= spec["max"] or not math.isfinite(raw):
            raise ValueError(f"{label}: enter a nonnegative amount up to {spec['max']}.")
        return [] if raw == spec["default"] else [f"{flag}={raw}"]
    if kind == "int":
        if isinstance(raw, bool) or not isinstance(raw, int) or not spec["min"] <= raw <= spec["max"]:
            raise ValueError(f"{label}: enter a whole number from {spec['min']} to {spec['max']}.")
        return [] if raw == spec.get("default") else [f"{flag}={raw}"]
    if kind == "choice":
        if raw not in spec["choices"]:
            raise bad
        return [] if raw == spec.get("default", "") else [f"{flag}={raw}"]
    if kind == "report":
        found = report_file(text(raw, 400))
        if found is None:
            raise ValueError(f"{label}: choose a saved report.")
        return [f"{flag}={found}"]
    if flag == "--perplexity-env-file":
        selected = path(raw)
        validate_key_file(Path(selected))
        return [f"{flag}={selected}"]
    if kind in ("text", "path"):
        return [f"{flag}={path(raw) if kind == 'path' else text(raw)}"]
    if not isinstance(raw, list) or len(raw) > 50:
        raise bad
    if kind == "multi" and set(raw) - set(spec["choices"]):
        raise bad
    return [f"{flag}={path(item) if kind == 'paths' else text(item)}" for item in raw]


def arguments(mode, values, base, report_file, options):
    if not isinstance(values, dict):
        raise ValueError("Options must be an object.")
    known = {spec["flag"]: spec for spec in options}
    if set(values) - set(known):
        raise ValueError("Unknown option: " + ", ".join(sorted(map(str, set(values) - set(known)))))
    argv = []
    for flag, spec in known.items():
        if flag not in values:
            continue
        part = convert(spec, values[flag], base, report_file)
        if part and mode not in spec.get("modes", MODES):
            raise ValueError(f"{spec['label']} needs {' or '.join(spec['modes'])} mode.")
        argv += part
    return argv


def validate_campaign_options(argv, mode, cloud):
    flags = {arg.partition("=")[0] for arg in argv}
    if "--audit-resume" in flags and cloud:
        raise ValueError("--audit-resume refers to local files and cannot be sent to the cloud.")
    if "--audit-resume" in flags and any(flag.endswith("-from-report") for flag in flags):
        raise ValueError("Resume cannot be combined with reworking a saved report.")
    if flags.intersection({"--audit-resume", "--audit-focus-prefix", "--audit-exclude-prefix"}):
        if mode != "full" or "--audit-quick" in flags:
            raise ValueError("Resume and path filters require full mode without --audit-quick.")


def checkout(project, update, clean=False):
    """Return the source folder to review: the local folder, a clean copy of its commit, or a URL clone."""
    source = project["repository"]
    folder = CHECKOUTS / project["name"]
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_SSH_COMMAND="ssh -oBatchMode=yes")
    if source.startswith(("/", "~/")):
        origin = Path(source).expanduser()
        if not origin.is_dir():
            raise ValueError("The project's local folder no longer exists.")
        if not clean:
            return origin
        if git(origin, "rev-parse", "HEAD") is None:
            raise ValueError("A clean copy needs a Git checkout with at least one commit.")
        # A fresh clone holds exactly the committed files: no untracked, ignored or modified ones.
        shutil.rmtree(folder, ignore_errors=True)
        CHECKOUTS.mkdir(parents=True, exist_ok=True)
        command = ["git", "clone", "--quiet", "--no-hardlinks", "--", str(origin.resolve()), str(folder)]
    elif (folder / ".git").is_dir():
        if not update:
            return folder
        command = ["git", "-C", str(folder), "pull", "--ff-only", "--quiet"]
    else:
        CHECKOUTS.mkdir(parents=True, exist_ok=True)
        command = ["git", "clone", "--quiet", "--depth", "1", "--", source, str(folder)]
    try:
        result = subprocess.run(command, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                                text=True, timeout=900)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ValueError(f"Could not fetch the repository: {error}") from error
    if result.returncode:
        raise ValueError("Could not fetch the repository: " + (result.stderr.strip()[-400:] or "git failed"))
    return folder


def run_static_threads(setting):
    """Validate a CodeQL thread setting before the scanner step starts."""
    setting = str(setting).strip().lower()
    if setting != "auto" and (not setting.isdigit() or int(setting) < 1):
        raise ValueError("CodeQL threads must be a positive integer or auto")
    return setting


def reused_scans(value, folder, commit):
    """A finished scanner folder of an earlier run of the same project at the same commit."""
    scans = Path(str(value)).expanduser().resolve()
    if scans.parent != folder.resolve() or not scans.name.endswith(".scans") or not scans.is_dir():
        raise ValueError("--reuse-scans takes a reports/<project>/<name>.scans folder of this project")
    try:
        found = json.loads((scans / "scan.json").read_text())
        found["args"], found["scanner_execution"]
    except (OSError, ValueError, KeyError, TypeError):
        raise ValueError("That scanner folder has no finished scan.json") from None
    try:
        earlier = json.loads(scans.with_suffix(".run").read_text()).get("commit")
    except (OSError, ValueError):
        earlier = None
    if not earlier or not commit or earlier.strip() != commit.strip():
        raise ValueError("Scanner results can be reused only for the same commit; pin it with --commit "
                         + (earlier or "<the earlier run's commit>"))
    return scans


def write_record(path, record):
    temporary = path.with_suffix(".run.tmp")
    temporary.write_text(json.dumps(record))
    temporary.replace(path)


def log_tail(path, size=4000):
    try:
        with path.open("rb") as stream:
            stream.seek(max(0, os.fstat(stream.fileno()).st_size - size))
            return stream.read().decode(errors="replace")
    except OSError:
        return ""


class Pending:
    """Stands in for Watch while the scanner step runs, before the binary exists."""
    pid = None

    def __init__(self, output, root):
        self.output, self.log = output, output.with_suffix(".stderr.txt")
        self.key = output.relative_to(root.resolve()).as_posix()
        self.start = time.time()
        self.finished = None
        self.output_billing = None
        self.stage = "Dependency and code scanners"

    def snapshot(self):
        # A fast run can finish before a second viewer ever sees the binary.
        if (self.finished is not None and not self.output.is_symlink()
                and self.output.is_file() and self.output.stat().st_size):
            return self.output
        return None

    def progress(self):
        path = self.snapshot()
        active = self.finished is None
        status = "running" if active else "output ready" if path else "stopped"
        try:
            updated = self.log.stat().st_mtime
        except OSError:
            updated = self.finished or self.start
        if path and self.output_billing is None:
            self.output_billing = read_billing(path)
        billing = (billing_fields(self.output_billing, {"api_events": []})
                   if self.output_billing and self.output_billing["billing"]
                   else {"reported_usd": None, "unpriced_requests": 0})
        return dict(status=status, last_stage="", last_model=None, **billing,
                    elapsed=max(0, int((self.finished or time.time()) - self.start)), tools=[self.stage] if active else [],
                    updated=int(updated), snapshot=str(path.stat().st_mtime_ns) if path else None,
                    events=0, passes=0, errors=0,
                    wave=0, total=0, done=0, failed=0)


def launcher_alive(pid):
    """True while the Python process that launched a review is still running."""
    if type(pid) is not int or not 0 < pid < 2**31:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    try:
        found = subprocess.run(["ps", "-o", "command=", "-p", str(pid)], capture_output=True, text=True, timeout=3)
    except (OSError, subprocess.TimeoutExpired):
        return True  # The PID exists. A failed process lookup is not proof of completion.
    return found.returncode == 0 and "python" in found.stdout.lower()


class Launching(Pending):
    """Follow an external launcher when there is no observable binary."""

    def __init__(self, output, root, launcher):
        super().__init__(output, root)
        self.root, self.launcher = root, launcher
        if output.is_symlink() or self.log.is_symlink():
            raise ValueError("Expected regular report and log paths")


class Run:
    """One review: an optional scanner step, the binary, then optional rendering."""

    def __init__(self, record, path, watch, plan=None):
        self.record, self.path, self.watch, self.plan = record, path, watch, plan
        self.process = None
        self.stopping = self.ended = False
        if isinstance(watch, Pending):
            if isinstance(record.get("started"), int):
                watch.start = record["started"]
            if record.get("where") == "cloud":
                watch.stage = "Perplexity Cloud"
            elif record.get("pid", 0) > 0:
                watch.stage = "Waiting for launcher"

    def alive(self):
        if self.ended:
            return False
        if self.plan:
            return True
        try:
            if isinstance(self.watch, Launching):
                return launcher_alive(self.watch.launcher)
            self.watch.elapsed()
            return self.watch.output.stat().st_ino == self.watch.identity
        except subprocess.TimeoutExpired:
            return True
        except (subprocess.CalledProcessError, ValueError, OSError):
            return False

    def spawn(self, command, stdout, log, env=None):
        self.process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=stdout, stderr=log,
                                        cwd=ROOT, env=env, start_new_session=True)
        if self.stopping:  # a stop request raced the start
            self.signal()

    def wait_for_process(self):
        process = self.process
        code = process.wait()
        if self.stopping:
            # A child spawned as the leader handled SIGTERM can miss the group
            # signal. Only our own start_new_session processes get this cleanup.
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        return code

    def work(self):
        """Run every step of a launched review; always ends by closing the record."""
        plan, output, code, receipts = self.plan, self.watch.output, None, None
        if plan.get("cloud"):
            try:
                with self.watch.log.open("ab") as log:
                    self.spawn(plan["cloud"], subprocess.DEVNULL, log)
                    code = self.wait_for_process()
                written = output.stat().st_size > 0
            except (OSError, ValueError, subprocess.SubprocessError):
                written = False
            return self.close(code, written)
        try:
            command = list(plan["command"])
            if (plan["scan"] or plan.get("reuse")) and not self.stopping:
                if plan["scan"]:
                    with self.watch.log.open("ab") as log:
                        self.spawn(plan["scan"], subprocess.DEVNULL, log, plan["scan_env"])
                        self.wait_for_process()
                else:
                    with self.watch.log.open("ab") as log:
                        log.write(f"[scanners] reusing finished scanner results from {plan['scans'].name}\n".encode())
                try:
                    found = json.loads((plan["scans"] / "scan.json").read_text())
                    command += found["args"]
                    receipts = found["scanner_execution"]
                except (OSError, ValueError, KeyError):
                    with self.watch.log.open("ab") as log:
                        log.write(b"[scanners] step did not finish; continuing without its results\n")
            if not self.stopping:
                with output.open("wb") as out, self.watch.log.open("ab") as log:
                    self.spawn(command, out, log)
                self.record.update(pid=self.process.pid, command=["cyberplexity", *command[1:]])
                write_record(self.path, self.record)
                self.watch = Watch(self.process.pid, plan["reports"], output)
                code = self.wait_for_process()
            written = output.stat().st_size > 0
            snapshot = self.watch.snapshot()
            if not written and snapshot and snapshot != output:
                # Keep the last campaign checkpoint, which otherwise lives in a temp folder.
                shutil.copyfile(snapshot, output.with_name(output.stem + "-partial.json"))
            if written and not self.stopping:
                if receipts:
                    attach_receipts(output, receipts)
                with self.watch.log.open("ab") as log:
                    for extra in plan["after"]:
                        subprocess.run(extra, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=log, cwd=ROOT, timeout=300)
        except (OSError, ValueError, subprocess.SubprocessError):
            written = False
        self.close(code, written)

    def follow(self):
        """Wait for a review that an earlier viewer process started."""
        while True:
            self.sync_record()
            if self.ended:
                return
            if not self.alive() and (isinstance(self.watch, Launching) or not launcher_alive(self.record.get("launcher"))):
                # The owner may have published its final status just before exiting.
                self.sync_record()
                if self.ended:
                    return
                if not self.alive():
                    break
            time.sleep(1)
        try:
            written = self.watch.output.stat().st_size > 0
        except OSError:
            written = False
        self.close(None, written)

    def sync_record(self):
        """Follow the owner's status, even if the binary started and exited between polls."""
        try:
            record = read_record(self.path)
            if not record or record.get("started") != self.record.get("started"):
                return
            if record.get("status") in ("stopped", "failed", "finished"):
                self.record = record
                self.mark_ended()
            elif isinstance(self.watch, Launching) and record["pid"] > 0:
                watch = Watch(record["pid"], self.watch.root)
                if watch.key == self.watch.key:
                    self.record, self.watch = record, watch
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            pass

    def mark_ended(self):
        if isinstance(self.watch, Pending):
            ended = self.record.get("ended")
            self.watch.finished = ended if isinstance(ended, int) else time.time()
        self.ended = True

    def close(self, code, written):
        self.record.update(exit=code, ended=int(time.time()),
                           status="stopped" if self.stopping else "finished" if written or code == 0 else "failed")
        self.mark_ended()
        try:
            write_record(self.path, self.record)
        except OSError:
            pass

    def signal(self):
        if self.process and self.process.returncode is not None:
            return
        pid = self.process.pid if self.process else self.watch.pid
        try:
            if os.getpgid(pid) == pid:
                os.killpg(pid, signal.SIGTERM)
            else:
                os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass

    def stop(self):
        if not self.alive():
            raise ValueError("That run is no longer active.")
        if isinstance(self.watch, Launching):
            raise ValueError("Stop this run from the process that launched it.")
        self.stopping = True
        if self.process or not self.plan:
            self.signal()
        return {"report": self.watch.key, "status": "stopping"}


def attach_receipts(output, receipts):
    """Record what the scanner step ran and skipped, as the remote runner does."""
    report = json.loads(output.read_text(encoding="utf-8"))
    if isinstance(report.get("security_review"), dict):
        report["security_review"]["scanner_execution"] = receipts
        pending = output.with_suffix(".json.tmp")
        pending.write_text(json.dumps(report, separators=(",", ":")), encoding="utf-8")
        pending.replace(output)


RUNS: dict[str, Run] = {}
LAUNCH = threading.Lock()


def register(run):
    RUNS[run.watch.key] = run
    threading.Thread(target=run.work if run.plan else run.follow, daemon=True).start()


def pin(folder, commit):
    """Check out one exact commit in a clone made for a review."""
    if not re.fullmatch(r"[0-9a-fA-F]{7,64}", commit or ""):
        raise ValueError("Give the commit as a hexadecimal hash.")
    if git(folder, "cat-file", "-e", commit + "^{commit}") is None:
        try:
            subprocess.run(["git", "-C", str(folder), "fetch", "--quiet", "--depth", "1", "origin", commit],
                           stdin=subprocess.DEVNULL, capture_output=True, timeout=900,
                           env=dict(os.environ, GIT_TERMINAL_PROMPT="0"))
        except (OSError, subprocess.TimeoutExpired):
            pass
    if git(folder, "checkout", "--quiet", "--detach", commit) is None:
        raise ValueError(f"Could not check out commit {commit}.")


def launch(data, reports, projects, report_file, extra=()):
    """Validate a run request, start the binary and return its report key.

    EXTRA holds binary flags given verbatim on a command line; the binary validates them itself.
    """
    allowed = {"project", "mode", "name", "instructions", "options", "update_checkout", "scan", "codeql_eligible", "codeql_enabled", "codeql_threads",
               "clean_copy", "commit", "subdir", "where", "reuse_scans"}
    if not isinstance(data, dict) or set(data) - allowed:
        raise ValueError("Unexpected run request.")
    for flag in ("scan", "codeql_enabled", "codeql_eligible"):
        if flag in data and not isinstance(data[flag], bool):
            raise ValueError(f"{flag} must be a boolean.")
    threads = data.get("codeql_threads")
    if threads is not None:
        threads = run_static_threads(threads)
    codeql_disabled = data.get("codeql_enabled") is False or os.environ.get("CYBERPLEXITY_CODEQL_DISABLED") == "1"
    confirmed = not codeql_disabled and data.get("codeql_eligible") is True
    project = next((item for item in projects if item["name"] == data.get("project")), None)
    if project is None:
        raise ValueError("Create the project first.")
    mode = data.get("mode", "offline")
    if mode not in MODES:
        raise ValueError("Choose a run mode.")
    name = data.get("name") or f"{mode}-{time.strftime('%Y%m%d-%H%M%S')}"
    if not isinstance(name, str) or not RUN_NAME.fullmatch(name):
        raise ValueError("Use a report name of up to 80 letters, numbers, underscores or hyphens.")
    instructions = data.get("instructions") or ""
    if not isinstance(instructions, str) or len(instructions.encode()) > BRIEF_BYTES or "\x00" in instructions:
        raise ValueError("Additional instructions must be text of at most 8 KiB.")
    cloud = data.get("where", "local") == "cloud"
    if data.get("where", "local") not in ("local", "cloud"):
        raise ValueError("Choose where the review runs.")
    if cloud and shutil.which("perplexity") is None:
        raise ValueError("Install the Perplexity CLI to run in Perplexity Cloud.")
    if not cloud and not BINARY.is_file():
        raise ValueError("Build the harness first: cargo build --release")
    folder = (reports / project["name"]).resolve()
    output, record_path = folder / f"{name}.json", folder / f"{name}.run"
    brief = folder / f"{name}.brief.txt"
    options = schema()["options"]
    argv = arguments(mode, data.get("options", {}), folder / name, report_file, options)
    argv += [str(item) for item in extra]
    validate_campaign_options(argv, mode, cloud)
    if codeql_disabled and any(arg.partition("=")[0] in ("--codeql-database", "--codeql-query") for arg in argv):
        raise ValueError("CodeQL is disabled. Remove the database and query options.")
    if cloud:
        # The same review, started in Perplexity Cloud by scripts/review.py. Options that name files on
        # this computer cannot follow it there.
        local_only = sorted(spec["label"] for spec in options if spec["flag"] in data.get("options", {})
                            and spec["kind"] in ("path", "paths", "output", "report")
                            and convert(spec, data["options"][spec["flag"]], folder / name, report_file))
        if local_only:
            raise ValueError("These options name files on this computer and need a local run: " + ", ".join(local_only))
        with LAUNCH:
            if any(run.record["project"] == project["name"] and run.alive() for run in RUNS.values()):
                raise ValueError("This project already has a review running.")
            if output.exists() or record_path.exists():
                raise FileExistsError(name)
            command = [sys.executable, str(ROOT / "scripts/review.py"), project["repository"], "--where", "cloud",
                       "--project", project["name"], "--name", name, "--mode", mode, "--no-threat-analysis"]
            if instructions.strip():
                command += ["--instructions", instructions]
            command += [flag for flag, on in (("--no-scan", data.get("scan", True) is False),
                                              ("--no-codeql", codeql_disabled),
                                              ("--codeql-eligible", confirmed),
                                              ("--clean-copy", data.get("clean_copy") is True)) if on]
            for path in (output, output.with_suffix(".stderr.txt")):
                path.open("xb").close()
            record = {"project": project["name"], "name": name, "mode": mode, "pid": 0, "where": "cloud",
                      "launcher": os.getpid(), "started": int(time.time()), "status": "running", "exit": None,
                      "command": ["review.py", *command[2:], *argv]}
            write_record(record_path, record)
            run = Run(record, record_path, Pending(output, reports), {"cloud": [*command, *argv]})
            register(run)
        return {"report": run.watch.key, "name": name, "project": project["name"]}
    after = []
    for item in [item for item in argv if item.startswith("--dashboard=")]:
        # Rendering afterwards keeps campaign checkpoints in the private temp folder.
        if not any(arg.startswith("--dashboard-from-report=") for arg in argv):
            argv.remove(item)
            after.append([str(BINARY), f"--dashboard-from-report={output}", item])
    with LAUNCH:
        if any(run.record["project"] == project["name"] and run.alive() for run in RUNS.values()):
            raise ValueError("This project already has a review running.")
        if output.exists() or record_path.exists():
            raise FileExistsError(name)
        source = checkout(project, data.get("update_checkout", True) is not False,
                          data.get("clean_copy") is True)
        if data.get("commit"):
            if source == Path(project["repository"]).expanduser():
                raise ValueError("A commit can be pinned for a URL project or a clean copy, not for a working folder.")
            pin(source, data["commit"])
        commit = git(source, "rev-parse", "HEAD")
        if data.get("subdir"):
            inner = (source / str(data["subdir"])).resolve()
            if not inner.is_dir() or not inner.is_relative_to(source.resolve()):
                raise ValueError("The subfolder to review does not exist in that repository.")
            source = inner
        created = []
        try:
            if instructions.strip():
                with brief.open("x", encoding="utf-8") as stream:
                    stream.write(instructions)
                created.append(brief)
                argv.insert(0, f"--audit-brief={brief}")
            command = [str(BINARY), str(source), *filter(None, [MODES[mode]]), *argv]
            log = output.with_suffix(".stderr.txt")
            for path in (output, log):
                path.open("xb").close()
                created.append(path)
        except OSError:
            for path in created:
                path.unlink(missing_ok=True)
            raise
        scans = folder / f"{name}.scans"
        scan = data.get("scan", True) is not False
        reused = reused_scans(data.get("reuse_scans"), folder, commit) if data.get("reuse_scans") else None
        if reused:
            scans, scan = reused, False
        env = dict(os.environ)
        # Confirmation belongs to the selected repository, never the viewer process.
        env.pop("CYBERPLEXITY_CODEQL_ELIGIBLE", None)
        if confirmed:
            env["CYBERPLEXITY_CODEQL_ELIGIBLE"] = "1"
        if codeql_disabled:
            env["CYBERPLEXITY_CODEQL_DISABLED"] = "1"
        if threads is not None:
            env["CYBERPLEXITY_CODEQL_THREADS"] = threads
        plan = {"command": command, "after": after, "reports": reports, "scans": scans, "scan_env": env,
                "scan": [sys.executable, str(ROOT / "scripts/view_scan.py"), str(source), str(scans)] if scan else None,
                "reuse": reused is not None}
        record = {"project": project["name"], "name": name, "mode": mode, "pid": 0,
                  "launcher": os.getpid(), "started": int(time.time()), "status": "running", "exit": None,
                  "command": ["cyberplexity", *command[1:]]}
        if commit:
            record.update(commit=commit.strip(), clean_copy=data.get("clean_copy") is True)
        if reused:
            record["reused_scans"] = reused.name
        write_record(record_path, record)
        run = Run(record, record_path, Pending(output, reports), plan)
        register(run)
    return {"report": run.watch.key, "name": name, "project": project["name"]}


def read_record(path):
    if path.is_symlink() or path.parent.is_symlink() or not path.is_file():
        return None
    try:
        with path.open("rb") as stream:
            record = json.loads(stream.read(65536))
    except (OSError, ValueError, RecursionError):
        return None
    if (isinstance(record, dict) and record.get("project") == path.parent.name
            and record.get("name") == path.stem and isinstance(record.get("pid"), int)):
        return record
    return None


def records(reports):
    for path in reports.glob("*/*.run"):
        record = read_record(path)
        if record:
            yield path, record


RESTORE = threading.Lock()
RESTORED_AT = [0.0]


def refresh(reports, interval=3.0):
    """Attach reviews started outside the viewer, at most once per interval."""
    if time.monotonic() - RESTORED_AT[0] < interval or not RESTORE.acquire(blocking=False):
        return
    try:
        RESTORED_AT[0] = time.monotonic()
        restore(reports)
    finally:
        RESTORE.release()


def restore(reports):
    """Re-attach to reviews that outlived an earlier viewer process."""
    for path, record in records(reports):
        key = f"{record['project']}/{record['name']}.json"
        if record.get("status") != "running" or key in RUNS:
            continue
        try:
            if record["pid"] <= 0:
                raise ValueError("The binary had not started")
            watch = Watch(record["pid"], reports)
            if watch.key != key:
                raise ValueError("Another process owns this PID")
            register(Run(record, path, watch))
        except (OSError, KeyError, ValueError, subprocess.SubprocessError):
            output = path.parent.resolve() / f"{record['name']}.json"
            try:
                if launcher_alive(record.get("launcher")):
                    register(Run(record, path, Launching(output, reports, record["launcher"])))
                    continue
                if read_record(path) != record:
                    continue
                written = output.is_file() and output.stat().st_size > 0
                write_record(path, dict(record, status="finished" if written else "failed"))
            except (OSError, ValueError, subprocess.SubprocessError):
                pass


def list_runs(reports):
    rows = []
    for path, record in records(reports):
        key = f"{record['project']}/{record['name']}.json"
        live = RUNS.get(key)
        row = {field: (live.record if live else record).get(field)
               for field in ("project", "name", "mode", "started", "ended", "status", "exit", "commit",
                             "clean_copy")}
        row.update(report=key, live=live is not None)
        if row["status"] == "running" and not live:
            row["status"] = "unknown"
        if row["status"] == "failed":
            row["log"] = log_tail(path.with_suffix(".stderr.txt"), 1500)
        rows.append(row)
    return sorted(rows, key=lambda row: -(row["started"] or 0))


def progress(watch):
    """Watch progress plus what only the launcher knows."""
    result = watch.progress()
    run = RUNS.get(watch.key)
    result.update(log=log_tail(watch.log), stoppable=bool(run and not isinstance(watch, Launching) and run.alive()),
                  run_status=run.record["status"] if run else None,
                  command=run.record["command"] if run else None)
    return result


def settled(key):
    return key in RUNS and RUNS[key].record["status"] == "finished"


def stop(data):
    run = RUNS.get(data.get("report")) if isinstance(data, dict) else None
    if run is None:
        raise ValueError("That run was not started from this viewer.")
    return run.stop()
