#!/usr/bin/env python3
"""Run one Cyberplexity review, on this computer or in Perplexity Cloud.

    python3 scripts/review.py https://github.com/OWNER/REPO
    python3 scripts/review.py /path/to/checkout --where cloud --audit-max-waves=3

Both places run this same script with the same options: fetch the source, run
the scanners that are installed, run the release binary, and write
reports/<project>/<name>.json. `--where cloud` sends this harness to a
Perplexity Computer cloud session through the Perplexity CLI, runs the same
command there and brings the report back. Options this script does not know
are passed to the binary unchanged; see `target/release/cyberplexity --help`.
"""
from __future__ import annotations

import argparse
import atexit
import base64
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from urllib import error, request
from urllib.parse import urlsplit
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
PLACEHOLDER = "supplied-by-credential-vault"
PERPLEXITY_HOST = "api.perplexity.ai"
RESULT = "cyberplexity-result.zip"
MAX_RESULT_BYTES = 256 * 1024 * 1024


def say(text):
    print(text, file=sys.stderr, flush=True)


def stop(text, code=2):
    say("review: " + text)
    raise SystemExit(code)


def is_folder(target):
    if target.startswith(("/", "~/", "./", "../")) or target in (".", ".."):
        return True
    return "://" not in target and not target.startswith("git@") and Path(target).is_dir()


def project_name(target):
    tail = (Path(target).expanduser().resolve().name if is_folder(target)
            else urlsplit(target).path.rstrip("/").rsplit("/", 1)[-1])
    name = re.sub(r"[^A-Za-z0-9._-]+", "-", tail.removesuffix(".git")).strip("-.")[:80]
    return name or "review"


def parse(argv):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("target", help="Repository URL (https or ssh) or a local folder")
    parser.add_argument("--where", choices=["local", "cloud"], default="local",
                        help="local runs here; cloud runs the same review in Perplexity Cloud")
    parser.add_argument("--mode", default="full", choices=["offline", "online", "decider", "agent", "full"])
    parser.add_argument("--project", help="Folder under reports/ (default: from the target's name)")
    parser.add_argument("--name", help="Report name (default: <mode>-<time>)")
    parser.add_argument("--commit", help="Review this exact commit of a URL target, or of a clean copy of a folder")
    parser.add_argument("--clean-copy", action="store_true",
                        help="For a local folder: review a fresh clone of its current commit, not the working files")
    parser.add_argument("--instructions", help="Additional instructions, sent to Perplexity as the audit brief")
    parser.add_argument("--instructions-file")
    parser.add_argument("--perplexity-env-file", type=Path,
                        help="Local Perplexity key file. Takes precedence over .env and the shell.")
    parser.add_argument("--subdir", help="Review only this subfolder of a URL target")
    parser.add_argument("--focus", action="append", default=[], metavar="PATH",
                        help="Limit iterative area selection by prefix (repeatable). Other stages can still read and share files outside these paths.")
    parser.add_argument("--exclude", action="append", default=[], metavar="PATH",
                        help="Exclude prefixes from iterative source selection (repeatable). Other stages can still read and share these files.")
    parser.add_argument("--instructions-base64", help=argparse.SUPPRESS)
    parser.add_argument("--no-scan", action="store_true", help="Skip the dependency and code scanner step")
    parser.add_argument("--reuse-scans", metavar="DIR",
                        help="Reuse a finished reports/<project>/<name>.scans folder of the same commit; "
                             "the review starts right after the scanner step")
    parser.add_argument("--no-codeql", action="store_true", help="Skip CodeQL while keeping other scanners enabled")
    parser.add_argument("--codeql-threads", default=None, metavar="N|auto",
                        help="CodeQL worker threads (default auto: logical cores minus current load)")
    parser.add_argument("--codeql-eligible", action="store_true",
                        help="Confirm CodeQL use rights for other source; public GitHub open-source repos are checked by default")
    parser.add_argument("--no-threat-analysis", action="store_true")
    parser.add_argument("--timeout", default="4h", help="Cloud only: stop the session after this long")
    parser.add_argument("--in-cloud", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--result-archive", type=Path, help=argparse.SUPPRESS)
    args, extra = parser.parse_known_args(argv)
    for item in extra:
        if not item.startswith("--"):
            parser.error(f"unexpected argument {item!r}; binary options are written as --flag=value")
    if args.instructions and args.instructions_file:
        parser.error("give --instructions or --instructions-file, not both")
    if args.perplexity_env_file is not None:
        if args.where == "cloud" or args.in_cloud:
            parser.error("--perplexity-env-file is local only. Cloud runs use the credential vault.")
        args.perplexity_env_file = args.perplexity_env_file.expanduser().absolute()
    if args.reuse_scans:
        if args.where == "cloud" or args.in_cloud:
            parser.error("--reuse-scans is local only: the scanner folder lives on this computer.")
        if args.no_scan:
            parser.error("give --reuse-scans or --no-scan, not both")
    if os.environ.get("CYBERPLEXITY_CODEQL_DISABLED") == "1":
        args.no_codeql = True
    if args.no_codeql:
        args.codeql_eligible = False
    args.project = args.project or project_name(args.target)
    args.name = args.name or f"{args.mode}-{time.strftime('%Y%m%d-%H%M%S')}"
    if any(not p.strip() for p in args.focus + args.exclude):
        parser.error("Path filters cannot be blank.")
    extra += [f"--audit-focus-prefix={p}" for p in args.focus]
    extra += [f"--audit-exclude-prefix={p}" for p in args.exclude]
    import view_runs
    try:
        view_runs.validate_campaign_options(extra, args.mode, args.where == "cloud" or args.in_cloud)
    except ValueError as error:
        parser.error(str(error))
    return args, extra


def brief_text(args):
    if args.instructions_base64:
        return base64.b64decode(args.instructions_base64).decode("utf-8")
    if args.instructions_file:
        try:
            return Path(args.instructions_file).expanduser().read_text(encoding="utf-8")
        except OSError as failure:
            stop(f"cannot read {args.instructions_file}: {failure}")
    return args.instructions or ""


# ---- credentials supplied by a vault -----------------------------------------------------------

FORWARDERS = []


def stop_forwarders():
    for process in FORWARDERS:
        try:
            os.killpg(process.pid, 15)
        except (ProcessLookupError, PermissionError):
            pass


def forward(host):
    """Start a loopback forwarder to HOST behind the session's credential vault; return its base URL."""
    wrapper = shutil.which("pplx")
    if not wrapper:
        return None
    folder = Path(tempfile.mkdtemp(prefix="cyberplexity-forward-"))
    port_file = folder / "port"
    with (folder / "log").open("wb") as log:
        process = subprocess.Popen(
            [wrapper, "credentials", "run", f"custom-cred:{host}", "--", sys.executable,
             str(ROOT / "scripts/vault_forward.py"), "--upstream", f"https://{host}", "--port-file", str(port_file)],
            stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)
    if not FORWARDERS:
        atexit.register(stop_forwarders)
    FORWARDERS.append(process)
    for _ in range(150):
        if port_file.is_file():
            return f"http://127.0.0.1:{int(port_file.read_text())}"
        if process.poll() is not None:
            break
        time.sleep(0.2)
    say(f"[vault] no saved credential could be used for {host}: " +
        (folder / "log").read_text(errors="replace").strip()[-300:])
    return None


def key_accepted(base):
    """True when the API behind BASE accepts the caller: anything but an authentication refusal."""
    probe = request.Request(base + "/v1/embeddings", data=b"{}", method="POST",
                            headers={"Content-Type": "application/json", "Authorization": "Bearer " + PLACEHOLDER})
    try:
        with request.urlopen(probe, timeout=60) as response:
            return response.status < 500
    except error.HTTPError as failure:
        with failure:
            return failure.code not in (401, 403) and failure.code < 500
    except (OSError, ValueError):
        return False


def cloud_environment(args, extra):
    """Inside a cloud session: reach the Perplexity and Breachloom APIs through saved credentials."""
    import view_runs
    if args.mode != "offline" and not view_runs.has_key():
        base = forward(PERPLEXITY_HOST)
        if not base or not key_accepted(base):
            stop("the Perplexity API did not accept a saved credential. On your own computer run "
                 f"`perplexity computer credentials add --host {PERPLEXITY_HOST}` and try again.")
        os.environ.update(PERPLEXITY_API_BASE=base, PERPLEXITY_API_KEY=PLACEHOLDER)
        say("[vault] Perplexity API calls use the saved credential")
    flag = "--audit-breachloom-base-url="
    origin = next((item[len(flag):] for item in extra if item.startswith(flag)), os.environ.get("BREACHLOOM_API_URL"))
    wanted = "--audit-validation=breachloom" in extra
    if wanted and origin and not (os.environ.get("BREACHLOOM_TOKEN") or os.environ.get("BREACHLOOM_API_KEY")):
        host = urlsplit(origin).hostname
        base = forward(host) if host and urlsplit(origin).scheme == "https" else None
        if base:
            extra[:] = [item for item in extra if not item.startswith(flag)] + [flag + base]
            os.environ.update(BREACHLOOM_API_URL=base, BREACHLOOM_TOKEN=PLACEHOLDER)
            say("[vault] Breachloom calls use the saved credential")
        else:
            say("[vault] no saved Breachloom credential; validation will report that gap")


# ---- the review itself: identical wherever it runs --------------------------------------------

def ensure_project(name, repository):
    import view_reports
    found = next((item for item in view_reports.projects() if item["name"] == name), None)
    if found:
        if found["repository"] != repository:
            stop(f"project {name!r} already reviews {found['repository']}; choose another --project")
        return
    record = view_reports.project_record({"name": name, "repository": repository})
    folder = view_reports.REPORTS / name
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    (folder / ".project").write_text(json.dumps(record), encoding="utf-8")


def follow(run, log):
    """Copy the run's log to stderr until it ends."""
    position = 0
    while True:
        ended = run.ended
        try:
            with log.open("rb") as stream:
                stream.seek(position)
                chunk = stream.read()
                position += len(chunk)
            if chunk:
                sys.stderr.write(chunk.decode(errors="replace"))
                sys.stderr.flush()
        except OSError:
            pass
        if ended:
            return
        time.sleep(1)


def pack_result(folder, name, archive):
    """Everything this run wrote for the report, in one file a cloud session can hand back."""
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
        for path in sorted(folder.iterdir()):
            if path.is_file() and (path.stem == name or path.name.startswith(name + ".")
                                   or path.name.startswith(name + "-partial")):
                bundle.write(path, path.name)


def run_here(args, extra):
    import view_reports
    import view_runs
    repository = str(Path(args.target).expanduser().resolve()) if is_folder(args.target) else args.target
    if args.in_cloud:
        cloud_environment(args, extra)
    if args.perplexity_env_file is not None:
        try:
            view_runs.validate_key_file(args.perplexity_env_file)
        except ValueError as failure:
            stop(str(failure))
        extra.append(f"--perplexity-env-file={args.perplexity_env_file}")
    elif args.mode != "offline" and not view_runs.has_key():
        stop("PERPLEXITY_API_KEY is not set and .env has none. Set it, use --mode offline, "
             "or run with --where cloud to use a credential saved in Perplexity.")
    if not view_runs.BINARY.is_file():
        stop("build the harness first: cargo build --release")
    if not args.no_threat_analysis and "--threat-analysis" not in extra:
        if shutil.which(os.environ.get("CYBERPLEXITY_SEMGREP_BIN") or "semgrep"):
            extra.append("--threat-analysis")
        else:
            say("[review] Semgrep is not installed: threat analysis is skipped and recorded as a gap")
    ensure_project(args.project, repository)
    data = {"project": args.project, "mode": args.mode, "name": args.name, "instructions": brief_text(args),
            "scan": not args.no_scan, "codeql_enabled": not args.no_codeql,
            **({"reuse_scans": args.reuse_scans} if args.reuse_scans else {}),
            "codeql_eligible": args.codeql_eligible, "codeql_threads": args.codeql_threads,
            "clean_copy": args.clean_copy or bool(args.commit and is_folder(args.target))}
    if args.commit:
        data["commit"] = args.commit
    if args.subdir:
        if is_folder(args.target):
            stop("--subdir applies to a URL target; for a folder, give the subfolder itself")
        data["subdir"] = args.subdir
    try:
        started = view_runs.launch(data, view_reports.REPORTS, view_reports.projects(), view_reports.report_file, extra)
    except FileExistsError:
        stop(f"reports/{args.project}/{args.name}.json already exists; choose another --name")
    except ValueError as failure:
        stop(str(failure))
    run = view_runs.RUNS[started["report"]]
    output = view_reports.REPORTS / started["report"]
    say(f"[review] {args.mode} review of {repository} -> {output}")
    try:
        follow(run, output.with_suffix(".stderr.txt"))
    except KeyboardInterrupt:
        run.stop()
        follow(run, output.with_suffix(".stderr.txt"))
    status = run.record.get("status")
    if args.result_archive:
        pack_result(output.parent, args.name, args.result_archive)
    if status != "finished" or not output.is_file() or not output.stat().st_size:
        say(f"[review] {status}: no complete report was written; see {output.with_suffix('.stderr.txt')}")
        return 1
    print(output)
    return 0


# ---- sending the same review to Perplexity Cloud ---------------------------------------------

def command_output(command, **options):
    try:
        return subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120, **options)
    except (OSError, subprocess.TimeoutExpired) as failure:
        stop(f"{command[0]} failed: {failure}")


def https_remote(url):
    """A credential-free HTTPS clone URL for a Git remote, or None."""
    url = url.strip()
    match = re.fullmatch(r"(?:ssh://)?git@([^:/]+)[:/](.+?)(?:\.git)?/?", url)
    if match:
        return f"https://{match[1]}/{match[2]}"
    parts = urlsplit(url)
    if parts.scheme == "https" and parts.hostname and not parts.password and not parts.username:
        return url.removesuffix("/").removesuffix(".git")
    return None


def published(folder, what):
    """Clone URL, commit and subfolder of a checkout whose current commit its remote already has.

    A cloud session fetches source by Git, so only pushed commits can be reviewed there; uncommitted
    and unpushed work never leaves this computer.
    """
    def git(*arguments):
        return command_output(["git", "-C", str(folder), *arguments])
    head, top = git("rev-parse", "HEAD"), git("rev-parse", "--show-toplevel")
    if head.returncode or top.returncode:
        stop(f"{what} is not a Git checkout. A cloud review fetches source by Git: give a repository URL instead.")
    commit = head.stdout.strip()
    remotes = [line.split("/", 1)[0] for line in git("branch", "-r", "--contains", commit).stdout.split()
               if "/" in line and "->" not in line]
    name = "origin" if "origin" in remotes else remotes[0] if remotes else None
    url = https_remote(git("remote", "get-url", name).stdout) if name else None
    if not url:
        stop(f"commit {commit[:12]} of {what} is not on a remote yet. Push it, then run again; "
             "a cloud review can only fetch pushed commits.")
    if git("status", "--porcelain").stdout.strip():
        say(f"[cloud] {what} has uncommitted changes; the cloud run reviews pushed commit {commit[:12]} without them")
    subdir = os.path.relpath(Path(folder).resolve(), Path(top.stdout.strip()).resolve())
    return url, commit, "" if subdir == "." else subdir


def cloud_prompt(harness_url, harness_commit, inner, minutes):
    command = shlex.join(["bash", "scripts/cloud_run.sh", *inner])
    return f"""You are only the operator of a script for this task. Run the commands below in the cloud sandbox exactly as written. Do not review, analyze or summarize any source code yourself, do not edit files, and do not retry or work around a failure: report it.

1. Fetch the tool at its pinned commit:
   rm -rf ~/cyberplexity && git clone --quiet {shlex.quote(harness_url)} ~/cyberplexity && git -C ~/cyberplexity checkout --quiet --detach {harness_commit}
2. Start the review in the background so it survives the command ending:
   cd ~/cyberplexity && (set -m; nohup {command} > ~/cyberplexity/cloud-run.log 2>&1 &)
3. About once a minute run:
   tail -n 4 ~/cyberplexity/cloud-run.log; cat ~/cyberplexity/cloud-exit 2>/dev/null
   Keep doing only that until the file ~/cyberplexity/cloud-exit exists. The review can take up to {minutes} minutes; long quiet periods are normal. Never stop it, never start it twice.
4. When cloud-exit exists, share the file ~/cyberplexity/{RESULT} as a downloadable file in your final answer.
5. Final answer: the number in cloud-exit, then the last 25 lines of cloud-run.log in a code block. Nothing else."""


def unpack_result(archive, folder):
    with zipfile.ZipFile(archive) as bundle:
        members = bundle.infolist()
        if sum(item.file_size for item in members) > MAX_RESULT_BYTES:
            stop("the returned result is larger than expected; not unpacking it")
        for item in members:
            name = item.filename
            if item.is_dir() or "/" in name or "\\" in name or name.startswith(".") or not name:
                continue
            target = folder / name
            if name.endswith(".run") and target.exists():
                continue  # the viewer's own record of a run it started
            if name.endswith(".stderr.txt") and target.exists():
                with target.open("ab") as log:  # keep what was logged here, then the cloud's log
                    log.write(bundle.read(item))
                continue
            target.write_bytes(bundle.read(item))


def run_cloud(args, extra):
    cli = shutil.which("perplexity")
    if not cli:
        stop("the Perplexity CLI is not installed: curl -fsSL https://releases.perplexity.ai/install.sh | sh")
    if command_output([cli, "computer", "status"]).returncode:
        stop("sign in first: perplexity login")
    if args.mode != "offline":
        saved = command_output([cli, "computer", "credentials", "list"]).stdout
        if PERPLEXITY_HOST not in saved:
            stop("save your Perplexity API key in your Perplexity credential vault once, so the cloud run can call "
                 f"the Perplexity APIs without seeing it:\n    perplexity computer credentials add --host {PERPLEXITY_HOST}")
    import view_reports
    repository = str(Path(args.target).expanduser().resolve()) if is_folder(args.target) else args.target
    ensure_project(args.project, repository)
    folder = view_reports.REPORTS / args.project
    existing = folder / f"{args.name}.json"
    if existing.exists() and existing.stat().st_size:  # the viewer reserves the name with an empty file
        stop(f"reports/{args.project}/{args.name}.json already exists; choose another --name")
    stage = Path(tempfile.mkdtemp(prefix="cyberplexity-cloud-"))
    harness_url, harness_commit, _ = published(ROOT, "the Cyberplexity checkout")
    target, commit, subdir = args.target, args.commit, args.subdir
    if is_folder(args.target):
        target, commit, subdir = published(Path(repository), "the folder to review")
    inner = [target, "--project", args.project, "--name", args.name, "--mode", args.mode]
    if commit:
        inner += ["--commit", commit]
    if subdir:
        inner += ["--subdir", subdir]
    brief = brief_text(args)
    if brief.strip():
        inner += ["--instructions-base64", base64.b64encode(brief.encode()).decode()]
    inner += [flag for flag, on in (("--no-scan", args.no_scan), ("--no-codeql", args.no_codeql),
                                    ("--codeql-eligible", args.codeql_eligible),
                                    ("--no-threat-analysis", args.no_threat_analysis)) if on]
    if args.codeql_threads is not None:
        inner += ["--codeql-threads", str(args.codeql_threads)]
    origin = os.environ.get("BREACHLOOM_API_URL")
    if origin and "--audit-validation=breachloom" in extra and not any(
            item.startswith("--audit-breachloom-base-url=") for item in extra):
        extra.append("--audit-breachloom-base-url=" + origin)
    inner += extra
    budget = next((item.split("=", 1)[1] for item in extra if item.startswith("--audit-max-minutes=")), "60")
    minutes = (int(budget) if budget.isdigit() and int(budget) else 180) + 60
    assets = stage / "assets"
    assets.mkdir()
    answer = stage / "answer.md"
    command = [cli, "computer", "exec", "--device", "cloud", "--on-interaction", "deny", "--timeout", args.timeout,
               f"--save-assets={assets}", "--output-last-message", str(answer)]
    say(f"[cloud] sending Cyberplexity {harness_commit[:12]} to Perplexity Cloud; the session link follows")
    done = subprocess.run(command, input=cloud_prompt(harness_url, harness_commit, inner, minutes),
                          text=True, stdout=subprocess.DEVNULL)
    try:
        say(answer.read_text(errors="replace").strip()[-3000:])
    except OSError:
        pass
    found = sorted(assets.rglob(RESULT)) if assets.is_dir() else []
    if not found:
        say(f"[cloud] the session returned no result file (perplexity exit {done.returncode}). "
            "Open the session link above to see what happened.")
        return 1
    unpack_result(found[-1], folder)
    output = folder / f"{args.name}.json"
    try:
        json.loads(output.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        say(f"[cloud] the cloud run ended without a complete report; its log is {output.with_suffix('.stderr.txt')}")
        return 1
    shutil.rmtree(stage, ignore_errors=True)
    print(output)
    return 0


def main(argv=None):
    args, extra = parse(sys.argv[1:] if argv is None else argv)
    if args.where == "cloud" and not args.in_cloud:
        return run_cloud(args, extra)
    return run_here(args, extra)


if __name__ == "__main__":
    raise SystemExit(main())
