#!/usr/bin/env python3
"""Run a pinned, source-only Cyberplexity baseline in Perplexity Sandbox."""
from __future__ import annotations

import json
import hashlib
import importlib
import os
from pathlib import Path
import platform
import re
import signal
import shutil
import subprocess
import sys
import tarfile
import time
from urllib import error, request
from urllib.parse import quote, unquote, urlsplit

from verify_source import verify

MARKER = "CYBERPLEXITY_STATIC_RESULTS="
SKIP_DIRECTORIES = {".git", "node_modules", "vendor", "dist", "build", "target",
    ".pnpm-store", ".yarn", ".next", ".turbo"}
CODEQL_RELEASE_API = "https://api.github.com/repos/github/codeql-action/releases/latest"
MAX_CODEQL_ASSET_BYTES = 400 * 1024 * 1024
JAVASCRIPT_EXTENSIONS = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
CODEQL_OPEN_SOURCE_LICENSES = {
    "0BSD", "AGPL-3.0-only", "AGPL-3.0-or-later", "Apache-2.0", "Artistic-2.0",
    "BSD-2-Clause", "BSD-3-Clause", "BSL-1.0", "CDDL-1.0", "CDDL-1.1",
    "EPL-1.0", "EPL-2.0", "EUPL-1.2", "GPL-2.0-only", "GPL-2.0-or-later",
    "GPL-3.0-only", "GPL-3.0-or-later", "ISC", "LGPL-2.1-only", "LGPL-2.1-or-later",
    "LGPL-3.0-only", "LGPL-3.0-or-later", "MIT", "MPL-2.0", "Unlicense", "Zlib",
}


def stage(name):
    print("CYBERPLEXITY_STAGE=" + name, flush=True)


def deliver_artifacts(report, dashboard, workspace=Path("/home/user/workspace")):
    configured = os.environ.get("CYBERPLEXITY_SHARE_DIR")
    if not configured:
        return {}
    workspace = workspace.resolve()
    destination = Path(configured).resolve()
    if not workspace.is_dir() or not destination.is_relative_to(workspace) or destination == workspace:
        raise ValueError("CYBERPLEXITY_SHARE_DIR must be inside /home/user/workspace")
    destination.mkdir(parents=True, exist_ok=True)
    delivered = {}
    for source in (report, dashboard):
        if not source.is_file() or source.is_symlink():
            raise ValueError("Artifact missing or unsafe: " + source.name)
        target = destination / source.name
        temporary = destination / (source.name + ".tmp")
        if temporary.exists() or temporary.is_symlink() or target.is_symlink():
            raise ValueError("Share destination already contains an unsafe artifact")
        shutil.copyfile(source, temporary)
        if hashlib.sha256(temporary.read_bytes()).digest() != hashlib.sha256(source.read_bytes()).digest():
            temporary.unlink(missing_ok=True)
            raise ValueError("Artifact copy digest mismatch: " + source.name)
        temporary.replace(target)
        delivered[source.name] = str(target)
    return delivered


def codeql_threads(setting="auto"):
    """CodeQL worker threads: a positive count, or "auto" for the cores not already busy.

    "auto" takes the logical core count minus the one-minute load average, so a review that
    starts while another scan is running leaves that scan its share. It never goes below one.
    """
    setting = str(setting).strip().lower()
    if setting != "auto":
        if not setting.isdigit() or int(setting) < 1:
            raise ValueError("CodeQL threads must be a positive integer or auto")
        return int(setting)
    cores = os.cpu_count() or 1
    try:
        busy = os.getloadavg()[0]
    except (AttributeError, OSError):
        busy = 0.0
    return max(1, min(cores, int(cores - busy)))


def salvage_codeql_results(cli, database, row, sarif, cwd):
    """Interpret the queries a timed-out analysis finished, so their results are not lost.

    CodeQL writes one .bqrs per finished query under <database>/results/<pack>/. Those are
    turned into SARIF and the scope is marked partial_results, with the finished and
    unfinished query lists kept in the receipt.
    """
    results = Path(database) / "results"
    finished = []
    for bqrs in sorted(results.rglob("*.bqrs")) if results.is_dir() else []:
        relative = bqrs.relative_to(results).with_suffix(".ql").as_posix()
        parts = relative.split("/")
        if len(parts) < 3:
            continue
        finished.append(parts[0] + "/" + parts[1] + ":" + "/".join(parts[2:]))
    row["queries_finished"] = finished
    try:
        resolved = subprocess.run([str(cli), "resolve", "queries", row["suite"], "--format=json"],
            cwd=cwd, capture_output=True, text=True, timeout=300)
        planned = json.loads(resolved.stdout) if resolved.returncode == 0 else None
    except (OSError, ValueError, subprocess.SubprocessError):
        planned = None
    if isinstance(planned, list):
        done = {name.split(":", 1)[1] for name in finished}
        row["queries_planned"] = len(planned)
        row["queries_unfinished"] = sorted(path for path in planned
            if not any(str(path).endswith("/" + name) for name in done))[:200]
    if not finished:
        return
    sarif.unlink(missing_ok=True)
    interpret = run([str(cli), "database", "interpret-results", str(database), *finished,
        "--format=sarifv2.1.0", "--output=" + str(sarif),
        "--no-sarif-add-file-contents", "--no-sarif-add-snippets"], cwd, 600)
    row["interpret"] = interpret
    if interpret["state"] == "completed" and sarif.is_file():
        row["state"] = "partial_results"


def run(command, cwd, seconds, output=None):
    started = time.monotonic()
    result = {"command": command, "cwd": str(cwd), "timeout_seconds": seconds}
    process = None
    try:
        stream = output.open("wb") if output is not None else None
        try:
            process = subprocess.Popen(command, cwd=cwd,
                stdout=stream if stream is not None else subprocess.PIPE,
                stderr=subprocess.PIPE, start_new_session=True)
            try:
                stdout, stderr = process.communicate(timeout=seconds)
            except subprocess.TimeoutExpired:
                # Tools such as CodeQL spawn workers. Kill the whole process
                # group before the next scanner stage begins.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                stdout, stderr = process.communicate()
                result["state"] = "timed_out"
            if stream is None:
                result["stdout_tail"] = (stdout or b"").decode(errors="replace")[-1800:]
            else:
                result["output_file"] = str(output)
                result["output_bytes"] = output.stat().st_size
            result["exit_code"] = process.returncode
            result["stderr_tail"] = (stderr or b"").decode(errors="replace")[-1800:]
            result.setdefault("state", "completed" if process.returncode == 0 else "nonzero_exit")
        finally:
            if stream is not None:
                stream.close()
    except FileNotFoundError:
        result["state"] = "missing_tool"
    result["elapsed_ms"] = round((time.monotonic() - started) * 1000)
    return result


def lockfile_roots(target, lock):
    roots = []
    for base, directories, names in os.walk(target, followlinks=False):
        directories[:] = [name for name in directories
            if name not in SKIP_DIRECTORIES and not (Path(base) / name).is_symlink()]
        if lock in names:
            roots.append(Path(base))
    def priority(root):
        parts = root.relative_to(target).parts
        fixture = any(part.lower() in ("test", "tests", "fixtures", "examples", "samples")
            for part in parts)
        return (fixture, len(parts), str(root))
    return sorted(roots, key=priority)


def pnpm_audit_command(root, node_version):
    """Honor a repo's pnpm pin and supply Node 22 for pnpm 11 if needed."""
    try:
        parts = node_version.get("stdout_tail", "").strip().lstrip("v").split(".")
        major, minor = int(parts[0]), int(parts[1])
    except (ValueError, IndexError):
        major, minor = None, None
    try:
        package = json.loads((root / "package.json").read_text(encoding="utf-8"))
        pin = re.fullmatch(r"pnpm@([0-9]+\.[0-9]+\.[0-9]+)(?:\+.*)?",
            package.get("packageManager", ""))
    except (OSError, ValueError, AttributeError):
        pin = None
    if pin and int(pin.group(1).split(".")[0]) == 11 and (
            major is None or major < 22 or major == 22 and minor < 13):
        if shutil.which("npm"):
            return ["npm", "exec", "--yes", "--package=node@22",
                "--package=pnpm@" + pin.group(1), "--", "pnpm", "audit", "--json"]
    if pin and shutil.which("corepack"):
        return ["corepack", "pnpm", "audit", "--json"]
    # Unpinned Corepack may select pnpm 11 on a Node 20 sandbox.
    if major is not None and major < 22 and shutil.which("npx"):
        return ["npx", "--yes", "pnpm@10", "audit", "--json"]
    pnpm = (["pnpm"] if shutil.which("pnpm") else ["corepack", "pnpm"]
        if shutil.which("corepack") else ["npx", "--yes", "pnpm"]
        if shutil.which("npx") else ["pnpm"])
    return pnpm + ["audit", "--json"]


def parse_audit_output(receipt, dest):
    """Mark a npm/pnpm audit receipt valid only when it holds an advisory map."""
    if receipt.get("state") not in ("completed", "nonzero_exit"):
        return
    try:
        parsed = json.loads(dest.read_text(encoding="utf-8"))
        if not isinstance(parsed, dict) or not any(
                isinstance(parsed.get(key), dict) for key in ("vulnerabilities", "advisories")):
            raise ValueError("audit output has no vulnerabilities or advisories map")
    except (OSError, ValueError):
        receipt["json_valid"] = False
        return
    receipt["json_valid"] = True
    advisories = parsed.get("advisories")
    vulnerabilities = parsed.get("vulnerabilities")
    if isinstance(advisories, dict) and advisories:
        receipt["reported_entries_count"] = len(advisories)
        receipt["reported_entries_kind"] = "advisories"
    elif isinstance(vulnerabilities, dict):
        receipt["reported_entries_count"] = len(vulnerabilities)
        receipt["reported_entries_kind"] = "affected packages"
    else:
        receipt["reported_entries_count"] = len(advisories)
        receipt["reported_entries_kind"] = "advisories"


def audit_failure_reason(receipt):
    size = receipt.get("output_bytes")
    lines = [line.strip() for line in (receipt.get("stderr_tail") or "").splitlines() if line.strip()]
    hint = next((line for line in lines if "Error" in line or "ERR" in line), lines[-1] if lines else "")
    kind = "no JSON output" if not size else "output is not an audit report"
    return (kind + (": " + hint[:300] if hint else ""))[:500]


def pnpm_pin_fallback(root, command):
    """npm exec route for a pinned pnpm when the first command was Corepack."""
    if command[:2] != ["corepack", "pnpm"] or not shutil.which("npm"):
        return None
    try:
        package = json.loads((root / "package.json").read_text(encoding="utf-8"))
        pin = re.fullmatch(r"pnpm@([0-9]+\.[0-9]+\.[0-9]+)(?:\+.*)?", package.get("packageManager", ""))
    except (OSError, ValueError, AttributeError):
        pin = None
    if not pin:
        return None
    return ["npm", "exec", "--yes", "--package=pnpm@" + pin.group(1), "--", "pnpm", "audit", "--json"]


def audit_reports(target, out, max_per_manager=6):
    if max_per_manager < 0:
        raise ValueError("max lockfiles per manager must be nonnegative")
    reports = []
    for name, lock, command in (
        ("npm", "package-lock.json", ["npm", "audit", "--json", "--package-lock-only"]),
        ("pnpm", "pnpm-lock.yaml", None),
    ):
        discovered = lockfile_roots(target, lock)
        node_version = run(["node", "--version"], target, 10) if name == "pnpm" and discovered else None
        roots = discovered[:max_per_manager] if max_per_manager else discovered
        for index, root in enumerate(roots):
            selected_command = pnpm_audit_command(root, node_version) if name == "pnpm" else command
            dest = out / f"{name}-audit-{index}.json"
            receipt = run(selected_command, root, 180, dest)
            parse_audit_output(receipt, dest)
            fallback = pnpm_pin_fallback(root, selected_command) if name == "pnpm" else None
            if fallback and receipt.get("json_valid") is False and receipt["state"] in (
                    "completed", "nonzero_exit", "missing_tool"):
                # Corepack releases before pnpm 12 cannot start a pnpm 12 pin;
                # npm exec fetches the pinned release without Corepack.
                first = {key: receipt.get(key) for key in ("command", "state", "exit_code")}
                first["stderr_tail"] = (receipt.get("stderr_tail") or "")[-600:]
                receipt = run(fallback, root, 240, dest)
                parse_audit_output(receipt, dest)
                receipt["first_attempt"] = first
            receipt["tool"] = name + " audit"
            receipt["lockfile"] = str((root / lock).relative_to(target))
            if receipt["state"] in ("completed", "nonzero_exit") and receipt.get("json_valid") is False:
                # A nonzero exit with advisories is normal; one with no usable JSON is a crash.
                receipt["state"] = "failed"
                receipt["reason"] = audit_failure_reason(receipt)
            reports.append(receipt)
        for root in discovered[len(roots):]:
            reports.append({"tool": name + " audit",
                "lockfile": str((root / lock).relative_to(target)),
                "state": "skipped_budget", "reason": "max_lockfiles_per_manager", "json_valid": False})
    return reports


def cargo_audit_reports(target, out, max_lockfiles=6, auto_install=False):
    """Audit existing Rust lockfiles without running Cargo inside the checkout."""
    discovered = lockfile_roots(target, "Cargo.lock")
    selected = discovered[:max_lockfiles] if max_lockfiles else discovered
    cargo = shutil.which("cargo")
    audit = shutil.which("cargo-audit")
    installation = None
    if selected and cargo and not audit and auto_install:
        install_root = out / "cargo-audit-tool"
        installation = run([cargo, "install", "cargo-audit", "--locked",
            "--root", str(install_root)], out, 900)
        installed = install_root / "bin" / "cargo-audit"
        if installation["state"] == "completed" and installed.is_file():
            os.environ["PATH"] = str(installed.parent) + os.pathsep + os.environ.get("PATH", "")
            installation["version"] = run([cargo, "audit", "--version"], out, 15)
            if installation["version"]["state"] == "completed":
                audit = str(installed)
    available = bool(audit and cargo)
    reports = []
    for index, root in enumerate(selected):
        lockfile = root / "Cargo.lock"
        relative = str(lockfile.relative_to(target))
        if not available:
            reports.append({"tool": "cargo audit", "lockfile": relative,
                "state": "installation_failed" if installation else "missing_tool",
                "reason": "cargo-audit installation failed" if installation else
                    "cargo or cargo-audit executable is not installed",
                "install": installation, "json_valid": False})
            continue
        dest = out / f"cargo-audit-{index}.json"
        receipt = run(["cargo", "audit", "--json", "--file", str(lockfile.resolve())],
            out, 300, dest)
        receipt.update({"tool": "cargo audit", "lockfile": relative, "install": installation})
        if receipt["state"] in ("completed", "nonzero_exit"):
            try:
                parsed = json.loads(dest.read_text(encoding="utf-8"))
                entries = parsed["vulnerabilities"]["list"]
                receipt["json_valid"] = isinstance(entries, list)
                if receipt["json_valid"]:
                    receipt["vulnerabilities_reported"] = len(entries)
                    receipt["reported_entries_count"] = len(entries)
                    receipt["reported_entries_kind"] = "vulnerabilities"
                    warnings = parsed.get("warnings") or {}
                    receipt["warnings_reported"] = sum(len(items) for items in warnings.values()
                        if isinstance(items, list)) if isinstance(warnings, dict) else 0
                    receipt["dependencies_checked"] = parsed.get("lockfile", {}).get("dependency-count")
            except (OSError, ValueError, KeyError, TypeError):
                receipt["json_valid"] = False
        reports.append(receipt)
    for root in discovered[len(selected):]:
        reports.append({"tool": "cargo audit",
            "lockfile": str((root / "Cargo.lock").relative_to(target)),
            "state": "skipped_budget", "reason": "max_lockfiles_per_manager", "json_valid": False})
    return reports


def codeql_languages(target):
    counts = {language: 0 for language in
        ("javascript-typescript", "python", "ruby", "go", "rust", "cpp", "csharp", "java")}
    extension = {".js": "javascript-typescript", ".jsx": "javascript-typescript",
        ".mjs": "javascript-typescript", ".cjs": "javascript-typescript",
        ".ts": "javascript-typescript", ".tsx": "javascript-typescript",
        ".mts": "javascript-typescript", ".cts": "javascript-typescript",
        ".py": "python", ".rb": "ruby", ".go": "go", ".rs": "rust",
        ".c": "cpp", ".cc": "cpp", ".cpp": "cpp", ".cxx": "cpp",
        ".cs": "csharp", ".java": "java"}
    for base, directories, names in os.walk(target, followlinks=False):
        directories[:] = [name for name in directories
            if name not in SKIP_DIRECTORIES and not (Path(base) / name).is_symlink()]
        for name in names:
            language = extension.get(Path(name).suffix.lower())
            if language:
                counts[language] += 1
    return sorted((language for language, count in counts.items() if count),
        key=lambda language: (-counts[language], language))


def codeql_source_scopes(target, language, mode="auto"):
    """Partition large JS/TS monorepos at package roots to bound CodeQL work."""
    if mode not in ("auto", "repository", "packages"):
        raise ValueError("CodeQL scope mode must be auto, repository, or packages")
    if language != "javascript-typescript" or mode == "repository":
        return [{"root": target, "scope": ".", "source_files_assigned": None}], 0
    packages = set()
    files = []
    for base, directories, names in os.walk(target, followlinks=False):
        directories[:] = [name for name in directories
            if name not in SKIP_DIRECTORIES and not (Path(base) / name).is_symlink()]
        root = Path(base)
        if "package.json" in names:
            packages.add(root)
        files.extend(root / name for name in names
            if Path(name).suffix.lower() in JAVASCRIPT_EXTENSIONS)
    if mode == "auto" and len(files) <= 3000:
        return [{"root": target, "scope": ".", "source_files_assigned": len(files)}], 0
    if not packages:
        return [{"root": target, "scope": ".", "source_files_assigned": len(files)}], 0
    counts = {root: 0 for root in packages}
    assigned = {root: [] for root in packages}
    unassigned = 0
    for path in files:
        parent = next((root for root in path.parents if root in packages), None)
        if parent is None:
            unassigned += 1
        else:
            counts[parent] += 1
            assigned[parent].append(path)
    # A parent package scope would include every nested package again. Keep
    # its own files explicit as unassigned instead of silently scanning the
    # entire monorepo under a small-looking source count.
    parents_with_nested_packages = {root for root in packages
        if any(other != root and other.is_relative_to(root) for other in packages)}
    unassigned += sum(counts[root] for root in parents_with_nested_packages)
    scopes = []
    for root, count in counts.items():
        if not count or root in parents_with_nested_packages:
            continue
        source_dir = root / "src"
        source_count = sum(path.is_relative_to(source_dir) for path in assigned[root]) \
            if source_dir.is_dir() and not source_dir.is_symlink() else 0
        if count >= 500 and source_count >= count * 0.8:
            selected_root, selected_count = source_dir, source_count
            unassigned += count - source_count
        else:
            selected_root, selected_count = root, count
        if selected_count > 3000:
            children = {}
            direct = 0
            for path in assigned[root]:
                if not path.is_relative_to(selected_root):
                    continue
                relative = path.relative_to(selected_root)
                if len(relative.parts) < 2:
                    direct += 1
                else:
                    child = selected_root / relative.parts[0]
                    children[child] = children.get(child, 0) + 1
            if len(children) >= 2:
                unassigned += direct
                scopes.extend({"root": child, "scope": str(child.relative_to(target)),
                    "source_files_assigned": child_count}
                    for child, child_count in children.items())
                continue
        scopes.append({"root": selected_root, "scope": str(selected_root.relative_to(target)),
            "source_files_assigned": selected_count})
    priority_terms = {"api", "auth", "controller", "controllers", "handler", "handlers",
        "route", "routes", "security", "service", "services"}
    scopes.sort(key=lambda row: (-(row["source_files_assigned"] *
        (3 if set(Path(row["scope"]).parts) & priority_terms else 1)),
        -row["source_files_assigned"], row["scope"]))
    return scopes, unassigned


def codeql_release():
    req = request.Request(CODEQL_RELEASE_API, headers={"User-Agent": "cyberplexity-audit",
        "Accept": "application/vnd.github+json"})
    with request.urlopen(req, timeout=30) as response:
        release = json.load(response)
    if not re.fullmatch(r"codeql-bundle-v[0-9]+(?:\.[0-9]+){2}", str(release.get("tag_name") or "")):
        raise ValueError("CodeQL bundle release tag is invalid")
    return release


def install_codeql_bundle(language, out, release):
    """Fetch a digest-checked official per-language bundle into the sandbox."""
    if sys.platform != "linux" or platform.machine() not in ("x86_64", "amd64"):
        raise ValueError("CodeQL auto-install supports Linux x64 Agent Sandbox only")
    slug = "javascript" if language == "javascript-typescript" else language
    name = f"codeql-bundle-{slug}-linux64.tar.zst"
    assets = [asset for asset in release.get("assets", []) if asset.get("name") == name]
    if len(assets) != 1:
        raise ValueError("CodeQL release does not have exactly one " + name)
    asset = assets[0]
    digest = str(asset.get("digest") or "")
    url = str(asset.get("browser_download_url") or "")
    size = asset.get("size")
    if (not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
            or not isinstance(size, int) or not 0 < size <= MAX_CODEQL_ASSET_BYTES
            or not url.startswith("https://github.com/github/codeql-action/releases/download/")):
        raise ValueError("CodeQL release asset metadata is invalid")
    install_root = out / "codeql-tools" / language
    archive_path = install_root / name
    extracted = install_root / "extracted"
    install_root.mkdir(parents=True, exist_ok=True)
    receipt = {"release_tag": release["tag_name"], "asset": name,
        "asset_url": url, "expected_bytes": size, "expected_sha256": digest[7:]}
    download = request.Request(url, headers={"User-Agent": "cyberplexity-audit"})
    total = 0
    checksum = hashlib.sha256()
    start = time.monotonic()
    with request.urlopen(download, timeout=60) as response, archive_path.open("wb") as output:
        while chunk := response.read(1024 * 1024):
            total += len(chunk)
            if total > size or time.monotonic() - start > 360:
                raise ValueError("CodeQL bundle exceeded declared size or download time budget")
            checksum.update(chunk)
            output.write(chunk)
    receipt.update(downloaded_bytes=total, sha256=checksum.hexdigest())
    if total != size or checksum.hexdigest() != digest[7:]:
        raise ValueError("CodeQL bundle size or SHA-256 does not match GitHub release metadata")
    try:
        zstandard = importlib.import_module("zstandard")
    except ImportError:
        deps = out / "codeql-tools" / "python-deps"
        deps.mkdir(parents=True, exist_ok=True)
        install = run([sys.executable, "-m", "pip", "install", "--disable-pip-version-check",
            "--target", str(deps), "zstandard"], out, 180)
        receipt["zstandard_install"] = install
        if install["state"] != "completed":
            raise RuntimeError("Could not install zstandard to unpack CodeQL bundle")
        sys.path.insert(0, str(deps))
        importlib.invalidate_caches()
        zstandard = importlib.import_module("zstandard")
    extracted.mkdir(parents=True, exist_ok=True)
    with archive_path.open("rb") as source:
        with zstandard.ZstdDecompressor().stream_reader(source) as stream:
            with tarfile.open(fileobj=stream, mode="r|") as tar:
                tar.extractall(extracted, filter="data")
    cli = extracted / "codeql" / "codeql"
    if not cli.is_file() or not cli.resolve().is_relative_to(extracted.resolve()):
        raise ValueError("CodeQL executable missing from verified bundle")
    receipt["version"] = run([str(cli), "version"], out, 30)
    if receipt["version"]["state"] != "completed":
        raise RuntimeError("Verified CodeQL bundle could not run")
    receipt["state"] = "completed"
    archive_path.unlink(missing_ok=True)
    return cli, receipt


def normalize_sarif_paths(data, target, source_root):
    """Make CodeQL source locations relative to the pinned repository root."""
    target = target.resolve()
    source_root = source_root.resolve()
    if not source_root.is_relative_to(target):
        raise ValueError("CodeQL scope is outside the pinned repository")
    counts = {"locations_checked": 0, "locations_rewritten": 0,
        "locations_unresolved": 0}

    def rewrite(location):
        uri = location.get("uri")
        if not isinstance(uri, str) or not uri:
            return
        counts["locations_checked"] += 1
        parsed = urlsplit(uri)
        if parsed.scheme and parsed.scheme != "file":
            counts["locations_unresolved"] += 1
            return
        decoded = unquote(parsed.path)
        if parsed.scheme == "file":
            candidate = Path(decoded).resolve()
        else:
            parts = Path(decoded).parts
            if not decoded or decoded.startswith("/") or ".." in parts:
                counts["locations_unresolved"] += 1
                return
            candidate = (target / decoded).resolve()
            if not candidate.is_file() or not candidate.is_relative_to(target):
                candidate = (source_root / decoded).resolve()
        if not candidate.is_file() or not candidate.is_relative_to(target):
            counts["locations_unresolved"] += 1
            return
        normalized = quote(candidate.relative_to(target).as_posix(), safe="/-._~")
        if location["uri"] != normalized:
            location["uri"] = normalized
            counts["locations_rewritten"] += 1

    def visit(value, parent_key=None):
        if isinstance(value, dict):
            if parent_key in ("artifactLocation", "location") and "uri" in value:
                rewrite(value)
            for key, child in value.items():
                visit(child, key)
        elif isinstance(value, list):
            for child in value:
                visit(child, parent_key)

    visit(data)
    return counts


def codeql_eligibility(target):
    """Enable CodeQL for public GitHub source by default; require an explicit private grant."""
    if os.environ.get("CYBERPLEXITY_CODEQL_DISABLED") == "1":
        return {"eligible": False, "state": "disabled_by_user",
            "reason": "CodeQL was disabled for this review"}
    if os.environ.get("CYBERPLEXITY_CODEQL_ELIGIBLE") == "1":
        return {"eligible": True, "state": "operator_confirmed"}
    origin = ""
    current = Path(target)
    visited = set()
    # A clean local copy has a filesystem origin. Follow it back to the
    # original checkout so a public GitHub remote still enables the default.
    for _ in range(3):
        if current in visited:
            break
        visited.add(current)
        try:
            origin = subprocess.check_output(["git", "-C", str(current), "remote", "get-url", "origin"],
                text=True, stderr=subprocess.DEVNULL, timeout=10).strip()
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            break
        if not origin.startswith("/"):
            break
        current = Path(origin)
    match = re.fullmatch(r"(?:https://github\.com/|ssh://git@github\.com/|git@github\.com:)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?/?", origin)
    if match:
        name = match.group(1)
        try:
            req = request.Request("https://api.github.com/repos/" + quote(name, safe="/"),
                headers={"Accept": "application/vnd.github+json", "User-Agent": "cyberplexity-audit"})
            with request.urlopen(req, timeout=15) as response:
                record = json.load(response)
            if not isinstance(record, dict):
                record = {}
            license_info = record.get("license")
            license_id = license_info.get("spdx_id") if isinstance(license_info, dict) else None
            if (record.get("private") is False
                    and str(record.get("full_name", "")).lower() == name.lower()
                    and license_id in CODEQL_OPEN_SOURCE_LICENSES):
                return {"eligible": True, "state": "public_github_open_source",
                    "repository": name, "license": license_id}
        except (OSError, ValueError, error.URLError):
            pass
    return {"eligible": False, "state": "license_eligibility_unverified",
        "reason": "Open-source GitHub status or license could not be verified; for other licensed source use --codeql-eligible or CYBERPLEXITY_CODEQL_ELIGIBLE=1"}


def codeql_reports(target, out, max_languages=2, auto_install=False,
                   max_scopes_per_language=2, scope_mode="auto", scope_offset=0,
                   eligibility=None):
    """Run supported CodeQL languages with installed or verified remote bundles."""
    if max_languages < 0 or max_scopes_per_language < 0 or scope_offset < 0:
        raise ValueError("CodeQL budgets must be nonnegative")
    if scope_mode not in ("auto", "repository", "packages"):
        raise ValueError("CodeQL scope mode must be auto, repository, or packages")
    out.mkdir(parents=True, exist_ok=True)
    languages = codeql_languages(target)
    if not languages:
        return [{"tool": "codeql", "state": "no_supported_language"}]
    selected = languages[:max_languages] if max_languages else languages
    skipped = [{"tool": "codeql", "language": language,
        "state": "skipped_budget", "reason": "max_codeql_languages"}
        for language in languages[len(selected):]]
    eligibility = eligibility if eligibility is not None else codeql_eligibility(target)
    if not eligibility["eligible"] and eligibility["state"] == "disabled_by_user":
        return [{"tool": "codeql", "language": language,
            "state": "disabled_by_user", "reason": "CodeQL was disabled for this review"}
            for language in selected] + skipped
    if not eligibility["eligible"]:
        return [{"tool": "codeql", "language": language,
            "state": "license_eligibility_unverified",
            "reason": eligibility["reason"]}
            for language in selected] + skipped
    installed = shutil.which("codeql")
    if not installed and not auto_install:
        return [{"tool": "codeql", "language": language, "state": "missing_tool",
            "reason": "CodeQL bundle was not installed and auto-install was disabled"} for language in selected] + skipped
    ram_text = os.environ.get("CYBERPLEXITY_CODEQL_RAM_MB", "4096")
    if not ram_text.isdigit() or not 512 <= int(ram_text) <= 131072:
        return [{"tool": "codeql", "language": language, "state": "invalid_memory_budget",
            "reason": "CYBERPLEXITY_CODEQL_RAM_MB must be 512-131072"}
            for language in selected] + skipped
    timeout_text = os.environ.get("CYBERPLEXITY_CODEQL_STEP_TIMEOUT_SECONDS", "1800")
    if not timeout_text.isdigit() or not 60 <= int(timeout_text) <= 7200:
        return [{"tool": "codeql", "language": language, "state": "invalid_time_budget",
            "reason": "CYBERPLEXITY_CODEQL_STEP_TIMEOUT_SECONDS must be 60-7200"}
            for language in selected] + skipped
    step_timeout = int(timeout_text)
    ram = "--ram=" + ram_text
    threads = "--threads=" + str(codeql_threads(os.environ.get("CYBERPLEXITY_CODEQL_THREADS", "auto")))
    receipts = []
    release = None
    for language in selected:
        scopes, unassigned = codeql_source_scopes(target, language, scope_mode)
        selected_scopes = (scopes[scope_offset:scope_offset + max_scopes_per_language]
            if max_scopes_per_language else scopes[scope_offset:])
        for scope in scopes[:scope_offset]:
            receipts.append({"tool": "codeql", "language": language,
                "scope": scope["scope"], "source_files_assigned": scope["source_files_assigned"],
                "state": "skipped_offset", "reason": "codeql_scope_offset"})
        for scope in scopes[scope_offset + len(selected_scopes):]:
            receipts.append({"tool": "codeql", "language": language,
                "scope": scope["scope"], "source_files_assigned": scope["source_files_assigned"],
                "state": "skipped_budget", "reason": "max_codeql_scopes_per_language"})
        if unassigned:
            receipts.append({"tool": "codeql", "language": language,
                "scope": "unassigned_sources", "source_files_assigned": unassigned,
                "state": "unscanned_sources", "reason": "JavaScript files outside package or subdirectory scopes"})
        if not selected_scopes:
            continue
        cli = installed
        installation = None
        suite = f"codeql/{language.split('-')[0]}-queries:codeql-suites/{language.split('-')[0]}-security-extended.qls"
        installed_suite_check = None
        if cli:
            installed_suite_check = run([str(cli), "resolve", "queries", suite], out, 60)
            if installed_suite_check["state"] != "completed":
                if auto_install:
                    cli = None
                else:
                    receipts.append({"tool": "codeql", "language": language,
                        "state": "query_suite_unavailable", "reason": "Installed CodeQL cannot resolve security-extended suite",
                        "suite_check": installed_suite_check})
                    continue
        if not cli:
            try:
                if release is None:
                    release = codeql_release()
                cli, installation = install_codeql_bundle(language, out, release)
            except (OSError, ValueError, RuntimeError, tarfile.TarError) as exc:
                receipts.append({"tool": "codeql", "language": language,
                    "state": "installation_failed", "reason": str(exc),
                    "install": installation})
                continue
        for scope in selected_scopes:
            suffix = hashlib.sha256(scope["scope"].encode()).hexdigest()[:12]
            database = out / ("codeql-db-" + language + "-" + suffix)
            sarif = out / ("codeql-" + language + "-" + suffix + ".sarif")
            build_mode = "autobuild" if language == "go" else "none"
            create = run([str(cli), "database", "create", str(database),
                "--language=" + language, "--build-mode=" + build_mode,
                "--source-root=" + str(scope["root"]), threads, ram],
                scope["root"], step_timeout)
            row = {"tool": "codeql", "language": language, "scope": scope["scope"],
                "source_files_assigned": scope["source_files_assigned"], "database": str(database),
                "build_mode": build_mode, "step_timeout_seconds": step_timeout,
                "suite": suite, "suite_check": installed_suite_check,
                "create": create, "state": "database_create_failed", "install": installation}
            if create["state"] == "completed":
                analyze = run([str(cli), "database", "analyze", str(database), row["suite"],
                    "--format=sarifv2.1.0", "--output=" + str(sarif), threads, ram,
                    "--no-sarif-add-file-contents", "--no-sarif-add-snippets"],
                    scope["root"], step_timeout)
                row["analyze"] = analyze
                row["state"] = "completed" if analyze["state"] == "completed" else "analysis_failed"
                row["output_file"] = str(sarif)
                if analyze["state"] == "timed_out":
                    salvage_codeql_results(cli, database, row, sarif, scope["root"])
                if sarif.is_file():
                    try:
                        raw_sarif = sarif.read_bytes()
                        data = json.loads(raw_sarif)
                        row["json_valid"] = (isinstance(data, dict)
                            and isinstance(data.get("runs"), list)
                            and all(isinstance(entry, dict) for entry in data["runs"]))
                        if row["json_valid"]:
                            row["raw_sarif_sha256"] = hashlib.sha256(raw_sarif).hexdigest()
                            row["sarif_path_normalization"] = normalize_sarif_paths(
                                data, target, scope["root"])
                            if row["sarif_path_normalization"]["locations_rewritten"]:
                                sarif.write_text(json.dumps(data, separators=(",", ":")), encoding="utf-8")
                            row["import_sarif_sha256"] = (hashlib.sha256(sarif.read_bytes()).hexdigest()
                                if row["sarif_path_normalization"]["locations_rewritten"]
                                else row["raw_sarif_sha256"])
                            runs = [entry for entry in data["runs"] if isinstance(entry, dict)]
                            row["results_count"] = sum(len(entry.get("results") or []) for entry in runs)
                            row["notifications_count"] = sum(len(invocation.get("toolExecutionNotifications") or [])
                                + len(invocation.get("toolConfigurationNotifications") or [])
                                for entry in runs for invocation in entry.get("invocations") or []
                                if isinstance(invocation, dict))
                    except (OSError, ValueError):
                        row["json_valid"] = False
                if not row.get("json_valid"):
                    row["state"] = "analysis_output_invalid" if row["state"] == "completed" else row["state"]
            receipts.append(row)
    return receipts + skipped


def snyk_reports(target, out):
    cli = shutil.which("snyk")
    token = os.environ.get("SNYK_TOKEN")
    if not cli and not token:
        return [{"tool": "snyk", "state": "missing_prerequisites",
            "reason": "Snyk CLI and SNYK_TOKEN unavailable in sandbox"}]
    if not cli:
        return [{"tool": "snyk", "state": "missing_tool"}]
    if not token:
        return [{"tool": "snyk", "state": "missing_credentials",
            "reason": "SNYK_TOKEN unavailable in sandbox"}]
    destination = out / "snyk-dependencies.json"
    receipt = run(["snyk", "test", "--all-projects", "--json"], target, 600, destination)
    receipt["tool"] = "snyk"
    receipt["scope"] = "all_detected_projects"
    if destination.is_file():
        try:
            data = json.loads(destination.read_text(encoding="utf-8"))
            blocks = data if isinstance(data, list) else [data]
            receipt["json_valid"] = bool(blocks) and all(isinstance(block, dict)
                and isinstance(block.get("vulnerabilities"), list) for block in blocks)
        except (OSError, ValueError):
            receipt["json_valid"] = False
    return [receipt]


def cargo_build_failure(build):
    """Summarize a build failure without publishing registry URLs, tokens or local paths."""
    code = build.get("exit_code")
    status = build.get("state") or "unknown"
    if status == "timed_out":
        status = "timed out"
    elif isinstance(code, int):
        status = f"exit {code}" if code >= 0 else f"signal {-code}"
    message = f"cargo-audit installation failed ({status})"
    output = (build.get("stderr_tail") or "") + "\n" + (build.get("stdout_tail") or "")
    for pattern, reason in (
            (r"no space left on device|disk quota exceeded", "insufficient disk space"),
            (r"permission denied|read-only file system", "filesystem access denied"),
            (r"requires rustc? [0-9]|rustc [\d.]+ is not supported|edition[0-9]+.*required",
             "incompatible Rust toolchain"),
            (r"certificate verify failed|ssl certificate|invalid peer certificate", "certificate error"),
            (r"could not resolve host|failed to lookup address", "DNS lookup failed"),
            (r"failed to download|failed to fetch|download of .* failed", "download failed"),
            (r"linking with .* failed|linker .* not found", "linker error"),
            (r"could not compile|error\[E\d+\]", "compilation failed")):
        if re.search(pattern, output, re.I):
            return f"{message} — {reason}"
    return message


def scanner_execution(sca, codeql, snyk):
    scopes = [{key: row.get(key) for key in
        ("tool", "lockfile", "language", "build_mode", "step_timeout_seconds", "scope", "source_files_assigned", "state", "exit_code",
            "json_valid", "results_count", "notifications_count", "info_results_dropped", "reported_entries_count",
            "reported_entries_kind", "vulnerabilities_reported", "reason")}
        for section in (sca, codeql, snyk) for row in section]
    for scope, row in zip(scopes, [*sca, *codeql, *snyk]):
        install = row.get("install") or {}
        if install:
            scope["install_state"] = install.get("state")
            if (row.get("tool") == "cargo audit" and row["state"] == "installation_failed"
                    and install.get("state") != "completed"):
                scope["install_exit_code"] = install.get("exit_code")
                if "stderr_tail" in install or "stdout_tail" in install:
                    scope["reason"] = cargo_build_failure(install)
        if row.get("tool") == "codeql":
            if row.get("sarif_path_normalization"):
                scope["sarif_path_normalization"] = row["sarif_path_normalization"]
                scope["raw_sarif_sha256"] = row.get("raw_sarif_sha256")
                scope["import_sarif_sha256"] = row.get("import_sarif_sha256")
            create, analyze = row.get("create") or {}, row.get("analyze") or {}
            if create:
                scope["create_state"] = create.get("state")
                scope["create_elapsed_ms"] = create.get("elapsed_ms")
                if create.get("state") != "completed":
                    scope["reason"] = "database_create_" + str(create.get("state"))
                    scope["stderr_tail"] = (create.get("stderr_tail") or "")[-600:]
            if analyze:
                scope["analyze_state"] = analyze.get("state")
                scope["analyze_elapsed_ms"] = analyze.get("elapsed_ms")
                if analyze.get("state") != "completed":
                    scope["reason"] = "analysis_" + str(analyze.get("state"))
                    scope["stderr_tail"] = (analyze.get("stderr_tail") or "")[-600:]
            if "queries_finished" in row:
                scope["queries_finished_count"] = len(row["queries_finished"])
                scope["queries_planned"] = row.get("queries_planned")
                scope["queries_unfinished"] = row.get("queries_unfinished")
                if row.get("state") == "partial_results":
                    scope["reason"] = "analysis_timed_out; results cover the finished queries only"
        if row.get("tool") == "codeql" and install.get("state") == "completed":
            scope["bundle_release"] = install.get("release_tag")
            scope["bundle_asset"] = install.get("asset")
            scope["bundle_sha256"] = install.get("sha256")
    completed = sum(row["state"] in ("completed", "nonzero_exit")
        and row.get("json_valid") is True for row in scopes)
    return {"scanner_scopes": scopes,
        "attempted_scopes": sum(row["state"] not in ("skipped_budget", "skipped_offset", "missing_tool",
            "missing_credentials", "missing_prerequisites", "no_supported_language",
            "no_supported_no_build_language", "unscanned_sources",
            "license_eligibility_unverified", "installation_failed", "disabled_by_user") for row in scopes),
        "completed_scopes": completed,
        "state": "not_run" if not scopes else "completed" if completed == len(scopes) else "partial"}


def baseline_exit_state(scan, report):
    decision = report.get("decision")
    expected = {"review_required": 1, "incomplete": 2,
        "no_flags_in_checked_evidence": 0}.get(decision)
    if expected is None or scan.get("exit_code") != expected:
        return "baseline_exit_mismatch"
    return "baseline_incomplete" if decision == "incomplete" else "completed"


def ensure_tools(output):
    """Install missing audit tools in the isolated Sandbox and record each step."""
    os.environ["PATH"] = os.pathsep.join((str(Path.home() / ".cargo/bin"),
        str(Path.home() / ".local/bin"), os.environ.get("PATH", "")))
    setup = []
    if not shutil.which("cargo"):
        setup.append(run(["sh", "-c",
            "curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal"], output, 360))
    if not shutil.which("cargo"):
        return setup, "cargo_missing"
    if not shutil.which("semgrep"):
        environment = output / "semgrep-venv"
        setup.append(run([sys.executable, "-m", "venv", str(environment)], output, 60))
        if setup[-1]["state"] != "completed":
            return setup, "semgrep_venv_failed"
        setup.append(run([str(environment / "bin/pip"), "install", "--disable-pip-version-check",
            "semgrep"], output, 360))
        if setup[-1]["state"] != "completed":
            return setup, "semgrep_install_failed"
        os.environ["PATH"] = str(environment / "bin") + os.pathsep + os.environ["PATH"]
    if not shutil.which("semgrep"):
        return setup, "semgrep_missing"
    setup.append(run(["cargo", "--version"], output, 15))
    setup.append(run(["semgrep", "--version"], output, 15))
    return setup, None


def repository_spec(repo):
    """Resolve a GitHub name or an already available local Git checkout."""
    if repo.startswith("local:"):
        raw = repo[len("local:"):]
        if not raw or not Path(raw).expanduser().is_absolute():
            raise ValueError("local repository path must be absolute")
        source = Path(raw).expanduser().resolve()
        if not source.is_dir():
            raise ValueError("local repository directory does not exist")
        try:
            root = subprocess.check_output(["git", "-C", str(source), "rev-parse",
                "--show-toplevel"], text=True, stderr=subprocess.DEVNULL).strip()
        except (OSError, subprocess.CalledProcessError) as exc:
            raise ValueError("local source must be a Git checkout") from exc
        if Path(root).resolve() != source:
            raise ValueError("local source must name the Git checkout root")
        return {"label": "local/" + source.name, "origin": str(source),
            "kind": "local_checkout"}
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}", repo):
        raise ValueError("repository must be owner/name or local:/path/to/git-checkout")
    return {"label": repo, "origin": "https://github.com/" + repo + ".git",
        "kind": "github"}


def clone_command(spec, target):
    command = ["git", "clone", "--quiet"]
    if spec["kind"] == "local_checkout":
        command.extend(("--no-hardlinks", "--no-checkout"))
    return command + ["--", spec["origin"], str(target)]


def main(source_zip, repo, commit, output, max_lockfiles_per_manager=6,
        max_codeql_languages=2, max_codeql_scopes_per_language=2):
    if min(max_lockfiles_per_manager, max_codeql_languages,
            max_codeql_scopes_per_language) < 0:
        raise ValueError("scanner budgets must be nonnegative")
    spec = repository_spec(repo)
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("commit must be a 40-character Git SHA")
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    verified = verify(source_zip)
    source = Path(verified["project_root"])
    target = output / "repository"
    if target.exists():
        raise ValueError("output repository directory already exists")
    receipts = []
    stage("clone")
    receipts.append(run(clone_command(spec, target), output, 300))
    if receipts[-1].get("exit_code") != 0:
        return {"state": "clone_failed", "receipts": receipts}
    receipts.append(run(["git", "checkout", "--detach", commit], target, 90))
    if receipts[-1].get("exit_code") != 0:
        return {"state": "checkout_failed", "receipts": receipts}
    head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=target, text=True).strip()
    if head != commit:
        raise RuntimeError("checked out commit does not match requested commit")
    stage("tool_setup")
    setup, tool_error = ensure_tools(output)
    receipts.extend(setup)
    if tool_error:
        return {"state": tool_error, "commit": head, "receipts": receipts}
    stage("harness_build")
    receipts.append(run(["cargo", "build", "--release", "--locked"], source, 900))
    if receipts[-1]["state"] != "completed":
        return {"state": "harness_build_failed", "commit": head, "receipts": receipts}
    stage("dependency_audits")
    cargo_audit_auto_install = os.environ.get("CYBERPLEXITY_CARGO_AUDIT_AUTO_INSTALL") == "1"
    sca = audit_reports(target, output, max_lockfiles_per_manager)
    sca.extend(cargo_audit_reports(target, output, max_lockfiles_per_manager,
        cargo_audit_auto_install))
    stage("codeql")
    codeql_eligibility_result = codeql_eligibility(target)
    codeql_eligible = codeql_eligibility_result["eligible"]
    codeql_auto_install = os.environ.get("CYBERPLEXITY_CODEQL_AUTO_INSTALL", "1") == "1"
    codeql_scope_mode = os.environ.get("CYBERPLEXITY_CODEQL_SCOPE_MODE", "auto")
    codeql_scope_offset_text = os.environ.get("CYBERPLEXITY_CODEQL_SCOPE_OFFSET", "0")
    if not codeql_scope_offset_text.isdigit():
        raise ValueError("CYBERPLEXITY_CODEQL_SCOPE_OFFSET must be nonnegative")
    codeql_scope_offset = int(codeql_scope_offset_text)
    codeql = codeql_reports(target, output, max_codeql_languages, codeql_auto_install,
        max_codeql_scopes_per_language, codeql_scope_mode, codeql_scope_offset,
        codeql_eligibility_result)
    stage("snyk")
    snyk = snyk_reports(target, output)
    args = [str(source / "target/release/cyberplexity"), str(target), "--threat-analysis",
        "--dashboard", str(output / "dashboard.html")]
    for receipt in sca:
        if receipt.get("json_valid"):
            flag = {"npm audit": "--npm-audit", "pnpm audit": "--pnpm-audit",
                "cargo audit": "--cargo-audit"}[receipt["tool"]]
            args.extend((flag, receipt["output_file"]))
    for receipt in codeql:
        if receipt.get("state") in ("completed", "partial_results") and receipt.get("json_valid"):
            args.extend(("--codeql", receipt["output_file"]))
    for receipt in snyk:
        if receipt.get("json_valid"):
            args.extend(("--snyk", receipt["output_file"]))
    baseline = output / "baseline.json"
    stage("baseline")
    scan = run(args, source, 1200, baseline)
    receipts.append(scan)
    if not baseline.is_file() or not baseline.stat().st_size:
        return {"state": "baseline_missing", "commit": head, "receipts": receipts,
            "sca": sca, "codeql": codeql, "snyk": snyk}
    try:
        report = json.loads(baseline.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"state": "baseline_invalid", "commit": head, "receipts": receipts,
            "sca": sca, "codeql": codeql, "snyk": snyk}
    scan_state = baseline_exit_state(scan, report)
    if scan_state != "completed":
        return {"state": scan_state, "commit": head, "receipts": receipts,
            "report_decision": report.get("decision"),
            "sca": sca, "codeql": codeql, "snyk": snyk}
    review = report.get("security_review")
    if not isinstance(review, dict):
        return {"state": "baseline_invalid", "commit": head, "receipts": receipts,
            "sca": sca, "codeql": codeql, "snyk": snyk}
    review["scanner_execution"] = scanner_execution(sca, codeql, snyk)
    pending = baseline.with_suffix(".json.tmp")
    pending.write_text(json.dumps(report, separators=(",", ":")), encoding="utf-8")
    pending.replace(baseline)
    stage("dashboard")
    redraw = run([str(source / "target/release/cyberplexity"),
        "--dashboard-from-report", str(baseline),
        "--dashboard", str(output / "dashboard.html")], source, 120)
    receipts.append(redraw)
    if redraw["state"] != "completed":
        return {"state": "dashboard_refresh_failed", "commit": head, "receipts": receipts,
            "sca": sca, "codeql": codeql, "snyk": snyk}
    shared = deliver_artifacts(baseline, output / "dashboard.html")
    threat = review.get("threat_model") or {}
    stage("complete")
    return {"state": "completed", "repo": spec["label"],
        "source_kind": spec["kind"], "commit": head,
        "verified_harness_files": verified["verified_files"],
        "report_schema": report.get("schema_version"), "report_mode": report.get("mode"),
        "report_decision": report.get("decision"),
        "baseline_exit_code": scan.get("exit_code"),
        "semgrep_engine": {k: (v if k != "errors" else len(v)) for k, v in
            (threat.get("engine") or {}).items() if k in ("state", "version", "scanned_files", "error_count", "errors")},
        "scanner_report": {"count": (report.get("security_scanners") or {}).get("count"),
            "reports": (report.get("security_scanners") or {}).get("reports")},
        "report_file": str(baseline), "dashboard_file": str(output / "dashboard.html"),
        "share_files": shared,
        "receipts": receipts, "sca": sca, "codeql": codeql, "snyk": snyk,
        "max_lockfiles_per_manager": max_lockfiles_per_manager,
        "max_codeql_languages": max_codeql_languages,
        "max_codeql_scopes_per_language": max_codeql_scopes_per_language,
        "codeql_scope_mode": codeql_scope_mode,
        "codeql_scope_offset": codeql_scope_offset,
        "codeql_step_timeout_seconds": (int(os.environ.get("CYBERPLEXITY_CODEQL_STEP_TIMEOUT_SECONDS", "1800"))
            if os.environ.get("CYBERPLEXITY_CODEQL_STEP_TIMEOUT_SECONDS", "1800").isdigit() else None),
        "cargo_audit_auto_install": cargo_audit_auto_install,
        "codeql_eligible": codeql_eligible,
        "codeql_eligibility": codeql_eligibility_result,
        "codeql_auto_install": codeql_auto_install}


if __name__ == "__main__":
    if len(sys.argv) not in (5, 6, 7, 8):
        raise SystemExit("usage: run_static.py source.zip owner/repo|local:/path/to/git-checkout COMMIT OUTPUT_DIRECTORY [MAX_LOCKFILES_PER_MANAGER] [MAX_CODEQL_LANGUAGES] [MAX_CODEQL_SCOPES_PER_LANGUAGE]")
    try:
        maximum = int(sys.argv[5]) if len(sys.argv) >= 6 else 6
        codeql_maximum = int(sys.argv[6]) if len(sys.argv) >= 7 else 2
        codeql_scope_maximum = int(sys.argv[7]) if len(sys.argv) == 8 else 2
        outcome = main(Path(sys.argv[1]), sys.argv[2], sys.argv[3], Path(sys.argv[4]),
            maximum, codeql_maximum, codeql_scope_maximum)
    except (OSError, RuntimeError, ValueError) as exc:
        outcome = {"state": "failed", "error": str(exc)}
    summary = {key: outcome.get(key) for key in ("state", "repo", "source_kind", "commit", "report_schema",
        "report_mode", "report_decision", "verified_harness_files", "max_lockfiles_per_manager",
        "max_codeql_languages", "codeql_step_timeout_seconds", "cargo_audit_auto_install", "codeql_eligible",
        "codeql_auto_install", "max_codeql_scopes_per_language", "codeql_scope_mode",
        "codeql_scope_offset")}
    summary["scanner_scopes"] = scanner_execution(outcome.get("sca", []),
        outcome.get("codeql", []), outcome.get("snyk", []))["scanner_scopes"]
    print(MARKER + json.dumps(outcome, separators=(",", ":"), default=str))
    # Keep this short marker last: a Sandbox caller may tail the long output.
    print("CYBERPLEXITY_STATIC_SUMMARY=" + json.dumps(summary, separators=(",", ":")))
    raise SystemExit(0 if outcome.get("state") == "completed" else 2)
