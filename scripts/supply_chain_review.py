"""Deterministic inputs for dependency reachability and historical-fix review.

An advisory match is a lead, and an import is only evidence of use. Neither
establishes that the vulnerable function is reachable from an attacker.
"""
from __future__ import annotations

from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
from pathlib import Path
import re
import subprocess
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 in some cloud images
    import tomli as tomllib
from urllib import error, request

import source_read  # notebook-aware reading, shared leaf module (no circular import)

OSV = "https://api.osv.dev/v1/querybatch"
ECOSYSTEMS = {"Cargo.lock": "crates.io", "Cargo.toml": "crates.io",
    "package-lock.json": "npm", "package.json": "npm", "go.mod": "Go",
    "pyproject.toml": "PyPI", "requirements.txt": "PyPI"}
EXACT = re.compile(r"^v?\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.-]+)?$")
SECURITY = re.compile(r"security|vulnerab|CVE-[0-9]|GHSA-|RUSTSEC-|auth(orization)? bypass|"
    r"out.of.bounds|overflow|injection|information disclosure|path traversal|"
    # High-signal modern web/AI terms so security-fix commits using them are not missed.
    r"ssrf|deserial|remote code|sandbox escape|prototype pollution|xxe|template injection|"
    r"denial of service|arbitrary (file|code|read|write)|use.after.free|privilege escalation", re.I)
DEFINITION = re.compile(r"\b(?:fn|func|def|function|class|struct|impl)\s+([A-Za-z_][A-Za-z_0-9]*)")
UNPARSED_LOCKS = {"Gemfile.lock", "composer.lock", "gradle.lockfile", "packages.lock.json"}
# Python lockfiles we parse for exact resolved versions; both are TOML with [[package]] name/version.
PARSED_PY_LOCKS = ("uv.lock", "poetry.lock")
# npm lockfiles parsed best-effort for exact name@version pairs (a misparse just finds no advisory).
PARSED_JS_LOCKS = ("yarn.lock", "pnpm-lock.yaml")
PNPM_PACKAGE = re.compile(r"""\s+['"]?/?(@?[\w.-]+(?:/[\w.-]+)?)@([0-9][^:'"()\s]*)""")
GO_SUM_LINE = re.compile(r"^(\S+)\s+(v\S+?)(?:/go\.mod)?\s+h1:")
NPM_NAME = re.compile(r"^@?[\w.-]+(?:/[\w.-]+)?$")
# PyPI distribution name -> Python import name, for the common cases where they differ; otherwise the
# import is derived from the package name. Without this, a dependency's advisory never finds its usage
# (e.g. the PyYAML advisory looks for "import pyyaml" while code does "import yaml").
PYPI_IMPORT_NAMES = {
    "pyyaml": "yaml", "pillow": "PIL", "beautifulsoup4": "bs4", "scikit-learn": "sklearn",
    "scikit-image": "skimage", "opencv-python": "cv2", "opencv-python-headless": "cv2",
    "python-dateutil": "dateutil", "protobuf": "google.protobuf", "faiss-cpu": "faiss",
    "faiss-gpu": "faiss", "pycryptodome": "Crypto", "python-jose": "jose", "pyjwt": "jwt",
    "pymupdf": "fitz", "python-multipart": "multipart", "msgpack-python": "msgpack",
    "sentencepiece": "sentencepiece", "huggingface-hub": "huggingface_hub",
    # AI-infra packages whose import name diverges from the distribution name.
    "grpcio": "grpc", "python-dotenv": "dotenv", "websocket-client": "websocket",
    "google-generativeai": "google.generativeai", "google-cloud-aiplatform": "google.cloud.aiplatform",
}
YARN_SPEC = re.compile(r'(@?[^@\s]+?)@')
YARN_VERSION = re.compile(r'\s+version:?\s+"?([0-9][^"\s]*)"?')
SKIP_DIRS = {".git", "node_modules", "target", "vendor", ".venv", "dist", "build", ".cache"}


def unparsed_lockfiles(root, limit=100):
    """Name lockfiles the exact-version OSV inventory cannot currently enumerate."""
    root = Path(root)
    paths = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
        for name in files:
            if name in UNPARSED_LOCKS:
                paths.append(str((Path(folder) / name).relative_to(root)))
                if len(paths) >= limit:
                    return paths, True
    return paths, False


def python_lock_rows(root, limit=5000):
    """Exact resolved packages from uv.lock and poetry.lock (TOML [[package]] name/version).

    These dominate modern Python projects — AI tooling especially — but the SBOM inventory does not
    enumerate them, so their pinned, often transitive versions would otherwise never reach OSV.
    """
    root = Path(root)
    rows = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
        for name in files:
            if name not in PARSED_PY_LOCKS:
                continue
            file = Path(folder) / name
            try:
                data = tomllib.loads(file.read_text(encoding="utf-8"))
                relative = str(file.relative_to(root))
            except (OSError, ValueError):
                continue
            for package in data.get("package") or []:
                if not isinstance(package, dict):
                    continue
                # Skip local, editable, path and VCS packages: they are not public-registry releases.
                source = package.get("source")
                if isinstance(source, dict) and (
                    any(key in source for key in ("editable", "directory", "path", "git", "url"))
                    or str(source.get("type") or "") in ("directory", "file", "git", "url")):
                    continue
                pkg = str(package.get("name") or "")
                version = str(package.get("version") or "").removeprefix("v")
                if pkg and EXACT.fullmatch(version):
                    rows.append({"ecosystem": "PyPI", "package": pkg, "version": version, "manifest": relative})
                    if len(rows) >= limit:
                        return rows
    return rows


def _yarn_pairs(text):
    """Best-effort (name, version) pairs from a yarn.lock (classic and berry)."""
    pairs, current = [], None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            current = None
        elif not line[:1].isspace() and line.rstrip().endswith(":"):
            spec = line.split(",")[0].strip().strip('"')
            match = YARN_SPEC.match(spec)
            current = match.group(1) if match else None
        elif current:
            match = YARN_VERSION.match(line)
            if match and EXACT.fullmatch(match.group(1)):
                pairs.append((current, match.group(1)))
                current = None
    return pairs


def _pnpm_pairs(text):
    """Best-effort (name, version) pairs from a pnpm-lock.yaml package/snapshot keys (v6-v9)."""
    pairs = []
    for line in text.splitlines():
        match = PNPM_PACKAGE.match(line)
        if match and EXACT.fullmatch(match.group(2)):
            pairs.append((match.group(1), match.group(2)))
    return pairs


def _yarn_edges(text):
    """Best-effort parent -> child edges from a yarn.lock (classic). A wrong edge just finds no import."""
    edges, parent, dep_indent = [], None, None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            parent, dep_indent = None, None
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0 and line.rstrip().endswith(":"):
            match = YARN_SPEC.match(line.split(",")[0].strip().strip('"'))
            parent, dep_indent = (match.group(1) if match else None), None
        elif parent and line.strip() in ("dependencies:", "optionalDependencies:"):
            dep_indent = indent
        elif parent and dep_indent is not None:
            if indent <= dep_indent:
                dep_indent = None
            else:
                # classic yarn writes `name "range"`, berry writes `name: "range"`: drop a trailing colon too.
                child = line.strip().split()[0].strip('":')
                if NPM_NAME.match(child):
                    edges.append((parent, child))
    return edges


def _pnpm_edges(text):
    """Best-effort parent -> child edges from a pnpm-lock.yaml dependencies blocks (v6-v9)."""
    edges, parent, dep_indent = [], None, None
    for line in text.splitlines():
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        stripped = line.strip()
        key = PNPM_PACKAGE.match(line)
        if key and stripped.endswith(":"):
            parent, dep_indent = key.group(1), None
        elif parent and stripped in ("dependencies:", "optionalDependencies:"):
            dep_indent = indent
        elif parent and dep_indent is not None:
            if indent <= dep_indent:
                dep_indent = None
            else:
                child = stripped.split(":", 1)[0].strip().strip("'\"")
                if NPM_NAME.match(child):
                    edges.append((parent, child))
    return edges


def js_lock_rows(root, limit=10000):
    """Exact resolved npm packages from yarn.lock and pnpm-lock.yaml, which the SBOM does not enumerate.

    The JS/TS ecosystem is where a single shared library spans hundreds of projects, so a pinned,
    often transitive version here is the most common path to a known advisory.
    """
    root = Path(root)
    rows = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
        for name in files:
            if name not in PARSED_JS_LOCKS:
                continue
            file = Path(folder) / name
            try:
                text = file.read_text(encoding="utf-8")
                relative = str(file.relative_to(root))
            except OSError:
                continue
            seen = set()
            for pkg, version in (_yarn_pairs(text) if name == "yarn.lock" else _pnpm_pairs(text)):
                if (pkg, version) in seen:
                    continue
                seen.add((pkg, version))
                rows.append({"ecosystem": "npm", "package": pkg, "version": version, "manifest": relative})
                if len(rows) >= limit:
                    return rows
    return rows


def go_sum_rows(root, limit=10000):
    """Exact module versions from go.sum — every resolved transitive Go module, which the SBOM's
    go.mod view (direct requires) does not fully enumerate. Go underpins much AI infrastructure."""
    root = Path(root)
    rows, globally_seen = [], set()
    for folder, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
        if "go.sum" not in files:
            continue
        file = Path(folder) / "go.sum"
        try:
            text = file.read_text(encoding="utf-8")
            relative = str(file.relative_to(root))
        except OSError:
            continue
        for line in text.splitlines():
            match = GO_SUM_LINE.match(line)
            if not match:
                continue
            # go.sum encodes each uppercase letter in a module path as "!" + its lowercase; OSV uses the
            # real casing, so decode it or the advisory never matches (e.g. !burnt!sushi -> BurntSushi).
            module = re.sub(r"!([a-z])", lambda m: m.group(1).upper(), match.group(1))
            version = match.group(2).removeprefix("v")
            key = (module.lower(), version)
            if EXACT.fullmatch(version) and key not in globally_seen:
                globally_seen.add(key)
                rows.append({"ecosystem": "Go", "package": module, "version": version, "manifest": relative})
                if len(rows) >= limit:
                    return rows
    return rows


def pipfile_rows(root, limit=5000):
    """Exact resolved versions from Pipfile.lock (pipenv), a common Python lockfile in JSON form."""
    root = Path(root)
    rows = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
        if "Pipfile.lock" not in files:
            continue
        file = Path(folder) / "Pipfile.lock"
        try:
            data = json.loads(file.read_text(encoding="utf-8"))
            relative = str(file.relative_to(root))
        except (OSError, ValueError):
            continue
        for group in ("default", "develop"):
            section = data.get(group)
            if not isinstance(section, dict):
                continue
            for pkg, meta in section.items():
                raw = str(meta.get("version") or "") if isinstance(meta, dict) else ""
                version = raw[2:] if raw.startswith("==") else ""
                if pkg and EXACT.fullmatch(version):
                    rows.append({"ecosystem": "PyPI", "package": pkg, "version": version, "manifest": relative})
                    if len(rows) >= limit:
                        return rows
    return rows


def dependencies(report, root=None):
    """Inventory every exact version; do not mistake a semver constraint for a resolved version."""
    found, unresolved = {}, []
    manifests = (report.get("inventory") or {}).get("manifests") or []
    declared = set()
    for manifest in manifests:
        path = str(manifest.get("manifest") or "")
        eco = ECOSYSTEMS.get(Path(path).name, "PyPI" if path.endswith("/requirements.txt") else None)
        for component in manifest.get("components") or []:
            kind = str(component.get("kind") or "")
            if eco and component.get("name") and kind not in ("locked", "require"):
                declared.add((eco, str(component["name"]).lower()))
    for manifest in manifests:
        path = str(manifest.get("manifest") or "")
        name = Path(path).name
        ecosystem = ECOSYSTEMS.get(name, "PyPI" if path.endswith("/requirements.txt") else None)
        if not ecosystem:
            continue
        for component in manifest.get("components") or []:
            package = str(component.get("name") or "")
            raw = str(component.get("version") or "")
            kind = str(component.get("kind") or "")
            exact = bool(EXACT.fullmatch(raw)) and (kind in ("locked", "require")
                or (name == "package.json" and kind in ("dependencies", "devDependencies")))
            # A requirements line parsed as ==1.2 is exact, unlike >=1.2.
            if ecosystem == "PyPI" and kind == "requirement":
                exact = raw.startswith("==") and bool(EXACT.fullmatch(raw[2:]))
            if not package or not exact:
                unresolved.append({"package": package, "manifest": path, "constraint": raw[:80]})
                continue
            version = raw.lstrip("=").removeprefix("v")
            key = (ecosystem, package.lower(), version)
            row = found.setdefault(key, {"ecosystem": ecosystem, "package": package,
                "version": version, "manifests": [], "kinds": []})
            if path not in row["manifests"]:
                row["manifests"].append(path)
            if kind not in row["kinds"]:
                row["kinds"].append(kind)
    # Fold in lockfile exact versions (uv/poetry and yarn/pnpm), which the SBOM inventory does not enumerate.
    for lock in (python_lock_rows(root) + js_lock_rows(root) + go_sum_rows(root) + pipfile_rows(root)) if root else []:
        key = (lock["ecosystem"], lock["package"].lower(), lock["version"])
        row = found.setdefault(key, {"ecosystem": lock["ecosystem"], "package": lock["package"],
            "version": lock["version"], "manifests": [], "kinds": []})
        if lock["manifest"] not in row["manifests"]:
            row["manifests"].append(lock["manifest"])
        if "locked" not in row["kinds"]:
            row["kinds"].append("locked")
    # A resolved lock record supersedes a declaration of the same package in that checkout.
    rows = list(found.values())
    for row in rows:
        row["declared_direct"] = (row["ecosystem"], row["package"].lower()) in declared
        row["transitive_candidate"] = (not row["declared_direct"] and "locked" in row["kinds"])
    rows.sort(key=lambda row: (row["ecosystem"], row["package"].lower(), row["version"]))
    return rows, unresolved


def registry_packages(root, rows):
    """Exclude local/workspace lock entries that share a name with a public registry package."""
    root = Path(root).resolve()
    cargo, npm = {}, {}
    for row in rows:
        for relative in row["manifests"]:
            file = (root / relative).resolve()
            if not file.is_relative_to(root) or not file.is_file():
                continue
            try:
                if file.name == "Cargo.lock" and file not in cargo:
                    packages = tomllib.loads(file.read_text(encoding="utf-8")).get("package") or []
                    cargo[file] = {(str(item.get("name") or "").lower(), str(item.get("version") or "")):
                        "crates.io" in str(item.get("source") or "") for item in packages}
                elif file.name == "package-lock.json" and file not in npm:
                    packages = json.loads(file.read_text(encoding="utf-8")).get("packages") or {}
                    npm[file] = {(path.rsplit("node_modules/", 1)[-1].lower(), str(item.get("version") or "")):
                        str(item.get("resolved") or "").startswith(("https://registry.npmjs.org/",
                            "https://registry.yarnpkg.com/")) for path, item in packages.items() if path}
            except (OSError, ValueError, TypeError, AttributeError):
                continue
    eligible, excluded = [], []
    for row in rows:
        proofs = []
        for relative in row["manifests"]:
            file = (root / relative).resolve()
            key = (row["package"].lower(), row["version"])
            if file in cargo:
                proofs.append(cargo[file].get(key))
            elif file in npm:
                proofs.append(npm[file].get(key))
        if proofs and all(proof is False for proof in proofs):
            excluded.append(dict(row, reason="local or non-public-registry lock entry"))
        else:
            eligible.append(row)
    return eligible, excluded


def query_osv(rows, deadline=None, batch_size=200, opener=request.urlopen):
    """Query all exact packages, including response pagination; return honest partial coverage."""
    matched, checked, errors = [], 0, []
    queue = [(row, None) for row in rows]
    while queue:
        if deadline and datetime.now(timezone.utc).timestamp() >= deadline:
            errors.append("OSV review stopped at the time budget")
            break
        batch, queue = queue[:batch_size], queue[batch_size:]
        payload = {"queries": [dict(package={"ecosystem": row["ecosystem"], "name": row["package"]},
            version=row["version"], **({"page_token": token} if token else {})) for row, token in batch]}
        req = request.Request(OSV, data=json.dumps(payload).encode(), method="POST",
            headers={"Content-Type": "application/json", "User-Agent": "Cyberplexity/1.0"})
        try:
            with opener(req, timeout=45) as response:
                results = json.load(response).get("results")
            if not isinstance(results, list) or len(results) != len(batch) or not all(isinstance(item, dict) for item in results):
                raise ValueError("OSV returned a result count different from the submitted batch")
        except (OSError, ValueError, error.HTTPError) as exc:
            errors.append(f"OSV batch failed after {checked} completed packages: {type(exc).__name__}")
            break
        for (row, token), result in zip(batch, results):
            ids = sorted({str(v.get("id")) for v in result.get("vulns") or [] if isinstance(v, dict) and v.get("id")})
            if ids:
                matched.append(dict(row, advisory_ids=ids))
            if result.get("next_page_token"):
                queue.append((row, result["next_page_token"]))
            else:
                checked += 1
    combined = {}
    for row in matched:
        key = row["ecosystem"], row["package"].lower(), row["version"]
        previous = combined.setdefault(key, dict(row, advisory_ids=[]))
        previous["advisory_ids"] = sorted(set(previous["advisory_ids"]) | set(row["advisory_ids"]))
    return {"state": "complete" if not errors else "partial", "exact_versions": len(rows),
        "checked_versions": checked, "advisory_matches": list(combined.values()), "errors": errors,
        "source": "OSV package-and-version query; advisory IDs are unverified source leads"}


def advisory_details(matches, limit=120, opener=request.urlopen):
    """Fetch bounded advisory conditions for Agent tracing; report every omitted or failed ID."""
    ids = list(dict.fromkeys(identifier for row in matches for identifier in row.get("advisory_ids") or []))
    wanted = ids if limit == 0 else ids[:limit]
    records, failed = {}, []
    def fetch(identifier):
        req = request.Request("https://api.osv.dev/v1/vulns/" + identifier,
            headers={"Accept": "application/json", "User-Agent": "Cyberplexity/1.0"})
        with opener(req, timeout=10) as response:
            row = json.load(response)
        if not isinstance(row, dict) or row.get("id") != identifier:
            raise ValueError("OSV advisory ID mismatch")
        fixed, affected_pkgs = [], []
        for affected in row.get("affected") or []:
            if not isinstance(affected, dict):
                continue
            name = str((affected.get("package") or {}).get("name") or "")
            if name and name not in affected_pkgs:
                affected_pkgs.append(name)
            for span in affected.get("ranges") or []:
                for event in (span.get("events") or []) if isinstance(span, dict) else []:
                    version = isinstance(event, dict) and str(event.get("fixed") or "")
                    if version and version not in fixed:
                        fixed.append(version)
        return {"id": identifier, "summary": str(row.get("summary") or "")[:500],
            "details": str(row.get("details") or "")[:900],
            # The release that resolves the advisory: the lead becomes "you are pinned below the fix".
            "fixed_versions": fixed[:8], "affected_packages": affected_pkgs[:8],
            "references": [ref.get("url") for ref in row.get("references") or []
                if isinstance(ref, dict) and str(ref.get("url") or "").startswith("https://")][:6]}
    with ThreadPoolExecutor(max_workers=8) as pool:
        pending = {pool.submit(fetch, identifier): identifier for identifier in wanted}
        for future in as_completed(pending):
            identifier = pending[future]
            try:
                records[identifier] = future.result()
            except (OSError, ValueError, error.HTTPError):
                failed.append(identifier)
    return {"records": records, "total_ids": len(ids), "fetched_ids": len(records),
        "omitted_ids": ids[len(wanted):], "failed_ids": sorted(failed)}


def import_sites(root, paths, package, ecosystem, limit=12):
    """Find actual source imports; an absent import is not proof of unreachable code."""
    module = package.lower().replace("-", "_").replace(".", "_")
    if ecosystem == "Go":
        pattern = re.compile(r'["\']' + re.escape(package) + r'(?:/[^"\']*)?["\']')
    elif ecosystem == "npm":
        pattern = re.compile(r'\b(?:from\s*|require\s*\(|import\s*\(|import\s*)["\']'
            + re.escape(package) + r'(?:/[^"\']*)?["\']')
    elif ecosystem == "crates.io":
        pattern = re.compile(r'\b(?:use|extern\s+crate)\s+' + re.escape(module) + r'\b|\b'
            + re.escape(module) + r'::')
    else:
        py_module = PYPI_IMPORT_NAMES.get(package.lower(), module)  # import name may differ from the dist name
        pattern = re.compile(r'^\s*(?:from|import)\s+' + re.escape(py_module) + r'(?:\b|\.)', re.M)
    hits = []
    for path in paths:
        try:
            body = source_read.read_source(root, path)  # notebook imports live in code cells, not raw JSON
        except OSError:
            continue
        match = pattern.search(body)
        if match:
            hits.append({"path": path, "line": body.count("\n", 0, match.start()) + 1})
            if len(hits) >= limit:
                break
    return hits


def lock_parents(root, manifests):
    """Reverse package edges from supported lockfiles; names may be ambiguous across versions."""
    root = Path(root).resolve()
    parents = {}
    for manifest in manifests:
        relative = str(manifest.get("manifest") or "")
        file = (root / relative).resolve()
        try:
            if not file.is_relative_to(root) or not file.is_file() or file.stat().st_size > 32_000_000:
                continue
            if file.name == "Cargo.lock":
                packages = tomllib.loads(file.read_text(encoding="utf-8")).get("package") or []
                for package in packages:
                    parent = str(package.get("name") or "")
                    for dependency in package.get("dependencies") or []:
                        child = str(dependency).split(" ", 1)[0]
                        if parent and child:
                            parents.setdefault(("crates.io", child.lower()), set()).add(parent)
            elif file.name == "package-lock.json":
                packages = json.loads(file.read_text(encoding="utf-8")).get("packages") or {}
                for path, package in packages.items():
                    parent = path.rsplit("node_modules/", 1)[-1] if path else "<root>"
                    for child in [*(package.get("dependencies") or {}), *(package.get("optionalDependencies") or {})]:
                        parents.setdefault(("npm", child.lower()), set()).add(parent)
            elif file.name == "requirements.txt":
                # pip-compile annotates each package with the parents that pulled it in ("# via NAME").
                child = None
                for line in file.read_text(encoding="utf-8").splitlines():
                    head = re.match(r"^([A-Za-z0-9._-]+)==", line)
                    if head and not line[:1].isspace():
                        child = head.group(1).lower()
                    elif child and line.lstrip().startswith("#"):
                        via = line.lstrip().lstrip("#").strip()
                        via = via[4:].strip() if via.lower().startswith("via ") else (via if via.lower() != "via" else "")
                        if re.fullmatch(r"[A-Za-z0-9._-]+", via) and not via.endswith((".in", ".txt")):
                            parents.setdefault(("PyPI", child), set()).add(via)
        except (OSError, ValueError, TypeError, AttributeError):
            continue
    # uv.lock and poetry.lock encode dependency edges too, and are not in the SBOM manifest list;
    # without them a transitive Python advisory could not be traced to an importing parent.
    for folder, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
        for name in files:
            if name not in PARSED_PY_LOCKS:
                continue
            file = Path(folder) / name
            try:
                if file.stat().st_size > 32_000_000:
                    continue
                data = tomllib.loads(file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            for package in data.get("package") or []:
                if not isinstance(package, dict) or not package.get("name"):
                    continue
                parent = str(package["name"])
                deps = package.get("dependencies")
                children = []
                if isinstance(deps, list):  # uv: a list of {name = "..."}
                    children = [str(dep.get("name")) for dep in deps if isinstance(dep, dict) and dep.get("name")]
                elif isinstance(deps, dict):  # poetry: {child = "constraint"}
                    children = [str(child) for child in deps]
                optional = package.get("optional-dependencies")
                if isinstance(optional, dict):  # uv extras
                    for group in optional.values():
                        if isinstance(group, list):
                            children += [str(dep.get("name")) for dep in group
                                if isinstance(dep, dict) and dep.get("name")]
                for child in children:
                    if child:
                        parents.setdefault(("PyPI", child.lower()), set()).add(parent)
    # yarn.lock and pnpm-lock.yaml edges, so npm transitive advisories can be traced the same way.
    for folder, dirs, files in os.walk(root):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
        for name in files:
            if name not in PARSED_JS_LOCKS:
                continue
            file = Path(folder) / name
            try:
                if file.stat().st_size > 32_000_000:
                    continue
                text = file.read_text(encoding="utf-8")
            except OSError:
                continue
            for parent, child in (_yarn_edges(text) if name == "yarn.lock" else _pnpm_edges(text)):
                parents.setdefault(("npm", child.lower()), set()).add(parent)
    return parents


def transitive_source_sites(root, paths, lead, parents, max_depth=3):
    """Find application imports of packages above a vulnerable package in a lock graph."""
    start = lead["package"].lower()
    frontier, seen = [(start, [lead["package"]])], {start}
    found = []
    for _depth in range(max_depth):
        next_frontier = []
        for child, chain in frontier:
            for parent in sorted(parents.get((lead["ecosystem"], child), [])):
                if parent == "<root>" or parent.lower() in seen:
                    continue
                seen.add(parent.lower())
                sites = import_sites(root, paths, parent, lead["ecosystem"], limit=4)
                for site in sites:
                    found.append({"path": site["path"], "first_line": site["line"],
                        "dependency_chain": [parent, *chain],
                        "evidence": "lockfile dependency edge plus application import; runtime call path unchecked"})
                next_frontier.append((parent.lower(), [parent, *chain]))
        frontier = next_frontier
        if not frontier or len(found) >= 12:
            break
    return found[:12]


def historical_fixes(root, paths, limit=30, extra_commits=()):
    """Find security-labelled ancestor commits and preserve the diff for adjacent-path review."""
    root, present = Path(root), set(paths)
    def git(*args, timeout=30):
        return subprocess.run(["git", "-C", str(root), *args], capture_output=True, text=True,
            timeout=timeout, stdin=subprocess.DEVNULL)
    try:
        top = git("rev-parse", "--show-toplevel").stdout.strip()
        if not top or Path(top).resolve() != root.resolve():
            return {"state": "unavailable", "reason": "No checkout history at the reviewed root", "fixes": []}
        shallow = git("rev-parse", "--is-shallow-repository").stdout.strip() == "true"
        log = git("log", "HEAD", "--all-match", "--regexp-ignore-case", "--extended-regexp",
            "--grep=" + SECURITY.pattern, "--format=%H%x09%s", f"--max-count={limit + 1}", timeout=60)
        if log.returncode:
            return {"state": "unavailable", "reason": "Git history could not be read", "fixes": []}
        entries = log.stdout.splitlines()
        known = {entry.split("\t", 1)[0] for entry in entries}
        for sha in extra_commits:
            if not re.fullmatch(r"[0-9a-f]{40}", sha) or sha in known:
                continue
            title = git("show", "-s", "--format=%s", sha).stdout.strip()
            if title:
                entries.insert(0, sha + "\t" + title)
                known.add(sha)
        fixes = []
        for entry in entries[:limit]:
            sha, _, title = entry.partition("\t")
            changed = git("diff-tree", "--no-commit-id", "--name-only", "-r", sha).stdout.splitlines()
            current = [path for path in changed if path in present]
            if not current:
                continue
            patch = git("show", "--format=", "--no-ext-diff", "--unified=4", sha, "--", *current,
                timeout=30).stdout[:16000]
            names = sorted(set(DEFINITION.findall(patch)))[:10]
            fixes.append({"commit": sha, "title": title[:200], "changed_paths": current[:30],
                "diff_excerpt": patch, "symbols": names, "review_state": "needs_patched_and_similar_path_review"})
        return {"state": "partial" if shallow or len(entries) > limit else "complete",
            "matching_commits": len(entries), "truncated": len(entries) > limit, "shallow_history": shallow,
            "fixes": fixes, "method": "security-related commit messages in reviewed Git history"}
    except (OSError, subprocess.TimeoutExpired):
        return {"state": "unavailable", "reason": "Git history read failed or timed out", "fixes": []}
