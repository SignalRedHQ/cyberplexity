"""Create or explicitly revise the bundled Cyberplexity skills in a Perplexity Project."""

import argparse
import hashlib
import io
import json
import os
import secrets
import sys
import time
import zipfile
from pathlib import Path
from urllib import error, parse, request

from deep_audit import project_file_key

ROOT = Path(__file__).resolve().parents[1]
NAMES = ("cyberplexity-plan", "cyberplexity-evidence", "cyberplexity-report")


def send(req, name):
    for attempt in range(4):
        try:
            with request.urlopen(req, timeout=50) as response:
                return json.load(response)
        except error.HTTPError as exc:
            if exc.code != 429 or attempt == 3:
                sys.exit(f"{name} {req.get_method()} failed with HTTP {exc.code}")
            delay = exc.headers.get("Retry-After", "")
            time.sleep(int(delay) if delay.isdigit() else 5 * (attempt + 1))


def upload(name, content, key, existing=None):
    url = "https://api.perplexity.ai/v1/skills"
    headers = {"Authorization": f"Bearer {key}"}
    if existing:
        url += "/" + parse.quote(existing["id"], safe="")
        info = send(request.Request(url, headers=headers), name)
        if info.get("name") != name or info.get("skill_id") != existing["id"]:
            sys.exit(f"Unexpected hosted skill for {name}")
        revision = info["latest_revision"]
        if existing.get("revision", revision) != revision:
            sys.exit(f"{name} was edited remotely. Check the hosted revision.")
        url += "?" + parse.urlencode({"expected_revision": revision})

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr(f"{name}/SKILL.md", content)
    boundary = secrets.token_hex(20)
    data = (
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; '
        f'filename="{name}.zip"\r\nContent-Type: application/zip\r\n\r\n'
    ).encode()
    data += archive.getvalue() + f"\r\n--{boundary}--\r\n".encode()
    headers["Content-Type"] = f"multipart/form-data; boundary={boundary}"
    req = request.Request(url, data, headers, method="PUT" if existing else "POST")
    result = send(req, name)
    if existing and result.get("skill_id") != existing["id"]:
        sys.exit(f"Unexpected hosted skill ID for {name}")
    if result.get("name") != name or not result.get("skill_id", "").startswith(
        "skill_"
    ):
        sys.exit(f"Unexpected upload response for {name}. Check the Skills page.")
    return {"id": result["skill_id"], "revision": result["latest_revision"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--update", action="store_true", help="Revise changed skills in place")
    args = parser.parse_args()
    key = project_file_key(ROOT / ".env") or os.environ.get("PERPLEXITY_API_KEY")
    if not key:
        sys.exit("Set PERPLEXITY_API_KEY in .env or the shell.")
    path = ROOT / ".cyberplexity-skills.json"
    skills = json.loads(path.read_text()) if path.exists() else {}
    for name in NAMES:
        content = (ROOT / "skills" / name / "SKILL.md").read_bytes()
        digest = hashlib.sha256(content).hexdigest()
        existing = skills.get(name)
        if existing and existing["sha256"] == digest:
            print(f"Reusing {name}")
            continue
        if existing and not args.update:
            sys.exit(f"{name} changed. Use --update to publish a new revision.")
        skills[name] = {**upload(name, content, key, existing), "sha256": digest}
        temp = path.with_suffix(".tmp")
        temp.write_text(json.dumps(skills, indent=2) + "\n")
        temp.replace(path)
        print("Updated" if existing else "Created", name)


if __name__ == "__main__":
    main()
