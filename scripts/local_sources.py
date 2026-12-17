#!/usr/bin/env python3
"""Build and query a private, on-device embedding index of custom security documents."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import subprocess
import sys

MODEL = "BAAI/bge-small-en-v1.5"
MAX_FILE = 32 * 1024 * 1024
MAX_CHUNKS = 5000


def pages(path):
    if path.stat().st_size > MAX_FILE:
        raise ValueError(f"{path}: exceeds 32 MB")
    if path.suffix.lower() == ".pdf":
        run = subprocess.run(["pdftotext", "-layout", str(path), "-"], capture_output=True,
                             check=True, timeout=90)
        return run.stdout.decode("utf-8", "replace").split("\f")
    if path.suffix.lower() not in {".txt", ".md", ".json"}:
        raise ValueError(f"{path}: use PDF, TXT, MD or JSON")
    return [path.read_text(encoding="utf-8")]


def chunks(text, size=1100, overlap=150):
    text = " ".join(text.split())
    if not text:
        return []
    out = []
    start = 0
    while start < len(text):
        end = min(start + size, len(text))
        if end < len(text):
            cut = text.rfind(" ", start + size // 2, end)
            if cut > start:
                end = cut
        out.append(text[start:end])
        if end == len(text):
            break
        start = max(start + 1, end - overlap)
    return out


def model(cache, name, download=False):
    try:
        from fastembed import TextEmbedding
    except ImportError as exc:
        raise RuntimeError("Install optional dependency: pip install fastembed") from exc
    return TextEmbedding(model_name=name, cache_dir=str(cache), local_files_only=not download)


def index(args):
    source_paths = [p.resolve() for p in args.sources]
    if args.out.exists():
        raise ValueError(f"{args.out}: output directory already exists")
    entries = []
    for path in source_paths:
        if path.stat().st_size > MAX_FILE:
            raise ValueError(f"{path}: exceeds 32 MB")
        raw = path.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        for page_no, page in enumerate(pages(path), 1):
            for part_no, text in enumerate(chunks(page), 1):
                entries.append({"source": str(path), "sha256": digest, "page": page_no if path.suffix.lower() == ".pdf" else None,
                                "chunk": part_no, "text": text})
        if len(entries) > MAX_CHUNKS:
            raise ValueError("Source set exceeds 5000 chunks")
    if not entries:
        raise ValueError("No extractable text")
    embedder = model(args.model_cache, args.model, args.download_model)
    vectors = [v.tolist() for v in embedder.passage_embed((e["text"] for e in entries))]
    if len(vectors) != len(entries):
        raise RuntimeError("Embedding count mismatch")
    old_umask = os.umask(0o077)
    try:
        args.out.mkdir(mode=0o700, parents=False, exist_ok=False)
        (args.out / "index.json").write_text(json.dumps({"schema_version": "local-index-v1", "model": args.model,
            "entries": entries, "vectors": vectors}, ensure_ascii=False))
    finally:
        os.umask(old_umask)
    print(json.dumps({"index": str(args.out), "sources": len(source_paths), "chunks": len(entries)}))


def cosine(left, right):
    den = math.sqrt(sum(x*x for x in left) * sum(x*x for x in right))
    return sum(x*y for x,y in zip(left,right)) / den if den else 0.0


def query(args):
    index_path = args.index / "index.json"
    if index_path.stat().st_size > 128 * 1024 * 1024:
        raise ValueError("Index exceeds 128 MB")
    data = json.loads(index_path.read_text())
    if data.get("schema_version") != "local-index-v1" or len(data["entries"]) != len(data["vectors"]):
        raise ValueError("Invalid local index")
    vector = list(model(args.model_cache, data["model"]).query_embed(args.query))[0].tolist()
    if any(len(v) != len(vector) for v in data["vectors"]):
        raise ValueError("Embedding dimension mismatch")
    scored = sorted(((cosine(vector, v), e) for v,e in zip(data["vectors"], data["entries"])),
                    key=lambda pair: pair[0], reverse=True)[:args.limit]
    print(json.dumps({"schema_version": "local-research-v1", "query": args.query, "model": data["model"],
        "hits": [{"score": round(score, 5), **entry} for score,entry in scored]}, ensure_ascii=False, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    build = sub.add_parser("index", help="Embed documents locally into a new private directory")
    build.add_argument("sources", nargs="+", type=Path)
    build.add_argument("--out", required=True, type=Path)
    build.add_argument("--model", default=MODEL)
    build.add_argument("--model-cache", type=Path, default=Path.home()/".cache/cyberplexity/models")
    build.add_argument("--download-model", action="store_true", help="Permit a one-time model weight download")
    lookup = sub.add_parser("query", help="Search a local index without network access")
    lookup.add_argument("--index", required=True, type=Path)
    lookup.add_argument("--query", required=True)
    lookup.add_argument("--limit", type=int, choices=range(1, 21), default=5, metavar="1..20")
    lookup.add_argument("--model-cache", type=Path, default=Path.home()/".cache/cyberplexity/models")
    args = parser.parse_args()
    (index if args.command == "index" else query)(args)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"local_sources: {exc}", file=sys.stderr)
        sys.exit(2)
