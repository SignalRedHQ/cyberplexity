"""Notebook-aware source reading, shared by the index, the agent's read tools, the quote
validator and the dependency reachability scan so they all see the same numbered lines.

This is a leaf module (standard library only) so audit_context, deep_audit and
supply_chain_review can all import it without a circular import.
"""
from __future__ import annotations

import json
from pathlib import Path


def notebook_code(raw):
    """Join a Jupyter notebook's code cells into one script, dropping outputs, metadata and prose.

    Popular AI projects keep real logic (model loading, tool dispatch, shell-outs, keys) in
    .ipynb notebooks; indexing or reading the raw notebook JSON would bury that code under
    base64 outputs and metadata, so the audit under-samples it. Each code cell is emitted after a
    marker line. The transform is deterministic, so the embeddings index, the agent's source
    reads, the quote validator and the import-site scan all see the same numbered lines.
    """
    try:
        doc = json.loads(raw)
    except (ValueError, TypeError):
        return raw
    if not isinstance(doc, dict):
        return raw
    out = []
    for index, cell in enumerate(doc.get("cells") or [], 1):
        if not isinstance(cell, dict) or cell.get("cell_type") != "code":
            continue
        src = cell.get("source")
        if isinstance(src, list):
            src = "".join(part for part in src if isinstance(part, str))
        if not isinstance(src, str) or not src.strip():
            continue
        out.append(f"# %% code cell {index}")
        out.append(src.rstrip("\n"))
    return "\n".join(out)


def read_source(root, path):
    """Read a source file as text, extracting code from a Jupyter notebook. For every other file
    this is a plain read, so non-notebook projects are byte-for-byte unaffected."""
    text = (Path(root) / path).read_text(encoding="utf-8", errors="replace")
    if str(path).lower().endswith(".ipynb"):
        return notebook_code(text)
    return text
