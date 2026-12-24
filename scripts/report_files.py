"""Bounded, read-only JSON loading for the report viewer and HTML renderer."""
import gzip
import io
import json
import math
import os
import sys


MIB = 1024 * 1024


class ReportTooLarge(Exception):
    """An uncompressed report exceeds the configured size budget."""


def limit_mib(raw):
    value = int(raw)
    if not 1 <= value <= sys.maxsize // MIB:
        raise ValueError("Expected a positive size in MiB")
    return value


def finite_number(text):
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("Non-finite number in report JSON")
    return number


def read_json_file(path, limit):
    """Read up to the decompressed limit without allocating the entire allowance."""
    compressed = path.suffix == ".gz"
    opener = gzip.open if compressed else open
    with opener(path, "rb") as stream:
        if not compressed and os.fstat(stream.fileno()).st_size > limit:
            raise ReportTooLarge()
        buffer = io.BytesIO()
        while True:
            remaining = limit - buffer.tell()
            chunk = stream.read(min(remaining + 1, MIB))
            if not chunk:
                break
            if len(chunk) > remaining:
                raise ReportTooLarge()
            buffer.write(chunk)
        payload = buffer.getvalue()
    data = json.loads(payload.decode("utf-8-sig"), parse_constant=finite_number, parse_float=finite_number)
    return payload, data
