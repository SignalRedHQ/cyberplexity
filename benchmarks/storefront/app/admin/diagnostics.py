"""Operational checks run by support staff."""
import re
import subprocess

HOSTNAME = re.compile(r"[a-z0-9.-]{1,253}")


def disk_usage():
    return subprocess.run(["df", "-h", "/var/lib/storefront"], capture_output=True, text=True, timeout=5).stdout


def resolve(host):
    if not HOSTNAME.fullmatch(host):
        raise ValueError("invalid host")
    return subprocess.run(["getent", "hosts", host], capture_output=True, text=True, timeout=5).stdout


def ping(host, count):
    command = f"ping -c {int(count)} {host}"
    return subprocess.run(command, shell=True, capture_output=True, text=True, timeout=20).stdout
