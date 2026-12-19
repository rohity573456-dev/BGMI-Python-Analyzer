#!/usr/bin/env python3
"""
BGMI Phone-side Read-only Scanner
Scans only paths the current Python app is already allowed to read.
It does not modify game files, access private app data, or bypass Android permissions.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path

DEFAULT_PATHS = [
    Path("/storage/emulated/0/Android/data/com.pubg.imobile"),
    Path("/sdcard/Android/data/com.pubg.imobile"),
    Path("/storage/emulated/0/Download"),
    Path("/storage/emulated/0/Documents"),
]

def sha256_file(path, limit_mb):
    if path.stat().st_size > limit_mb * 1024 * 1024:
        return None
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

def scan(root, limit_mb):
    report = {
        "scan_root": str(root),
        "readable": False,
        "files": [],
        "errors": [],
        "note": "Read-only scan of files visible to this Python app. No game data is changed."
    }
    if not root.exists():
        report["errors"].append("Path does not exist or is hidden by Android scoped storage.")
        return report
    if not root.is_dir():
        report["errors"].append("Path is not a directory.")
        return report

    try:
        with os.scandir(root) as entries:
            report["readable"] = True
            stack = [root]
            while stack:
                current = stack.pop()
                try:
                    with os.scandir(current) as children:
                        for item in children:
                            try:
                                if item.is_dir(follow_symlinks=False):
                                    stack.append(Path(item.path))
                                elif item.is_file(follow_symlinks=False):
                                    p = Path(item.path)
                                    stat = item.stat(follow_symlinks=False)
                                    record = {
                                        "path": str(p),
                                        "size_bytes": stat.st_size,
                                        "extension": p.suffix.lower(),
                                    }
                                    try:
                                        record["sha256"] = sha256_file(p, limit_mb)
                                        if record["sha256"] is None:
                                            record["sha256_note"] = f"Skipped: larger than {limit_mb} MB."
                                    except (OSError, PermissionError) as exc:
                                        record["read_error"] = str(exc)
                                    report["files"].append(record)
                            except (OSError, PermissionError) as exc:
                                report["errors"].append(f"{item.path}: {exc}")
                except (OSError, PermissionError) as exc:
                    report["errors"].append(f"{current}: {exc}")
    except (OSError, PermissionError) as exc:
        report["errors"].append(str(exc))

    report["file_count"] = len(report["files"])
    return report

def main():
    parser = argparse.ArgumentParser(description="Read-only scanner for BGMI-related files visible on this device.")
    parser.add_argument("--root", help="Folder to scan. Defaults to common BGMI/shared-storage locations.")
    parser.add_argument("--hash-limit-mb", type=int, default=100,
                        help="Only calculate SHA-256 for files up to this size (default: 100 MB).")
    parser.add_argument("--output", default="bgmi_scan_report.json",
                        help="JSON report filename (default: bgmi_scan_report.json).")
    args = parser.parse_args()

    roots = [Path(args.root).expanduser()] if args.root else DEFAULT_PATHS
    reports = [scan(root, max(0, args.hash_limit_mb)) for root in roots]
    result = {
        "scanner": "BGMI Phone-side Read-only Scanner",
        "reports": reports,
        "limitations": [
            "Android 11 and later restrict access to Android/data for many apps.",
            "If a folder is inaccessible, this scanner will report that limitation rather than bypass it.",
            "Private app data and anti-cheat/server data are not accessed."
        ]
    }
    output = Path(args.output)
    output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps(result, indent=2))
    print(f"\nSaved report: {output.resolve()}")

if __name__ == "__main__":
    main()
