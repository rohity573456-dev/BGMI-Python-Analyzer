#!/usr/bin/env python3
"""Read-only APK structure analyzer. Uses only the Python standard library."""
import argparse
import hashlib
import json
import os
import zipfile
from collections import Counter

def analyze(path):
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)

    result = {
        "file": os.path.basename(path),
        "size_bytes": os.path.getsize(path),
        "sha256": digest.hexdigest(),
        "is_valid_zip": False,
        "zip_test": None,
        "dex_files": [],
        "native_libraries": [],
        "assets": [],
        "file_extensions": {},
        "manifest_note": None,
    }

    try:
        with zipfile.ZipFile(path, "r") as apk:
            result["is_valid_zip"] = True
            result["zip_test"] = apk.testzip() or "OK"
            names = apk.namelist()
            result["dex_files"] = [n for n in names if n.endswith(".dex")]
            result["native_libraries"] = [n for n in names if n.startswith("lib/") and n.endswith(".so")]
            result["assets"] = [n for n in names if n.startswith("assets/")][:200]
            result["file_extensions"] = dict(Counter(
                os.path.splitext(n)[1].lower() or "[no extension]" for n in names
            ))
            try:
                manifest = apk.read("AndroidManifest.xml")
                if manifest.lstrip().startswith(b"<?xml") or b"<manifest" in manifest[:4096]:
                    result["manifest_note"] = "Manifest appears to be text XML; inspect it separately."
                else:
                    result["manifest_note"] = "Manifest is likely Android binary XML; this basic analyzer does not decode it."
            except KeyError:
                result["manifest_note"] = "AndroidManifest.xml not found."
    except zipfile.BadZipFile:
        result["zip_test"] = "Not a valid APK/ZIP archive."

    return result

def main():
    parser = argparse.ArgumentParser(description="Read-only APK structure and integrity report")
    parser.add_argument("apk", help="Path to the APK file")
    parser.add_argument("--json", dest="json_path", help="Optional path to save the report as JSON")
    args = parser.parse_args()
    report = analyze(args.apk)
    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    print(rendered)
    if args.json_path:
        with open(args.json_path, "w", encoding="utf-8") as f:
            f.write(rendered + "\n")

if __name__ == "__main__":
    main()
