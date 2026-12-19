# BGMI APK Analyzer

A small, offline, read-only Python utility that inspects the structure and ZIP integrity of an APK.

## Requirements
- Python 3.9 or newer
- No third-party packages

## Usage
```bash
python apk_analyzer.py path/to/app.apk
```

Save the report as JSON:
```bash
python apk_analyzer.py path/to/app.apk --json report.json
```

## What it reports
- APK file size and SHA-256 hash
- ZIP archive integrity
- DEX files
- Native shared libraries
- A sample of asset paths
- File-extension counts
- Whether the manifest looks like text XML or Android binary XML

## Scope and limitations
This is a basic structural inspection tool. It does not decode Android binary XML, determine whether an app is malicious, modify APKs, interact with BGMI servers, remove account bans, or bypass anti-cheat systems. It cannot guarantee an account appeal or unban.
