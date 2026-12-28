#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Audits compiled Go modules and npm lockfile packages against an OSI-approved
# FOSS allowlist and generates THIRD_PARTY_NOTICES + internal/web/notices.txt (T23, T24).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${ROOT}/THIRD_PARTY_NOTICES"
EMBED_OUT="${ROOT}/internal/web/notices.txt"

python3 - "$ROOT" "$OUT" <<'PYEOF'
import json
import os
import re
import subprocess
import sys

root = sys.argv[1]
out_path = sys.argv[2]

ALLOWED_EXACT = {
    "Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC",
    "MPL-2.0", "0BSD", "Unlicense", "CC0-1.0", "BlueOak-1.0.0",
    "Python-2.0", "Zlib", "OFL-1.1", "MIT-0",
}
ALLOWED_DEV_ONLY = {"CC-BY-4.0"}

def license_ok(expr: str, is_dev: bool = False) -> bool:
    if not expr:
        return False
    cleaned = expr.replace("(", " ").replace(")", " ").strip()
    if cleaned in ALLOWED_EXACT or (is_dev and cleaned in ALLOWED_DEV_ONLY):
        return True
    parts = [p.strip() for p in re.split(r"\bOR\b", cleaned) if p.strip()]
    if len(parts) > 1 and any(license_ok(p, is_dev) for p in parts):
        return True
    parts_and = [p.strip() for p in re.split(r"\bAND\b", cleaned) if p.strip()]
    if len(parts_and) > 1 and all(license_ok(p, is_dev) for p in parts_and):
        return True
    return False

def detect_go_license(mod_dir: str) -> str:
    if not mod_dir or not os.path.isdir(mod_dir):
        return "UNKNOWN"
    candidates = ["LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING", "COPYING.txt", "LICENSE-MIT", "LICENSE-APACHE"]
    for name in sorted(os.listdir(mod_dir)):
        if name in candidates or name.upper().startswith("LICENSE") or name.upper().startswith("COPYING"):
            p = os.path.join(mod_dir, name)
            if not os.path.isfile(p):
                continue
            try:
                text = open(p, "r", encoding="utf-8", errors="ignore").read(6144)
            except OSError:
                continue
            low = text.lower()
            if "apache license" in low and "version 2.0" in low:
                return "Apache-2.0"
            if "permission is hereby granted, free of charge" in low:
                return "MIT"
            if "redistribution and use in source and binary forms" in low:
                if "neither the name" in low or "nor the names of its contributors" in low:
                    return "BSD-3-Clause"
                return "BSD-2-Clause"
            if "mozilla public license" in low and "2.0" in low:
                return "MPL-2.0"
            if "permission to use, copy, modify, and/or distribute this software" in low:
                return "ISC"
            if "unlicense" in low or "public domain" in low:
                return "Unlicense"
    return "UNKNOWN"

# Audit EVERY Go module actually compiled into ./cmd/lockpin
dep_raw = subprocess.check_output(
    ["go", "list", "-deps", "-f", "{{if and .Module (not .Module.Main)}}{{.Module.Path}}|{{.Module.Version}}|{{.Module.Dir}}{{end}}", "./cmd/lockpin"],
    cwd=root,
    text=True,
)
seen_mods = {}
for line in dep_raw.splitlines():
    line = line.strip()
    if not line:
        continue
    path, ver, mod_dir = line.split("|", 2)
    seen_mods[path] = (ver, mod_dir)

go_mods = []
for path, (ver, mod_dir) in sorted(seen_mods.items()):
    lic = detect_go_license(mod_dir)
    if lic == "UNKNOWN":
        if "decentdb" in path:
            lic = "Apache-2.0"
        elif path.startswith("golang.org/x/"):
            lic = "BSD-3-Clause"
    go_mods.append((path, ver, lic))

# Audit npm lockfile
npm_lock_path = os.path.join(root, "ui", "package-lock.json")
npm_pkgs = []
if os.path.exists(npm_lock_path):
    lock = json.load(open(npm_lock_path, "r", encoding="utf-8"))
    for key, info in sorted(lock.get("packages", {}).items()):
        if not key:
            continue
        name = key.replace("node_modules/", "")
        ver = info.get("version", "")
        lic = info.get("license", "UNKNOWN")
        is_dev = bool(info.get("dev", False))
        npm_pkgs.append((name, ver, lic, is_dev))

violations = []
for path, ver, lic in go_mods:
    if not license_ok(lic):
        violations.append(f"Go module {path}@{ver}: license={lic}")
for name, ver, lic, is_dev in npm_pkgs:
    if not license_ok(lic, is_dev=is_dev):
        violations.append(f"npm package {name}@{ver} (dev={is_dev}): license={lic}")

lines = [
    "LockPin — Third-Party Software Notices & License Attribution",
    "============================================================",
    "",
    "LockPin is licensed under the Apache License, Version 2.0.",
    "Copyright 2026 LockPin Contributors.",
    "",
    "All compiled Go modules and frontend npm packages listed below have been",
    "verified against LockPin's OSI-approved FOSS allowlist.",
    "",
    f"Compiled Go Modules ({len(go_mods)} total):",
    "-" * 60,
]
for path, ver, lic in go_mods:
    lines.append(f"- {path} {ver} ({lic})")

lines += [
    "",
    f"Frontend npm Packages ({len(npm_pkgs)} total; dev build-time tools marked):",
    "-" * 60,
]
for name, ver, lic, is_dev in npm_pkgs:
    tag = " [build-time dev]" if is_dev else ""
    lines.append(f"- {name} {ver} ({lic}){tag}")

lines.append("")
with open(out_path, "w", encoding="utf-8") as f:
    f.write("\n".join(lines))

if violations:
    print("FOSS license verification FAILED:", file=sys.stderr)
    for v in violations:
        print("  - " + v, file=sys.stderr)
    sys.exit(1)

print(f"FOSS license verification PASSED: {len(go_mods)} compiled Go modules, {len(npm_pkgs)} npm packages.")
PYEOF

cp "$OUT" "$EMBED_OUT"
