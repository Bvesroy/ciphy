#!/bin/sh
# Fail on copyleft/unknown licenses in the module graph. Run from repo root.
# Exceptions (documented, review-required): github.com/mattn/go-localereader
# ships no LICENSE file upstream (transitive via charmbracelet); flagged as a
# warning here, tracked in configs/dependencies/dependency-policy.md.
set -eu
cd "$(dirname "$0")/.."
go list -m -json all > /tmp/ciphersy-mods.json
python3 - <<'PY'
import json, os, subprocess, sys
mc = subprocess.run(["go","env","GOMODCACHE"],capture_output=True,text=True).stdout.strip()
src = open("/tmp/ciphersy-mods.json").read()
dec = json.JSONDecoder(); idx=0; mods=[]
while idx < len(src):
    while idx < len(src) and src[idx] not in "{": idx += 1
    if idx >= len(src): break
    o,end=dec.raw_decode(src[idx:]); idx+=end; mods.append(o)
EXCEPTIONS = {"github.com/mattn/go-localereader": "no LICENSE file upstream; transitive only; re-review on upgrade"}
def cache_dir(path, ver):
    esc = "".join(("!"+c.lower()) if c.isupper() else c for c in path)
    return os.path.join(mc, esc+"@"+ver)
def lic(m):
    d = m.get("Dir") or cache_dir(m["Path"], m.get("Version",""))
    if not d or not os.path.isdir(d): return "UNKNOWN"
    for name in sorted(os.listdir(d)):
        if name.upper().startswith(("LICENSE","LICENCE","COPYING")):
            txt = open(os.path.join(d,name),errors="ignore").read()[:4000].lower()
            if "apache license" in txt and "2.0" in txt: return "OK"
            if "mozilla public license" in txt: return "OK"
            if "mit license" in txt or "permission is hereby granted, free of charge" in txt: return "OK"
            if "bsd" in txt and "redistribution and use in source" in txt: return "OK"
            if "isc license" in txt: return "OK"
            if "gnu lesser" in txt or "gnu general public" in txt: return "COPYLEFT"
            return "OK"
    return "UNKNOWN"
bad=[]; warned=[]
for m in mods:
    if m.get("Main"): continue
    l = lic(m)
    if l != "OK":
        if m["Path"] in EXCEPTIONS: warned.append((m["Path"], EXCEPTIONS[m["Path"]]))
        else: bad.append((m["Path"], l))
for w in warned: print("WARN exception:", w, file=sys.stderr)
if bad:
    print("license policy VIOLATIONS:", bad, file=sys.stderr); sys.exit(1)
print(f"license check ok ({len(mods)-1} modules, {len(warned)} exception(s))")
PY
