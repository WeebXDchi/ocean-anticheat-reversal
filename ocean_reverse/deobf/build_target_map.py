#!/usr/bin/env python3
"""Build TARGET_MAP.md — navigation map for targeted Ocean reversal in IDA."""
from __future__ import annotations

import csv
import os
import re
import sys
from collections import defaultdict

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DATA = os.path.join(ROOT, "Unpacked", "Ocean")
OUT = os.path.join(os.path.dirname(__file__), "TARGET_MAP.md")

TARGET_PACKAGES = {
    "UAy9caHUbZ": "HTTP session / sealed request layer + rule-open functions",
    "tn2CYtuhG": "YARA classic wrapper",
    "eYsm4lEQug3k": "YARA-X wrapper",
    "yU6_LG7y656": "Lua runtime host (golua)",
    "kskYBzy_chvR": "ESE/JET database parser",
    "i4oJ5O": "Registry hive parser",
    "cQUcgNc": "ShimCache parser",
    "pSHGtrx": "NTFS / MFT parser",
    "EVWteO": "EVTX event-log parser",
    "sRw3H4rRVief": "Process-memory / page-table scanning engine",
    "vJtYm8": "Scanner workflow / session / SQLite layer",
    "S9E4iM4": "Anti-VM / anti-sandbox checks",
    "PEhVuBqkg8Zt": "Hardware / boot / TPM / BitLocker / Windows Update",
    "QaD5eK5_da": "Minecraft / Java cheat scanner",
    "gKUdZHIZpX": "Minecraft mod/cheat scanner",
    "GhcZ9t": "Java/JVM process/class scanner",
    "ky4aEt": "Java/JVM process/class scanner",
    "sr0E9n3": "Java/JVM class scanner",
    "ybs37etF": "Game process/path fingerprinting",
    "gFSdKuVX": "Theme/state helper",
    "JgTvca8i66A": "Scanner/session workflow",
}

KEYWORDS = [
    "Yara", "Lua", "Detection", "Rule", "Seal", "Proof", "Open", "Scan",
    "GetRules", "MatchingRules", "Evt", "Usn", "Mft", "MFT", "Srum",
    "Ese", "JET", "Hive", "Shim", "Memory", "Page", "Region", "Screenshot",
    "Capture", "Compile", "Timestamp", "Java", "Jvm", "JVM", "Mod", "Jar",
    "Xray", "XRay", "Ruin", "Aegir", "Ran", "Tpm", "BitLocker", "Update",
    "Usb", "USB", "PowerShell", "Prefetch", "Amcache", "Bcd", "BCD",
]

GLOBAL_SEARCHES = [
    r"Yara|YARA|yara",
    r"Lua|lua",
    r"OpenDetectionRule|SealAAD|SealBytes|OpenDetectionRuleLocked|Sealed",
    r"GetRules|RuleMatching|MatchingRules|SlowestRules",
    r"GetMFT|MFT_ENTRY|Usn|USN|MftReference",
    r"EVTX|Evtx|EventID|EventRecordID|XmlFind|XmlText",
    r"HiveBin|HIVE_LOG_ENTRY|ChildHiveReference",
    r"ShimCache|Win10CreatorsEntry|AppCompat",
    r"MemoryRead|ReadProcessMemory|WriteProcessMemory|VirtualQuery|UNMAPPED|LIVE_EXEC|DECOMMITTED|page|Page",
    r"BitLocker|tpm_|TPM|UEFI|uefi|SecureBoot|secure_boot|available_updates",
    r"Screenshot|screenshot|CaptureScreen|BitBlt",
]

def read_tsv(name):
    path = os.path.join(DATA, name)
    with open(path, encoding="utf-8", errors="replace", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))

def main():
    funcs = read_tsv("go_functions.tsv")
    app = {r.get("rva", ""): r for r in read_tsv("function_symbols_app.tsv")}
    by_name = {}
    for r in funcs:
        r["rva_int"] = int(r["rva"], 16)
        r["name"] = r.get("name", "")
        r["pkg"] = r["name"].split(".", 1)[0] if "." in r["name"] else ""
        by_name.setdefault(r["name"], r)
    # approx function end = next function start
    ordered = sorted(funcs, key=lambda r: r["rva_int"])
    next_rva = {}
    for i, r in enumerate(ordered):
        nxt = ordered[i + 1]["rva_int"] if i + 1 < len(ordered) else r["rva_int"] + 16
        sz = max(1, nxt - r["rva_int"])
        next_rva[r["rva"]] = sz
    by_pkg = defaultdict(list)
    for r in ordered:
        by_pkg[r["pkg"]].append(r)

    def size_of(r):
        a = app.get(r["rva"], {})
        try:
            v = int(a.get("approx_size", "0"), 0)
            if v > 0:
                return v
        except Exception:
            pass
        return next_rva.get(r["rva"], 0)

    def role_of(r):
        return app.get(r["rva"], {}).get("identity_or_role", "") or ""

    out = []
    out.append("# Ocean reversing — target map\n")
    out.append("Generated offline from recovered pclntab/app symbol TSVs; no binary execution.\n")
    out.append(f"- Recovered Go functions: **{len(funcs):,}**")
    out.append(f"- App-core symbols with roles: **{len(app):,}**\n")

    out.append("## Priority packages\n")
    out.append("| Package | Role | Functions |")
    out.append("|---|---|---:|")
    for pkg, role in TARGET_PACKAGES.items():
        out.append(f"| `{pkg}` | {role} | {len(by_pkg.get(pkg, []))} |")
    out.append("")

    out.append("## Key functions in priority packages\n")
    for pkg, role in TARGET_PACKAGES.items():
        rows = by_pkg.get(pkg, [])
        if not rows:
            continue
        out.append(f"### `{pkg}` — {role}\n")
        # targeted package: show keyword matches first, then cap the rest
        hits = []
        for r in rows:
            nm = r["name"]
            if any(k.lower() in nm.lower() for k in KEYWORDS):
                hits.append(r)
        show = hits[:140]
        out.append(f"- total functions: **{len(rows)}**, keyword hits: **{len(hits)}** (showing {min(len(show), len(hits))})\n")
        out.append("| RVA | Approx size | Function | Role |")
        out.append("|---|---:|---|---|")
        for r in show:
            rr = role_of(r)
            out.append(f"| `{r['rva']}` | `0x{size_of(r):x}` | `{r['name']}` | {rr.replace('|','/')[:120]} |")
        out.append("")
        if len(rows) <= 30:
            extra = [r for r in rows if r not in hits]
            if extra:
                out.append("<details><summary>Other functions in package</summary>\n")
                out.append("| RVA | Approx size | Function | Role |")
                out.append("|---|---:|---|---|")
                for r in extra[:80]:
                    out.append(f"| `{r['rva']}` | `0x{size_of(r):x}` | `{r['name']}` | {role_of(r).replace('|','/')[:120]} |")
                out.append("\n</details>\n")

    out.append("## Global keyword hits\n")
    for pat in GLOBAL_SEARCHES:
        rx = re.compile(pat)
        hits = [r for r in ordered if rx.search(r["name"])]
        # ignore noise from runtime/reflect/etc except explicit domain hits
        out.append(f"### `{pat}` — {len(hits)} hit(s)\n")
        for r in hits[:60]:
            out.append(f"- `{r['rva']}` `{r['name']}` (size ~0x{size_of(r):x}) — {role_of(r)[:100]}")
        if len(hits) > 60:
            out.append(f"- … {len(hits) - 60} more")
        out.append("")

    out.append("## Decoded-string anchors\n")
    out.append("See `Unpacked/Ocean/encrypted_strings_decoded.tsv` for decoder RVAs/call sites and `string_literals_v3.tsv` for all literal events. Use `annot_disasm.py --search <name>` to jump to a function, then `--func` or `--rva` for annotated disassembly.\n")
    with open(OUT, "w", encoding="utf-8") as f:
        f.write("\n".join(out))
    print(f"wrote {OUT} ({os.path.getsize(OUT)} bytes)")

if __name__ == "__main__":
    main()
