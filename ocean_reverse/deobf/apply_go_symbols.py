#!/usr/bin/env python3
"""IDAPython helper: apply recovered Go pclntab symbols + app roles to the IDB.

Run inside IDA Pro (via the Python console or IDA MCP execute_python):

    ns = {"__file__": r"<repo>\\ocean_reverse\\deobf\\apply_go_symbols.py"}
    exec(compile(open(ns["__file__"], "rb").read(), ns["__file__"], "exec"), ns)

Environment:
  OCEAN_DATA_DIR       override Unpacked/Ocean data directory
  OCEAN_CREATE_MISSING=1  allow creating functions when IDA has none at an RVA
"""
import csv
import os
import re
import sys

try:
    import idaapi
    import ida_funcs
    import ida_name
    import ida_loader
    import idc
except Exception as exc:  # pragma: no cover
    print("apply_go_symbols.py must run inside IDA Pro:", exc)
    raise SystemExit(1)

TARGET_PACKAGES = {
    "UAy9caHUbZ", "tn2CYtuhG", "eYsm4lEQug3k", "yU6_LG7y656", "kskYBzy_chvR",
    "i4oJ5O", "cQUcgNc", "pSHGtrx", "EVWteO", "sRw3H4rRVief",
    "vJtYm8", "S9E4iM4", "PEhVuBqkg8Zt", "QaD5eK5_da", "gKUdZHIZpX", "GhcZ9t",
    "ky4aEt", "sr0E9n3", "ybs37etF", "vJtYm8", "JgTvca8i66A",
}


def find_data_dir():
    env = os.environ.get("OCEAN_DATA_DIR")
    if env and os.path.exists(os.path.join(env, "go_functions.tsv")):
        return env
    try:
        script_dir = os.path.dirname(os.path.abspath(__file__))
        root = os.path.abspath(os.path.join(script_dir, ".."))
        cand = os.path.join(root, "Unpacked", "Ocean")
        if os.path.exists(os.path.join(cand, "go_functions.tsv")):
            return cand
    except Exception:
        pass
    try:
        inp = ida_loader.get_path(ida_loader.PATH_TYPE_CMD)
        parts = os.path.normpath(inp).split(os.sep)
        if "ocean_reverse" in parts:
            idx = len(parts) - 1 - parts[::-1].index("ocean_reverse")
            root = os.sep.join(parts[:idx + 1])
            cand = os.path.join(root, "Unpacked", "Ocean")
            if os.path.exists(os.path.join(cand, "go_functions.tsv")):
                return cand
    except Exception:
        pass
    return ""


def sanitize(name):
    s = re.sub(r"[^A-Za-z0-9_.$?@]", "_", name)
    if not s:
        s = "go_fn"
    if s[0].isdigit():
        s = "go_" + s
    return s[:240]


def read_tsv(path):
    with open(path, encoding="utf-8", errors="replace", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def main():
    data_dir = find_data_dir()
    if not data_dir:
        print("Ocean data directory not found; set OCEAN_DATA_DIR")
        return
    base = idaapi.get_imagebase()
    print("image base:", hex(base), "data:", data_dir)
    funcs = read_tsv(os.path.join(data_dir, "go_functions.tsv"))
    roles = {}
    role_path = os.path.join(data_dir, "function_symbols_app.tsv")
    if os.path.exists(role_path):
        for r in read_tsv(role_path):
            roles[r.get("rva", "")] = r.get("identity_or_role", "")
    create_missing = os.environ.get("OCEAN_CREATE_MISSING") == "1"
    used = set()
    renamed = 0
    skipped_missing = 0
    failed = 0
    commented = 0
    target_seen = 0
    for r in funcs:
        try:
            rva = int(r["rva"], 16)
        except Exception:
            continue
        raw = r.get("name", "")
        if not raw:
            continue
        pkg = raw.split(".", 1)[0] if "." in raw else ""
        ea = base + rva
        fn = ida_funcs.get_func(ea)
        if fn is None:
            if not create_missing:
                skipped_missing += 1
                continue
            if not ida_funcs.add_func(ea):
                failed += 1
                continue
        nm = sanitize(raw)
        if nm in used:
            nm = nm[:220] + "_" + format(rva, "x")
        used.add(nm)
        ok = ida_name.set_name(ea, nm, ida_name.SN_NOCHECK | ida_name.SN_FORCE)
        if ok:
            renamed += 1
            role = roles.get(r["rva"], "")
            if pkg in TARGET_PACKAGES:
                target_seen += 1
                if role:
                    idc.set_cmt(ea, "[Ocean role] " + role, 0)
                    commented += 1
                else:
                    idc.set_cmt(ea, "[Ocean package] " + pkg, 0)
                    commented += 1
        else:
            failed += 1
    print("symbols renamed:", renamed, "target-package funcs:", target_seen,
          "comments:", commented, "missing-skipped:", skipped_missing, "failed:", failed)


main()
