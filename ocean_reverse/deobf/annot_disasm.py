#!/usr/bin/env python3
"""Annotated disassembler for the unpacked Ocean dump (offline, static only).

Resolves direct calls to recovered Go symbols and RIP-relative string refs.
Does not execute any code from the dump.
"""
from __future__ import annotations

import argparse
import csv
import os
import re
import sys

try:
    import pefile
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM, CS_OP_MEM
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
except Exception as e:  # pragma: no cover
    print("missing dependency:", e, file=sys.stderr)
    raise SystemExit(2)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DATA = os.path.join(ROOT, "Unpacked", "Ocean")
DEFAULT_DUMP = os.path.join(ROOT, "VMP", "out", "Ocean_vmplazy.exe")


def read_tsv(path):
    with open(path, encoding="utf-8", errors="replace", newline="") as f:
        return list(csv.DictReader(f, delimiter="\t"))


def load_index():
    funcs = read_tsv(os.path.join(DATA, "go_functions.tsv"))
    app = {}
    try:
        for r in read_tsv(os.path.join(DATA, "function_symbols_app.tsv")):
            app[r.get("rva", "")] = r
    except OSError:
        pass
    by_name = {}
    by_rva = {}
    for r in funcs:
        r["rva_int"] = int(r["rva"], 16)
        r["pkg"] = r["name"].split(".", 1)[0] if "." in r["name"] else ""
        by_name[r["name"]] = r
        by_rva[r["rva_int"]] = r
    ordered = sorted(funcs, key=lambda r: r["rva_int"])
    for i, r in enumerate(ordered):
        nxt = ordered[i + 1]["rva_int"] if i + 1 < len(ordered) else r["rva_int"] + 16
        r["span"] = max(1, nxt - r["rva_int"])
        a = app.get(r["rva"])
        if a:
            r["role"] = a.get("identity_or_role", "")
            try:
                r["app_size"] = int(a.get("approx_size", "0"), 0)
            except Exception:
                r["app_size"] = 0
        else:
            r["role"] = ""
            r["app_size"] = 0
    return ordered, by_name, by_rva, app


def read_cstr(data, off, maxlen=240):
    if off is None or off < 0 or off >= len(data):
        return None
    end = data.find(b"\x00", off, min(len(data), off + maxlen))
    if end < 0:
        end = min(len(data), off + maxlen)
    raw = data[off:end]
    if len(raw) < 3:
        return None
    good = 0
    out = []
    for b in raw:
        if 0x20 <= b < 0x7f:
            out.append(chr(b)); good += 1
        elif b in (9, 10, 13):
            out.append(" "); good += 1
        else:
            return None
    if good < len(raw) * 0.85 or good < 4:
        return None
    s = "".join(out).strip()
    return s if len(s) >= 4 else None


def read_utf16(data, off, maxlen=300):
    if off is None or off < 0 or off + 4 > len(data):
        return None
    end = min(len(data), off + maxlen * 2)
    chars = []
    i = off
    while i + 1 < end:
        cp = data[i] | (data[i + 1] << 8)
        if cp == 0:
            break
        if 0x20 <= cp < 0x7f:
            chars.append(chr(cp))
        else:
            return None
        i += 2
    if len(chars) < 4:
        return None
    return "".join(chars).strip()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump", default=DEFAULT_DUMP)
    ap.add_argument("--rva", help="function start RVA (hex, e.g. 0x1623c20)")
    ap.add_argument("--func", help="function name or unique substring")
    ap.add_argument("--search", help="list matching function names and RVAs")
    ap.add_argument("--package", help="list functions in a package")
    ap.add_argument("--max-bytes", type=lambda s: int(s, 0), default=0x6000)
    ap.add_argument("--out", help="write annotated listing to file")
    ap.add_argument("--limit", type=int, default=40)
    args = ap.parse_args()

    ordered, by_name, by_rva, app = load_index()
    if args.search or args.package:
        if args.package:
            rows = [r for r in ordered if r["pkg"] == args.package]
        else:
            pat = args.search.lower()
            rows = [r for r in ordered if pat in r["name"].lower()]
        for r in rows[:max(args.limit, 600) if args.package else args.limit]:
            print(f"{r['rva']}  ~0x{r.get('app_size') or r['span']:x}  {r['name']}" + (f"  ; {r['role']}" if r['role'] else ""))
        print(f"({len(rows)} match(es))")
        return

    target = None
    if args.rva:
        target = by_rva.get(int(args.rva, 16))
    elif args.func:
        if args.func in by_name:
            target = by_name[args.func]
        else:
            matches = [r for r in ordered if args.func.lower() in r["name"].lower()]
            if len(matches) == 1:
                target = matches[0]
            else:
                for r in matches[:args.limit]:
                    print(f"{r['rva']}  {r['name']}" + (f"  ; {r['role']}" if r['role'] else ""))
                if not matches:
                    print("no function matched", args.func, file=sys.stderr); raise SystemExit(1)
                print(f"({len(matches)} matches; use --rva or exact name)")
                return
    else:
        ap.print_help(); return
    if not target:
        print("function not found in index (check RVA/name)", file=sys.stderr); raise SystemExit(1)

    pe = pefile.PE(args.dump, fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    data = open(args.dump, "rb").read()
    secs = []
    for s in pe.sections:
        secs.append((s.VirtualAddress, s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData, s.SizeOfRawData, s.Name.rstrip(b"\x00").decode("latin1", "replace")))

    def rva_to_off(rva):
        for va, ve, raw, rsz, nm in secs:
            if va <= rva < ve:
                o = raw + (rva - va)
                if 0 <= o < raw + rsz:
                    return o
        return None

    start_rva = target["rva_int"]
    size = target.get("app_size") or target["span"]
    if size <= 0:
        size = target["span"]
    size = min(size, args.max_bytes, target["span"])
    off = rva_to_off(start_rva)
    if off is None:
        print("RVA not mapped in dump", file=sys.stderr); raise SystemExit(1)
    code = data[off:off + size]
    print(f"; function {target['name']}")
    print(f"; rva 0x{start_rva:x}  size~0x{size:x}  package {target['pkg']}"
          + (f"  role: {target['role']}" if target.get("role") else ""))
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    lines = []
    for ins in md.disasm(code, image_base + start_rva):
        note = ""
        # direct call/jump targets
        if ins.mnemonic in ("call", "jmp") and ins.operands:
            op = ins.operands[0]
            if op.type == X86_OP_IMM:
                tr = op.imm - image_base
                tgt = by_rva.get(tr)
                if tgt:
                    note += f"-> {tgt['name']}"
                else:
                    note += f"-> 0x{op.imm:x}"
        # RIP-relative memory refs
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                tgt_va = ins.address + ins.size + op.mem.disp
                tr = tgt_va - image_base
                toff = rva_to_off(tr)
                if toff is not None:
                    s = read_cstr(data, toff)
                    kind = "cstr"
                    if not s:
                        s = read_utf16(data, toff)
                        kind = "wstr"
                    if s:
                        if len(s) > 110:
                            s = s[:107] + "..."
                        note += f"; {kind} \"{s}\""
                    else:
                        note += f"; data rva 0x{tr:x}"
                break
        if note:
            # avoid duplicate arrows
            lines.append(f"{ins.address:016x}: {ins.mnemonic:<7} {ins.op_str:<36} ; {note}")
        else:
            lines.append(f"{ins.address:016x}: {ins.mnemonic:<7} {ins.op_str}")
    text = "\n".join(lines) + "\n"
    if args.out:
        header = f"; function {target['name']}\n; rva 0x{start_rva:x} size~0x{size:x} role: {target.get('role','')}\n"
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(header + text)
        print(f"wrote {args.out} ({len(lines)} instructions)")
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
