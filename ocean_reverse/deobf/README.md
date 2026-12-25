# Ocean reversing workbench — deobfuscation helpers

Clean-room, offline tooling to make the unpacked Ocean dump easier to reverse.
No part of these scripts executes the original binary or contacts the network.
All paths are derived from `ocean_reverse/`; nothing is hard-coded to a user profile.

## Tools

### `build_target_map.py`
Builds `TARGET_MAP.md` from the already recovered pclntab and app-symbol TSVs:
- package / function counts and roles
- key RVAs for YARA, YARA-X, Lua, rule-open/seal, ESE/JET, registry hive, NTFS, EVTX, ShimCache, and memory/page-table engine packages
- keyword hits across all 101k recovered Go functions

Run:
```
python ocean_reverse\deobf\build_target_map.py
```

### `annot_disasm.py`
Standalone annotated disassembler (pefile + capstone) for the unpacked dump.
It resolves direct calls to recovered Go function names, resolves RIP-relative
ASCII/UTF-16/UTF-8 string references, and prints instruction annotations so
flattened/obfuscated code can be read without full IDA analysis.

Examples:
```
python ocean_reverse\deobf\annot_disasm.py --search EC_Open
python ocean_reverse\deobf\annot_disasm.py --func UAy9caHUbZ.(*H6ZOfn_V).OpenDetectionRule --out rule_open.asm
python ocean_reverse\deobf\annot_disasm.py --rva 0x1623c20 --max-bytes 0x400
```

### `apply_go_symbols.py` (run inside IDA Pro)
IDAPython script to apply recovered pclntab names and app roles to the loaded
unpacked database. It keys names by `image_base + RVA`, skips missing functions
unless `OCEAN_CREATE_MISSING=1`, and comments target-package functions with their
recovered identity/role. Data is resolved from `%OCEAN_DATA_DIR%` or from the
currently open database's `ocean_reverse\Unpacked\Ocean` directory.

Within IDA's Python console (or via the IDA MCP `execute_python` tool):
```python
ns = {"__file__": r"<repo>\ocean_reverse\deobf\apply_go_symbols.py"}
exec(compile(open(ns["__file__"], "rb").read(), ns["__file__"], "exec"), ns)
```

This avoids IDA's expensive full-database analysis: once functions are named,
targeted queries can jump straight to `UAy9caHUbZ.(*H6ZOfn_V).OpenDetectionRule`
and the YARA/Lua wrappers.

## Limits

- These are **semi-automatic** helpers, not a full generic unpacker/devirtualizer.
  Ocean's app functions are Go code with flattened control flow and encrypted
  string closures; VMProtect only protects two CRT functions.
- Annotation + targeted Hex-Rays decompilation is the practical path. A generic
  opaque-predicate/control-flow deobfuscator for this Go binary would be larger
  than the replica itself and is unnecessary for targeted reversing.
