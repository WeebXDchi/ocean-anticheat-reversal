# Compare2 — Protector, Rebuild-Quality, Protected-Function and Trace Audit

**Scope:** offline static analysis only. No sample or rebuilt dump was executed or emulated; no network was used; inputs were opened read-only.
**Inputs:** `Downloads\Ocean-I7J9S0X1.exe`, `Downloads\AntiSSTool-I7J9S0X1.exe`, `Downloads\detect_scan.exe` (prior VMProtect 3.12 reference), the two rebuilt dumps and their JSON/log artifacts under `ocean_reverse\VMP\out\`, the patched unpacker source under `ocean_reverse\VMP\vmp-lazy-unpack-patched\`, and `ocean_reverse\Compare\COMPARISON.md`.
**Outputs (this folder):** `REPORT.md`, four scripts, and their `*.log` / `*.json` evidence files (index in §7).

Confidence labels used below: **High** = directly observed bytes/fields or source code, reproducible from the scripts; **Medium** = strong inference from multiple observations; **Low** = plausible but not proven by static data.

---

## 1. Protector family, options and packed layout vs the VMProtect 3.12 reference

### 1.1 Sample identity

| Field | AntiSSTool-I7J9S0X1.exe | Ocean-I7J9S0X1.exe | Reference `detect_scan.exe` |
|---|---|---|---|
| Size | 35,286,016 (`0x21a6c00`) | 44,196,664 (`0x2a26338`) | 19,996,160 |
| SHA-256 | `ea8e9433310d43ef49b00e2e65529e66e71b408ade26ba7ed99823f07b227e99` | `7a989530b2a37921be98e10e8e1527535b01c745e461fa77e5efa98167c91fdc` | `2b2a54fc4763d8ac90d2a9765e79e620f708a7511a38d040003641f66f53ad08` |
| Timestamp | `0x0` | `0x6b2c99ea` (2026-12-24 04:04:58 UTC) | `0x6b23a2a8` |
| Checksum | `0x0` (computed `0x21b6b0e`, invalid) | `0x2a32494` (valid, equals computed) | `0x0` |
| Authenticode | none | yes: file offset `0x2a23800`, size `0x2b38` (`0x2a23800..0x2a26338` = EOF) | none |
| Entry RVA / section | `0x9af33a8` in `.I7H` (vmp2) | `0xb7b59d3` in `./?n` (vmp2) | `0xd26c0e` in `.^D;` (vmp2) |
| SizeOfImage | `0xb9a3000` | `0xce84000` | `0x1f9d000` |
| Sections | 9 | 10 | 8 |
| Packed export dir | `0x982b790`, size `0x61b`, 53 names, dll `a.out.exe` | `0xb836f50`, size `0x61b`, 53 names, dll `a.out.exe` | none |
| Packed imports (decoys) | 24 DLLs / 25 APIs | 26 DLLs / 27 APIs | 11 DLLs / 11 APIs |
| TLS directory | RVA `0xb5e3488`, size `0x28` (vmp2) | RVA `0xa465138`, size `0x28` (vmp2) | RVA `0xfb32a8` |
| TLS callbacks | 6 entries incl. index-0 VMP callback + 5 original (1 dup) | 5 entries incl. index-0 VMP callback + 4 original (1 dup) | none (`AddressOfCallBacks = 0`) |
| Load config | RVA `0xb71c940`, size `0x140`, `GuardFlags=0x800`, all pointers 0 | RVA `0xcc43b20`, size `0x140`, `GuardFlags=0x800`, all pointers 0 | RVA `0x1f92710`, `GuardFlags=0x100`, cookie `0x140122d00`, many pointers |
| Exception dir (relocated, vmp2) | RVA `0xb71ca80`, size `0x220ed8`, 186,002 entries | RVA `0xcc43c60`, size `0x1da8f4`, 161,983 entries | RVA `0x1f92850`, size `0x9edc`, 3,389 entries |

Evidence: `layout.log` / `layout.json` (`audit_pe_layout.py`), which parses all five files.

### 1.2 Packed section layout (all original sections raw-zero)

| Role | AntiSSTool | Ocean | Reference detect_scan |
|---|---|---|---|
| original `.text` | VA `0x1000` VS `0x4e38ae6` raw 0 | VA `0x1000` VS `0x4aabbc6` raw 0 | VA `0x1000` VS `0xe374c` raw 0 |
| original `.rdata` | VA `0x4e3a000` VS `0x2226b8c` raw 0 | VA `0x4aad000` VS `0x317cf10` raw 0 | VA `0xe5000` VS `0x3c3b0` raw 0 |
| original `.data` | VA `0x7061000` VS `0x241fde8` raw 0 | VA `0x7c2a000` VS `0x24e8978` raw 0 | VA `0x122000` VS `0x3abc` raw 0 |
| original `.pdata` | VA `0x9481000` VS `0x21e5d4` raw 0 | VA `0xa113000` VS `0x1d7ff0` raw 0 | VA `0x126000` VS `0x75f0` raw 0 |
| other original | `.tls` VA `0x96a0000` VS `0x791` raw 0 | extra RO `.text` VA `0xa2eb000` VS `0x111`; `.tls` VA `0xa2ec000` VS `0x7c9`; both raw 0 | `.fptable` VA `0x12e000` VS `0x100` raw 0 |
| **vmp0** (RX, restored) | `.W@l` VA `0x96a1000` VS `0x1598bb` raw 0; chars `0x60000020` | `.L^R` VA `0xa2ed000` VS `0x17172d` raw 0; chars `0x60000020` | `.Uw:` VA `0x12f000` VS `0xb5a3a7` raw 0 |
| **vmp1** (IAT/TLS raw) | `.a:$` VA `0x97fb000` VS `0x948` raw `0x400`+`0xa00`, ent 0.5059 | `.REp` VA `0xa45f000` VS `0x9a0` raw `0x400`+`0xa00`, ent 0.7554 | `.T't` raw `0x400`+`0x200` |
| **vmp2** (loader, `0x68000060`) | `.I7H` VA `0x97fc000` VS `0x2141958` raw `0xe00`+`0x2141a00`, ent 7.9854 | `./?n` VA `0xa460000` VS `0x29be554` raw `0xe00`+`0x29be600`, ent 7.9928 | `.^D;` raw `0x600`+`0x1311800` |
| `.rsrc` (raw tail) | VA `0xb93e000` VS `0x643ac` raw `0x2142800`+`0x64400` | VA `0xce1f000` VS `0x643ac` raw `0x29bf400`+`0x64400` | none |

*High confidence:* both samples are VMProtect 3.12-family outputs with **Packed + Import Protection + full VMP runtime (anti-debug/anti-VM/TF/CPUID)**. Confirmed independently by: `vmpstatic_v2` static classification `VMProtect 3.12+ (options: Packed, ImportProtection)` (out\*_vmpstatic.log, which then aborts its own emulator with `ExitProcess(0xDEADC0DE)`), the 3-section randomized VMP layout with `0x68000060` vmp2, the 256-handler loader VM, and the runtime trace behavior (§4). Section-name randomization is per build (`.W@l/.a:$/.I7H`, `.L^R/.REp/./?n`, `.Uw:/.T't/.^D;`), matching the randomized-name 3.12 layout reproduced in `subagent_protector\REPORT.md`.

### 1.3 TLS, load config, exception directory

- **TLS (High):** both samples keep the original TLS data in vmp1 (Anti `0x97fb190..0x97fb918`, 1,928 bytes; Ocean `0xa45f1b0..0xa45f970`, 1,984 bytes; raw-blob start file offsets `0x590` / `0x5b0`). The TLS directory itself is in vmp2 and its callback array (Anti RVA `0xb5e34b0`; Ocean RVA `0xa465160`) has a **VMP-added callback at index 0** (Anti `0x9a68517`, Ocean `0xb8323fe`) followed by the original callbacks:
  - Anti: `0x4499f70`, `0x4dbde70`, `0x4d24f18`, `0x4d24f18` (duplicate), `0x4d37bc0`.
  - Ocean: `0x4a033e0`, `0x4900af8`, `0x4900af8` (duplicate), `0x4953990`.
  The reference `detect_scan` has `AddressOfCallBacks = 0` and no VMP callback. In the dumps the original `.text` callbacks decode to normal TLS callback code (`cmp edx,3/2/1; test edx,edx; ...`), confirming `.text` restore; the VMP callback's code remains in vmp2.
- **Load config (High):** both samples' load configs are **sanitized identically** (`md5 cf6e70cacaaade637f89e9a98e482f33`, identical bytes packed vs dump). `Size=0x140`; only bytes at offsets `0x0/0x1` (`0x0140`) and `0x91` (`0x08` → `GuardFlags=0x800`) are nonzero; `SecurityCookie=0`, CF check/dispatch/table pointers all 0. Reference `detect_scan`: `GuardFlags=0x100`, `SecurityCookie=0x140122d00`, check/dispatch pointers and guard table fields populated. So the samples' load config leaks no CFG table and no cookie; `0x800` means `IMAGE_GUARD_SECURITY_COOKIE_UNUSED`.
- **Exception directory (High):** in-place `.pdata` is packed raw-zero and stays VMP-mutated at runtime. The authoritative table is relocated into vmp2:
  - Anti `0xb71ca80` size `0x220ed8`: 185,127 `.text` + 842 vmp0 (`.W@l`) + 33 vmp2 (`.I7H`) = 186,002.
  - Ocean `0xcc43c60` size `0x1da8f4`: 161,108 `.text` + 842 vmp0 (`.L^R`) + 33 vmp2 (`./?n`) = 161,983.
  Both add exactly **875 VMP entries** (842 + 33), versus the reference's 873 (840 + 33) and far above pack-only controls (32). This is the same full-runtime VMP exception footprint as the reference. `N*12` exactly equals the original `.pdata` VirtualSize (`0x21e5d4` / `0x1d7ff0`), so the first N records are the original RUNTIME_FUNCTION table.

### 1.4 Imports and exports (packed)

- **Decoy imports:** one API per DLL (kernel32 has two: `GetVersionExA/W`), matching the reference's VMP Import Protection pattern. Anti 24 DLLs/25 funcs, Ocean 26 DLLs/27 funcs. Ocean additionally decoys `gdi32!GetDeviceCaps` and `setupapi!SetupDiDestroyDeviceInfoList`; C-runtime decoys differ (`__strncnt`/`_Getdays` in Ocean vs `_isctype_l`/`_difftime64` in Anti). Shared decoys include `wintrust!CryptCATAdminAcquireContext`, `d3d11!D3D11CreateDevice`, `d3dcompiler_47!D3DCompile`, `advapi32!AdjustTokenPrivileges`, `user32!CloseClipboard`, `shell32!ShellExecuteW`, `ntdll!NtReadFile`, `bcryptprimitives!ProcessPrng`, `api-ms-win-core-synch-l1-2-0!WaitOnAddress`.
- **Exports (packed):** both have the **same 53 export names** (DLL name `a.out.exe`, base 1, 53 funcs / 53 names), all pointing into original `.text`; the reference had no exports. 5 core (`DMPUTILS_START`, `DMPUTILS_START_VERBOSE`, `MARCHSIMPSON`, `ScanProcessToJson`, `TENGOELAVALDELTRAP`), 9 SQLite trampolines, 24 YARA-style callbacks, 10 golua bridges, 5 ImGui helpers. The export tables are plaintext in vmp2. Full lists: `layout.log`, `Compare\exports_compare.tsv`.
- **Resources:** 56 entries per sample, all payloads byte-identical across the two samples; `.rsrc` itself is plaintext and byte-identical packed vs dump (Anti md5 `2e3d35bc...`, Ocean `febde840...`). Not protected by VMP.
- **Differences vs reference:** reference is a smaller non-Go binary (no exports, no original TLS callbacks, 2,516 `.text` functions); the samples are Go+cgo builds (Go build-info marker in `.data`, Go/YARA/Lua/SQLite strings) with much larger `.text/.rdata/.data`, original `.tls` section, duplicate read-only `.text` section in Ocean, and 185k/161k functions. Family/template markers (vmp2 chars, 842+33 VMP exception entries, 256-handler VM, TLS-callback shape) match 3.12.x reference output.

---

## 2. Static emulator rebuild quality audit

Dumps audited: `VMP\out\AntiSSTool_vmplazy.exe` (161,329,152 bytes, SHA-256 `6bb270ea7db7c978f22051002e05ecde382e5875d002e93a8171173d4399424f`) and `VMP\out\Ocean_vmplazy.exe` (183,086,592 bytes, SHA-256 `a734fd648a79b3a2ec92fcbe8c9ba81111584bd4c540c84e9882a6c9427f80a2`). Evidence: `dump_audit.log` / `dump_audit.json` (`audit_dump_rebuild.py`).

### 2.1 Section-level scorecard

| Item | AntiSSTool dump | Ocean dump | Verdict |
|---|---|---|---|
| `.text` | raw `0x400`+`0x4e38c00` = VS rounded; ent 6.5691; md5 `8ec76648...` | raw `0x400`+`0x4aabc00`; ent 6.5374; md5 `29673c62...` | **Restored (High)**. 16.82M / 17.01M instructions decoded, only 459/482 data/alignment gaps (`VMP\out\*_unpacked_analysis.json`). All original `.pdata` records resolve inside it. |
| `.rdata` | raw `0x2226c00`; ent 4.8906; md5 `c39bcbc0...` | raw `0x317d000`; ent 6.4991; md5 `46abe24f...` | **Restored (High)**. Every original-function UNWIND_INFO record (185,127 / 161,108) validated in restored `.rdata`; table below. |
| `.data` | raw trimmed to `0x39d600` vs VS `0x241fde8`; ent 5.3342 | raw trimmed to `0x436600` vs VS `0x24e8978`; ent 5.9353 | **Restored (High)**. Zero-tail not materialized on disk (normal zero-fill); Go build-info marker present at data head. |
| `.pdata` | ent 7.9974, md5 `7ac474db...`, 0 / 185,127 records equal relocated table; first triples random (e.g. `ffc49470 3aaf3aea 8cc75f10`) | ent 7.9977, md5 `509d2c0d...`, 0 / 161,108 match | **NOT restored (High)**. Still VMP-mutated. Dumps rely on relocated table in vmp2. |
| Relocated EXCEPTION dir | RVA `0xb71ca80` size `0x220ed8`, bytes identical packed vs dump (md5 `a6c14019be89036e49b2b634fd37b12e`) | RVA `0xcc43c60` size `0x1da8f4`, bytes identical (md5 `a1d4436bce2e4a1f1508f15b354f1da4`) | **Intact & valid (High)**. See §2.2. |
| `.rsrc` | md5 `2e3d35bc...` identical packed | md5 `febde840...` identical packed | **Intact (High)**. |
| vmp0 `.W@l` / `.L^R` | raw `0x159a00`, ent 7.0567 | raw `0x171800`, ent 7.0677 | **Populated (High)** — VMP runtime hand-written section restored at runtime. |
| vmp2 `.I7H` / `./?n` | md5 `128b3ea03b51c98f593334e16ee325f2` **equals packed section** | md5 `1ab2d275190ec9e6d879b9954639572f` **equals packed** | Loader section unchanged from packed file (High). |
| `.heapdmp` | VA `0xb9a3000`, VS `0x1a8`, raw `0x991c200` | VA `0xce84000`, VS `0x1a8`, raw `0xadccc00` | Tool-appended heap snapshot (RW). |
| `.idata` | VA `0xb9a4000`, VS `0x55fe`, raw `0x991c400`, chars `0xe0000040` (**RWX**) | VA `0xce85000`, VS `0x6556`, raw `0xadcce00`, chars `0xe0000040` (**RWX**) | Tool-appended reconstructed imports (High). |
| `.devirt` | VA `0xb9aa000`, VS `0xb940a`, raw `0x9921a00`, chars `0x40000040` | VA `0xce8c000`, VS `0xc7894`, raw `0xadd3400`, chars `0x40000040` | Tool-appended synthetic export table + metadata (High; §2.5–2.6). |
| Header | EP still `0x9af33a8` (vmp2), checksum 0, SizeOfImage `0xba64000`, 12 secs, table end `0x360` (4 free slots) | EP still `0xb7b59d3` (vmp2), checksum 0, SizeOfImage `0xcf54000`, 13 secs, table end `0x388` (3 free slots) | **Not a runnable cleaned PE (High)**; authenticode/overlay stripped, EP not fixed. |

### 2.2 Relocated exception table validation (High)

Validated every `.text` record (`BeginAddress < EndAddress`, unique begins, no overlaps, every `UNWIND_INFO` version 1, chain targets valid, unwind RVAs all in `.rdata`; all records count exactly matches `.pdata` VS/12):

| Metric | AntiSSTool | Ocean |
|---|---:|---:|
| `.text` records | 185,127 | 161,108 |
| `begin<end`, unique, non-overlapping | 185,127 | 161,108 |
| UNWIND_INFO valid | 185,127 / 185,127 | 161,108 / 161,108 |
| version | 1 (all) | 1 (all) |
| flags 0 / 1 / 2 / 3 / 4 (`CHAININFO` included) | 175,886 / 3 / 27 / 8,999 / 212 | 150,432 / 11 / 291 / 9,941 / 433 |
| `unwind_rva` section | `.rdata` (all) | `.rdata` (all) |
| vmp0 / vmp2 records | 842 / 33 | 842 / 33 |

This is strong independent evidence that both `.rdata` and the relocated exception table are faithfully restored. It also shows the **only** exception-table defect is that it was left in vmp2 instead of copied back into `.pdata` (unlike the reference `target_OEP_clean.exe`, where `build_clean_oep.py` copied the first N entries to `.pdata` and repointed the directory).

### 2.3 Rebuilt imports: valid structure, catalog caveat, overlap caveat

- **Counts:** Anti 502 functions across 24 DLLs (import dir `0xb9a4000`, size `0x1f4`); Ocean 588 across 26 DLLs (dir `0xce85000`, size `0x21c`). Kernel32 236/277, CRT sets, advapi32 11/12, user32 8/10, wintrust 7/7, ntdll 3/3, setupapi 0/6, gdi32 0/1, etc. Compare reference: 254 across 11 DLLs.
- **IAT slots are unbound hint/name RVAs, not emulator addresses (High):** all 502/588 FirstThunk qwords point into `.idata` at `IMAGE_IMPORT_BY_NAME` entries (e.g. Anti slot `0xb9a4350 → 0xb9a4202` = hint `0x0000` + `"AdjustTokenPrivileges"`; Ocean `0xce85390 → 0xce8522a`). This is a normal on-disk, loader-bindable import layout; the OS loader would overwrite them on load. No zero or `0x7ffa...` qwords are stored in the file. `.idata` also holds `FF 25` import thunks (e.g. Ocean RVA `0xce8b140`: `jmp qword [rip-0x1e16]` → IAT slot `0xce89330`).
- **WaitOnAddress catalog gap — status: tooling gap only; already resolved in these dumps (High).** The *stock* tool catalog (`detect_scan_analysis\subagent_protector\tools_github\vmp-lazy-unpack\catalog\catalog.json`) has no `api_sets["api-ms-win-core-synch-l1-2-0.dll"]` key (846 api-set entries), which is why `Compare\tool_readiness_static.log` reports `missing: [('api-ms-win-core-synch-l1-2-0.dll', None, 'WaitOnAddress')]`. `kernelbase.dll` in that catalog does export `WaitOnAddress` (ordinal 1941). The local catalog used for the dump run (`ocean_reverse\VMP\catalog\catalog.json`, 847 api-set entries) adds `api-ms-win-core-synch-l1-2-0.dll → kernelbase.dll`. Consequently both `.imports.json` files contain resolved entries: `WaitOnAddress` IAT `0xb9a4430` / `0xce85478`, `runtime_address 0x7ffa00247940` (plus `WakeByAddressSingle/All`), and the rebuilt IAT slot points to hint/name `"WaitOnAddress"`. Re-running with the stock catalog would reintroduce the gap.
- **Ocean `GetLastError` overlap — benign false positive; skip is correct (High).**
  - Patch group logged in `Ocean_vmplazy_diag.log`: accepted 6-byte `EncodedWrapper` call at VA `0x1435806e0` (RVA `0x35806e0`, file off `0x357fae0`) for `advapi32!AdjustTokenPrivileges`, old bytes `e80a00ec064a` → new `ff15aa4c9009`; rejected 7-byte `Reference` at VA `0x1435806e5` (RVA `0x35806e5`) for `kernel32!GetLastError`, which starts one byte before the first call ends (misaligned decode across the call's last displacement byte + the following `ff 15`).
  - Dump bytes at RVA `0x35806e0`: `ff 15 aa 4c 90 09 | ff 15 7c 9e 43 04 | 83 f8 00 0f 94 c0 ...` → `call qword [rip+0x9904caa]` (target RVA `0xce85390` = `advapi32!AdjustTokenPrivileges` IAT), then `call qword [rip+0x4439e7c]` (target RVA `0x79ba568` in `.rdata`, holding `0x14ce8b140`), then `cmp eax,0; sete al; and al,1; movzx eax,al; ...`.
  - `.rdata[0x79ba568] = 0x14ce8b140` → RVA `0xce8b140` in `.idata`: `ff 25 ea e1 ff ff` = `jmp qword [rip-0x1e16]` → IAT slot `0xce89330`, which `Ocean_vmplazy.exe.imports.json` maps to `kernel32.dll!GetLastError` (`runtime_address 0x7ffa02442920`).
  - Therefore GetLastError is still correctly reachable through the data-pointer/thunk path; the dropped patch was a false double-patch, and the fall-through disassembly from `0x35806e6` is coherent native code inside `.pdata` function `0x3580620..0x3580717`. No missing import results. (The local `imports\rebuild.rs:491-508` filter that skips patches inside a prior instruction is safe for this case; keep it, and programmatically assert disassembly coherence afterward.)

### 2.4 TLS callbacks skipped by the emulator (High)

`vmp-lazy-unpack` calls `windows::bit32::process::initialize_tls` only under `if arch.bits == 32` (`source\run.rs:408-410`); the 64-bit path never invokes TLS callbacks, and the trace has no TLS events. Impact: the VMP index-0 TLS callback (`0x9a68517` / `0xb8323fe`) and the original `.text` TLS callbacks were not executed during dump generation. `.tls`/`.data` were restored as data by the loader, but thread/TLS side effects and any callback-driven initialization are absent from emulator state. For static analysis this is acceptable; for dynamic fidelity, any live validation must let TLS callbacks run in a controlled environment.

### 2.5 The 56-entry rebuilt export table — extras are reconstruction artifacts (High)

`export` facts from `dump_audit.log`:

| | Anti | Ocean |
|---|---|---|
| packed export dir | RVA `0x982b790`, size `0x61b`, section `.I7H`, dll `a.out.exe`, base 1, 53 funcs / 53 names | RVA `0xb836f50`, size `0x61b`, section `./?n`, same 53 names |
| dump export dir | RVA `0xb9aa000`, size `0x664`, section `.devirt`, 56 funcs / 56 names | RVA `0xce8c000`, size `0x664`, section `.devirt`, 56 funcs / 56 names |
| common with packed | 53, **names, RVAs and ordinals all equal** | 53, all equal |
| only in dump | `meta_checksum_bytes` (ord 56, RVA `0xb9aa928`), `meta_cpuid` (ord 55, RVA `0xb9aa684`), `meta_winver` (ord 54, RVA `0xb9aa664`) | same names/ordinals, RVAs `0xce8c928`, `0xce8c684`, `0xce8c664` |
| only in packed | none | none |

All three extras point **inside `.devirt`** (not `.text`) and just past the export-directory RVA range (`dir RVA + 0x664` = start of metadata payload):
- `meta_winver` = 8 u32 `[10, 0, 26200, 2, 0, 0, 1, 256]` (Windows 10.0 build 26200, platform 2, product type 1, suite mask `0x100`) — identical both dumps.
- `meta_cpuid` = count `28` plus 28 × 24-byte `{leaf, subleaf, eax, ebx, ecx, edx}` records (first leaf 0 returns vendor `"GenuineIntel"`-style data) — emulator CPUID snapshot.
- `meta_checksum_bytes` = patch count **62,691** (Anti) / **67,522** (Ocean), exactly the "resolutions" counts logged by the tool, followed by `{rva, len, old_bytes}` records (first record RVA `0x105e`, len 4).

Source proof: the locally patched unpacker's `source\metadata.rs:16-19, 80-163, 165-189` defines `SECTION_NAME = ".devirt"`, the three `meta_*` names, builds a new export table containing the original entries **plus** these three, appends it to the rebuilt image, and **repoints `IMAGE_DIRECTORY_ENTRY_EXPORT` to `.devirt`** (`metadata.rs:186-188`); `source\run.rs:351` calls `metadata::append`. The stock packed files contain no such exports, and the loader-restored vmp2 bytes (which still hold the authentic 53-entry export table at packed RVA) are unchanged. **Verdict: not genuine runtime-restored exports; they are diagnostics injected by vmp-lazy-unpack. Do not treat them as application exports or ABI.** (Filter `meta_*`, or repoint EXPORT to the authentic vmp2 table: RVA `0x982b790` / `0xb836f50`, size `0x61b`.)

### 2.6 Other rebuild defects / caveats

- **Entry point not fixed (High):** both dumps still have the packed VMP EP in vmp2. The emulator stopped at the first restored-vmp0 entry (Anti `0x96c2208`, Ocean `0xa30e208`, both `vmp0+0x21208`, `at_pe_entry=false`), which is VMP runtime, not OEP. An OEP scan for the reference MSVC `mainCRTStartup` shape (`sub rsp,28h; call ...; add rsp,28h; jmp ...`) over restored `.text` found 195 (Anti) and 205 (Ocean) `sub rsp,0x28; call` candidates and **0** with the `mainCRTStartup` tail/security-cookie shape — consistent with Go+cgo where that pattern does not apply. True OEP remains unrecovered in the dumps.
- **Checksum cleared, Security dir stripped (High):** dump checksum 0 and no overlay; if a clean PE is produced, recompute checksum and decide certificate policy.
- **Section-table headroom (High):** `SizeOfHeaders=0x400`; table currently ends at `0x360` (Anti, 4 free slots) / `0x388` (Ocean, 3 free slots). Any further appended sections require extending headers/file alignment.
- **`.idata` is RWX (`0xe0000040`)** — harmless for an analysis artifact but should not survive into anything shipped.
- **`.devirt` exposes host/emulator metadata and every import patch's original bytes** — strip before sharing externally or treat as analysis-only.

---

## 3. Are any user functions virtualized/mutated? (two functions per sample)

Scan basis: every original `.text` RUNTIME_FUNCTION (185,127 Anti / 161,108 Ocean) disassembled; only **2 functions per sample** contain direct CALL/JMP into vmp0 (`.W@l` / `.L^R`): 12 branches (2 + 10) Anti, 8 branches (3 + 5) Ocean. No function branches into vmp2; all 53 exports begin in `.text` (only `TENGOELAVALDELTRAP` starts with a rel32 `jmp`, to `.text` RVA `0x4e38a70` Anti / `0x4aac0c0` Ocean, not VMP). Evidence: `vmp_branches.log` / `vmp_branches.json` (`disasm_vmp_branches.py`), `VMP\out\*_unpacked_analysis.json`.

Extended branch census (raw byte scan of the two bodies, includes Jcc into vmp0):

| Function | Anti branches into vmp0 | Ocean branches into vmp0 |
|---|---|---|
| `.text` function #0 at RVA `0x1000` (30 bytes, `0x1000..0x101e`) | 2 CALLs (`0x100e→0x975e275`, `0x1019→0x977a506`) | 3 CALLs (`0x1005→0xa446d6a`, `0x100f→0xa39457f`, `0x1018→0xa44b3f4`) |
| 346-byte function `0x4d37be0` (Anti) / `0x49539b0` (Ocean) | 10 CALLs + 6 Jcc candidates = 16 hits | 5 CALLs + 4 Jcc candidates = 9 hits |
| **Total control transfers into vmp0** | **12 CALL + 6 Jcc = 18** | **8 CALL + 4 Jcc = 12** |

All targets lie in vmp0 (`.W@l` `0x96a1000..0x97faa00`; `.L^R` `0xa2ed000..0xa45e800`). Jcc counts come from a raw `0F 8x rel32` scan of obfuscated bytes; because the bodies are not linearly decodable throughout, treat Jcc counts as candidate branches, while CALL counts match the linear analysis.

### 3.1 Function A — RVA `0x1000` (both samples, 30 bytes, first `.text` `.pdata` record)

- `.pdata`: `0x1000..0x101e`, unwind `0x6e27f28` (Anti) / `0x79bdbe8` (Ocean); UNWIND_INFO identical in both: version 1, flags=1 (EHANDLER), prolog size 4, one code `04 42` (`UWOP_ALLOC_SMALL` = `sub rsp,0x28` at offset 4, plus handler) — original code was a small function with a 0x28 stack frame and an exception handler. Next `.pdata` function `0x1020..0x139b` is ordinary native code (`push r15..rbx; sub rsp,0x38; ... gs:[0x30] ...`).
- Restored bytes (Ocean): `c2 10 00 c3 cc e8 60 5d 44 0a 48 8d 64 24 28 e8 6b 35 39 0a c3 c3 c3 cc e8 d7 a3 44 0a c3` → `ret 0x10; ret; int3; call vmp; lea rsp,[rsp+0x28]; call vmp; ret; ret; ret; int3; call vmp; ret`.
- Restored bytes (Anti): `c3 c3 c3 c3 cc 48 c1 ac 14 6a ff 03 84 77 e8 62 d2 75 09 c2 08 00 c3 cc 53 e8 e8 94 77 09` → four `ret`s, `int3`, junk `shr qword [rsp+rdx-0x7bfc0096],0x77`, `call vmp`, `ret 8`, `ret`, `int3`, `push rbx`, `call vmp`.
- Go pclntab note (**Low** confidence due to known garble-mangled pclntab fields): prior parse lists table entry #0 at RVA `0x1000` with obfuscated names `DuX6WIO.P5jGdL29Ci` (Anti) / `F2hJck6KprOQ.AsiuzKxr` (Ocean). No rel32 call/jmp xref and no `.rdata` absolute pointer to `0x1000` was found.
- **Verdict (High):** the original 30-byte function body is gone, replaced by VMP stub/junk bytes that call into vmp0 multiple times. It is a protected function at the start of `.text`; whether it was the original entry shim cannot be proven from the dump, and it must **not** be assumed to be the OEP.

### 3.2 Function B — RVA `0x4d37be0` (Anti) / `0x49539b0` (Ocean), 346 bytes (`0x15a`)

- Immediately follows the last original TLS callback (`0x4d37bc0` / `0x4953990`, an 18-byte `cmp edx,3; je ...; test edx,edx; je ...; ret` stub jumping to a normal `.text` TLS-init routine at `0x4dc3340` / `0x4a088b0`). `.pdata`: Anti `0x4d37be0..0x4d37d3a` (idx 182496, unwind `0x704c1c4`); Ocean `0x49539b0..0x4953b0a` (idx 157499, unwind `0x7c0f094`).
- UNWIND_INFO is byte-identical in both samples: version 1, flags 0, prolog 7, codes `0732 0330 0270 0160` → `push rsi; push rdi; push rbx; sub rsp,0x20` (a normal MSVC C/C++ frame). Not present in Go pclntab; no rel32 call/jmp xref in `.text`, no `.rdata` absolute pointer found.
- Body is heavily obfuscated: linear disassembly cannot cover it (Ocean decodes 66 instructions with junk; Anti stops after 1 instruction). Branch sites into vmp0:
  - **Anti** CALLs at function offsets `0x00, 0x28, 0x4b, 0x63, 0x71, 0xa4, 0xb0, 0xbd, 0xfd, 0x153` → targets `0x9793738, 0x977858a, 0x977fd4a, 0x97d2cac, 0x96b3c6e, 0x97704b5, 0x979e8b6, 0x97ec826, 0x97df03c, 0x97d380e`; Jcc candidates at offsets `0x86, 0x95, 0x9b, 0xdc, 0x11b, 0x13e` → `0x976bd26, 0x96c001e, 0x96f3241, 0x97cb34f, 0x96b41f3, 0x978aa07`.
  - **Ocean** CALLs at offsets `0xb1, 0xe1, 0xef, 0x14c, 0x151` → targets `0xa346b84, 0xa358bed, 0xa41b372, 0xa3f9387, 0xa3e9b94`; Jcc candidates at offsets `0x0, 0x1f, 0x63, 0xab` → `0xa36fe34, 0xa2f514d, 0xa2fda7e, 0xa4408a0`.
- **What the VMP branches do (High for code shape, Medium for mode):** target bytes are VMP-obfuscated runtime code, not imports:
  - Ocean `0xa39457f`: `call $+5; call $+5; jmp $+5; mov [rsp+8],rdx; pop rdx; lea rdx,[rdx+0x15]; jmp rdx` — position-independent computed-jump VM/relay entry.
  - Ocean `0xa446d6a`: `jns <vmp0>; or word [rsp+0x60],0xb781; push [rsp+0xb8]; popfq; lea rsp,[rsp+0xd8]; ret` — opaque conditional branch + stack/flag restore + return.
  - Ocean `0xa44b3f4`: `push [rsp+8]; popfq; lea rsp,[rsp+0x18]; ret` — short stack/flag restore-return helper.
  - Anti examples: `0x975e275` `shr rdx,0x93; xor word [rsp+rdx-0xf5f],dx; lea rcx,...; ...`; `0x977a506` `mov rbx,[rsp+0x10]; push rdx; pushfq; movabs rdx,...; sub dl,...; jb <vmp0>; ...`; `0x9793738` `mov [rsp+0x10],rdx; ...; call 0x97c101a; jns ...; jl ...; call 0x97dc2d6; ...` — handler/obfuscation stubs using flags, stack shuffles, opaque Jcc and nested calls inside vmp0; control returns to the `.text` callsite.
  - None of the examined targets resolves to a Win32 import slot or a simple native thunk; they are all inside vmp0 and continue the obfuscated code.
- **Verdict:** Function B is a VMP-protected (mutated and/or virtualized) C/C++ function; native logic is not recoverable from the dump. Identical unwind metadata across the two samples indicates the same original source function was protected in both builds.

### 3.3 Implications for 1:1 replication

- **No broad virtualization (High):** 161,106 / 161,108 (Ocean) and 185,125 / 185,127 (Anti) functions are normal native code with no VMP branches; all 53 exports point to native `.text`; restored `.rdata` / data / resources are available. Only **2 functions / 376 bytes of `.text`** per sample (30 + 346) are VMP-transformed, plus the VMP loader/runtime sections themselves.
- **Exact source recovery of the two protected functions is not possible from these dumps (High).** They must be treated as black boxes for a clean-room 1:1 replication: derive their observable behavior from controlled dynamic instrumentation in an isolated VM (entry/exit, register/memory effects, return values, callers) rather than from static `.text`.
- **Mode label:** evidence (native instructions interleaved with helper CALLs/Jcc into vmp0 that return to the callsite) fits VMP mutation/inline-protection at least as well as classic whole-function VM entry; distinguishing Mutation vs Virtualization needs deeper VM-handler analysis and does not change the replication guidance. Confidence **Medium** on the label, **High** that the code is VMP-transformed and unrecoverable statically.
- Go symbol names are garble-obfuscated and the Go pclntab parse carries caveats; 1:1 behavioral replication should rely on the native/Go code and data recovered in `Unpacked\`, not on original symbol names.

---

## 4. Protector runtime trace review (anti-debug / anti-VM / self-integrity)

Source: existing verbose traces in `VMP\out\*_trace_summary.json` / `*_trace_events.jsonl` (from the emulated loader run up to first vmp0 entry), digested by `trace_digest.py` (`trace_digest.log`, `trace_digest.json`). Scope note: these traces cover only the **VMP loader runtime**, not the application post-OEP, and exclude TLS callbacks.

### 4.1 Common behavior (both samples)

| Category | Syscall / stub | Observed details (RVA of callsite) |
|---|---|---|
| Clean ntdll bootstrap | `kernel32!HeapAlloc(424)`, `ntdll!ZwOpenSection("\\KnownDlls\\ntdll.dll")`, `ZwMapViewOfSection` (ntdll, size 2,519,040, image=true), `ZwUnmapViewOfSection`, `ZwClose` | Anti ic 591–595; Ocean ic 637–641 |
| Instrumentation-callback anti-debug | `NtSetInformationProcess` class **40** (ProcessInstrumentationCallback), once, input len 16 | Anti RVA `0x9c2bb21`; Ocean `0xa461d2b` |
| Kernel anti-debug driver probe | `NtOpenFile("\\??\\TitanHide")` → `0xC0000034` (not found) | Anti `0x9c1988a`; Ocean `0xa63a42b` |
| Debug-port / debug-object probes | `NtQueryInformationProcess` class **7** ×2 (one early, one late), class **30** ×4 including malformed probes (return-length ptr `0x1`, `output_length=0`, output length 8 at odd address) | Anti RVAs `0x9c2bb21`, `0x9838be1`, `0x9aedda6`, `0x9c2bb21`, `0x980fca9`; Ocean `0xa6496e9`, `0xb62d366`, `0xa642d04`, `0xcc2c5e1`, `0xb7b16e2`, `0xb7b16e2` |
| Debug object handle test | `NtCreateDebugObject` (handle 8193) → `NtQueryObject(ObjectTypeInformation=2)` ×3 → `NtClose(8193)`; also `NtClose` on 8194/8195 later | Anti `0x9aedda6`, `0x983c8be`, `0x9aedda6`, `0x983736a`; Ocean `0xb7af9f7`, `0xa63a42b`, `0xa6496e9` |
| Thread-hide probes | `NtSetInformationThread` class **17** ×2, `NtQueryInformationThread` class 17 ×1 | Anti `0xaf0bc6f`, `0x9a8dd8a`, `0x9838be1`; Ocean `0xb5c11c8`, `0xb7af9f7` |
| Kernel debugger check | `NtQuerySystemInformation` class **35** (SystemKernelDebuggerInformation), output len 2 | Anti `0x9c2bb21`; Ocean `0xa461d2b` |
| Module probes | `GetModuleHandleA("wintrust.dll")` → non-null; **Ocean only:** `GetModuleHandleA("sbiedll.dll")` → 0 (Sandboxie probe) | Anti `0x7ff8c2242a70`; Ocean `0x7ff8c2442a70` (×2, result `0` for sbiedll) |
| Invalid-handle anti-debug probe | `ntdll!ZwClose(0xDEADC0DE)` → `0xC0000008` (STATUS_INVALID_HANDLE) | Anti ic 1151; Ocean ic 1236 |
| TF single-step + CPUID probes | `single_step_dispatch` / `single_step_unwind` and CPUID leaf 1 (emulated eax `0x306c4`, ebx `0x800`, ecx `0x4ed82203`, edx `0x78bfbfd`) | Anti 1 dispatch+unwind at RVA `0xaf107a2` (target IP `0xaf107ad`) + 1 CPUID at `0x9a9fea4`; Ocean 3 at `0xb7beb51/0xb7beb7b/0xb7bebbf` + 3 CPUID at `0xb7ddcf1/0xb7bebbd/0xb8277c9` |
| Anti-VM firmware/SMBIOS | `NtQuerySystemInformation` class **76** (SystemFirmwareTableInformation), provider signatures `0x4649524d` ("FIRM") and `0x52534d42` ("RSMB"), actions 0/1, lengths 16/20/104, results `0xC0000002` / `0xC000000D` / 0 | **Ocean only:** 5 calls (ic 1258–1260), RVAs `0xa63a42b`, `0xb5c11c8`, `0xa461d2b`, `0xa6496e9` |
| Self-integrity / own-image map | `NtOpenFile("\\??\\<own exe path>")` → `NtCreateSection` → `NtMapViewOfSection` (Anti 35,287,040 bytes; Ocean 44,199,936 bytes) → `NtUnmapViewOfSection` → `NtClose` | Anti `0xaf0bc6f`, `0x9a75556`, `0x9838be1`; Ocean `0xb7af9f7`, `0xa461d2b`, `0xa6496e9` |
| Page-protection changes | `NtProtectVirtualMemory` ×5 (Anti) / ×6 (Ocean) | Anti `0x9c2bb21`; Ocean `0xb5c11c8` |
| Unpack buffers | `HeapAlloc(15980)` + `HeapFree` after anti-debug stage; large write phase reaches restored vmp0 | Anti written pages 30,584; Ocean 33,708 |
| Affinity/timing tail | `ZwDelayExecution` once; `ZwSetInformationThread` class **4** (ThreadAffinityMask) twice — mask `0x1` ok, then mask `0x7331` → `0xC000000D` invalid | Anti ic 1179–1180; Ocean ic 1804–1805 |
| Stop event | `emulation_reached_unpacked_entry` at vmp0+0x21208 (Anti RVA `0x96c2208`, Ocean `0xa30e208`), `at_pe_entry=false` | Not OEP |

Counts: Anti 49 non-PEB events (17 import_stub, 28 syscall, 1 cpuid, 1 dispatch, 1 unwind, 1 stop; 39 PEB reads); Ocean 66 non-PEB events (22 import_stub, 34 syscall, 3 cpuid, 3 dispatch, 3 unwind, 1 stop; 47 PEB reads).

### 4.2 What this implies for offline validation

- The traces confirm an active **anti-debug + anti-VM + self-integrity** VMP runtime, not pack-only. They also show environment-specific probes (Ocean's extra firmware-table queries and `sbiedll.dll` check) firing during loader execution.
- The rebuilt dumps still contain the VMP loader/vmp0 runtime and the VMP-added TLS callback; running such a dump natively under a debugger/hypervisor would re-enter those checks and the `ExitProcess(0xDEADC0DE)` branch (as `vmpstatic_v2` hit). Any live validation must use an isolated, snapshot-backed VM with the debugger/VM concealment the protection expects (or better, do behavioral black-box testing on a clean reimplementation, not on the dump).
- Because the emulator stopped at first vmp0 entry, did not run TLS callbacks, and `NtProtectVirtualMemory` etc. were modelled, the dump state is a **loader snapshot before OEP**, not a post-initialization process image. Do not infer OEP-time `.data`/TLS state or app anti-debug behavior from it.
- For emulator-based re-validation of the rebuild: (1) emulate from packed EP and record the eventual transfer from vmp0 to original `.text` to recover the true OEP; (2) emulate TLS callbacks explicitly; (3) keep the local catalog mapping; (4) re-run the overlap filter and assert resulting call-site disassembly; (5) compare recovered imports against `.imports.json` and exception table against relocated entries.

---

## 5. Actionable recommendations

1. **Do not execute the rebuilt dumps on the host** (High). They are untrusted analysis artifacts: header EP still points to the packed VMP loader, checksum 0, Security directory stripped, `.idata` RWX, `.devirt` synthetic exports, `.pdata` garbage, and TLS callbacks were never run.
2. **Fix exception metadata before any clean PE use**: copy the first `N*12` bytes (`N=185,127` Anti / `161,108` Ocean) from the relocated table (RVA `0xb71ca80` / `0xcc43c60`) into raw `.pdata` (RVA `0x9481000` / `0xa113000`), set the EXCEPTION directory to `.pdata` (RVA + size `N*12` = `0x21e5d4` / `0x1d7ff0`), mirroring `target_OEP_clean.exe`'s `build_clean_oep.py`. All unwind targets are in `.rdata`, so no VMP-section pointer is needed for original functions.
3. **Fix the export directory**: either repoint EXPORT to the authentic 53-entry table still intact in vmp2 (Anti RVA `0x982b790`, Ocean `0xb836f50`, size `0x61b`) or rebuild a 53-entry table and drop `.devirt`. Never expose `meta_winver` / `meta_cpuid` / `meta_checksum_bytes` as exports.
4. **Recover the true OEP in isolated emulation or VM** (not by reusing the MSVC `mainCRTStartup` pattern; none matched among 195/205 candidates). Until then keep the dumps analysis-only and never treat the header EP as OEP. Leaving `.pdata` restored but EP unrecovered is fine for static work.
5. **Keep the local catalog fix** (api-set `api-ms-win-core-synch-l1-2-0.dll → kernelbase.dll`) if re-running `vmp-lazy-unpack`; document that stock catalog lacks the mapping. WaitOnAddress is already resolved in both current dumps.
6. **Keep the SKIP OVERLAP filter** and add an automated post-check: for each retained patch, disassemble from the instruction after the patch and confirm valid instruction boundaries; the skipped Ocean candidate at RVA `0x35806e5` is a confirmed false positive and `kernel32!GetLastError` is still reached via `.rdata` pointer → `.idata` thunk → IAT slot `0xce89330`.
7. **Strip `.devirt` and `.heapdmp` (or keep them separate) from any shareable clean build**; they contain emulator CPUID/winver snapshots, every import patch's old bytes, and host-run metadata. Also normalize `.idata` characteristics from `0xe0000040` and recompute checksum if producing a new PE.
8. **If native-fidelity validation is required, do it only inside an isolated VM**: run original samples (not dumps) or a properly cleaned rebuild (OEP fixed, `.pdata`/exports repaired, imports intact) with TLS callbacks executing; expect VMP anti-debug/anti-VM probes from §4 and design the VM to be inert to them. For 1:1 replication, get the two protected functions' behavior from controlled black-box experiments; everything else is statically recoverable.
9. **Section budget:** only 4 (Anti) / 3 (Ocean) section-header slots remain under `SizeOfHeaders=0x400`; extending headers is required before adding more sections.

---

## 6. Confidence summary

| Finding | Confidence |
|---|---|
| Both samples are VMProtect 3.12-family, Packed + Import Protection + full runtime, same template as `detect_scan`; resources unprotected | High |
| `.text/.rdata/.data` restored; `.rsrc` identical; vmp2 identical to packed; vmp0 populated | High |
| `.pdata` in-place still encrypted (0 matching records); relocated table intact and all 185,127/161,108 unwind records valid; dumps keep EXCEPTION dir in vmp2 | High |
| Dumps keep packed EP, checksum 0, stripped certificate, and are not clean/ready-to-run PE files | High |
| Rebuilt imports structurally valid (unbound hint/name IAT + thunks) | High |
| WaitOnAddress gap existed only in stock catalog; local catalog mapping resolved it and current dumps contain resolved WaitOnAddress | High |
| Ocean `GetLastError` overlap is a misaligned false positive; GetLastError remains reachable via `.rdata`→`.idata` thunk | High |
| 56-export tables contain 53 original authentic exports + 3 injected `.devirt` metadata exports; extras are reconstruction artifacts | High |
| TLS callbacks (VMP index-0 + originals) never ran under emulation (`run.rs:408-410`, 64-bit skips TLS init) | High |
| Only 2 `.text` functions per sample (RVA `0x1000`, `0x4d37be0`/`0x49539b0`) contain control flow into vmp0; both bodies are VMP-obfuscated and not original native code | High |
| Exact protected mode label (Mutation vs Virtualization) of those two functions | Medium |
| Original source/identity of the 346-byte function, and whether `0x1000` is an entry shim | Low |
| VMP loader behavior in traces (anti-debug/anti-VM/self-integrity) applies to runtime, not to post-OEP app logic | High |
| True OEP value | Unresolved in this audit |

---

## 7. Scripts and evidence index (all in `ocean_reverse\Compare2\`)

| File | Purpose |
|---|---|
| `audit_pe_layout.py` → `layout.log`, `layout.json` | Parses the two packed samples, two rebuilt dumps, and reference `detect_scan.exe`: headers, sections (entropy/md5), all 16 data directories, exports, imports, TLS raw + callback arrays, load config, exception groups/validity. |
| `audit_dump_rebuild.py` → `dump_audit.log`, `dump_audit.json` | Dump audit: packed-vs-dump export table diff, `.devirt` metadata record parsing (`meta_winver`/`meta_cpuid`/`meta_checksum_bytes`), section identity, `.pdata` vs relocated exception table, full UNWIND_INFO validation, TLS callback bytes, load-config identity, header state, OEP pattern scan, `.idata` descriptor/head, IAT slot contents, Ocean overlap-site disassembly, WaitOnAddress imports.json view. |
| `disasm_vmp_branches.py` → `vmp_branches.log`, `vmp_branches.json` | Disassembles both protected functions, TLS callbacks, `.text` TLS callback targets, core exports; follows VMP branch targets, computes rel32 xrefs and `.rdata` pointer refs. |
| `trace_digest.py` → `trace_digest.log`, `trace_digest.json` | Classifies and summarizes every non-PEB event in the two existing `VMP\out\*_trace_summary.json` files (anti-debug/anti-VM/self-integrity categories). |
| `REPORT.md` | This report. |

No sample or dump bytes were modified; no sample or rebuilt image was executed or emulated in producing this report; no network access was used.
