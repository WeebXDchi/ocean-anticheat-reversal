# AntiSSTool-I7J9S0X1.exe — Static Recon Report

Offline static analysis only. The sample was hashed, parsed, and disassembled as bytes. It was never executed, emulated, loaded, or transmitted. No network access was used.

## 1. Identity and hashes

| Field | Value |
|---|---|
| Path | `Downloads/AntiSSTool-I7J9S0X1.exe` |
| Size | 35,286,016 bytes (`0x21A6C00`) |
| MD5 | `3765d74f60619be7b687a43e42f1cb58` |
| SHA-1 | `e193576e0039673f449af462cf1ce723efc5d733` |
| SHA-256 | `ea8e9433310d43ef49b00e2e65529e66e71b408ade26ba7ed99823f07b227e99` |
| Imphash | `85c190772c178179e6a9db80f4aaa1a1` |
| Product | Ocean Anti-Cheat 1.0.0.0 (`ocean.exe`, `Ocean @ anticheat.ac`) |
| Signature | **None**. No certificate table, no overlay. |
| PE timestamp | `0` (zeroed) |
| Checksum | Stored `0`; computed `0x21b6b0e` (invalid) |

AntiSSTool is the smaller, unsigned sibling of `Ocean-I7J9S0X1.exe`. Both share identical version metadata, manifest, all 56 resource payloads, the same 53 export names, and the same protector layout/options.

## 2. PE layout

- Format: PE32+ AMD64 (`0x8664`), Windows GUI subsystem, linker 14.0.
- Image base: `0x140000000`.
- Entry point: RVA `0x9af33a8` (VA `0x149af33a8`), inside the packed VMP section `.I7H`.
- SizeOfImage: `0xb9a3000`.
- Section alignment `0x1000`, file alignment `0x200`, SizeOfHeaders `0x400`.
- DllCharacteristics `0x8120`: HIGH_ENTROPY_VA, NX_COMPAT, TERMINAL_SERVER_AWARE; no ASLR, no CFG, no guard flags.
- Rich header absent. No relocations (`RELOCS_STRIPPED`), no debug directory/PDB, no delay imports, no bound imports, no CLR.
- No overlay: largest raw section ends exactly at EOF.

### Sections

| # | Name | RVA | VirtualSize | Raw offset | Raw size | Chars | Entropy | Role |
|---|---|---|---:|---:|---:|---:|---|---:|---|
| 0 | `.text` | `0x1000` | `0x4e38ae6` | 0 | 0 | `0x60000020` RX | — | original code (packed) |
| 1 | `.rdata` | `0x4e3a000` | `0x2226b8c` | 0 | 0 | `0x40000040` R | — | original rodata (packed) |
| 2 | `.data` | `0x7061000` | `0x241fde8` | 0 | 0 | `0xc0000040` RW | — | original data (packed) |
| 3 | `.pdata` | `0x9481000` | `0x21e5d4` | 0 | 0 | `0x40000040` R | — | original exception data (packed) |
| 4 | `.tls` | `0x96a0000` | `0x791` | 0 | 0 | `0xc0000040` RW | — | original TLS template (packed) |
| 5 | `.W@l` | `0x96a1000` | `0x1598bb` | 0 | 0 | `0x60000020` RX | — | VMP runtime section, restored at runtime |
| 6 | `.a:$` | `0x97fb000` | `0x948` | `0x400` | `0xa00` | `0xc0000040` RW | 0.51 | VMP IAT/TLS metadata |
| 7 | `.I7H` | `0x97fc000` | `0x2141958` | `0xe00` | `0x2141a00` | `0x68000060` | 7.99 | VMP loader + packed image |
| 8 | `.rsrc` | `0xb93e000` | `0x643ac` | `0x2142800` | `0x64400` | `0x40000040` R | 7.95 | plaintext resources |

## 3. Data directories

| Directory | RVA | Size | Notes |
|---|---:|---:|---|
| Export | `0x982b790` | `0x61b` | DLL name `a.out.exe`, 53 named exports, ordinal base 1 |
| Import | `0x9a78b58` | `0x1f4` | 24 DLL descriptors |
| Resource | `0xb93e000` | `0x643ac` | 56 resource payloads |
| Exception | `0xb71ca80` | `0x220ed8` | 186,002 RUNTIME_FUNCTION entries |
| TLS | `0xb5e3488` | `0x28` | callbacks included below |
| Load Config | `0xb71c940` | `0x140` | sanitized VMP stub, GuardFlags `0x800` |
| IAT | `0x97fb000` | `0x190` | inside `.a:$` |

### Exception directory

| Group | Entries |
|---|---:|
| Original `.text` functions | 185,127 |
| VMP runtime in `.W@l` | 842 |
| VMP runtime in `.I7H` | 33 |
| **Total** | **186,002** |

VMP adds 875 entries beyond the original table (same 842 + 33 split seen in the VMProtect 3.12 `detect_scan.exe` reference). Original `.pdata` would contain 185,127 × 12 = `0x21e5d4` bytes, matching VirtualSize exactly.

### TLS

TLS callbacks (PE VA, RVA):

1. `0x149a68517` — RVA `0x9a68517` (VMP-added, inside `.I7H`)
2. `0x144499f70` — RVA `0x4499f70` (original `.text`)
3. `0x144dbde70` — RVA `0x4dbde70` (original `.text`)
4. `0x144d24f18` — RVA `0x4d24f18` (original `.text`, duplicated entry)
5. `0x144d24f18` — duplicate
6. `0x144d37bc0` — RVA `0x4d37bc0` (original `.text`)

TLS raw template range `0x97fb190..0x97fb918`, TLS index at RVA `0x947f240`.

## 4. Exports (53)

Export module name is **`a.out.exe`** (Go linker default). Full exact RVAs are in `Capabilities2/exports_full.tsv` and `Compare/exports_compare.tsv`.

- **Core 5:** `DMPUTILS_START` (`0x4d2f370`), `DMPUTILS_START_VERBOSE` (`0x4d2f380`), `MARCHSIMPSON` (`0x4d2f390`), `ScanProcessToJson` (`0x4d34b40`), `TENGOELAVALDELTRAP` (`0x4d2f730`; initial `jmp rel32` to `0x4e39870` in `.text`).
- **SQLite-style trampolines 9:** `authorizerTrampoline`, `callbackTrampoline`, `commitHookTrampoline`, `compareTrampoline`, `doneTrampoline`, `preUpdateHookTrampoline`, `rollbackHookTrampoline`, `stepTrampoline`, `updateHookTrampoline`.
- **YARA-style callbacks 24:** `compilerCallback`, `freeCallback`, `includeCallback`, `importCallback`, `ruleCallback`, `tagCallback`, `metadataCallback`, `patternCallback`, `matchCallback`, `onMatchingRule`, `slowestRulesCallback`, `scanCallbackFunc`, `streamRead`, `streamWrite`, `memoryBlockFetch`, `memoryBlockFetchNull`, `memoryBlockIteratorFirst`, `memoryBlockIteratorNext`, `memoryBlockIteratorFilesize`, `oyxGoOnRule`, `oyxGoOnTag`, `oyxGoOnMeta`, `oyxGoOnPattern`, `oyxGoOnMatch`.
- **Go/Lua bridge 10:** `go_panic_msghandler`, `golua_callallocf`, `golua_callgofunction`, `golua_callgohook`, `golua_callpanicfunction`, `golua_cfunctiontointerface`, `golua_gchook`, `golua_idtointerface`, `golua_interface_index_callback`, `golua_interface_newindex_callback`.
- **ImGui-style 5:** `iggAssert`, `iggInputTextCallback`, `iggPlatformIoGetClipboardText`, `iggPlatformIoSetClipboardText`, `listClipperDraw`.

These export families strongly indicate a Go/cgo application embedding YARA-X or YARA, Lua 5.1 (`golua`), SQLite, and Dear ImGui.

## 5. Imports (24 DLLs, 25 functions)

VMP import protection leaves one API per DLL descriptor (kernel32 has two). Full RVA/offset table is in `Capabilities2/imports_full.tsv`.

- **Win32:** `kernel32!GetVersionExA`, `kernel32!GetVersionExW`, `wintrust!CryptCATAdminAcquireContext`, `d3d11!D3D11CreateDevice`, `d3dcompiler_47!D3DCompile`, `advapi32!AdjustTokenPrivileges`, `user32!CloseClipboard`, `shell32!ShellExecuteW`, `bcryptprimitives!ProcessPrng`, `ntdll!NtReadFile`, `api-ms-win-core-synch-l1-2-0!WaitOnAddress`.
- **CRT/VCRUNTIME:** `_CxxThrowException`, `__CxxFrameHandler4`, `__acrt_iob_func`, `__p___argc`, `_isctype_l`, `___lc_codepage_func`, `_difftime64`, `__setusermatherr`, `_strtod_l`, `_aligned_free`, `qsort`, `_fstat64`, `__p__environ`, `_mbtowc_l`.
- **Not imported but present as loader metadata string:** `GetSystemTimeAsFileTime` at `.I7H` RVA/off `0x981959c`/`0x1e39c`.

Ocean-only imports: `gdi32!GetDeviceCaps` and `setupapi!SetupDiDestroyDeviceInfoList`. Ocean-only CRT choices: `__strncnt`, `_Getdays`. AntiSSTool-only CRT choices: `_isctype_l`, `_difftime64`.

## 6. Resources, version info, manifest

All 56 payloads are **byte-identical** to Ocean's resources (only RVAs shift).

| Resource | AntiSSTool RVA / file offset | Size |
|---|---|---:|
| RT_ICON ×45 | `0xb93ea38..0xb9a16b0` / `0x2143238..0x21a5eb0` | PNGs 16–256 px |
| RT_GROUP_ICON `APP` ×9 (langs 0–8) | `0xb9a18d8..0xb9a1b58` / `0x21a60d8..0x21a6358` | 0x4C each |
| RT_VERSION 1/1033 | `0xb9a1ba8` / `0x21a63a8` | `0x398` |
| RT_MANIFEST 1/1033 | `0xb9a1f40` / `0x21a6740` | `0x46C` |

- Version: `Ocean Anti-Cheat`, CompanyName `Ocean @ anticheat.ac`, FileVersion/ProductVersion `1.0.0.0`, InternalName `ocean`, OriginalFilename `ocean.exe`, LegalCopyright `Copyright (C) 2026 anticheat.ac`.
- Manifest: `assemblyIdentity name="Ocean" version="10.0.0.0"`, `dpiAware=true`, `dpiAwareness=system`, `autoElevate=true`, `requestedExecutionLevel level="requireAdministrator" uiAccess="false"`, Windows 10 `supportedOS`.
- Icons: 9 groups × 5 PNG sizes (256/64/48/32/16), 32 bpp; extracted contact sheets exist in `AntiSSTool/icons_*` and `Capabilities2/icons`.

## 7. Strings

- 145,086 ASCII runs ≥5 and 34 UTF-16LE runs.
- All UTF-16LE hits are resource metadata; ASCII in `.I7H` is almost entirely random-looking output from 7.99-entropy packed bytes plus scattered API/DLL/export names.
- No readable application URLs/domains (only manifest XML namespace URLs), no registry paths, no PDB path, no embedded product errors or UI strings, no screenshot/streamproof/overlay/network/auth/update strings in the packed view.
- Vendor domain `anticheat.ac` appears only in the version resource CompanyName.

## 8. Protector and runtime

- Detected as **VMProtect 3.12+**, options **Packed + Import Protection**.
- Layout matches the previously reversed VMProtect 3.12 sample `detect_scan.exe`: raw-zero original sections, three randomized protector sections, relocated exception table, VMP TLS entry, sanitized load config, one-API-per-DLL import descriptors.
- Protector's own overhead: 875 exception entries (842 in `.W@l`, 33 in `.I7H`).
- Whether user functions are virtualized/mutated cannot be determined from the packed file alone; the unpacked analysis below shows the vast majority of original code restored cleanly.

## 9. Static unpack result (offline emulation, no native execution)

The existing workspace `vmp-lazy-unpack` static emulator (with a local import-catalog mapping for `WaitOnAddress` and an Ocean overlap-rebuild fix) reached the first restored `vmp0` entry for AntiSSTool at VA `0x1496c2208` (RVA `0x96c2208`, section `.W@l`) — **not true OEP** — and emitted `VMP/out/AntiSSTool_vmplazy.exe` (161,329,152 bytes) as an offline analysis artifact.

| Check | Result |
|---|---|
| First restored `vmp0` entry | Yes, RVA `0x96c2208` in `.W@l` (not true OEP) |
| Rebuilt imports | 502 entries across 24 DLLs |
| `.text` restored | 82,021,376 raw bytes, entropy 6.57 |
| `.rdata` restored | 35,810,304 raw bytes, entropy 4.89 |
| `.data` restored | 3,790,336 raw bytes (39.6 MB virtual), entropy 5.33 |
| `.pdata` virtual section | Still random (entropy 7.9997); the relocated exception directory is used instead |
| `.rsrc` | Byte-identical to original |
| Function table scan | 185,127 functions, 16,820,287 instructions, 459 decode gaps |
| Branches into VMP runtime | 12, in 2 functions: RVA `0x1000` (2) and `0x4D37BE0` (10, inside/near `ScanProcessToJson`/dump-related code) |
| TLS callbacks | 64-bit lazy emulator skips original TLS callbacks; must be validated separately |

Caveats: `WaitOnAddress` import coverage was fixed via a local catalog mapping to `kernelbase.dll`; 64-bit TLS callbacks were not invoked; the emulator stopped at restored `vmp0` rather than true OEP. The rebuilt export table's extra three entries (`meta_winver`, `meta_cpuid`, `meta_checksum_bytes`) are confirmed `.devirt` reconstruction artifacts injected by the tool, not genuine exports. The dump also retains the packed EP, checksum 0, stripped certificate, RWX `.idata`, and only 4 free section slots; do not execute as-is.

## 10. Comparison with Ocean

| Attribute | AntiSSTool | Ocean |
|---|---|---|
| Size | 35,286,016 | 44,196,664 |
| Sections | 9 | 10 (extra tiny `.text` at `0xa2eb000`) |
| TimeDateStamp | 0 | 2026-12-24 04:04:58 UTC |
| Checksum | invalid (0) | valid |
| Signature/overlay | none | valid Authenticode + RFC3161 timestamp, cert table only |
| Original `.text` VSize | `0x4e38ae6` (~78.3 MiB) | `0x4aabbc6` (~74.7 MiB) |
| Original `.rdata` VSize | `0x2226b8c` (~34.2 MiB) | `0x317cf10` (~49.5 MiB) |
| Original `.data` VSize | `0x241fde8` (~36.1 MiB) | `0x24e8978` (~36.9 MiB) |
| Exception entries | 186,002 (185,127 orig) | 161,983 (161,108 orig) |
| Exports | same 53 names | same 53 names |
| Resources | identical 56 payloads | identical 56 payloads |
| Imports | 24 DLLs / 25 funcs | 26 DLLs / 27 funcs (adds `gdi32!GetDeviceCaps`, `setupapi!SetupDiDestroyDeviceInfoList`) |
| TLS callbacks | 5 (one duplicated) + VMP callback | 4 (one duplicated) + VMP callback |
| Rebuilt dump size | 161,329,152 | 183,086,592 |
| Rebuilt imports | 502 | 588 |

All shared exports point into original `.text`; both are Go/cgo builds using the same libraries. Ocean's extra size is mostly original `.rdata` and padded/packed data, consistent with more embedded rules/scripts/data and extra display/device inspection code. AntiSSTool has unique method symbols (from unpacked dump) including `CheckVMware` and `CheckDisplayRefreshRate`, while Ocean has the vendor banner `POWERED BY ANTICHEAT.AC`.

## 11. Artifacts

- `ToolA/` — PE headers, entry/TLS, imports, resources, strings, entropy map, exception directory (`exception_directory.tsv`), call-following notes.
- `AntiSSTool/` — resources/icon sheets, VMP comparison against `detect_scan.exe`, entropy inspection, targeted strings.
- `Capabilities2/` — cross-sample imports/exports/resources TSVs, string dumps, `capability_report.md`.
- `Compare/` — section/import/export comparisons, readiness check, PE overview.
- `VMP/out/AntiSSTool_vmplazy.exe` and `VMP/out/AntiSSTool_unpacked_analysis.json` — static unpack reconstruction (untrusted, never execute).

## 12. Open issues

- Validate the rebuilt dump (TLS callback behavior, export-table mismatch, import reconstruction) before using it for exact 1:1 replication.
- The `.pdata` section remains encrypted in the dump; use the relocated exception directory.
- The emulator's `WaitOnAddress` import missing from catalog must be resolved.
- Full application behavior (rules, Lua scripts, UI, network endpoints) must be recovered from the restored `.text/.rdata/.data` and is being analyzed separately.
