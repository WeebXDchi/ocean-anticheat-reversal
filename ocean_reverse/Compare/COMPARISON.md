# Ocean vs AntiSSTool — Structural Comparison

Offline static comparison only. No sample was executed; no network was used. Sources: `Compare/` TSVs and JSON, `Ocean/REPORT.md`, `Capabilities2/capability_report.md`, `AntiSSTool/REPORT.md`, and the static emulator dumps in `VMP/out/`.

## 1. Identity / build metadata

| Field | AntiSSTool-I7J9S0X1.exe | Ocean-I7J9S0X1.exe |
|---|---|---|
| Size | 35,286,016 (`0x21a6c00`) | 44,196,664 (`0x2a26338`) |
| SHA-256 | `ea8e9433310d43ef49b00e2e65529e66e71b408ade26ba7ed99823f07b227e99` | `7a989530b2a37921be98e10e8e1527535b01c745e461fa77e5efa98167c91fdc` |
| Imphash | `85c190772c178179e6a9db80f4aaa1a1` | see `Capabilities2/Ocean_imports.json` |
| Timestamp | 0 | 2026-12-24 04:04:58 UTC |
| Checksum | 0 (invalid; computed `0x21b6b0e`) | `0x2a32494` (valid) |
| Authenticode | none | Valid, signer Gaston Dallavalle, SSL.com; RFC3161 2026-12-24 04:43:13 UTC |
| Overlay | none | Cert table only (`0x2a23800..EOF`) |
| Entry RVA | `0x9af33a8` | `0xb7b59d3` |
| SizeOfImage | `0xb9a3000` | `0xce84000` |
| Sections | 9 | 10 (extra `.text` at `0xa2eb000`, VS `0x111`) |

## 2. Shared identity and layout

- Both advertise **Ocean Anti-Cheat 1.0.0.0** (`ocean.exe`, `Ocean @ anticheat.ac`, `Copyright (C) 2026 anticheat.ac`), manifest `Ocean` `10.0.0.0`, `requireAdministrator`, `autoElevate`, `dpiAware=system`.
- All **56 resource payloads** are byte-identical (45 PNG icons, 9 icon groups, version, manifest).
- Same **53 export names** (export DLL name `a.out.exe`), all pointing into original `.text`:
  - 5 core (`DMPUTILS_START`, `DMPUTILS_START_VERBOSE`, `MARCHSIMPSON`, `ScanProcessToJson`, `TENGOELAVALDELTRAP`)
  - 9 SQLite-style trampolines
  - 24 YARA-style callbacks
  - 10 Go/Lua bridge exports
  - 5 ImGui-style exports
- Both have raw-zero original sections and are packed by **VMProtect 3.12+** (Packed + Import Protection), with randomized protector section names, raw-zero VMP runtime section, high-entropy packed section (`0x68000060`), scattered one-API-per-DLL import descriptors, VMP TLS entry, sanitized load config (`GuardFlags=0x800`).
- Both add exactly **875** VMP runtime exception entries above the original `.pdata` count (842 + 33 split), matching the same 3.12-family layout observed in `detect_scan.exe`.
- Both are **Go + cgo** executables (Go linker name `a.out.exe`, `go_panic_msghandler`, Go runtime import signature) linked with MSVC/UCRT, with YARA-X, Lua 5.1 (`golua`), SQLite, and Dear ImGui/D3D11/D3DCompiler dependencies.

## 3. Differences

### Imports
- Shared: 25 functions across 24 DLLs (including `D3D11CreateDevice`, `D3DCompile`, `CryptCATAdminAcquireContext`, `AdjustTokenPrivileges`, `CloseClipboard`, `ShellExecuteW`, `NtReadFile`, `ProcessPrng`, `WaitOnAddress`, `GetVersionExA/W`).
- Ocean-only: `gdi32!GetDeviceCaps`, `setupapi!SetupDiDestroyDeviceInfoList`, CRT `__strncnt` and `_Getdays`.
- AntiSSTool-only CRT: `_isctype_l`, `_difftime64`.
- Total: Anti 24 DLLs / 25 functions; Ocean 26 DLLs / 27 functions.

### Original section sizes
| Section | AntiSSTool VS | Ocean VS | Delta |
|---|---:|---:|---:|
| `.text` | `0x4e38ae6` | `0x4aabbc6` | Ocean `-0x38cf20` |
| `.rdata` | `0x2226b8c` | `0x317cf10` | Ocean `+0xf56384` |
| `.data` | `0x241fde8` | `0x24e8978` | Ocean `+0xc8b90` |
| `.pdata` | `0x21e5d4` | `0x1d7ff0` | Ocean `-0x465e4` |
| TLS callbacks | 5 (one duplicated) | 4 (one duplicated) | — |
| Exception entries | 186,002 (185,127 orig) | 161,983 (161,108 orig) | — |

### Packed section sizes
- AntiSSTool `.I7H`: RVA `0x97fc000`, raw `0x2141a00`, entropy 7.9854.
- Ocean `./?n`: RVA `0xa460000`, raw `0x29be600`, entropy 7.9928.
- Ocean's packed payload is ~8.5 MiB larger, consistent with larger original `.rdata` and extra embedded data.

### Static unpack results
| Metric | AntiSSTool dump | Ocean dump |
|---|---:|---:|
| Rebuilt size | 161,329,152 | 183,086,592 |
| Rebuilt imports | 502 entries / 24 DLLs | 588 entries / 26 DLLs |
| Functions scanned | 185,127 | 161,108 |
| Instructions decoded | 16,820,287 | 17,013,895 |
| Decode gaps | 459 | 482 |
| Calls/branches into VMP runtime | 12 in 2 funcs | 8 in 2 funcs |
| `.text` entropy | 6.57 | 6.54 |
| `.rdata` entropy | 4.89 | 6.50 |
| `.rsrc` identical | Yes | Yes |

The vast majority of original code is restored in both dumps. Only two functions per sample branch into the VMP runtime; the rest of VMP is loader/import protection overhead.

## 4. Interpretation

- AntiSSTool and Ocean are two builds of the **same product/codebase** with different payload sizes and build metadata; Ocean is signed and has extra original data plus two extra Win32 APIs.
- Ocean's larger `.rdata` likely carries more embedded rules/scripts/config by default; exact content requires analysis of the unpacked dump.
- AntiSSTool is not merely a subset: its unpacked symbol strings include `CheckVMware` and `CheckDisplayRefreshRate` methods. Ocean's restored data includes the banner string `POWERED BY ANTICHEAT.AC`; AntiSSTool does not. The functional delta is being analyzed in the `Unpacked/` reports.

## 5. Readiness / caveats

- Existing `vmp-static` fails on both with `ExitProcess(0xDEADC0DE)`.
- `vmp-lazy-unpack` (with a local `WaitOnAddress → kernelbase.dll` catalog mapping and an Ocean import-overlap rebuild fix) reaches the first restored `vmp0` entry on both and emits rebuilt images, but **true OEP was not reached**:
  - 64-bit TLS callbacks are skipped by the emulator,
  - rebuilt export tables in the dumps show three extra entries (`meta_winver`, `meta_cpuid`, `meta_checksum_bytes`); these are confirmed `.devirt` reconstruction artifacts injected by the tool, not real exports (authentic count remains 53),
  - `.pdata` remains encrypted in the dump (relocated exception directory is used),
  - only 2 functions per sample branch into the VMP runtime, and both dumps remain un-runnable as-is (packed EP, checksum 0, stripped certificate, RWX `.idata`).
- Treat the rebuilt images as **untrusted analysis artifacts**. Never execute them on the host.
