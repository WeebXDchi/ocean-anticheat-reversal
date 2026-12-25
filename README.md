# Ocean Anti-Cheat — Clean-Room Replica & Static Analysis Notes

A clean-room, educational study of **Ocean Anti-Cheat 1.0.0.0** (`ocean.exe`, `anticheat.ac`) combining offline static-analysis notes with a native C++20 Windows functional replica and a localhost-only dashboard.

> **Read first:** This repository is an independent clean-room research project. It is **not affiliated with or endorsed by Ocean / anticheat.ac**. It contains **no original binaries, samples, kernel driver, VMProtect dumps, certificates, server payloads, keys, or raw trace dumps**. The original client is never executed as part of this project; all analysis was static/offline. Do not use this material to bypass anti-cheat protections or to cheat in games.

## What is in this repository

| Path | What it contains |
|---|---|
| [`ocean_reverse/STATUS.md`](ocean_reverse/STATUS.md) | Full project status: samples, unpacking results, recovered APIs/features, replica milestone, boot-session behavior, boundaries, next steps |
| [`ocean_reverse/REPLICATION_NOTES.md`](ocean_reverse/REPLICATION_NOTES.md) | Clean-room replication constraints (localhost-only, no external network/telemetry/auth, no driver redistribution) |
| [`ocean_reverse/replica/`](ocean_reverse/replica/) | Clean-room C++20 Windows replica: GUI, dashboard, localhost API, SQLite, YARA engine, Lua 5.4.7 runtime, scanner modules |
| [`ocean_reverse/replica/README.md`](ocean_reverse/replica/README.md) | Replica feature list, module details, build/test instructions, boot-session policy, verification results |
| [`ocean_reverse/deobf/`](ocean_reverse/deobf/) | Offline deobfuscation helpers (`annot_disasm.py`, `build_target_map.py`, `apply_go_symbols.py`), `TARGET_MAP.md`, and `IDA_NOTES.md` |
| [`ocean_reverse/Ocean/REPORT.md`](ocean_reverse/Ocean/REPORT.md) | Outer-sample static recon: packer, imports/exports, resources, capabilities, theme endpoint, embedded driver metadata |
| [`ocean_reverse/AntiSSTool/REPORT.md`](ocean_reverse/AntiSSTool/REPORT.md) | AntiSSTool static recon and comparison with Ocean |
| [`ocean_reverse/Compare/COMPARISON.md`](ocean_reverse/Compare/COMPARISON.md), [`Compare2/REPORT.md`](ocean_reverse/Compare2/REPORT.md) | Structural comparison and unpack/dump validation audit |
| [`ocean_reverse/VMP/REPORT.md`](ocean_reverse/VMP/REPORT.md), [`PROTECTED_FUNCS.md`](ocean_reverse/VMP/PROTECTED_FUNCS.md) | VMProtect 3.12+ analysis: only two VMP-branching CRT functions, unpack feasibility, non-executing emulation results |
| [`ocean_reverse/Unpacked/Ocean/REPORT.md`](ocean_reverse/Unpacked/Ocean/REPORT.md), [`Unpacked/AntiSSTool/REPORT.md`](ocean_reverse/Unpacked/AntiSSTool/REPORT.md), [`Unpacked/AntiSSToolB/REPORT.md`](ocean_reverse/Unpacked/AntiSSToolB/REPORT.md) | Functional static analysis of the restored images: symbols, strings, JSON/SQL inventory, YARA/Lua hosts, memory/forensic packages |
| [`ocean_reverse/Capabilities2/capability_report.md`](ocean_reverse/Capabilities2/capability_report.md) | Capability matrix and import/export/resource inventory |

The raw analysis artifacts (multi-GB dumps, `.i64` IDA databases, TSV inventories, raw string dumps, certificate DERs, extracted driver binary) are intentionally **not** included. The reports and scripts are the reproducible documentation of how they were produced from a legally obtained sample.

## What was recovered (high level)

- **Unpacking / structure**
  - Both Ocean and AntiSSTool are VMProtect 3.12+ packed Go+cgo Windows GUI binaries with the same product identity, 53 authentic exports, and only **two VMP-branching functions**: the CRT entry shim (`WinMainCRTStartup`) and `_gnu_exception_handler`. All business logic and all other functions are native in the restored image.
  - IDA database: **186,662 functions**; **97,547 renamed** and **42,603 role-commented** via recovered Go symbols.
  - App-package symbols: **52,337**; **1,775** readable app strings; **55,229** classified literal events; **1,233** unique JSON keys; SQL/pragma inventory; paths; endpoints/network inventory.
- **Detection stack**
  - YARA-X wrapper (`eYsm4lEQug3k`) and classic libyara CGo wrapper (`tn2CYtuhG`) rule-loading/scanning paths.
  - Lua 5.4 host (`yU6_LG7y656`) and the `sRw3H4rRVief` memory-scanning Lua table API (`close`, `pid`, `reads`, `modules`, `module`, `regions`, `export`, `u8/u16/u32/i32/u64`, `cstr`, `read`, `sleep`; a few obfuscated fields remain unresolved).
  - Forensic package set: Prefetch, ShimCache/AppCompatCache, Amcache, registry hives, ESE/SRUM, USN Journal, NTFS `$MFT`, EVTX, WMI, process memory/page-table-style scanning, PE analysis, game/Java/Minecraft/X-Ray checks.
  - Embedded signed kernel driver metadata (`Windows-Ice-Monitor`, 23,712 bytes) was statically extracted for analysis only; it is **not** loaded, executed, or redistributed here.
- **Network / sealed-rule layer**
  - `UAy9caHUbZ` implements an HMAC-authenticated, Base64/JSON HTTP protocol over Go `net/http` + `crypto/tls` with a guarded-secret library (`itHPFP` shielded buffers with TTL/canary checks) and `Proof`/`Seal`/`SealAAD`/`PostSealedBody`/`Open`/`OpenDetectionRuleLocked` helpers.
  - Only one plaintext app endpoint was recovered (`https://api.anticheat.ac/custom-gui/theme/%s`). Rule payloads, route paths, key seeds, and auth/session material are server-delivered or hidden behind runtime-obfuscated tables; static-only recovery is blocked and no external network/auth code is implemented in the replica. The details and exact boundary are documented in [`ocean_reverse/deobf/IDA_NOTES.md`](ocean_reverse/deobf/IDA_NOTES.md).

## The replica

The replica under [`ocean_reverse/replica/`](ocean_reverse/replica/) is a clean-room functional reconstruction built from the analysis notes, not from copied source or binaries.

- **Native Win32 GUI**: starfield background, fish logo with Santa hat, two-row 14-game target selector, progress bar/stage line, actions, local stats, Privacy consent (Accept/Decline), localhost dashboard URL.
- **Localhost-only dashboard/API** (`127.0.0.1`, default port `47890`): verdict hero, scan steps, Session Overview, scan history, All logs / Accounts / Activity / Evidence tabs, export, screenshot evidence, `/api/findings`, `/api/activity`, `/api/scans`, `/api/stats`, `/api/screenshot`, `/api/scan`, `/api/theme`, `/api/health`. No CDN, telemetry, or external requests.
- **Scanner modules**: processes/modules/tools, 14 game profiles, Minecraft JAR/class/Java/X-Ray analysis, local YARA-compatible engine (regex/hex/modifiers/filesize/typed reads/counts/at+in/set quantifiers, 14 built-in rules + local rules), Lua 5.4.7 sandbox with `scan.memory`/export resolution, PE analyzer (entropy/overlay/embedded PE/imphash/WinVerifyTrust), user-mode process memory scanner, EVTX (`wevtapi`), WMI/TPM/BitLocker, Prefetch, Scheduled Tasks, USB/antivirus/display/security posture, anti-VM/anti-debug checks, USN/MFT, regf Amcache/SYSTEM/SRUM parsers (compiled; skipped in boot-session mode).
- **Boot-session-only mode** (latest update): scans only live state and files/events/prefetch/tasks/USN/MFT records from the current Windows boot. On a new boot, `boot-session.txt` mismatch causes `AppInitialize` to wipe `ocean.db`, WAL/SHM, `selftest.json`, `server-url.txt`, and screenshots before opening SQLite. App restarts without rebooting keep current-boot history. Config/theme/rules/scripts persist. Untimestamped all-time stores (PowerShell history, ShimCache, Amcache, SYSTEM/USBSTOR/Services registry, Run keys, SRUM/ESE) are skipped with visible System notes. See the replica README for exact filter behavior.
- **Verified state** (non-elevated `asInvoker` test build of the same sources, boot-session mode + false-positive hardening):
  - Host selftest: 8 findings / 734 activity rows / ~1.04 s. Remaining findings are genuine Defender 1116/1117 detection/action events, one current-boot PowerShell event from the test session, Anti-VM checks on this VM host, and Secure Boot disabled. Old pre-boot Downloads PE, ShimCache, PowerShell history, old game/Java/YARA hits, **RWX-only memory findings** and **benign Defender 5007 config-hash changes** are all absent (RWX regions are info-only activity rows).
  - Isolated current-vs-2005-dated artifact test: 16 findings; current-boot artifacts detected (resource packs reported once; JAR gives independent Java Analysis + YARA rule hits), 2005-dated artifacts ignored.
  - Boot persistence/reset test: same-boot second scan kept `Scans=2`; simulated reboot reset to scan #1 and rewrote the marker while preserving rules/scripts.
  - Final local build used for testing: `build\Ocean.exe`, 1,628,160 bytes, SHA-256 `53EAFC21F99DDF0903239DC539EA84E0D1B418A618CD1CCA6EBDE995E3A35BBB` (build artifact not committed).

## Build the replica

Requirements: Windows 10/11 x64, MSVC 2022 Build Tools (`cl`, `rc`) with C++20 and the Windows SDK, and the vendored Lua 5.4.7 sources already included under `ocean_reverse/replica/third_party/lua54`.

```bat
cd ocean_reverse\replica
build.bat
```

Output: `ocean_reverse\replica\build\Ocean.exe` (embedded `requireAdministrator` manifest, embedded dashboard resource). The build compiles the Lua C sources and the C++ translation units listed in `build.bat`, then links Windows libraries (`ws2_32`, `advapi32`, `shell32`, `user32`, `gdi32`, `psapi`, `bcrypt`, plus pragma-linked `wevtapi`, `wbemuuid`, `ole32`, `oleaut32`, `windowscodecs`, `wintrust`, `crypt32`).

Test modes:

```bat
build\Ocean.exe --selftest    :: run a scan for all games, write selftest.json, exit
build\Ocean.exe --serve       :: run only the localhost dashboard/API server
```

The shipped binary requires elevation so protected artifacts can be read. For non-elevated development, build a temporary copy of the same sources with an `asInvoker` manifest and point `APPDATA` / `LOCALAPPDATA` / `USERPROFILE` / `TEMP` / `TMP` at an isolated directory (never commit test state). See [`ocean_reverse/replica/README.md`](ocean_reverse/replica/README.md) for the detailed module/API/test documentation.

## Where to start learning

1. Read [`ocean_reverse/Ocean/REPORT.md`](ocean_reverse/Ocean/REPORT.md) for the outer binary and capability inventory.
2. Read [`ocean_reverse/VMP/PROTECTED_FUNCS.md`](ocean_reverse/VMP/PROTECTED_FUNCS.md) and [`Compare2/REPORT.md`](ocean_reverse/Compare2/REPORT.md) to understand the unpacking/validation limits.
3. Read [`ocean_reverse/Unpacked/Ocean/REPORT.md`](ocean_reverse/Unpacked/Ocean/REPORT.md) and [`ocean_reverse/deobf/IDA_NOTES.md`](ocean_reverse/deobf/IDA_NOTES.md) for the recovered rule/Lua/memory/network layers and the sealed-payload boundary.
4. Read [`ocean_reverse/STATUS.md`](ocean_reverse/STATUS.md) for the current verified state and remaining gaps.
5. Study the replica source under [`ocean_reverse/replica/src/`](ocean_reverse/replica/src/): start with `scanner.cpp` (pipeline), `yara_engine.cpp`, `lua_engine.cpp`, `game_scanners.cpp`, `pe_analyzer.cpp`, `memory_scanner.cpp`, `disk_forensics.cpp`, `system_forensics.cpp`, then `app.cpp` / `server.cpp` / `main.cpp` for state, API, and GUI.
6. To adapt the helper scripts (`annot_disasm.py`, `build_target_map.py`, `apply_go_symbols.py`), supply your own legally obtained, locally unpacked analysis artifacts/TSVs in the expected `ocean_reverse/` layout; none are shipped.

## Clean-room, privacy, and safety notes

- **Static-only**: the original binaries/dumps are never executed by this project. No original driver, binaries, dumps, samples, certificates, TSVs, or raw memory captures are included.
- **Localhost-only**: the replica binds only to loopback; no external network, CDN, telemetry, remote rules, or auth/licensing logic is implemented.
- **Network boundary**: exact original server-sealed YARA/Lua payloads, routes, and keys were not recoverable by static analysis; see `IDA_NOTES.md` for the full call-graph/crypto analysis and the documented limits.
- **Sanitization**: local usernames, sample-directory paths, hostnames, and local account names were redacted/replaced with placeholders (`<local-files>`, `<workspace>`, `<host>`, `<redacted-account>`) before publication. No credentials or secrets are present.
- **No cheating assistance**: this is an analysis/education artifact, not a bypass toolkit. Do not use it to defeat anti-cheat systems or violate game/service terms.

## Third-party notices

- Lua 5.4.7 is vendored under `ocean_reverse/replica/third_party/lua54` under its MIT license (see `LICENSE.html` in that directory).
- All other code and notes in this repository are original clean-room work unless otherwise stated.

## License

MIT — see [`LICENSE`](LICENSE). Third-party components retain their own licenses.
