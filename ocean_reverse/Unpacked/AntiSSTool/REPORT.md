# AntiSSTool_vmplazy.exe — Static Reconstruction & Ocean Comparison

**Scope:** offline static analysis only. No sample, dump, or emulator was executed; no network access was used; the target dumps were not modified. All work products are under `ocean_reverse\Unpacked\AntiSSTool\`.

**Inputs examined**

| Role | Path | Size | SHA-256 |
|---|---|---:|---|
| Reconstructed AntiSSTool dump | `ocean_reverse\VMP\out\AntiSSTool_vmplazy.exe` | 161,329,152 (`0x99db000`) | `6bb270ea7db7c978f22051002e05ecde382e5875d002e93a8171173d4399424f` |
| Cross-reference Ocean dump | `ocean_reverse\VMP\out\Ocean_vmplazy.exe` | 183,086,592 (`0xae9ae00`) | `a734fd648a79b3a2ec92fcbe8c9ba81111584bd4c540c84e9882a6c9427f80a2` |
| Reference reports | `ocean_reverse\Ocean\REPORT.md`, `ocean_reverse\Capabilities2\capability_report.md` | — | used only for original packed-sample metadata |

---

## 1. Bottom line

| Question | Finding |
|---|---|
| What is the reconstructed target? | **Ocean Anti-Cheat** hybrid native + Go/cgo Windows GUI executable (x64, PE32+, subsystem 2, admin manifest), reconstructed as a 161.3 MB PE with restored `.text/.rdata/.data/.pdata/.tls` plus emulator-added `.heapdmp/.idata/.devirt`. The 53 original exports are shared with Ocean; the dump has 56 because `.devirt` adds `meta_winver`, `meta_cpuid`, `meta_checksum_bytes`. |
| Is it a DLL / companion library? | **No.** It is a standalone GUI EXE, same product/resources/product family as Ocean. It is not a dynamic library. |
| Relationship to Ocean | **Same codebase/product family, but divergent builds — neither is a strict subset nor a strict superset.** Both share the YARA-style scan engine, 19 named VM/sandbox/display checks, ImGui/D3D11 surface, Lua 5.4.2, SQLite, and an identical embedded kernel driver. AntiSSTool uniquely carries a Sysmon 4.90 configuration and a driver config/service/history layer; Ocean uniquely carries three additional checks (`CheckAutoScan`, `CheckClipboard`, `CheckExecutableName`), an overlay/notification/theme/font UI layer, an embedded Dongle TrueType font, extra SetupAPI/GDI/firmware APIs, and a large cluster of UI/statistics JSON fields. |
| Unique AntiSSTool scan/monitor features | **Confirmed:** embedded Sysmon schema-4.90 XML with custom rule groups; `R03XfDPwLkG` driver/config/history methods (`DriverPresent`, `DriverMatches`, `PendingRebootDuring`, `WindowsBirthTime`, `Reinstalled`, `AddHistory`, `DrvPath`, `CfgPath`); command literals `restore_files`, `apply_config`, `enable_services`, `start_services`; 98 JSON tags absent from Ocean (driver/EVTX/reboot/config history). |
| Unique Ocean features | **Confirmed:** 3 extra checks; UI/overlay/theme/font methods and JSON fields; 5.94 MB base64 `Dongle Regular` TTF; one different 50x50 PNG; `POWERED BY ANTICHEAT.AC`; extra `setupapi.dll`/`gdi32.dll`/firmware APIs; 175 JSON tags absent from AntiSSTool (theme/UI, hardware/network/memory statistics). |
| Anti-screenshot / streamproof / capture blocking | **Not confirmed statically in either dump.** No readable `screenshot`, `streamproof`, `SetWindowDisplayAffinity`, `WDA_EXCLUDEFROMCAPTURE`, `PrintWindow`, DWM thumbnail/blur, DXGI Desktop Duplication, or `Windows.Graphics.Capture` APIs/strings; `BitBlt` is only an API-name-table entry. The name `AntiSSTool` exists only in the external filename — the string `AntiSSTool` is not inside the dump. D3D11/ImGui are present in both (GUI rendering), and Ocean's `zYreqqACzF` has overlay/notification UI methods; that is UI, not evidence of capture blocking. |
| Network / endpoints / auth / license / update | **No confirmed application endpoint, URL, domain, IP, port, WebSocket path, header, auth/token/license or update string** in the restored sections. All URL/header hits are library/doc text, certificate metadata, Go DNS/HTTP constants, or merged Go string-pool fragments. (`ANTICHEAT.AC` appears only as Ocean branding / version metadata, without scheme or path.) Static absence does not prove runtime network code is absent because APIs can be resolved dynamically. |

---

## 2. PE layout and reconstructed-section facts

Source: `00_pe_inventory.py`, `00_pe_inventory.txt`, `00_pe_inventory.json`.

### 2.1 Both reconstructed dumps

| Attribute | AntiSSTool | Ocean |
|---|---:|---:|
| Sections | 12 | 13 |
| Entry point RVA in dump | `0x9af33a8` | `0xb7b59d3` |
| ImageBase | `0x140000000` | `0x140000000` |
| SizeOfImage | `0xba64000` | `0xcf54000` |
| Stored/computed checksum | `0` / `0x99ea5c0` | `0` / `0xaea2195` |
| Recovered exports | 56 (53 common + 3 `.devirt` metadata) | 56 (53 common + 3 `.devirt` metadata) |
| Recovered imports | 502 functions / 24 DLLs | 588 functions / 26 DLLs |
| `.rsrc` restored section | RVA `0xb93e000`, VSize `0x643ac`, raw `0x98b7e00`, raw size `0x64400` | RVA `0xce1f000`, VSize `0x643ac`, raw `0xad68800`, raw size `0x64400` |
| Original resource payloads | 56 identical payloads per reference report | same 56 payloads, byte-identical to AntiSSTool |

### 2.2 Restored sections of AntiSSTool

| # | Section | RVA | VSize | Raw pointer | Raw size | Chars |
|---:|---|---:|---:|---:|---:|---|
| 0 | `.text` | `0x1000` | `82021094` (`0x4e38ae6`) | `0x400` | `82021376` | `0x60000020` |
| 1 | `.rdata` | `0x4e3a000` | `35810188` (`0x2226b8c`) | `0x4e39000` | `35810304` | `0x40000040` |
| 2 | `.data` | `0x7061000` | `37879272` (`0x241fde8`) | `0x705fc00` | `3790336` | `0xc0000040` |
| 3 | `.pdata` | `0x9481000` | `2221524` (`0x21e5d4`) | `0x73fd200` | `2221568` | `0x40000040` |
| 4 | `.tls` | `0x96a0000` | `1937` | `0x761b800` | `2048` | `0xc0000040` |
| 5 | `.W@l` | `0x96a1000` | `1415355` | `0x761c000` | `1415680` | `0x60000020` |
| 6 | `.a:$` | `0x97fb000` | `2376` | `0x7775a00` | `2560` | `0xc0000040` |
| 7 | `.I7H` | `0x97fc000` | `34871640` | `0x7776400` | `34871808` | `0x68000060` |
| 8 | `.rsrc` | `0xb93e000` | `410540` | `0x98b7e00` | `410624` | `0x40000040` |
| 9 | `.heapdmp` | `0xb9a3000` | `424` | `0x991c200` | `512` | `0xc0000040` |
| 10 | `.idata` | `0xb9a4000` | `22014` | `0x991c400` | `22016` | `0xe0000040` |
| 11 | `.devirt` | `0xb9aa000` | `758794` | `0x9921a00` | `759296` | `0x40000040` |

Note the raw-to-RVA deltas differ by section (`.text` `+0xc00`, `.rdata` `+0x1000`, `.data` `+0x1400`); scripts map offsets per section, not by a single delta.

### 2.3 Ocean delta on the reconstructed dumps

| Restored semantic section | AntiSSTool VSize | Ocean VSize | Delta (Ocean − Anti) |
|---|---:|---:|---:|
| `.text` | 82,021,094 | 78,298,054 | −3,723,040 |
| `.rdata` | 35,810,188 | 51,891,984 | **+16,081,796** |
| `.data` (VSize / raw) | 37,879,272 / 3,790,336 | 38,701,432 / 4,417,024 | +822,160 / +626,688 |
| `.pdata` | 2,221,524 | 1,933,296 | −288,228 |
| Whole reconstructed file | 161,329,152 | 183,086,592 | +21,757,440 (+13.49%) |

Ocean also has an extra restored `.text`-named read-only section at RVA `0xa2eb000` (VSize 273, raw `0x8237600`). The large Ocean `.rdata` increase is only partly explained by the 5.94 MB base64 font; it also contains more linked library/string data and a different Rust dependency set.

### 2.4 Shared embedded kernel driver

Both dumps contain the **same** embedded AMD64 kernel driver image inside restored `.data`:

| Dump | File offset | RVA | Size | SHA-256 |
|---|---:|---:|---:|---|
| AntiSSTool | `0x7121968` | `0x7122d68` | 13,312 (`0x3400`) | `e8ac765ad5678be7e70eda200c70c01bfb3705a3eebac38262478348fb657f75` |
| Ocean | `0x7d634c8` | `0x7d644c8` | 13,312 (`0x3400`) | same |

- Six sections: `.text`, `.rdata`, `.data`, `.pdata`, `INIT`, `.reloc`; image base `0x140000000`, size `0x9000`, entry `0x1000`, subsystem 1 (native).
- Imports 27 `ntoskrnl.exe` functions, including `IoCreateDriver`, `PsLookupProcessByProcessId`, `KeStackAttachProcess`, `ZwQueryVirtualMemory`, `ZwProtectVirtualMemory`, `MmCopyMemory`, `MmGetPhysicalMemoryRanges`, `MmMapIoSpaceEx`, `MmUnmapIoSpace`, `ZwQueryInformationProcess`.
- PDB path: `F:\Source Codes\IceCubes-Driver\x64\Release\Windows-Ice-Monitor.pdb` (Anti RVA `0x7125300`, Ocean RVA `0x7d66a60`).
- Extracted copy: `embedded_Ice-Monitor.bin`.
- **Confirmed:** both builds ship the identical "Windows-Ice-Monitor" driver image. **Inference:** kernel process/memory inspection capability; the driver is data here (not executed).

---

## 3. String extraction and classification

### 3.1 Raw extraction counts

`01_string_scan.py` extracted printable ASCII (`\x20-\x7e`, length ≥4) and UTF-16LE runs (length ≥4 printable code units) from the restored sections. Outputs are `01_strings_AntiSSTool.tsv` / `01_strings_Ocean.tsv`.

| Sample | `.text` ASCII (+UTF16) | `.rdata` ASCII (+UTF16) | `.data` ASCII (+UTF16) | `.pdata` ASCII | Total runs |
|---|---:|---:|---:|---:|---:|
| AntiSSTool | 1,297,423 (+23) | 99,093 (+501) | 14,027 (+133) | 27,561 | 1,438,761 |
| Ocean | 1,442,787 (+37)* | 511,366 (+536) | 40,769 (+362) | 23,338 | 2,019,196 |

\* Ocean also has 1 ASCII run in its extra `.text` section index 4.

**Important caveat:** `.text` yields over a million 4+ byte printable runs because x86-64 machine code is full of printable-byte sequences. Those are **not strings**. The meaningful data-bearing sections are `.rdata` and `.data`; raw counts are only an extraction baseline.

### 3.2 Separating app strings from library strings

Go and native string literals are densely packed, often without NUL separators. To recover exact literals, `04_xref_strings.py` decoded `LEA [RIP+disp]` followed by length-load immediates and attributed them through `.pdata` function ranges (and Go function names). This produced candidate literal sets:

| Sample | Recovered code string xrefs | Distinct literal (RVA,length) candidates | Functions with string xrefs |
|---|---:|---:|---:|
| AntiSSTool | 27,976 | 8,537 | 8,875 |
| Ocean | 32,898 | 10,149 | 10,276 |

The candidate sets still include library text (Go stdlib, ImGui, Rust/YARA-X, SQLite, Lua, protobuf, Windows API tables). Classification below uses both source-function identity and content.

#### Library / non-app families confirmed in the restored sections (both dumps unless noted)

| Family | Evidence (examples) | App relevance / exclusion |
|---|---|---|
| Go runtime + stdlib | `runtime.*`, `internal/abi`, `reflect`, `net/http`, `crypto/tls`, `crypto/rsa`, `debug/pe`, `debug/macho`, `database/sql`, `os/exec`, `syscall.(*LazyProc)`; Go buildinfo/fipsinfo magic; hundreds of `runtime`/`internal` function names in pclntab | Core runtime/standard library; not app strings. Go transport/URL docs and error text account for nearly all network-looking strings. |
| Dear ImGui / ImPlot / cimgui-go | `Dear ImGui 1.91.9`, `ImGui 1.91.9b (19191)`, `imgui.ini`, `imgui_log.txt`, `Plotting`, `implot`, `ocornut/imgui` FAQ/wiki URLs, ImGui demo/error strings | GUI toolkit in both. Library demo labels are not app menu strings. |
| YARA-X (Rust) | `yara_x`, `yara-x-fe30caeb5d2c4236` in AntiSSTool, `not a YARA-X compiled rules file`, `invalid YARA-X compiled rules file`, `cannot encode YARA-X rules`, `yara.proto`, `vt/sandbox.proto`, `BehaviourTrait`, `VerdictTag` | Linked scan engine. No embedded YARA rule text. Ocean links a newer Rust dependency set (e.g. `wasmtime-48.0.10`/`cranelift-0.135.10` vs AntiSSTool `wasmtime-43.0.2`/`cranelift-0.130.2`; `regex-1.13.2` vs `1.12.4`; `aho-corasick-1.1.5` vs `1.1.4`). |
| protobuf 3.7.2 + VirusTotal behaviour/verdict schema | `protobuf-3.7.2\src\...`, `BehaviourTrait`, `BehaviourVerdict`, `VERDICT`, `VerdictTag`, `CuckooJson`, `HttpJson`, `TcpJson`, `UdpJson`, `MACRO_*`, `CHECKS_*` enum names | Linked Rust protobuf data in both; `CHECKS_*`/`CuckooJson` are **not** app checks/rules. |
| SQLite | `SQLite format 3\0`, `sqlite3`, SQL engine error messages and internal SQL (`sqlite_schema`, FTS3/rtree strings), `sqlite3` driver name | Statically linked SQLite amalgamation in both; not an embedded database. |
| Lua 5.4.2 | `$LuaVersion: Lua 5.4.2  Copyright (C) 1994-2020 Lua.org, PUC-Rio`, `LUA_PATH`, `LUA_CPATH`, `\\?\\5.4\\?.lua`, `golua_*` C exports | Lua runtime (not 5.1); no embedded script. |
| MinGW/UCRT/CRT/libunwind | `Mingw-w64 runtime failure`, `libunwind: _GCC_specific_handler`, UCRT import names, `__C_specific_handler`, `VCRUNTIME140` | C/C++ runtime linked into the native host. |
| Windows API name tables | Long packed tables including `D3D11CreateDevice`, `ShellExecuteW`, `CloseClipboard`, `NtQueryInformationProcess`, `CheckRemoteDebuggerPresent`, `GetModuleHandleW`, `BitBlt`, `CreateNamedPipeW`, `SetWindowDisplayAffinity`-absent, etc. | API names in the lookup/import-name pool are not proof of call sites. |
| Certificate metadata | Microsoft PKI CRL/OCSP/cert URLs in `.data` (both); SSL.com cert/AIA/CRL URLs in Ocean packed cert metadata per reference report | Signature/certificate metadata only; not app endpoints. |

### 3.3 App string pool

App-specific Go literals sit in a dense packed pool near the start of the Go string data:

- AntiSSTool: `.rdata` around RVA `0x4e3a000`–`0x4e44346` (roughly 42 KB, before the large Go/HTTP string cluster at `0x4e44346`).
- Ocean: `.rdata` around RVA `0x4aad000`–`0x4ab3050` (roughly 25 KB, before the corresponding cluster at `0x4ab3050`). Ocean also has app-related literals at later `.rdata` locations.

The pool contains app indicator lists (VM/anti-analysis/debugger/game/cheat/process names), firmware/device strings, path templates, and product branding mixed with Go stdlib literals. Curated exact app-string comparison (82 rows) is in `10_app_strings_compare.tsv`:

| Status | Curated rows | Examples |
|---|---:|---|
| Shared | 39 | `Ocean`, `%s\logs`, `\\.\%s`, `USBSTOR`, `USB\VID`, `HidUsb`, `usbccgp`, `qemu-ga`, `prl_eth`, `vmware`, `wine_get_version`, `UEFI`, `BIOS`, `EDID`, driver PDB path, FiveM/DayZ/SCUM/Rust/Roblox/Hytale/HorizonNox, x64dbg/x32dbg/scylla/windbg/ghidra/de4dot, shared YARA/EVTX/display methods |
| AntiSSTool-only | 26 | `ocean-UpTime`, Sysmon config/targets, driver commands, driver/event JSON field strings, driver-state method names |
| Ocean-only | 17 | `POWERED BY ANTICHEAT.AC`, `json:"AdventTheme"`, `json:"scannerTheme"`, `json:"BackgroundColor"`, `header_svgs`, `TryRecreateDevice`, `AddNotification`, `SetDisplaySize`, `AddFontFromMemoryTTF`, `SetIniFilename`, `DisplayFrameBufferScale`, `RefreshFonts`, `UpdateAnimation`, `PrepareForEntry`, `CheckAutoScan`, `CheckClipboard`, `CheckExecutableName` |
| Not found | 0 | — |

**App-vs-library conclusions (confirmed):**
- AntiSSTool has broad process/game/cheat/debugger indicator lists in its app pool: representative strings include `FiveM`, `DayZ`, `SCUM`, `Rust`, `Roblox`, `Hytale`, `HorizonNox.exe`, `x64dbg`, `x32dbg`, `scylla`, `windbg`, `ghidra`, `de4dot`, `VMware`, `QEMU`, `Parallels` tokens, `USB\VID`, `SMBIOS`, `EDID`, `ocean-UpTime`.
- Ocean has the same broad lists plus `POWERED BY ANTICHEAT.AC` and UI/theme vocabulary (`AdventTheme`, `scannerTheme`, `BackgroundColor`, SVG headers).
- Neither contains the literal `AntiSSTool` or `anti-screenshot`/`streamproof` in its restored sections.

---

## 4. Endpoints, URLs, domains, IPs, ports, headers, auth/license/update

Exhaustive candidate inventory: `10_endpoints_inventory.tsv` (88 URL candidate rows; plus endpoint-like tokens).

| Candidate class | Count/rows | Representative values | Assessment |
|---|---:|---|---|
| Library/doc/error URLs | 52 | `https://go.dev/...`, `https://github.com/ocornut/imgui...`, `https://developers.google.com/protocol-buffers/...`, `https://bytecodealliance.org/...`, `https://virustotal.github.io/yara-x/docs/...`, Microsoft Learn/Mandiant hash docs, W3C XML namespaces, IETF/RFC/Python/Java docs | Go/Rust/ImGui/library documentation and error strings; not app endpoints. |
| Certificate metadata URLs | 32 | `http://www.microsoft.com/pkiops/...`, `http://crl.microsoft.com/...`, `https://www.microsoft.com/en-us/windows` | Embedded X.509 certificate fields (CRL/AIA/certificate policy); not app endpoints. Ocean packed Authenticode cert adds SSL.com AIA/CRL URLs per reference. |
| Merged Go string-pool tokens | 4 | `ftp://NVIDIA`, `http://chunkedIM`, `ftp://.class...`, `http://upgradeUpgrade...` | Adjacent pool literals concatenated by scanning; no URL object/path. |
| Go net constants | 2 | `127.0.0.1:53` (Anti/Ocean, `.rdata`) | Go resolver default literal; not an app endpoint. |
| Go net/http constants | 5 | `Sec-WebSocket-Protocol:`, `Sec-WebSocket-Accept:`, `Sec-WebSocket-Extensions:`, `Upgrade: websocket`, `HTTP/1.1 101 Switching Protocols` | Standard Go HTTP/WebSocket header table; not an app WebSocket endpoint. |
| Branding/domain text | 1 | `ANTICHEAT.AC` (Ocean `POWERED BY ANTICHEAT.AC`, RVA `0x4b0d1ae`) | Branding only; no scheme/path. Version resource/company metadata (`Ocean @ anticheat.ac`) also exists in both per reference reports. |
| **App endpoint candidates** | **0** | — | **No confirmed app HTTP/HTTPS/WebSocket/FTP endpoint, path, host, header, token, license or update URL.** |

Additional negative checks:
- Bare domains in recovered literal set: only `index.crates.io` (Cargo source paths), `go.dev`, `www.w3.org`; no application domain.
- `ipv4` raw hits include only `127.0.0.1:53` in real data; Ocean's apparent `1.1.1.1`/`1.2.1.1` hits are dotted **Go function names** (e.g. `...func1.1.1.1`) in pclntab name tables, not IPs.
- Port-like tokens (`:53`, `:80`, `:443`, `:1080`) occur inside Go network/default string pools or merged app indicators, not in URL/host contexts.
- `auth`, `token`, `bearer`, `license`, `update` raw hits resolve to Go/HTTP/crypto library words (e.g. `tokenize`, `authorization` header constants in `net/http`, `os/user` token errors), not app endpoints or credentials.
- Recovered import lists contain no obvious WinHTTP/WinINet/Winsock/URLDownload API in the imports shown; this is not proof of runtime absence because imports are protected and dynamically resolved.

---

## 5. JSON schemas, SQLite/SQL, scripts, rules, configs, blobs

### 5.1 JSON

Counts from restored sections (`json:"..."` Go struct tags; `10_json_keys_compare.tsv`):

| Sample | Tag occurrences | Unique tag values |
|---|---:|---:|
| AntiSSTool | 1,682 | 1,156 |
| Ocean | 1,786 | 1,233 |

Delta (set of exact tag strings): **1,058 shared; 98 AntiSSTool-only; 175 Ocean-only.**
Exhaustive lists: `10_json_keys_anti_only.txt`, `10_json_keys_ocean_only.txt`, `10_json_keys_shared.txt`.

Representative AntiSSTool-only tags (driver/EVTX/reboot/config domain):
`driver_loaded`, `driver_service`, `evtx`, `evtx_records`, `evtx_last_event`, `evtx_last_record`, `channel_registered`, `pending_reboot`, `pending_reboot_boot`, `pending_reboot_reason`, `windows_birth`, `windows_birth_src`, `cfg`, `cfg_sha256`, `config_embedded`, `config_pinned`, `drv`, `drv_sha256`, `exe_sha256`, `RuleName`, `SourceImage`, `TargetImage`, `SourceProcessGuid`, `TargetProcessGuid`, `SourceProcessId`, `TargetProcessId`, `SourceUser`, `TargetUser`, `StartAddress`, `StartFunction`, `StartModule`, `UtcTime`, `NewThreadId`, `clear_events`, `reactivations`, `covers_start`, `covers_end`, `records`, `history`, `snapshot`, `installs`, `root`, `elevated`, `running`, `start_type`, `legacy_drv`, `legacy_exe`, `image_path`, `first_seen`, `last_seen`, `last_kind`, `evtx_created`, `modified`, `max_record`, `mac_only`, `truncated`, `page_rva`, `offset_in_page`, `offset_in_page_hex`, `records_exact`, `state_present`.

Representative Ocean-only tags (UI/theme + stats/memory):
`AdventTheme`, `scannerTheme`, `BackgroundColor`, `ClearColor`, `Colors`, `CopyrightColor`, `FooterText`, `Images`, `LogoMaxHeight`, `LogoMaxWidth`, `LogoScale`, `MainColor`, `MainLogoColor`, `MainTextColor`, `NotificationColor`, `ProgressColor`, `RayColor`, `Speed`, `Title`, `header_svgs`, `header_svg`, `icon_svgs`, `NumBubbles`, `NumCaustics`, `NumParticles`, `NumRays`, `BitLockerEnabled`, `BitLockerEncrypted`, `BitLockerRecoveryInfo`, `DHCPEnabled`, `DriveName`, `FileSystem`, `FreeSpace`, `FriendlyName`, `IPAddresses`, `MACAddress`, `MemoryType`, `NetworkName`, `TotalSize`, `bytesRecv`, `bytesSent`, `packetsRecv`, `packetsSent`, `cores`, `dnsDomainName`, `domainAndName`, `sensorCritical`, `sensorHigh`, `sensorTemperature`, `temperature`, `serialNumber`, `scanner`, `findings`, `verdict`, `resolution`, `resolutions`, `decommitted_private`, `decommitted_shared`, `exec_stripped_private`, `exec_stripped_shared`, `unmapped_private`, `unmapped_shared`, `live_exec_image`, `live_exec_mapped`, `live_exec_private`.

Caveat: JSON tag sets include fields from statically linked libraries as well as app structs (for example gopsutil-style host/disk/net/sensor fields in Ocean, and crypto/PE/EVTX/protobuf structs in both). The *clusters* above are strongly app-relevant, but not every one of the 1,156/1,233 tags is an application feature. Ocean's UI theme cluster (`AdventTheme`, `scannerTheme`, SVG/footer/logo fields) is unambiguously app/UI-specific because it matches Ocean-only methods/assets.

Hard-coded native JSON response templates (identical both, different RVA):
- AntiSSTool `.rdata` RVA `0x6d955b6`: `{"success":0,"pid":` ... `,"modules":0,"hooks":[]}` and RVA `0x6d955e3`: `{"success":1,"pid":` ... `,"modules":` ... `,"hooks":[` ...
- Ocean `.rdata` RVA `0x7924806` / `0x7924833`: identical templates.
- Exported native `ScanProcessToJson` (Anti `0x4d34b40`, Ocean `0x4950910`) builds these; related native strings include `gameoverlayrenderer64.dll`, `.text`, `NtSuspendProcess`, `NtResumeProcess`, `d3dcompiler`, `dbghelp`, `stub.dll`, `XAudio`.

### 5.2 SQLite / SQL

- `SQLite format 3\0` occurrences are library string constants, not database files:
  - AntiSSTool `.rdata` RVAs `0x6b499a0`, `0x6b4dcf0`.
  - Ocean `.rdata` RVAs `0x77089f0` and `0x770cd40` (file offsets `0x77079f0` and `0x770bd40`).
  - Following bytes are SQLite API/error strings; header page-size fields are invalid (e.g. 45519, 16416), so these are not valid SQLite headers.
- SQL strings are the SQLite amalgamation's internal statements (`CREATE TABLE x(type text...)`, `sqlite_schema`, FTS3/rtree templates). Rows: ~100 Anti / ~101 Ocean regex hits.
- **No application SQLite schema, table name family, query, database filename, `.db`/`.sqlite` path, or embedded valid SQLite database was isolated.** Presence of SQLite means the app likely opens/creates a local database at runtime, but no DB exists in the dump.

### 5.3 YARA / rules

- No textual YARA rule header (`rule Name {`, `meta:`, `strings:`, `condition:` body) exists in either dump: regex count **0**.
- Only YARA-X library strings occur: `not a YARA-X compiled rules file`, `cannot encode YARA-X rules`, `cannot decode YARA-X rules`, `invalid YARA-X compiled rules file`, `yara.proto`, `vt/sandbox.proto`.
- **No embedded compiled YARA ruleset confirmed** (no standalone compiled-rules blob isolated). The scan-engine wrappers have `GetRules`, `RuleMatching`, etc., so rules are expected to be supplied/compiled from elsewhere at runtime (inference).

### 5.4 Lua

- Linked static Lua runtime is **Lua 5.4.2**, not Lua 5.1: `$LuaVersion: Lua 5.4.2 Copyright (C) 1994-2020 Lua.org, PUC-Rio` at Anti RVA `0x6d9022d` and Ocean RVA `0x791763d`; `LUA_PATH`/`LUA_CPATH` include `5.4` paths.
- `golua_*` C exports (10 names) are present in both export tables.
- **No embedded Lua script** found: no `local function`, `require(`, script body, or script file blob. Ocean's single `local function` substring is inside the parser error text `"not a local function"`.

### 5.5 Paths, configs, rulesets, databases

| Item | AntiSSTool | Ocean | Evidence |
|---|---|---|---|
| Log-directory template | present | present | `%s\logs`, Anti RVA `0x4e4398a`, Ocean RVA `0x4ab2c1a` |
| Device/volume path templates | present | present | `\\.\%s` (Anti `0x4e4336a`, Ocean `0x4ab0fd7`), `\\.\%s:` (Anti `0x4e4336a`, Ocean `0x4ab2536`) |
| Embedded driver PDB path | present | present | `F:\Source Codes\IceCubes-Driver\x64\Release\Windows-Ice-Monitor.pdb` (Anti RVA `0x7125300`, Ocean `0x7d66a60`) |
| ImGui default config/log names | library strings | library strings | `imgui.ini`, `imgui_log.txt` (ImGui library; not confirmed app config) |
| Application config/database path (e.g. `config.json`, `rules.db`) | **not found** | **not found** | no plaintext app config/database filename in restored sections |
| Sysmon XML configuration | **present** | **absent** | Anti `.data` RVA `0x7084826`, file off `0x7083426`, 1,744 B, SHA-256 `7591f139b5ea153ef4e8289d25647ee7d816a32c29335af2e6dd257797f18127` |
| Driver/config command tokens | **present** | **absent** | `restore_files`, `apply_config`, `enable_services`, `start_services`, `"%s" -u`, `"%s" -m` (Anti `.rdata` RVAs `0x4e5410e`, `0x4e532e4`, `0x4e55d04`, `0x4e54eff`, `0x4e442c8`, `0x4e442cf`) |
| YARA/Lua/SQLite database blobs | none confirmed | none confirmed | see above |

The AntiSSTool Sysmon XML (`embedded_SysmonConfig.xml`) is configuration text, not a YARA ruleset. It contains:
- `<Sysmon schemaversion="4.90">`, `<HashAlgorithms>SHA256,IMPHASH</HashAlgorithms>`, `<CheckRevocation>true</CheckRevocation>`, `<DnsLookup>false</DnsLookup>`.
- Rule groups G1–G6: ProcessCreate include, ProcessTerminate include, DriverLoad exclude, ImageLoad include (CLR DLLs, `.NET` Forms; invalid signatures for `\d3d`/`\opengl32.dll`), CreateRemoteThread include, ProcessAccess include with targets `C:\Windows\System32\svchost.exe`, `\FiveM_`, `GameProcess.exe` and suspicious GrantedAccess masks.

### 5.6 Embedded blobs / assets / archives

Exhaustive table: `10_embedded_blobs.tsv`. Extracted files: `embedded_Ice-Monitor.bin`, `embedded_SysmonConfig.xml`, `assets/*`.

| Blob | AntiSSTool | Ocean | Notes |
|---|---|---|---|
| Kernel driver PE | RVA `0x7122d68`, off `0x7121968` | RVA `0x7d644c8`, off `0x7d634c8` | **identical** SHA-256 `e8ac765a...`; 13,312 B |
| Sysmon XML | RVA `0x7084826`, off `0x7083426`, 1,744 B | absent | **AntiSSTool-only** |
| Base64 512×512 PNG | RVA `0x4ff55ce` | RVA `0x4d900d4` | identical decoded SHA-256 `714321be...`; 22,272 b64 chars (16,703 B) |
| Base64 31×37 PNG | RVA `0x4fbe7db` | RVA `0x4d891f1` | identical decoded SHA-256 `da4b30ef...`; 3,688 b64 chars (2,764 B) |
| Base64 50×50 PNG | RVA `0x4fbc725` | RVA `0x4d7e8cb` | identical `acf56b8c...`; 2,520 b64 chars (1,889 B) |
| Base64 50×50 PNG | RVA `0x4fbd113` | RVA `0x4d7f2b9` | identical `933f46c7...`; 2,756 b64 chars (2,065 B) |
| Base64 50×50 PNG | RVA `0x4fbdbed`, 3,036 b64 chars (`acbe1c65...`) | RVA `0x4d87953`, 6,280 b64 chars (`2e86b99b...`) | **different 50×50 PNG** |
| Base64 TTF/OTF | **absent** | RVA `0x4db6827`, 5,944,584 b64 chars | **Ocean-only**; decoded 4,458,436 B; sfnt `Dongle Regular` v2.000, SIL OFL, Dongle Project/Yanghee Ryu; decoded SHA-256 `2332bcc55921c14a9d21c1d03156432ad6538366f7a74e87d8e054584b0ea4e6` |
| Go buildinfo/fipsinfo | `.data` RVA `0x7061000` (off `0x705fc00`) | `.data` RVA `0x7c2a000` (off `0x7c29000`) | both say version `unknown`; 32-byte inline `Go fipsinfo` digest differs; not an app archive |
| Resources | 56 payloads | identical 56 payloads | per reference report: 45 PNG icons in 9 groups, RT_VERSION, RT_MANIFEST |

**No valid ZIP/gzip/7z/RAR/Zstandard archive or SQLite database is embedded** in the restored sections.
- `PK\x03\x04`, `gzip`, `7z`, `Rar!` sightings are instruction bytes in `.text`, library constants, or packed Go string literals.
- The conspicuous magic cluster in Ocean `.data` (`%PDF-`, `GIF87a`, `RIFF...WEBP`, `OTTOttcfwOFFwOF2PK`, `PRI * HTTP/2.0`, `YARA-X`, `Rar!`) includes Go `net/http` content-sniff signatures mixed with packed Go string literals; AntiSSTool has the same kind of signature constants in `.data` at `0x7061401`–`0x7065c28`. It is **not an archive or an app file-signature database**.

---

## 6. Go pclntab / moduledata reconstruction

Outputs: `02_go_functions_*.tsv`, `02_go_names_*.tsv`, `02_go_symbols_summary.json`, `07_go_nametable_*.tsv`, `07_go_bare_name_delta.tsv`.

### 6.1 Headers and tables

Both dumps use nonstandard/randomized pcHeader magic bytes (consistent with garble). Both have `ptrSize=8`, text start `0x1400013e0` (RVA `0x13e0`), confirmed by the moduledata's `text` field. (Naively adding Go `entryoff` to `.text` RVA `0x1000` is wrong by `0x3e0`; this was corrected before symbol attribution.)

| Item | AntiSSTool | Ocean |
|---|---|---:|
| pcHeader file offset / RVA | `0x5068fc0` / `0x5069fc0` | `0x53c9a60` / `0x53caa60` |
| pcHeader magic bytes | `4d b0 77 ff` | `a1 5b 6c 21` |
| `nfunc` | 156,818 | 101,123 |
| functab file offset / RVA | `0x53f3058` / `0x53f4058` | `0x66a1518` / `0x66a2518` |
| funcnametab file offset / RVA / size | `0x5069008` / `0x506a008` / 346,888 B | `0x53c9aa8` / `0x53caaa8` / 4,098,752 B |
| Nonempty name-table entries | 10,746 | 167,460 |
| Unique name entries referenced by `_func` | 9,671 | 101,122 |
| Unreferenced/inlined name entries | 1,075 | 66,338 |
| `_func` records carrying a name | 11,504 | 101,122 |
| moduledata file offset / RVA | `0x705fcc0` / `0x70610c0` | `0x7c290c0` / `0x7c2a0c0` |
| `text` / `etext` VA | `0x1400013e0` / `0x143a0da50` | `0x1400013e0` / `0x14344d130` |
| `minpc` / `maxpc` | `0x1400013e0` / `0x143a0da41` | `0x1400013e0` / `0x14344d121` |

AntiSSTool was compiled/linked with most function names stripped or randomized (about 145k of 156.8k `_func` records have zero name offsets); Ocean retains nearly all names (101,122 of 101,123). This explains why AntiSSTool's capability surface is found in reflection/type metadata and anonymous code rather than in `main.*` names. **Do not interpret missing AntiSSTool function names as missing functionality.**

### 6.2 Confirmed AntiSSTool app functions and metadata

| Symbol / item | RVA / location | Evidence / purpose |
|---|---:|---|
| `main.(*ujoA3aJ).Replace` | `0x37b59a0` | `_func` name, size `0x3c5`; native string/data transform helper using lookup table |
| `main.WTP4eu` | `0x37b9b80` | `_func` name, size `0x3ea`; app startup/orchestration; calls `IzKRDdhht.XpZZIYtZANy`, game/process scan helpers, etc. |
| `eB9Os1ht4ni.I4MajR27GgA` | `0x37ad180` | large orchestrator (`0x168f`); references `vmware` at xref `0x37ad732`; calls `GetDisplayRefreshRate`, VM checks, EVTX helpers |
| `M3vQa1ipF8.A_4bfE1` | `0x34e1880` | builds/checks VM/service indicators (`qemu-ga`, `prl_eth`, `prl_sf`, `prl_tg`, `mpr.dll`) |
| `tW4IgFPk.(*MRpPs_).GetDisplayRefreshRate` | `0x34daca0` | display refresh query; called by inlined `CheckDisplayRefreshRate` path |
| `M3vQa1ipF8.CheckVirtualBox` | `0x34e35a0` | standalone check |
| `M3vQa1ipF8.CheckKVM` | `0x34e3620` | standalone check |
| `M3vQa1ipF8.CheckQEMU` | `0x34e3720` | standalone check |
| `M3vQa1ipF8.CheckParallels` | `0x34e3860` | standalone check |
| `M3vQa1ipF8.CheckVMFiles` | `0x34e39a0` | standalone check |
| `M3vQa1ipF8.CheckAnyRun` | `0x34e3b00` | standalone check (registry/Any.Run indicators) |
| `CheckVMware`, `CheckDisplayRefreshRate` | name-table RVAs `0x50b9ca4`, `0x50b9ccb`; also type metadata `0x68afb99`, `0x68d6c7f` | no standalone `_func`; inlined into orchestration code |
| `eB9Os1ht4ni.I4MajR27GgA`/`CheckWine`/`CheckSandboxie` code | 9 duplicate 0x28b copies starting RVA `0x5f17c0` (also `0x3279760`, `0x35d1460`, `0x37c0a00`, `0xa79ec0`, `0xc56d20`, `0x1188020`, `0x14a5e40`, `0x18aa7c0`) | each builds `"sbiedll.dll"` from immediates (e.g. at `0x5f18d6`) and resolves `wine_get_version` via `syscall.(*LazyProc).Find` (at `0x5f1a19`) |
| `aI2Ox8oHC6m` scan engine | `GetRules 0x5b7300`, `ScanMem 0x5b87e0`, `ScanFile 0x5b8bc0`, `ScanFileDescriptor 0x5b8f80`, `ScanProc 0x5b9300`, `ScanMemBlocks 0x5b9680`, `RuleMatching 0x5bbcc0` | Go YARA-style wrappers |
| `CcEQw9` EVTX/artifact helpers | `GetExtraInfo 0x1edaba0`, `GetVolumeName 0x1edabc0`, `GetEventID 0x1edabe0`, `GetTimeCreated 0x1edac00`, `GetProvider 0x1edac20`; BIOS/UEFI helper `U3RyqQwk 0x1e4f120` | EVTX field accessors, BIOS/UEFI strings at `0x1e4f33e`/`0x1e4f353` |
| Anonymous USB registry enumeration | `0x1f65000` (called from `CcEQw9.AZ1gARQ 0x1f65b60`) | reads registry subkeys/strings; references `Service`, `USBSTOR`, `HidUsb`, `usbccgp`, `USB\`; likely USB check implementation (inference) |
| `R03XfDPwLkG` driver/config layer | `DriverPresent 0x1e043c0`, `DriverMatches 0x1e043e0`, `PendingRebootDuring 0x1e0bc40`, `PendingRebootRecorded 0x1e0bd00`, `WindowsBirthTime 0x1e0bd20`, `Reinstalled 0x1e0bd80`, `AddHistory 0x1e0b9e0`, `ExePath 0x1e0d020`, `DrvPath 0x1e0d140`, `CfgPath 0x1e0d260`, command/state function `P9fRDKd4 0x1ddc400` | **AntiSSTool-only driver configuration/history/restore logic** |

### 6.3 Check-function union and delta

`10_check_functions_compare.tsv` is generated from raw name/metadata scans + pclntab function table. AntiSSTool has **19** app check names; Ocean has **22** standalone functions. Ocean adds **exactly three**.

AntiSSTool status:
- 6 standalone `_func` implementations: `CheckAnyRun`, `CheckKVM`, `CheckParallels`, `CheckQEMU`, `CheckVMFiles`, `CheckVirtualBox`.
- 2 inlined/name-table-only: `CheckVMware`, `CheckDisplayRefreshRate`.
- 11 reflection/type-metadata-only (no standalone name): `CheckBlacklistedUsernames`, `CheckComodoSandbox`, `CheckCuckooSandbox`, `CheckNamedPipes`, `CheckPortConnectors`, `CheckQihoo360Sandbox`, `CheckRemoteDebugger`, `CheckSandboxie`, `CheckScreenSize`, `CheckUSBDevices`, `CheckWine`.
- 3 absent entirely: `CheckAutoScan`, `CheckClipboard`, `CheckExecutableName`.

Ocean standalone function RVAs (all 22):

| Check | Ocean RVA | AntiSSTool status |
|---|---:|---|
| `CheckAnyRun` | `0x2753960` | func `0x34e3b00` |
| `CheckAutoScan` | `0x12f5b20` | **absent** |
| `CheckBlacklistedUsernames` | `0x2753d60` | metadata `0x68dd168` |
| `CheckClipboard` | `0x12f1640` | **absent** |
| `CheckComodoSandbox` | `0x27541e0` | metadata `0x68c2eff` |
| `CheckCuckooSandbox` | `0x2754380` | metadata `0x68c2f13` |
| `CheckDisplayRefreshRate` | `0x2752b00` | inlined/name-table (`0x50b9ccb`) |
| `CheckExecutableName` | `0x12f59c0` | **absent** |
| `CheckKVM` | `0x27530e0` | func `0x34e3620` |
| `CheckNamedPipes` | `0x2754500` | metadata `0x68bc68d` |
| `CheckParallels` | `0x2753320` | func `0x34e3860` |
| `CheckPortConnectors` | `0x27535c0` | metadata `0x68c677c` |
| `CheckQEMU` | `0x27531e0` | func `0x34e3720` |
| `CheckQihoo360Sandbox` | `0x27542e0` | metadata `0x68ca9bf` |
| `CheckRemoteDebugger` | `0x2746ca0` | metadata `0x68c7790` |
| `CheckSandboxie` | `0x2754140` | metadata `0x68baf82` |
| `CheckScreenSize` | `0x27535e0` | metadata `0x68bc69e` |
| `CheckUSBDevices` | `0x2753b60` | metadata `0x68bc6af` |
| `CheckVMFiles` | `0x2753460` | func `0x34e39a0` |
| `CheckVMware` | `0x2753020` | inlined/name-table (`0x50b9ca4`) |
| `CheckVirtualBox` | `0x2753060` | func `0x34e35a0` |
| `CheckWine` | `0x2754400` | metadata `0x68a4329` |

**Ocean-only check logic (confirmed from disassembly):** `CheckAutoScan` at `0x12f5b20` calls `CheckExecutableName` (`0x12f59c0`); if false, it tail-calls `CheckClipboard` (`0x12f1640`). `CheckClipboard` and `CheckExecutableName` have cached state fields and helper calls. The exact data they test is partly string-obfuscated/library-dispatched and is not asserted here; only the method behavior/name is confirmed.

**AntiSSTool USB/BIOS/Wine/Sandbox evidence** confirms that several "metadata-only" check names correspond to real code, not dead names:
- USB registry function `0x1f65000` references `USBSTOR`, `HidUsb`, `usbccgp`, `USB\`; another large function `G7Bg7G1MNj4.CkzI7aOuUDw0 0x2386820` references `USB\VID`, `VID_`, `PID_`.
- `CcEQw9.U3RyqQwk 0x1e4f120` references `UEFI`, `BIOS`; `CcEQw9.ERcZZyCL 0x1e51640` references `boot`, `locate`.
- The 9 identical 0x28b functions described above resolve `wine_get_version` and load `sbiedll.dll` (Sandboxie).

### 6.4 Confirmed Ocean-only app/UI methods (selected)

| Method | RVA | Evidence/role |
|---|---:|---|
| `zYreqqACzF.(*BHSZp3a).CheckClipboard` | `0x12f1640` | Ocean-only check |
| `zYreqqACzF.(*BHSZp3a).CheckExecutableName` | `0x12f59c0` | Ocean-only check |
| `zYreqqACzF.(*BHSZp3a).CheckAutoScan` | `0x12f5b20` | Ocean-only check; calls previous two |
| `EDF8b0gp.(*CPXruqmB_PS3).TryRecreateDevice` | `0x1617a40` | D3D device recovery/refresh |
| `IiIgVBS.(*Y9zdGgpw).AddFontFromMemoryTTF` | `0x129fb00` | loads embedded font into ImGui |
| `EDF8b0gp.(*CPXruqmB_PS3).RefreshFonts` | `0x1616ac0` | font atlas refresh |
| `IiIgVBS.(*WqlrRWrpV).SetDisplaySize` | `0x12a2020` | display/window sizing |
| `zYreqqACzF.(*FgMaNHuy7d).AddNotification` | `0x12ed320` | UI notification/animation layer |
| `zYreqqACzF` `UpdateAnimation`, `PrepareForEntry`, `SetDisplay`, `SetTiming`, `ShowTitle`, `Apply`, `Draw`, `Overlay` | names in pclntab / type metadata; package at `zYreqqACzF` (410 funcs) | app UI overlay/notification/theme framework |

Ocean package `zYreqqACzF` also has `Check*` plus `AddNotification`, `ChangeProgress`, `NextInterval`, `Normalize`, `PrepareForEntry`, `SetDisplay`, `SetTiming`, `ShowTitle`, `Update`, `UpdateAnimation`, `Apply`, `Draw`, `Overlay`. AntiSSTool has none of `AddNotification`, `NextInterval`, `PrepareForEntry`, `SetDisplay`, `SetTiming`, `ShowTitle`, `UpdateAnimation`, `TryRecreateDevice`, `SetDisplaySize`, `AddFontFromMemoryTTF`, `RefreshFonts`, `SetIniFilename`, `SetConfigFlags` (0 raw occurrences).

AntiSSTool's shared scan engine package is `aI2Ox8oHC6m`; Ocean's corresponding package is `tn2CYtuhG`. Ocean's `tn2CYtuhG` has additional scan wrappers and duplicated wrappers (13 ScanMem-like names vs 3 AntiSSTool names), but the core API vocabulary is shared.

---

## 7. UI strings, features, anti-cheat/overlay/D3D findings

### 7.1 Product identity / UI

- Product identity is **Ocean Anti-Cheat** in both version resources/manifests; resources are identical. AntiSSTool is only the on-disk sample name; no `AntiSSTool` string exists inside the dump.
- App string-pool brand literal `Ocean`: Anti RVA `0x4e3c878`; Ocean RVA `0x4aaec40`.
- Ocean-only UI/branding string: **`POWERED BY ANTICHEAT.AC`** at `.rdata` RVA `0x4b0d1ae` (first raw occurrence of the substring; string scanner shows it inside a 24-char packed run starting around `0x4b0d1ad`).
- Anti-only app label: `ocean-UpTime` at `.rdata` RVA `0x4e3f552`; Ocean's app pool has `UpTime` without the `ocean-` prefix (e.g. context at `0x4ab0179`).
- ImGui strings such as `Dear ImGui Metrics/Debugger`, `ShowStyleEditor`, `NavEnableKeyboard`, `Capture/Logging`, `Font Atlas` are **library demo/help text** in both; do not interpret them as app menu labels.
- No app-specific conventional window/menu strings (`Dashboard`, `Start Scan`, `Settings`, etc.) were isolated from the packed string pool; the native host and Go app may build UI labels at runtime or use library defaults.

### 7.2 Anti-screenshot / streamproof / overlay / D3D

Exhaustive term search is in `antiscreenshot_evidence.txt` (not a deliverable dependency; see report findings). Results:

- **Confirmed in both:** `D3D11CreateDevice` / `D3D11CreateDeviceAndSwapChain` (d3d11.dll), `D3DCompile` (d3dcompiler_47.dll), `D3D11`/`DXGI` strings, Dear ImGui 1.91.9b and ImPlot, `D3DCompile`-related shader strings, clipboard handling exports (`iggPlatformIoGetClipboardText`/`SetClipboardText`), `CloseClipboard`, `GetClipboardData`, `OpenClipboard`, `EmptyClipboard`, `SetClipboardData` in recovered imports, `user32.dll`/`shell32.dll`.
- **Overlay word:** AntiSSTool's `Overlay` hits are Go `debug/pe`/`debug/macho` file-overlay parser APIs (`NewOverlayReader`, `Overlay`, `OverlayLength`, `PrettyOptionalHeaderMagic`), plus ImGui text (`NavWindowingOverlay`, `Simple overlay`). Ocean has the same file-format overlay APIs plus `zYreqqACzF` / `EGIdVaS7m0` methods named `Overlay`/`Apply`/`Draw` tied to its UI notification/theme package. Neither establishes screen-capture blocking.
- **Absent from both (plaintext and UTF-16LE search):** `screenshot`, `streamproof`, `SetWindowDisplayAffinity`, `GetWindowDisplayAffinity`, `WDA_EXCLUDEFROMCAPTURE`, `WDA_MONITOR`, `WDA_NONE`, `WindowDisplayAffinity`, `EXCLUDEFROMCAPTURE`, `CAPTUREBLT`, `PrintWindow`, `DwmRegisterThumbnail`, `DwmEnableBlurBehindWindow`, `DwmSetWindowAttribute`, `DwmGetWindowAttribute`, `DWMWA_`, `DesktopDuplication`, `IDXGIOutputDuplication`, `Windows.Graphics.Capture`, `GraphicsCaptureItem`, `Direct3D11CaptureFramePool`.
- `BitBlt` appears once in each API name table (Anti `.rdata` RVA `0x4e3f546` area; Ocean `0x4ab0167` area) but no app code/xref establishes use.
- Ocean-only overlay/UI layer is real (`zYreqqACzF` methods + theme/font assets), but this is **GUI overlay/notification/theme rendering**, not anti-screenshot or streamproof capture suppression.
- **Conclusion:** the filename `AntiSSTool` is the only direct anti-screenshot label. Static evidence does not confirm screenshot/capture blocking, streamproofing, or WDA usage in either dump. If such logic exists, it is hidden/dynamically constructed in this reconstruction.

### 7.3 Scanner / anti-cheat feature evidence (both unless noted)

- **YARA/YARA-X scan wrappers:** `ScanMem`, `ScanMemBlocks`, `ScanFile`, `ScanFileDescriptor`, `ScanProc`, `GetRules`, `RuleMatching`; matching callback exports (`compilerCallback`, `freeCallback`, `includeCallback`, `importCallback`, `matchCallback`, `metadataCallback`, `onMatchingRule`, `patternCallback`, `ruleCallback`, `scanCallbackFunc`, `slowestRulesCallback`, `streamRead`, `streamWrite`, `memoryBlock*`, `oyxGoOn*`).
- **Game/cheat/process indicators:** FiveM, DayZ, SCUM, Rust, RedM, alt:V, SA-MP, Roblox, Hytale, HorizonNox.exe; debugger/tool names x64dbg/x32dbg, Scylla, WinDbg, Ghidra, de4dot, IDA strings; anti-cheat brand list includes Vape, Xenon, Nuker, etc. (both app pools).
- **VM/sandbox/display checks:** the 19 shared checks above, with code/strings for VMware, VirtualBox, KVM, QEMU, Parallels, VMFiles, Any.Run, Sandboxie, Wine, USB devices, named pipes, screen size, display refresh, blacklisted usernames, remote debugger, etc.
- **Driver/IO:** embedded kernel driver; `ZwQuerySystemInformation`, process/memory APIs in driver; native `NtSuspendProcess`/`NtResumeProcess` wrappers around `ntdll`; `ScanProcessToJson` native export.
- **EVTX/event log:** `GetEventID`, `GetTimeCreated`, `GetProvider`, `GetVolumeName`, `GetExtraInfo` helpers in both; AntiSSTool uniquely embeds the Sysmon config and driver/EVTX history JSON schema.
- **Hardware/firmware:** EDID/BIOS/UEFI/USB registry indicators in both. Ocean additionally recovers `gdi32.dll!GetDeviceCaps`, `setupapi.dll!SetupDiGetClassDevsW`/`SetupDiGetDeviceInstanceIdW`/`SetupDiGetDevicePropertyW`/`SetupDiGetDeviceRegistryPropertyW`/`SetupDiEnumDeviceInfo`/`SetupDiDestroyDeviceInfoList`, `GetSystemFirmwareTable`/`EnumSystemFirmwareTables`, and gopsutil-style hardware/network/memory JSON fields.
- **Lua:** `golua_*` bridge and static Lua 5.4.2 runtime in both; no embedded scripts.
- **Database:** statically linked SQLite in both; no app schema/query strings or DB files.

---

## 8. AntiSSTool vs Ocean — quantified delta and relationship

### 8.1 Structural / dependency delta

| Metric | AntiSSTool | Ocean | Delta |
|---|---:|---:|---:|
| Reconstructed file size | 161,329,152 | 183,086,592 | +21,757,440 (+13.49%) |
| `.text` VSize | 82,021,094 | 78,298,054 | −3,723,040 |
| `.rdata` VSize | 35,810,188 | 51,891,984 | +16,081,796 |
| `.data` VSize / raw size | 37,879,272 / 3,790,336 | 38,701,432 / 4,417,024 | +822,160 / +626,688 |
| `.pdata` VSize | 2,221,524 | 1,933,296 | −288,228 |
| Go `_func` records | 156,818 | 101,123 | −55,695 |
| Named `_func` records | 11,504 | 101,122 | +89,618 (mainly name-stripping difference) |
| Nonempty func name-table entries | 10,746 | 167,460 | +156,714 |
| Recovered imports | 502 / 24 DLLs | 588 / 26 DLLs | +86 / +2 DLLs |
| App check names | 19 | 22 | +3 Ocean-only |
| Curated app-string compare | 26 Anti-only, 39 shared | 17 Ocean-only, 39 shared | 82 rows |
| JSON unique tags | 1,156 | 1,233 | 1,058 shared; 98 Anti-only; 175 Ocean-only |
| URLs/app endpoint candidates | 0 app candidates | 0 app candidates | — |
| Embedded driver | identical | identical | shared |
| Base64 PNGs | 5 (4 shared hashes + 1 different) | 5 (4 shared + 1 different) | 1 different |
| Base64 font | absent | 5.94 MB b64 / 4.46 MB decoded | Ocean-only |
| Sysmon XML | present | absent | Anti-only |
| Authenticode/checksum | unsigned, timestamp 0, invalid checksum | signed, timestamp 2026-12-24, valid checksum | Ocean-only metadata |

### 8.2 Full check-name delta

- Shared (19): `CheckAnyRun`, `CheckBlacklistedUsernames`, `CheckComodoSandbox`, `CheckCuckooSandbox`, `CheckDisplayRefreshRate`, `CheckKVM`, `CheckNamedPipes`, `CheckParallels`, `CheckPortConnectors`, `CheckQEMU`, `CheckQihoo360Sandbox`, `CheckRemoteDebugger`, `CheckSandboxie`, `CheckScreenSize`, `CheckUSBDevices`, `CheckVMFiles`, `CheckVMware`, `CheckVirtualBox`, `CheckWine`.
- **Ocean-only (3):** `CheckAutoScan`, `CheckClipboard`, `CheckExecutableName`.
- **AntiSSTool-only check names:** none (AntiSSTool is a subset of the named check set).

### 8.3 JSON-key delta (exhaustive lists in files)

- Shared: 1,058 tags (e.g., `name`, `pid`, `path`, `size`, `timestamp`, `EventID`, `Channel`, `Provider`, `Computer`, `ProcessID`, `ThreadID`, `SHA256`, `MD5`, `AccessMask`, PE/section/import fields, network/process fields).
- **AntiSSTool-only (98):** `10_json_keys_anti_only.txt` — driver/service/EVTX/reboot/config history fields (examples in §5.1). This is the strongest schema-level evidence for AntiSSTool's unique monitoring/driver-management feature set.
- **Ocean-only (175):** `10_json_keys_ocean_only.txt` — UI/theme/SVG/logo/loading/animation fields, gopsutil-like network/disk/sensor/BitLocker fields, memory accounting fields (examples in §5.1).

### 8.4 App strings/paths/methods present in one but not the other

- **AntiSSTool-only app strings/paths/methods (confirmed):**
  - Sysmon XML and targets (`schemaversion="4.90"`, `\FiveM_`, `GameProcess.exe`) — `.data` RVA `0x7084826`.
  - `ocean-UpTime` label — `.rdata` RVA `0x4e3f552`.
  - Driver command tokens `restore_files`, `apply_config`, `enable_services`, `start_services`, `"%s" -u`, `"%s" -m` — `.rdata` RVAs `0x4e5410e`, `0x4e532e4`, `0x4e55d04`, `0x4e54eff`, `0x4e442c8`, `0x4e442cf`.
  - Driver/state methods `DriverPresent` (`0x1e043c0`), `DriverMatches` (`0x1e043e0`), `PendingRebootDuring` (`0x1e0bc40`), `PendingRebootRecorded` (`0x1e0bd00`), `WindowsBirthTime` (`0x1e0bd20`), `Reinstalled` (`0x1e0bd80`), `AddHistory` (`0x1e0b9e0`), `DrvPath` (`0x1e0d140`), `CfgPath` (`0x1e0d260`), plus `R03XfDPwLkG.LYaKxv.ExePath` (`0x1e0d020`; the bare token `ExePath` occurs twice in unrelated Ocean library strings) and command dispatcher `P9fRDKd4` (`0x1ddc400`). Ocean raw counts for the listed method/JSON tokens are 0 (except the noted unrelated bare `ExePath` substring).
  - Anti-only JSON fields (see above).
- **Ocean-only app strings/paths/methods (confirmed):**
  - Branding: `POWERED BY ANTICHEAT.AC` — `.rdata` RVA `0x4b0d1ae`.
  - Check methods: `CheckClipboard` (`0x12f1640`), `CheckExecutableName` (`0x12f59c0`), `CheckAutoScan` (`0x12f5b20`).
  - UI/overlay/theme/animations: `TryRecreateDevice` (`0x1617a40`), `AddNotification` (`0x12ed320`), `SetDisplaySize` (`0x128b720`), `AddFontFromMemoryTTF` (`0x129fb00`), `RefreshFonts` (`0x1616ac0`), `SetIniFilename`, `SetConfigFlags`, `DisplayFrameBufferScale`, `UpdateAnimation`, `PrepareForEntry`, `SetDisplay`, `SetTiming`, `ShowTitle`, `NextInterval`, `Normalize`, `Apply`, `Draw`, `Overlay`; JSON keys `AdventTheme`, `scannerTheme`, `BackgroundColor`, `header_svgs`, `icon_svgs`, etc.
  - Embedded font asset `Dongle Regular` (`0x4db6827`) and one different 50×50 PNG.
  - Extra imported hardware/firmware APIs (`setupapi.dll`/`gdi32.dll` families).
  - Ocean-only JSON stats/UI fields (see above).
- **Shared app-level features/methods (representative):** `Ocean`, `%s\logs`, `\\.\%s`, USB/BIOS/EDID/VMware/QEMU/Parallels/Wine indicators, driver PDB, `ScanMemBlocks`, `ScanFileDescriptor`, `ScanProc`, `RuleMatching`, `GetDisplayRefreshRate`, `GetEventID`, `GetTimeCreated`, `GetProvider`, `GetVolumeName`, `GetExtraInfo`, FiveM/DayZ/SCUM/Rust/Roblox/Hytale, x64dbg/x32dbg/Scylla/WinDbg/Ghidra/de4dot, 19 checks.

### 8.5 What kind of sample is AntiSSTool?

**Confirmed by static evidence:**
1. Same `Ocean Anti-Cheat 1.0.0.0` product identity, identical 53 original exports/56 resources, identical embedded kernel driver, shared core scan engine, shared ImGui/D3D11, SQLite, Lua 5.4.2, YARA-X, and 19 check names.
2. AntiSSTool is an independent GUI EXE with **unique monitoring/driver-management code and Sysmon configuration** absent from Ocean.
3. Ocean is an independent GUI EXE with **unique checks, UI/theme/font layer, and extra hardware/device API surface** absent from AntiSSTool.
4. AntiSSTool is **not a strict subset** of Ocean, and Ocean is **not a strict superset** of AntiSSTool.
5. AntiSSTool is **not a companion DLL/pure dynamic library**; it is a full executable with the same branding and exports.

**Inference (not proven):**
- AntiSSTool is a sibling/admin/monitoring build oriented toward driver/config management and Sysmon/EVTX monitoring, while Ocean is a fuller player-facing/client UI build with overlay/notification/themes, clipboard/executable auto-scan checks, and hardware/network stats. The static bytes do not prove build order or deployment role.
- The name "AntiSSTool" may reflect an anti-screenshot/streamproof sibling in the vendor's product family, but this build's static content does not confirm any screenshot/capture-blocking implementation; its confirmed unique feature is monitoring/driver state.
- Rules, Lua scripts and SQLite data are likely supplied externally or generated at runtime; they are not embedded in these dumps.

---

## 9. Confirmed vs inferred (quick table)

| Statement | Status | Basis |
|---|---|---|
| AntiSSTool dump is a reconstructed Ocean Anti-Cheat x64 GUI PE with 12 sections, 53 original exports + 3 emulator exports | **Confirmed** | `00_pe_inventory.*`, reference reports |
| Both dumps embed the identical 13,312-byte `Windows-Ice-Monitor` kernel driver | **Confirmed** | byte/hash comparison at `0x7121968` / `0x7d634c8` |
| AntiSSTool uniquely embeds Sysmon 4.90 XML config and driver/EVTX JSON fields | **Confirmed** | `.data` RVA `0x7084826`; `10_json_keys_anti_only.txt`; R03XfDPwLkG metadata/methods |
| Ocean uniquely has `CheckAutoScan/CheckClipboard/CheckExecutableName` | **Confirmed** | pclntab `_func` + Ocean-only raw names; Anti raw occurrence 0 |
| AntiSSTool nevertheless has 19 VM/sandbox/display/USB/BIOS checks | **Confirmed** | pclntab name table, reflection metadata, code/literals at cited RVAs |
| Ocean has an overlay/theme/font UI layer and embedded Dongle font | **Confirmed** | `zYreqqACzF` methods, theme JSON tags, base64 TTF at `0x4db6827`, font name table |
| Neither contains application URLs/endpoints/auth/license/update strings | **Confirmed statically** | exhaustive URL/domain/header scan; only library/cert/Go constants |
| Neither contains embedded YARA rules, Lua scripts, SQLite DBs, or archives | **Confirmed statically** | regex/header scans; SQLite magic are string constants; no valid archive/DB headers |
| Neither contains plaintext WDA/screenshot/streamproof APIs/strings | **Confirmed statically** | targeted ASCII+UTF-16 search; `BitBlt` only API table |
| AntiSSTool is a driver/EVTX monitoring/admin variant and Ocean a client/UI/extra-checks variant | **Inference** | unique feature clusters; build order/role not proven |
| Driver provides kernel process/memory inspection | **Inference** | ntoskrnl import set and driver name; not executed |
| Rules/Lua scripts/config/DB loaded at runtime | **Inference** | scan/Lua/SQLite engines present, data absent |
| AntiSSTool is anti-screenshot/streamproof software | **Not confirmed** | filename only; no supporting static capture-blocking API/strings |

---

## 10. Artifacts and scripts (all under `ocean_reverse\Unpacked\AntiSSTool\`)

### Scripts
- `00_pe_inventory.py` — PE headers/sections/directories/exports/imports/TLS for both dumps.
- `01_string_scan.py` — ASCII/UTF-16LE extraction + Go buildinfo parse from restored sections.
- `02_go_symbols.py` — pclntab/moduledata parser and function/name inventory.
- `03_keyword_scan.py` — targeted static indicator scan.
- `04_xref_strings.py` — RIP-relative `LEA`+length string xref recovery and literal inventory.
- `05_disasm_annotated.py` / `06_disasm_native.py` / `08_ocean_app_disasm.py` — annotated static disassembly of key AntiSSTool app/native functions and Ocean check methods.
- `07_go_name_table_compare.py` — full name-table decode and bare-name comparison.
- `09_compare_inventories.py` — final check/JSON/endpoints/assets/app-string/feature inventories.

### Primary inventories / outputs
- `00_pe_inventory.json`, `00_pe_inventory.txt`
- `01_strings_AntiSSTool.tsv`, `01_strings_Ocean.tsv`, `01_string_scan_summary.json`
- `02_go_functions_AntiSSTool.tsv`, `02_go_functions_Ocean.tsv`
- `02_go_names_AntiSSTool.tsv`, `02_go_names_Ocean.tsv`
- `02_go_symbols_summary.json`
- `03_keyword_hits_AntiSSTool.tsv/.json`, `03_keyword_hits_Ocean.tsv/.json`
- `04_code_string_xrefs_AntiSSTool.tsv`, `04_code_string_xrefs_Ocean.tsv`
- `04_string_literals_AntiSSTool.tsv`, `04_string_literals_Ocean.tsv`
- `04_function_string_refs_*.json`, `04_xref_strings_summary.json`
- `05_disasm_index.json`, `disasm/*.txt`, `ocean_disasm/*.txt`
- `07_go_nametable_AntiSSTool.tsv`, `07_go_nametable_Ocean.tsv`
- `07_go_bare_name_delta.tsv`, `07_go_name_table_summary.json`
- `07_go_interesting_anti_only.txt`, `07_go_interesting_ocean_only.txt`
- **`10_check_functions_compare.tsv`**
- **`10_json_keys_compare.tsv`**, `10_json_keys_anti_only.txt`, `10_json_keys_ocean_only.txt`, `10_json_keys_shared.txt`
- **`10_endpoints_inventory.tsv`**
- **`10_embedded_blobs.tsv`**
- **`10_app_strings_compare.tsv`**, `10_app_strings_AntiSSTool.tsv`, `10_app_strings_Ocean.tsv`
- **`10_feature_matrix.tsv`**
- **`10_structured_data_evidence.tsv`**
- **`10_import_delta.tsv`**
- **`10_comparison_metrics.json`**
- `embedded_Ice-Monitor.bin`, `embedded_SysmonConfig.xml`, `assets/*.png`, `assets/Ocean_font_4db6827.ttf`
- Supporting analysis text: `url_ip_inventory.txt`, `antiscreenshot_evidence.txt`, `structured_blob_validation.txt`, `check_callers.txt`, `key_method_rvas.txt`, `compare_inventory_run.log`, etc.

### Limitations
- The dumps are reconstructed images, not original signed/loaded memory; RVAs/file offsets are relative to these reconstructed PEs. Packed/original sample metadata comes from the reference reports.
- Imports are only those recovered by the emulator/reconstruction (502 Anti / 588 Ocean), not necessarily the complete runtime API surface. Absence of an API string in this dump is not proof the program never calls it dynamically.
- Strings may be constructed at runtime or encrypted; the absence of screenshot/overlay/network strings is a static absence, not a runtime proof.
- `04_xref_strings` length recovery is heuristic when packing merges adjacent Go literals; all key findings were verified by direct byte search/context and, where useful, disassembly. The exhaustive JSON-tag list is a regex extraction of `json:"..."` tags and mixes app and library structs; the report distinguishes the obvious app clusters from library fields.
