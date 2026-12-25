# Ocean Anti-Cheat — Offline Static Reconstruction Report

**Target dump:** `ocean_reverse\VMP\out\Ocean_vmplazy.exe`  
**Target size:** `183,086,592` bytes (`0xAE9AE00`)  
**Target SHA-256:** `a734fd648a79b3a2ec92fcbe8c9ba81111584bd4c540c84e9882a6c9427f80a2`  
**Analysis output directory:** `ocean_reverse\Unpacked\Ocean\`  
**Method:** offline static parsing/disassembly and mathematical transcription of observed cipher arithmetic only. The target was never executed or emulated, no network access was used, and the target dump was not modified.

Confidence labels used below: **[CONFIRMED]** = directly established from bytes/disassembly; **[STRONG INFERENCE]** = multiple consistent static evidence points; **[INFERENCE]** = plausible reconstruction with remaining ambiguity; **[UNRESOLVED]** = not established statically.

---

## 1. Executive Summary

The dump is an obfuscated Go Windows application named **Ocean / Ocean Anti-Cheat**, branded **“POWERED BY ANTICHEAT.AC”**, with a Dear ImGui/D3D11 desktop GUI and a large collection of anti-cheat / forensic scanning engines. The binary is compiled with heavy identifier/path obfuscation, string encryption, and control-flow flattening/dead-code insertion; in several places apparent API calls are unreachable or nonsensical decoys and must not be interpreted as real behavior.

Major confirmed capabilities:

1. **GUI / overlay and branding:** Dear ImGui + D3D11, overlay/dialog text (`Ocean`, `POWERED BY ANTICHEAT.AC`, `Accept`, `Decline`, `privacy`, `paste`, `##pin`, UI palette colors).
2. **Theme fetch and local state:** startup fetches a per-executable theme from **`https://api.anticheat.ac/custom-gui/theme/%s`** using `net/http`, and constructs an application state path under `AppData\Local\Ocean\advent` ending in the hidden filename **`scanner-theme.json`**.
3. **Anti-VM / anti-sandbox / anti-analysis:** VMware, VirtualBox, QEMU, KVM, Parallels, Wine, Sandboxie, Comodo/Qihoo/Cuckoo sandboxes, named pipes, USB/screen/display checks, blacklisted usernames.
4. **Artifact / forensic scanners:** YARA classic and YARA-X integration, Lua 5.1 scripting, SQLite storage, NTFS, EVTX, ESE/JET, registry hive, ShimCache, PE, SMBIOS/EDID/PCI, Windows Update, services, USB, boot/BCD/TPM/BitLocker, event log and filesystem artifacts.
5. **Game / Java / Minecraft scanners:** FiveM/RedM/DayZ/SCUM/Roblox/Rust/Hytale process/path fingerprints, Java/JVM class/process scanning, Minecraft mod/cheat scanning (mods, xray, freecam, no-clip, etc.).
6. **Process-memory / page-table scanning engine:** package `sRw3H4rRVief` contains tokens for live executable memory regions, private/mapped/image execution, decommitted/unmapped pages, PDE/PFN handling, regions/pages/modules.
7. **Embedded signed kernel driver:** a complete x64 native Windows driver (`Windows-Ice-Monitor`, PDB `F:\Source Codes\IceCubes-Driver\x64\Release\Windows-Ice-Monitor.pdb`) is embedded in `.data` at RVA `0x7D644C8`, imported against `ntoskrnl.exe` with physical/virtual memory, process-section and driver APIs. See §7.
8. **HTTP / protocol layer:** `net/http` client and request/response processing (`FormValue`, `FormFile`, `MultipartReader`, cookies, `SetBasicAuth`, response `Cookies`/`Location`), sealed request bodies (`Proof`, `Seal`, `Open`, `Post`, `PostAAD`, `PostSealedBody`), and YARA detection-rule opening. The exact externally reachable route table/listen address was not recovered; apparent `ServeMux.HandleFunc` sites are flattened dead/decoy calls with nil handlers. See §9.

---

## 2. Binary Reconstruction and Go Metadata

### 2.1 Outer PE and restored sections

The dump is a reconstructed PE64 image (`ImageBase = 0x140000000`, `SizeOfImage = 0xCF54000`). Original restored sections plus reconstruction-added sections:

| Section | RVA | Virtual size | Raw offset | Raw size | Notes |
|---|---:|---:|---:|---:|---|
| `.text` | `0x1000` | `0x4AABBC6` | `0x400` | `0x4AABC00` | restored code |
| `.rdata` | `0x4AAD000` | `0x317CF10` | `0x4AAC000` | `0x317D000` | Go strings, type metadata, function tables |
| `.data` | `0x7C2A000` | `0x24E8978` | `0x7C29000` | `0x436600` | initialized data/BSS; also contains embedded signed driver |
| `.pdata` | `0xA113000` | `0x1D7FF0` | `0x805F600` | `0x1D8000` | unchanged original section |
| `.text` | `0xA2EB000` | `0x111` | `0x8237600` | `0x200` | additional small original `.text` |
| `.tls` | `0xA2EC000` | `0x7C9` | `0x8237800` | `0x800` | TLS |
| `.L^R` | `0xA2ED000` | `0x17172D` | `0x8238000` | `0x171800` | packed/protector section |
| `.REp` | `0xA45F000` | `0x9A0` | `0x83A9800` | `0xA00` | packed/protector section |
| `./?n` | `0xA460000` | `0x29BE554` | `0x83AA200` | `0x29BE600` | large protector/metadata section |
| `.rsrc` | `0xCE1F000` | `0x643AC` | `0xAD68800` | `0x64400` | resources |
| `.heapdmp` | `0xCE84000` | `0x1A8` | `0xADCCC00` | `0x200` | reconstruction-added |
| `.idata` | `0xCE85000` | `0x6556` | `0xADCCE00` | `0x6600` | reconstruction-added imports |
| `.devirt` | `0xCE8C000` | `0xC7894` | `0xADD3400` | `0xC7A00` | reconstruction-added/restored code/data |

Outer PE entry point RVA: `0xB7B59D3` (file offset `0x96FFBD3`, inside `./?n`). MSVC Rich/header timestamp: `0x6B2C99EA`.

### 2.2 Go pclntab

A Go pclntab was found in `.rdata` at **file offset `0x53C9A60` / RVA `0x53CAA60`**:

- magic `0x216C5BA1` (mutated from normal Go magic)
- `minlc=1`, `ptrsz=8`
- `nfunc=101,123`, `nfiles=209,218`
- `funcnameoff=0x48`, `cuoff=0x3E8B08`, `filetaboff=0x56C140`, `pctaboff=0x9F91B8`, `pclnoff=0x12D7AB8`
- `_func.entryOff` fields are overwritten/non-authoritative. Real function PCs were recovered as `functab.entryoff + 0x13E0` (the text base offset in this restored image).

Outputs: `go_functions.tsv` (101,123 functions), `go_packages.tsv` (557 package buckets), `go_pclntab_summary.json`, `go_filetab_strings.txt`.

### 2.3 Obfuscation characteristics relevant to interpretation

- Package/type/field/function identifiers are largely randomized (`vJtYm8`, `H6ZOfn_V`, etc.); many stdlib/third-party packages are also renamed.
- Strings are partly plaintext and partly encrypted/obfuscated. Several decoder functions copy a padded decrypted buffer and strip prefix/suffix bytes via a callback.
- Large functions (e.g. `JgTvca8i66A.LkvBiHTCf` ~61 KB, `vJtYm8.EkqGHw8bLhoi` ~52 KB, `UAy9caHUbZ.(*H6ZOfn_V).eVOiY1Q` ~100 KB) are control-flow-flattened with opaque predicates and dead blocks.
- Apparent `ServeMux.HandleFunc` calls were found to pass a zero/nil handler and (at one site) a non-valid route token; they are treated as unreachable/dead-code artifacts, not confirmed route registrations. See §9.
- All reads respected section `SizeOfRawData`; zero-filled BSS addresses were not interpreted as file bytes.

---

## 3. Package Classification and Architecture

`package_map.tsv` classifies all 557 pclntab package buckets; `strings_classified.tsv` classifies 55,229 extracted literal rows.

| Class | Package buckets | Literal rows | Notes |
|---|---:|---:|---|
| `app_core` | 25 | 24,199 | named/custom app packages plus a few functionally identified helpers |
| known `stdlib` | 71 | 9,241 | includes renamed stdlib packages identified by API strings/symbols |
| known `third_party` | 26 | 7,793 | known libraries plus a few unconfirmed helper libraries |
| `stdlib_compiler` | 9 | - | `go:` wrappers/type helpers |
| `unresolved_obfuscated` | 426 | 13,996 | identifiers remain randomized; origin not confirmed |

> Note: “app_core” for a few packages (`aUshQ9KbD`, `HlapZQCNi5B`, etc.) is an over-approximation where upstream origin was not confirmed. `app_strings.tsv` contains readable app-package literals; `obfuscated_strings_candidates.tsv` contains readable candidates from unresolved packages.

### 3.1 Key application packages

| Package | Funcs | Role | Confidence |
|---|---:|---|---|
| `main` | 3,718 | Entry, window lifecycle, startup, app name `"Ocean"` | CONFIRMED |
| `zYreqqACzF` | 410 | ImGui/D3D11 overlay, branding, dialog/UI strings | CONFIRMED |
| `gFSdKuVX` | 339 | Setup/GUI/theme/HTTP client; state path construction | CONFIRMED |
| `vJtYm8` | 9,207 | Main scanner orchestrator, artifact workflows, SQLite access, API/session glue | CONFIRMED |
| `sRw3H4rRVief` | 6,647 | Process-memory / page-table / region scanning engine | STRONG INFERENCE |
| `PEhVuBqkg8Zt` | 5,193 | Hardware/device/driver/OS/boot/TPM/BitLocker/Windows Update scanner | CONFIRMED |
| `QaD5eK5_da` | 4,190 | Minecraft/Java cheat/mod scanner | CONFIRMED |
| `gKUdZHIZpX` | 3,243 | Minecraft mod/cheat scanner | CONFIRMED |
| `GhcZ9t` | 2,723 | Java/JVM process/class scanner | CONFIRMED |
| `ky4aEt` | 2,067 | Java/JVM process/class scanner | CONFIRMED |
| `UAy9caHUbZ` | 2,711 | HTTP session/protocol and YARA detection-rule state layer | CONFIRMED |
| `JgTvca8i66A` | 810 | HTTP handler/client glue, session/rule integration | CONFIRMED |
| `tVSorL` | 1,604 | Config/rule UI form and anti-debugger tool-name checks | CONFIRMED |
| `HCkO8oZ` | 1,439 | Windows update/registry/service/rule state scanner | CONFIRMED |
| `sr0E9n3` | 1,283 | Java/JVM class scanner (related to `ky4aEt`/`GhcZ9t`) | STRONG INFERENCE |
| `V6WV1A` | 902 | Scanner/signature helper (cheat/bypass/d3d/dxgi/mod tokens) | CONFIRMED |
| `S9E4iM4` | 755 | Anti-VM / anti-sandbox / anti-analysis checks | CONFIRMED |
| `ybs37etF` | 389 | Game process/path fingerprinting (FiveM/RedM/DayZ/SCUM/Roblox/Rust/Hytale) | CONFIRMED |
| `jMm2R3Zvf` | 100 | Windows process/memory/debugger/display helper | CONFIRMED |
| `FDum137ir` | 59 | Windows Update Agent wrapper (`CreateUpdateSearcher`, `QueryUpdates`, history) | CONFIRMED |
| `VZZ_aibegEL`, `bXfcSV` | 57, 1,942 | App/server/scanner helper packages (specific duties unconfirmed) | INFERENCE |
| `c55uFFFi`, `Jlm5Tl5`, `PSCMPmvpx_` | 2,036 / 275 / 238 | App helper/scanner subsystems (specific identities unresolved) | UNRESOLVED |

### 3.2 Known libraries / standard packages

| Package | Identification | Evidence |
|---|---|---|
| `B7f4eT8ub` | Go `net/http` | HTTP client/server types/methods, `ServeMux`, `Request`, `Response`, `Header` |
| `tRfVyyIhTBG1` | Go `net` | Listen/Dial/Resolver methods |
| `wWCDADU` | Go `database/sql` | `Register`, `Open`, `QueryContext`, `ExecContext`, `Prepare`, `Begin` |
| `tujHKtfn` | SQLite3 CGO driver (`mattn/go-sqlite3`-like) | Registers driver name `"sqlite3"` at `0x1D14779`; `_cgoexp_*` trampolines; embedded SQLite SQL error/schema text |
| `HZArv9EBMiI` | Go `crypto/tls` | TLS errors/cipher/ECH strings |
| `_6lHMBUEidx` | Go `time` | time format/parse strings and methods |
| `caYg7pLabGAL` | Go `fmt` | Sprintf-like formatting calls used around generated SQL |
| `ziXdea641orn` | Go `strings` | Join/Replace/Strings builder operations |
| `Rf7DDEyQOW` | Go `path/filepath` | join/abs/path helper calls |
| `HDelrS` | Go `net/url` | URL type/error methods |
| `ieKRKSl` | Go `os` / filesystem wrapper (inference) | open/read/seek/stat/chdir/mkdir/chmod/close/getwd strings |
| `xonfexfzAh` | Go `encoding/json` (inference) | marshal/unmarshal/json tokens and RFC3339/time format constants |
| `a7PSflQECP` | `golang.org/x/sys/windows` | Windows API/syscall wrappers |
| `pUPE3iT2382O` | Windows registry API wrapper | registry methods |
| `EPdXG3yz526` | Windows service manager wrapper | service methods |
| `wT5Owez4` | gopsutil process helpers | process/string methods |
| `tn2CYtuhG` | YARA classic wrapper | `GetRules`, `ScanMem`, `ScanFile`, `ScanProc`, `RuleMatching` |
| `eYsm4lEQug3k` | YARA-X Go wrapper | `Scan`, `FastScan`, `MatchingRules`, `SlowestRules` |
| `yU6_LG7y656` | Lua 5.1 (`golua`) | Lua VM API/methods |
| `FjaKb1Prc` | gorilla/websocket | websocket client/dial |
| `gCbx3mothH` | `golang.org/x/net/http2` | HTTP/2 frame/transport strings |
| `pSHGtrx` | NTFS parser | NTFS file/record methods |
| `EVWteO` | EVTX parser | event parser methods |
| `kskYBzy_chvR` | ESE/JET database parser | ESE catalog/page/column methods |
| `i4oJ5O` | Registry hive parser | hive bin/key/value methods |
| `cQUcgNc` | ShimCache parser | ShimCache entries (`Win10CreatorsEntry`) |
| `GJ_mRi6jl554` | PE parser | `GetAnomalies`, `RichHeaderChecksum`, `Authentihash`, overlay |
| `QOP1wr` | SMBIOS/EDID/PCI parser | hardware record parsing |
| `IiIgVBS` | Dear ImGui Go binding | ImGui API/rendering backend |
| `HlapZQCNi5B` | SVG filter/path helper | `refx`, `refy`, `feBlend`, `feTile`, `feFunc*` tokens |

---

## 4. Startup, GUI, Theme and State Path

### 4.1 Application identity and branding

- `main.dkSR7t` references literal **`Ocean`** at RVA `0x4AAEC40` (file offset `0x4AADC40`, length 5). **[CONFIRMED]**
- `zYreqqACzF.APKShoB` references **`POWERED BY ANTICHEAT.AC`** at RVA `0x4B0D1AE` (file offset `0x4B0C1AE`, length 23). **[CONFIRMED]**
- `zYreqqACzF` draws/uses UI dialog strings: `Accept` (`0x4AB016D`), `Decline` (`0x4AB215B`), raw UI block token `privacy` (`0x4AB2154`), `paste` (`0x4AAEF1A`), ImGui hidden ID `##pin` (`0x4AAEF1F`), and palette colors: `#3B82F6`, `#E6F0FF`, `#60A5FA`, `#93C5FD`, `#99bbee`, `#9CC3FF`, `#1F2A44` (`0x4AB2162`–`0x4AB218C`). **[CONFIRMED for bytes/literals; visual use inferred from package context]**
- UI/config labels in `tVSorL` include `Enabled`, `Action`, `Rules`, `System`, `ipv6`, `HTTP`, `route`, `NOW`, plus anti-debug tool names (`Fiddler`, `dumpcap`, `OLLYDBG`, `fiddler`, `ollydbg`, `dotpeek`, `IL DASM`, `sharp`, `x32_dbg`, `x64_dbg`, `PhantOm`, `WPE PRO`, `pdh.dll`, `IDA`). **[CONFIRMED literals]**
- Rendering dependency: Dear ImGui (`IiIgVBS`) and D3D11 imports in the outer PE (`d3d11.dll`, `d3dcompiler_47.dll`). **[CONFIRMED]**
- Type `AdventTheme` and `scannerTheme` appear in Go JSON struct tags (`0x74D8000`, `0x74D99FB`), tying the theme model to the GUI package. **[CONFIRMED tag; semantic link inferred]**

### 4.2 Theme fetch endpoint

Static transcription of `gFSdKuVX.eTGMbGGE0lC` (RVA `0x1623C20`, size 480 bytes), called indirectly from `gFSdKuVX.uK_wJv` at call site RVA `0x161E9C0`, decrypts the 48-byte hardcoded block at `.rdata` RVA `0x4B7BDB7`:

```
raw 48 bytes: 77 75 + 68747470733a2f2f6170692e616e746963686561742e61632f637573746f6d2d6775692f7468656d652f2573 + 7f c1
payload:      wuhttps://api.anticheat.ac/custom-gui/theme/%s\x7f\xc1
after f9SLdFF skips 2 bytes and copies 44 bytes:
              https://api.anticheat.ac/custom-gui/theme/%s
```

- Decoder: `gFSdKuVX.eTGMbGGE0lC` (RVA `0x1623C20`); copy helper `gFSdKuVX.f9SLdFF` (RVA `0x1623B80`) strips the first two bytes. **[CONFIRMED]**
- Call arguments observed: `RDI = 0x53FA79DB79D9991E`, `ESI = 0x8B7ACFC5`. **[CONFIRMED]**
- `uK_wJv` uses `B7f4eT8ub.AP_Wngh_` (`NewRequest`-like) with method `GET` and performs the client request. **[CONFIRMED call flow]**
- The `%s` argument is derived from the application executable basename (`main.main` calls `gFSdKuVX.CLZNFZU`, which extracts the executable base name, before reaching `KEh_IrPOde3J`/`uK_wJv`). **[STRONG INFERENCE from call graph and summary of main flow]**
- No other app-specific HTTP/HTTPS URL was recovered in plaintext or decrypted form. All other URL strings in the dump are documentation URLs, certificate AIA/CRL URLs, library FAQ URLs, or concatenated-string false positives. See `endpoints_urls.tsv`.

### 4.3 State directory and theme cache filename

`gFSdKuVX.uDo67AeLu` (RVA `0x161A040`) builds paths using `Rf7DDEyQOW.apaO00` (`path/filepath.Join`) at call sites `0x161A0F5` and `0x161A180`.

Exact string literals and decoded hidden filename:

- `AppData` (len 7) at RVA `0x4AB1C99`
- `Local` (len 5) at RVA `0x4AAECA4`
- `Ocean` (len 5) at RVA `0x4AAEC40`
- `advent` (len 6) at RVA `0x4AB00EF`
- hidden 4th component decoded from `gFSdKuVX.l7NGxx` (RVA `0x161C100`, output 24 bytes, callback `gFSdKuVX.zvVaLL` at RVA `0x161C060` extracts bytes `[2:20]`):

```
24-byte buffer: 44 c0 73 63 61 6e 6e 65 72 2d 74 68 65 6d 65 2e 6a 73 6f 6e 05 24 8d 8d
payload (18B):  scanner-theme.json
```

Call args for `l7NGxx` at RVA `0x161A128` (call setup `0x161A119`–`0x161A123`): `AL=0x82`, `EBX=0xF0C8E085`, `CL=0x4C`; callback slot RVA `0x76584C0` -> `zvVaLL`. **[CONFIRMED decoded filename]**

**Reconstructed theme cache path (inference):**

```
%LOCALAPPDATA%\Ocean\advent\scanner-theme.json
```

or equivalently `AppData\Local\Ocean\advent\scanner-theme.json`. The first element is produced by an OS/user-directory helper (`ieKRKSl.Xdgr_q` / `ieKRKSl.B8QeKR5_BY`), so the exact environment root (`LOCALAPPDATA` vs `APPDATA`/user cache) is not 100% distinguished statically. **[INFERENCE for root; CONFIRMED components and filename]**

---

## 5. Feature Inventory

### 5.1 Anti-VM / anti-sandbox / anti-analysis (`S9E4iM4`)

Confirmed methods/functions and string evidence:

- `CheckVMware`, `CheckVirtualBox`, `CheckQEMU`, `CheckKVM`, `CheckParallels`, `CheckVMFiles`, `CheckPortConnectors`, `CheckDisplayRefreshRate`, `CheckScreenSize`, `CheckAnyRun`, `CheckUSBDevices`, `CheckBlacklistedUsernames`, `CheckSandboxie`, `CheckComodoSandbox`, `CheckQihoo360Sandbox`, `CheckCuckooSandbox`, `CheckWine`, `CheckNamedPipes`.
- Visible strings: `vmware`, `qemu-ga`, `qemuwmi`, `prl_eth`, `prl_sf`, `prl_tg`, `Johnson`, `Miller`, `george`, `maltest`, `Sandbox`, `malware`, `virus`, `Bruno`, `Any.Run`.
- Hidden token decoded from `S9E4iM4.vYpZArx` at `CheckVirtualBox` (`RVA 0x27530B2`): padded buffer `40 24 8c 12 76 69 72 74 75 61 6c 62 6f 78 01` -> substring **`virtualbox`**. The 64-bit integrity check matches `0xDBAA202038D6DDF9`. Callback `S9E4iM4.ckbfGXWrsdXP` / `fIfGCruBxYZ` lowercases and substring-checks against the VM keyword list.
- `jMm2R3Zvf` supplies `IsDebuggerPresent`, `CheckRemoteDebugger`, `EnumProcesses`, `GetRunningProcessNames`, `WriteProcessMemory`, `QueryInformationProcess`, `CreateFile`, `ZeroOutMemory`, `FreeMemory`, `GetDisplayRefreshRate`.

### 5.2 Hardware, OS, boot, TPM, BitLocker and Windows Update

`PEhVuBqkg8Zt` contains tokens and parsing logic for:

- Firmware/boot: `UEFI`, `BIOS`, `SMBIOS`, `Boot`, `Bootmgr`, `bootmgr`, `bcd`, `Windows`, `System`, `SysPrep`, `BootTime`, `Efi`, `Secure Boot`, `BitLocker`.
- Security/hardware: `TPM 1.2`, `TPM 2.0`, `tpm`, `EDID`, `PCI`, `VEN_`, `DEV_`, `SUBSYS_`, `USB`, `USBSTOR`, `HidUsb`, `RAMDisk`, `Display`, `Video`.
- Drivers/services/updates: `Driver`, `Service`, `Author`, `osfdisk`, `Windows Update`, `AppData`, `Roaming`, `Local`, `ProgramData`.
- Paths/extensions: `C:`, `D:`, `E:`, `Windows`, `System32`, `AppData`, `.txt`, `.ini`, `.json`, `.xml`, `.log`.

`FDum137ir` wraps Windows Update Agent methods: `CreateUpdateSearcher`, `QueryUpdates`, `GetTotalHistoryCount`, `QueryHistory`.
`HCkO8oZ` adds update/registry/service/rule-state scanning.

### 5.3 Filesystem, PE, registry, event log, ESE/JET, NTFS, ShimCache

Confirmed by package names/methods/literals:

- NTFS parser `pSHGtrx` (`ReadAt`, `Data`, `FBlN2n`, record/file methods).
- EVTX parser `EVWteO` (`Events`, `FastEvents`, `UnorderedEvents`, `ParseFileHeader`, `EventID`, `EventRecordID`, `IsEventID`, `MarshalJSON`).
- ESE/JET parser `kskYBzy_chvR` (`FlagSkip`, catalog/page/column methods).
- Registry hive parser `i4oJ5O` (`HiveBin`, `Signature`, `FileName`, `CheckSum`, `DebugString`).
- ShimCache parser `cQUcgNc` (`Win10CreatorsEntry`).
- PE parser `GJ_mRi6jl554` (`GetAnomalies`, `RichHeaderChecksum`, `Authentihash`, overlay, headers, imports, sections, resources).
- `wT5Owez4` gopsutil-like process helpers.
- `a7PSflQECP` Windows API syscalls; `pUPE3iT2382O` registry; `EPdXG3yz526` service manager.
- `vJtYm8` scanner literals include process/tool/script names and artifact paths:
  - Extensions: `.exe .dll .sys .scr .com .ps1 .bat .txt .vbs .rar .zip .cfg .lnk .inf .hta .cpl .msc .msi .cmd .pym .pyc .tlb .mui .nls .cat .drv .ocx .ttf .xml .log .png .jpg .gif .ico .svg .bmp .otf .eot .css .htm .map .pak .dat .etl .dmp .pdb .obj .lib .idx .rev .res .cab .zst .yml .ini .chk .sqm .wim .mp4 .avi .mkv .mov .wmv .flv`.
  - Tools/commands: `obs.exe`, `vlc.exe`, `wsl.exe`, `csc.exe`, `fsi.exe`, `csi.exe`, `bash -c`, `curl`, `wget`, `pwsh`, `wmic`, `msiexec`, `regsvr32`, `-enc`, `iex`, `-decode`, `-exec`, `-out:`.
  - Artifact/registry paths: `BagMRU`, `Bags`, `AppData`, `Local`, `Roaming`, `APPDATA`, `WINDIR`, `regback`, `Windows/SelectCurrentJournal`, `EfiBoot`, `UnicodeDB`, `JOURNAL`, `NTPaths`, `USBSTOR`, `USB\VID`, `VID_`, `PID_`, `amcache`, `winsxs`, `Sysmain`, `dllhost`, `vbc.exe`, `jsc.exe`, `codedom`, `Roslyn`, `Discord`.

### 5.4 Game, Java/JVM and Minecraft scanners

- `ybs37etF`: process/path fingerprinting for `\altv\`, `\redm\`, `\samp\`, `\fivem\`, `\dayz\`, `\scum\`, `GLFW30`, `LWJGL`, `Rust`, `Roblox`, `Hytale`, `Horizon`, `Nox.exe`, `SA-MP*`, `SCUM*`, `DayZ*`, `FiveM*`, `SDL_app`, `memu`.
- `QaD5eK5_da`: Minecraft/Java cheat/mod scanner; tokens `aux`, `block`, `chat`, `client`, `com1`, `con`, `core`, `data`, `entity`, `item`, `lpt1`, `main`, `nbt`, `network`, `nul`, `onTick`, `prn`, `radon`, `realms`, `screen`, `server`, `set`, `setDown`, `sounds`, `state`, `stats`, `tags`, `util`, `world`, `-XDEBUG`, `-xdebug`, `RULE`, `mods`, `modmenu`, `xray`, `XRay`, `sodium`, `lithium`, `iris`, `indium`, `lazydfu`, `elytra`, `Roccat`, `MBDEEP`, `ScanMemory`, `.json`.
- `gKUdZHIZpX`: Minecraft mod/cheat scanning (`mods`, `modmenu`, `\mods\`, `xray`, etc.).
- `GhcZ9t`, `sr0E9n3`, `ky4aEt`: Java/JVM process/class scanning (`jvm.dll`, `awt.dll`, `net.dll`, `nio.dll`, `zip.dll`, `Klass`, `_super`, `_fields`, `_data`, `Symbol`, `Method`, `mc.`, `play.`, `_body`, `_tags`, `_name`, `_length`).
- `V6WV1A`: scanner/signature helper (`bypass`, `cheat`, `citizen`, `common`, `d3d11`, `dxgi`, `mods`, `plugins`, `Enabled`, `Name`, `App=`, `EXECUTE`, `UNKNOWN`, `CHEAT`, `RoccatMBDEEP`).
- `tVSorL`: config/rule UI plus detection of reverse-engineering/network/debug tools (`Fiddler`, `dumpcap`, `OLLYDBG`, `x32_dbg`, `x64_dbg`, `IDA`, `WPE PRO`, `dotpeek`, `IL DASM`, etc.).

### 5.5 YARA / YARA-X / Lua / SQLite

- YARA classic wrapper `tn2CYtuhG` (`GetRules`, `ScanMem`, `ScanFile`, `ScanProc`, `RuleMatching`).
- YARA-X wrapper `eYsm4lEQug3k` (`Scan`, `ScanFile`, `FastScan`, `MatchingRules`, `SlowestRules`).
- Lua 5.1 runtime `yU6_LG7y656` (`golua`).
- SQLite is present both as CGO driver `tujHKtfn` (registers driver `"sqlite3"`) and stdlib `database/sql` `wWCDADU`; see §6.

### 5.6 Process-memory / page-table scanning engine

`sRw3H4rRVief` exposes scanner states and memory/region vocabulary:

- `LIVE_EXEC_PRIVATE`, `LIVE_EXEC_MAPPED`, `LIVE_EXEC_IMAGE`, `EXEC_STRIPPED`, `DECOMMITTED`, `UNMAPPED`
- `pde-2M`, `pfnmax`, `regions`, `pages`, `chain`, `protect`, `state`, `mask`, `valid`, `touch`, `reads`, `writes`, `diffs`, `modules`, `threads`
- Spanish status tokens `CARGADA`, `ANTIGUA`, `EN USO`, `NUNCA` (loaded, old/stale, in use, never)
- `syscall`, `utf16le`, `lea_rip`, `mov_rip`, `jmp_rip`, `jmp_ind`, `jvm.dll`, `XmlFind`, `XmlText`, `EventID`, `Channel`, `REG_SZ`

**[STRONG INFERENCE]** This package is a memory/page-table scanning engine for live process executable regions and hidden/modified memory; it is distinct from the embedded kernel driver but likely complements it.

---

## 6. SQLite / SQL Inventory

All app SQL was hidden behind encrypted-string decoders and was recovered by mathematical transcription. Full rows are in `sql_inventory.tsv`; decoded instances are in `encrypted_strings_decoded.tsv`.

### 6.1 Driver and engine

- SQLite driver registration: `tujHKtfn.init.0` (RVA `0x1D14700`) calls `database/sql.Register` (`wWCDADU.UdrRjf6ynHz`, RVA `0x1CE88C0`) at call site RVA `0x1D14779`.
- Driver name: **`sqlite3`** (string pointer `0x144AB24CD` / RVA `0x4AB24CD`, length 7, read from `.data` slice at RVA `0x7F08770`/`0x7F08778`).
- `tujHKtfn` contains `_cgoexp_*` CGO trampolines and SQLite API hooks (`RegisterFunction`, `RegisterCollation`, `RegisterAuthorizer`, `RegisterCommitHook`, `RegisterRollbackHook`, `RegisterPreUpdateHook`, `RegisterUpdateHook`), consistent with the CGO `mattn/go-sqlite3` driver family. Embedded SQLite engine SQL/error text is present in `.rdata` around RVAs `0x770E000`–`0x771C000` and is **not** app query text.

### 6.2 Application SQL statements (confirmed decoded)

`vJtYm8.j_woSH` builds five setup statements and runs them in an `ExecContext` loop at RVA `0x24562A3`:

| # | SQL | Decoder / call site | Evidence |
|---:|---|---|---|
| 1 | `PRAGMA query_only = 1;` | `vJtYm8.gMMTpQE7` (`0x245B000`), call site `0x2455D82` | 28-byte buffer; callback `gb_y2MvG` payload `[1:23]` |
| 2 | `PRAGMA temp_store = MEMORY;` | `vJtYm8.smTh4OT4mxgc` (`0x245B2C0`), call site `0x2455DCE` | 34-byte buffer; callback `rQbfCUxPJgOP` payload `[1:28]` |
| 3 | `PRAGMA cache_size = -65536;` | `vJtYm8.kLOBFZHK6z` (`0x245B540`), call site `0x2455E1C` | 32-byte buffer; callback `mA6QRq5_Au` payload `[1:28]` |
| 4 | `PRAGMA mmap_size = 268435456;` | `vJtYm8.r3deIWVoEv` (`0x245B7C0`), call site `0x2455E61` | 33-byte buffer; callback `vpAAJYq` payload `[1:30]` |
| 5 | `PRAGMA synchronous = OFF;` | `vJtYm8.hdddhU6_VPFz` (`0x245BA00`), call site `0x2455EA0` | 28-byte buffer; callback `jwKsyCHFL4pw` payload `[0:25]` |

Other confirmed app SQL:

| Function | Call site | SQL | Notes |
|---|---:|---|---|
| `vJtYm8.qZUIuoytQn` | `0x21B384D` -> QueryContext `0x21B3875` | `SELECT Virus, Time, PathId FROM ScanResult` | Decoded from `vJtYm8.aYlcjo` (`0x21B5440`), 42-byte payload; table `ScanResult(Virus, Time, PathId)` |
| `vJtYm8.qZUIuoytQn` | `0x21B3D38` -> QueryContext `0x21B3D60` | `SELECT Id, Name FROM Path` | Decoded from `vJtYm8.yfpJ7X` (`0x21B5AE0`), 25-byte payload; table `Path(Id, Name)` |
| `vJtYm8.j3TyxbS` | call site `0x2457418` | `PRAGMA table_info("%s");` | Decoded from `vJtYm8.fkcB3pq9cQgX` (`0x245E6E0`), 24-byte payload; identifier escaped via `strings.ReplaceAll(table, "\"", "\"\"")` then `fmt.Sprintf` |
| `vJtYm8.j_woSH` | call site `0x2456919` | `SELECT %s FROM "SystemIndex_1_PropertyStore";` | Format template decoded from `vJtYm8.mEpxMK7sWsLW` (`0x245D000`): `SELECT %s FROM "%s";`; table name decoded from `vJtYm8.lYBADEm_` (`0x245D2C0`) with valid integrity hash `0x165677C43A999333`; `%s` columns built via strings.Join(columns, ",") (`TEvDjax97uRt` is strings.Join-like, separator `","` at RVA `0x5361F60`) |

- `SystemIndex_1_PropertyStore` matches the Windows Search ESE table naming convention, and the app also contains an ESE/JET parser (`kskYBzy_chvR`); this strongly suggests processing of Windows Search index contents, although the exact workflow is **[INFERENCE]**.
- No literal `.db`/`.sqlite` filename was recovered; database DSN/path is passed as a runtime argument into `database/sql.Open`/query helpers **[UNRESOLVED]**.
- Additional `Prepare`/transaction calls appear in `vJtYm8.CPxE9IctaB.func4.func1` (`sql.Open` at `0x2643845`, `Begin` at `0x2643852`, `Prepare` at `0x264386f`), but their hidden SQL text was not decoded.

---

## 7. Embedded Signed Kernel Driver (Critical Finding)

A second, fully valid PE64 image is embedded in the outer `.data` section.

### 7.1 Location and hashes

- Outer file offset: **`0x7D634C8`**
- Outer RVA: **`0x7D644C8`** (inside `.data`)
- Length: **`0x5CA0`** (23,712 bytes) = PE image `0x3400` bytes + Authenticode certificate table `0x28A0` bytes
- SHA-256 of full signed blob: **`4f412f9aa89994cda45422d23d6d961809225de9a4f5a8bfbfb9ac0e8725917e`**
- SHA-256 of PE image portion (`0x3400` bytes): `e8ac765ad5678be7e70eda200c70c01bfb3705a3eebac38262478348fb657f75`
- Global slice reference: RVA `0x7F094A0` contains `{ptr=0x147D644C8, len=0x5CA0, cap=0x5CA0}`; referenced by `VcLXdry.nmmOtKy` and several `vJtYm8` scanner functions (deployment mechanism not fully traced).

Statically extracted copies: `embedded_driver_Windows-Ice-Monitor_signed.bin` (full signed blob), plus earlier `embedded_pe_1_7d634c8.bin` (raw PE portion), `embedded_pe_info.json`, `embedded_pe_hits.tsv`.

### 7.2 Driver metadata

- Machine: x64 (`0x8664`)
- Subsystem: Native (`1`, kernel driver)
- Entry point RVA: `0x1000`
- Image size: `0x9000`
- Sections: `.text`, `.rdata`, `.data`, `.pdata`, `INIT`, `.reloc`
- Link timestamp: `0x681D9F12`
- Security directory: RVA `0x3400`, size `0x28A0` (Authenticode signature; certificate chain includes Microsoft Windows Third Party Component CA / Microsoft Time-Stamp Service)
- Characteristic: valid embedded PE image at both file offset 0 and `0x7D634C8`; all other 3,100 `MZ` byte hits were not valid PE headers.

### 7.3 PDB path and imports

PDB path in `.rdata` of the driver:

```
F:\Source Codes\IceCubes-Driver\x64\Release\Windows-Ice-Monitor.pdb
```

Imports (`ntoskrnl.exe`, 27):

```
RtlInitUnicodeString, ExAllocatePool, ExFreePoolWithTag, IofCompleteRequest,
IoCreateDevice, IoCreateSymbolicLink, IoDeleteDevice, IoDeleteSymbolicLink,
ObfDereferenceObject, PsLookupProcessByProcessId, PsGetProcessSectionBaseAddress,
ZwQuerySystemInformation, IoCreateDriver, ExAllocatePoolWithTag,
MmUnmapIoSpace, MmMapIoSpaceEx, ZwClose, MmGetPhysicalMemoryRanges,
MmCopyMemory, MmGetVirtualForPhysical, KeStackAttachProcess,
KeUnstackDetachProcess, ObOpenObjectByPointer, ZwAllocateVirtualMemory,
ZwQueryVirtualMemory, ZwQueryInformationProcess, ZwProtectVirtualMemory
```

Driver strings also include `win32kfull.sys`. The imported API set confirms kernel-level process attachment, virtual/physical memory mapping/copying, memory protection changes, module/process inspection, and driver/device creation. The PDB project name `Windows-Ice-Monitor` identifies the driver project as **IceCubes-Driver / Windows-Ice-Monitor**. Whether the Go parent drops it to disk or maps/loads it reflectively was not fully traced. **[CONFIRMED artifact; deployment inference]**

---

## 8. JSON Schema Inventory

`json_schema.tsv` contains **1,786 tag occurrences**; `json_schema_unique.tsv` contains **1,233 unique tag/option combinations**.

Method:

- Scanned `.rdata` for `json:"..."` strings.
- Recovered immediately preceding length-prefixed Go field identifier (field names are garble-obfuscated, e.g. `Wm_NRUpD`).
- Recovered nearby Go type hints where present (often randomized type names).
- Distinguished JSON name and options (e.g. `omitempty`).

Top repeated keys: `-` (26), `name` (23), `size` (17), `timestamp` (13), `Name` (12), `path` (11), `pid` (10), `type`/`struct` (9 each), `id`/`rva`/`bootinstance`/`time_date_stamp` (8 each), `flags`/`TimeCreated` (7 each), `Path`/`data`/`EventID`/`Channel`/`error,omitempty`/`characteristics` (6 each).

Representative app/domain schema keys:

| JSON key | Options | Example RVA | Field-name/type hint | Domain |
|---|---|---:|---|---|
| `AdventTheme` | - | `0x74D8000` | `Wm_NRUpD` / type `dONi9CZe.HYdI9tR5L0` | app theme |
| `scannerTheme` | - | `0x74D99FB` | `OxY7e3Ha` / `map[string]*...` | UI theme state |
| `bios_vendor` | - | `0x74DC198` | `K5ok0l6zqe` / `GRxiNYd6X.dA7ceNk` | hardware |
| `board_manufacturer` | - | `0x74E7CCF` | `WXWGbNtJ6vc` | hardware |
| `SuspiciousBlocks` | - | `0x74DDB1F` | `YxOSOa` / `JEDAUWtceoP.wW` | memory/scan |
| `BitLockerEnabled` | - | `0x74DF8A8` | `C88rWct` | security |
| `BitLockerRecoveryInfo` | `omitempty` | `0x74F3EDA` | `HA4kGi9J` / `tRfVyyIhTBG1.PfhYE5` | security |
| `tpm_basename` | `omitempty` | `0x74EA337` | `S7CmHdFd_` | TPM/boot |
| `boot_chain_from_wbcl` | `omitempty` | `0x74EF90D` | `BG9jI9` | boot chain |
| `detection_class` | - | `0x74E07B5` | `MuITt09KP` | detection model |
| `available_updates` | `omitempty` | `0x74F0B8C` | `OSUWNL61zS` | Windows Update |
| `available_updates_policy` | `omitempty` | `0x74FE4F5` | `S_7OPFCXCjK2` | Windows Update |
| `scanned_directories` | `omitempty` | `0x74F6606` | `WEhR12OGAzEk` | scan coverage |
| `windows_uefica2023_capable` | `omitempty` | `0x74F80B3` | `YT1uVO` | UEFI/security |

Other confirmed app-relevant JSON keys include: `boot_chain`, `bootloader`, `bootmgr`, `boot_time`, `bcd_error`, `bcd_match`, `bcd_paths`, `bcd_success`, `secure_boot_enabled`, `tpm_basename_usable_for_bcd_compare`, `uefica2023_status`, `uefica2023_error`, `bound_imports`, `delay_imports`, `dos_header`, `imphash`, `hashes`, `signature_algorithm`, `authenticode`, `firmware_type`, `firmware_enabled`, `firmware_applications`, `displayorder`, `displaytext`, `toolsdisplayorder`, `changed_since_last_boot`, `native_os_exists`, `SuspiciousBlocks`, `unwind_info`, `unwind_codes`, `EventID`, `EventRecordID`, `TimeCreated`, `Channel`, `Provider`, `Computer`, `UserID`, `ProcessID`, `parent_process_path`, `parent_pid_timestamp`, `serviceType`, `StartType`, `scan`, `scanner`, `rule`, `recency`, `loaded_before`, `detection`, `score`, `status`.

Caveat: exact object/struct grouping is only partially recoverable because field/type names are randomized and the metadata is stored in a flat type-string table. The inventory records offsets, JSON names/options, preceding field names, and nearby type hints for every tag.

---

## 9. Networking / HTTP Layer and Route Investigation

### 9.1 Confirmed network behavior

- Go `net/http` (`B7f4eT8ub`) and `net/url` (`HDelrS`), `crypto/tls`, HTTP/2, and gorilla/websocket packages are present.
- Outbound theme request: `GET https://api.anticheat.ac/custom-gui/theme/<exe-basename>` (`gFSdKuVX.uK_wJv`). **[CONFIRMED]**
- `UAy9caHUbZ` implements request/response protocol helpers over `*http.Request` / `*http.Response`:
  - Methods on `*H6ZOfn_V`: `Proof`, `Seal`, `Open`, `Post`, `PostAAD`, `PostSealedBody`, `SealAAD`, `SealBytes`, `OpenDetectionRule`, `OpenDetectionRuleLocked`, `Destroy`, `eVOiY1Q`.
  - Uses `Request.FormValue`, `FormValue`/`PostFormValue`, `FormFile`, `MultipartReader`, `ParseForm`, `ParseMultipartForm`, `Cookie`/`Cookies`, `AddCookie`, `SetBasicAuth`, `BasicAuth`, `UserAgent`, `PathValue`/`SetPathValue`.
  - Uses `Response.Cookies()`, `Response.Location()`, `Response.ProtoAtLeast`, `Response.Write`.
- `JgTvca8i66A` integrates with `UAy9caHUbZ` (`SealAAD`, `Post`, `PostSealedBody`) and `vJtYm8` scanner/session workflows.
- Literal HTTP-related tokens in `UAy9caHUbZ`: `GET`, `POST`, `Accept`, `Content-Type`-related library strings, `hdr:`, `tcp`, `tcp4`, `ip4`, `GPS`, `N/A`, `none`, `stop`, `delete`, `Name`, `Rules`, `Enabled`, `Action`, `System`.
- Encrypted rule/session evidence: JSON keys `AvailableUpdates`, `AdventTheme`, `scannerTheme`, etc.; YARA detection-rule open functions in `UAy9caHUbZ`.

### 9.2 Route table caveat (important)

Direct `call` sites to `net/http` route-registration functions found by whole-`.text` scan:

- `JgTvca8i66A.LkvBiHTCf` call site RVA `0x159CD20` -> `(*ServeMux).HandleFunc`; preceding decryptor `JgTvca8i66A.aEgOS1L` (`0x15BCEA0`) decodes a 14-byte padded buffer whose 8-byte payload is **`kA5g3sYx`** (not a valid route pattern), and handler register `RDI` is zero (`xor edi,edi`). `ServeMux.HandleFunc` explicitly panics when handler is nil. **[CONFIRMED static call site and nil arg; observation: unreachable/dead decoy candidate]**
- `vJtYm8.EkqGHw8bLhoi` RVA `0x2512A16` -> `(*ServeMux).HandleFunc`; `RDI=0` (`xor edi,edi`), preceded by `(*ServeMux).Handler` with `RBX=0`. **[CONFIRMED nil args; dead/decoy candidate]**
- Global `http.HandleFunc`-style wrapper `B7f4eT8ub.DhZ3DUL` call sites in `JgTvca8i66A.VnH_C92`, `vJtYm8.nbbR3qXD9h`, `vJtYm8.PSQAQ1ZE.func2.func1`, `vJtYm8.CPxE9IctaB.func3.func1` all set `ECX=0` (nil handler). **[CONFIRMED nil args]**
- No other direct call sites to `(*ServeMux).HandleFunc` or `http.HandleFunc`-wrapper exist in `.text`, and no plaintext route patterns (`/api`, `/scan`, `/upload`, `/ws`, `/health`, etc.) were recovered as referenced app strings. Thus no valid HTTP route table or listen address/port is confirmed. **[UNRESOLVED]**

This pattern is consistent with commercial control-flow obfuscation injecting dead/decoy blocks into flattened handlers. It should not be reported as the real route registration.

### 9.3 Endpoint/URL summary

`endpoints_urls.tsv` contains all extracted/raw URL evidence with classification.

- **App-specific endpoint (only confirmed):** `https://api.anticheat.ac/custom-gui/theme/%s`
- **Brand/domain reference:** `POWERED BY ANTICHEAT.AC`
- **Raw URL-like strings:** documentation/library URLs only, notably ImGui FAQ/wiki, YARA-X docs (virustotal.github.io), LLVM, Google protobuf/time, W3C, IETF RFC3339, Python/Joda docs, go.dev issue/docs, Rust/Bytecode Alliance (wasmtime) docs, Microsoft certificate AIA/CRL URLs.
- No `wss://` endpoint, license/update/auth URL, plaintext localhost bind address, or listen port was recovered.

---

## 10. Encrypted / Obfuscated Strings and Decoders

`encrypted_strings_decoded.tsv` lists all decoded instances and exact call args.

| Decoder | RVA | Caller/site | Output length / payload | Decoded semantic value |
|---|---:|---|---|---|
| `gFSdKuVX.eTGMbGGE0lC` | `0x1623C20` | `gFSdKuVX.uK_wJv` @ `0x161E9C0` | 48B -> 44B URL | `https://api.anticheat.ac/custom-gui/theme/%s` |
| `gFSdKuVX.l7NGxx` | `0x161C100` | `gFSdKuVX.uDo67AeLu` @ `0x161A128` | 24B -> 18B | `scanner-theme.json` |
| `S9E4iM4.vYpZArx` | `0x275E3C0` | `(*G7Pw6hF7).CheckVirtualBox` @ `0x27530B2` | 15B padded, checksum valid | `virtualbox` (bytes 4..13) |
| `JgTvca8i66A.aEgOS1L` | `0x15BCEA0` | `JgTvca8i66A.LkvBiHTCf` @ `0x159CD0B` | 14B -> 8B | `kA5g3sYx` (dead/decoy candidate, non-valid route) |
| `vJtYm8.aYlcjo` | `0x21B5440` | `vJtYm8.qZUIuoytQn` @ `0x21B384D` | 44B -> 42B | `SELECT Virus, Time, PathId FROM ScanResult` |
| `vJtYm8.yfpJ7X` | `0x21B5AE0` | `vJtYm8.qZUIuoytQn` @ `0x21B3D38` | 29B -> 25B | `SELECT Id, Name FROM Path` |
| `vJtYm8.gMMTpQE7` | `0x245B000` | `vJtYm8.j_woSH` @ `0x2455D82` | 28B -> 22B | `PRAGMA query_only = 1;` |
| `vJtYm8.smTh4OT4mxgc` | `0x245B2C0` | `vJtYm8.j_woSH` @ `0x2455DCE` | 34B -> 27B | `PRAGMA temp_store = MEMORY;` |
| `vJtYm8.kLOBFZHK6z` | `0x245B540` | `vJtYm8.j_woSH` @ `0x2455E1C` | 32B -> 27B | `PRAGMA cache_size = -65536;` |
| `vJtYm8.r3deIWVoEv` | `0x245B7C0` | `vJtYm8.j_woSH` @ `0x2455E61` | 33B -> 29B | `PRAGMA mmap_size = 268435456;` |
| `vJtYm8.hdddhU6_VPFz` | `0x245BA00` | `vJtYm8.j_woSH` @ `0x2455EA0` | 28B -> 25B | `PRAGMA synchronous = OFF;` |
| `vJtYm8.mEpxMK7sWsLW` | `0x245D000` | `vJtYm8.j_woSH` @ `0x24567E1` | 26B -> 20B | `SELECT %s FROM "%s";` |
| `vJtYm8.lYBADEm_` | `0x245D2C0` | `vJtYm8.j_woSH` @ `0x2456853` | 29B -> 27B, hash-valid | `SystemIndex_1_PropertyStore` |
| `vJtYm8.fkcB3pq9cQgX` | `0x245E6E0` | `vJtYm8.j3TyxbS` @ `0x24573A7` | 27B -> 24B | `PRAGMA table_info("%s");` |

Obfuscation technique observed across decoders:

- Fixed-size ciphertext copied from `.rdata` into a heap buffer.
- Keyed 32-bit PRNG/ARX rounds (6 rounds mostly) generating per-byte keystream; some self-synchronizing state updates keyed by original ciphertext.
- Decryptor calls a Go closure/callback (`funcval` pointer) that extracts an inner payload from a padded outer buffer (e.g. bytes `[1:23]`, `[2:20]`, `[1:28]`).
- Integrity/hash checks appear in some decoders (e.g. `S9E4iM4.vYpZArx` expected `0xDBAA202038D6DDF9`; `vJtYm8.lYBADEm_` expected `0x165677C43A999333`).
- `S9E4iM4` and `gFSdKuVX` use global object/function-pointer dispatch tables in `.data`/`.rdata`, so calls are indirect and xrefs do not appear as normal direct calls.

---

## 11. Paths, Files, Extensions, and UI Strings

Inventory files: `paths_files.tsv`, `ui_strings.tsv`, `app_strings.tsv`, `strings_classified.tsv`, `obfuscated_strings_candidates.tsv`.

### 11.1 Confirmed/decoded paths and filenames

- `Ocean`, `AppData`, `Local`, `advent` literal path components.
- Decoded filename `scanner-theme.json`.
- Reconstructed theme/state path: **`%LOCALAPPDATA%\Ocean\advent\scanner-theme.json`** (or `AppData\Local\Ocean\advent\scanner-theme.json`). Both `filepath.Join` call sites are in `gFSdKuVX.uDo67AeLu`.
- `app_strings.tsv` path/file category (`path/file`) lists app-package extension and path literals; `paths_files.tsv` includes path-like app literals plus explicitly decoded path rows.
- The database file path/DSN passed to SQLite was not recovered as a literal. **[UNRESOLVED]**

### 11.2 UI strings / palette (`ui_strings.tsv`)

High-signal UI rows include:

- `Ocean` (app name), `POWERED BY ANTICHEAT.AC` (overlay branding)
- `Accept`, `Decline`, `privacy`, `paste`, `##pin`
- Colors: `#3B82F6`, `#E6F0FF`, `#60A5FA`, `#93C5FD`, `#99bbee`, `#9CC3FF`, `#1F2A44`
- `themeTitle`, `Enabled`, `Action`, `Rules`, `System`, `HTTP`, `ipv6`, `route`, `NOW`

The palette/UI strings are densely concatenated in `.rdata` between RVAs `0x4AAEF1A` and `0x4AB218C`, with exact byte offsets recorded in `ui_strings.tsv`.

### 11.3 Extension/artifact token sets

Representative file/artifact extensions recovered from `vJtYm8.init` and `vJtYm8.map.init.0` (full set in `strings_classified.tsv` / `paths_files.tsv`):

```
.exe .dll .sys .scr .com .ps1 .bat .txt .vbs .rar .zip .cfg .lnk .inf .hta
.cpl .msc .msi .cmd .pym .pyc .tlb .mui .nls .cat .drv .ocx .ttf .xml .log
.png .jpg .gif .ico .svg .bmp .otf .eot .css .htm .map .pak .dat .etl .dmp
.pdb .obj .lib .idx .rev .res .cab .zst .yml .ini .chk .sqm .wim .mp4 .avi .mkv
.mov .wmv .flv
```

Artifact/path tokens include `BagMRU`, `Bags`, `AppData`, `Local`, `Roaming`, `APPDATA`, `WINDIR`, `regback`, `Windows/SelectCurrentJournal`, `EfiBoot`, `UnicodeDB`, `JOURNAL`, `NTPaths`, `USBSTOR`, `USB\VID`, `VID_`, `PID_`, `amcache`, `winsxs`, `Sysmain`, `dllhost`, `vbc.exe`, `jsc.exe`, `codedom`, `Roslyn`, `Discord`, `sqlite3`, `.db-wal`, `.db-shm`.

---

## 12. Function and Type Symbols

- `go_functions.tsv`: all 101,123 Go functions with index, real RVA, entry offset, name, arg metadata, pcdata count, funcdata count, start line, funcoff.
- `go_packages.tsv` / `package_map.tsv`: 557 package buckets with function counts, class, identity/role, examples.
- `function_symbols_app.tsv`: 52,337 functions belonging to `app_core`-classified packages (RVA, approx size, args, line, role).
- Key named methods/functions observed (beyond tables above):
  - `main.main`, `main.init.0`, `main.init.1`, `main.dkSR7t`, `gFSdKuVX.CLZNFZU`, `gFSdKuVX.KEh_IrPOde3J`, `gFSdKuVX.uK_wJv`, `gFSdKuVX.uDo67AeLu`.
  - `zYreqqACzF.ShowTitle`, `SetDisplay`, `Overlay`, `Update`, `CheckClipboard`, `CheckExecutableName`, `CheckAutoScan`, `PrepareForEntry`, `ChangeProgress`, `APKShoB`.
  - `S9E4iM4` checks listed in §5.1; `KMg0taamxTJ1` orchestrator.
  - `jMm2R3Zvf.TMjDwjahItLB`, `WriteProcessMemory`, `IsDebuggerPresent`, `CheckRemoteDebugger`, `EnumProcesses`, `GetDisplayRefreshRate`, `QueryInformationProcess`.
  - `vJtYm8.qZUIuoytQn`, `j_woSH`, `j3TyxbS`, `qFTQV7EXPow`, `EkqGHw8bLhoi`, `nbbR3qXD9h`, `BKM5mg`, `HBIgD9nVRP`, `CPxE9IctaB`, `PSQAQ1ZE`, `jQ9neg_p`.
  - `UAy9caHUbZ` methods on `*H6ZOfn_V`: `Proof`, `Seal`, `Open`, `PostAAD`, `OpenDetectionRule`, `Destroy`, `SealAAD`, `SealBytes`, `Post`, `PostSealedBody`, `eVOiY1Q`, `OpenDetectionRuleLocked`.
  - `JgTvca8i66A.LkvBiHTCf`, `LKBNKzeKfuh0`, `VnH_C92`.
  - `tn2CYtuhG` YARA methods; `eYsm4lEQug3k` YARA-X methods; `tujHKtfn` SQLite driver methods; `wWCDADU` database/sql methods.

All recovered symbols are unmodified by this analysis and remain available from the original pclntab-derived TSVs.

---

## 13. Magic / Embedded Artifact Check

`magic_hits.tsv` records scanned signatures and interpretation; `embedded_pe_hits.tsv` / `embedded_pe_info.json` hold embedded PE analysis.

- **SQLite format header string (`SQLite format 3\0`):** 2 hits at file offsets `0x77079F0` and `0x770BD40` (RVAs `0x77089F0`, `0x770CD40`, `.rdata`). Both are strings inside SQLite library schema/error text, not standalone database files.
- **Valid PE images:** exactly 2 — outer PE header at offset `0x0`, and embedded signed kernel driver at file offset `0x7D634C8` / RVA `0x7D644C8`.
- **`MZ` byte hits:** 3,102 occurrences total; only the two above form structurally valid PE headers (`e_lfanew` in range and `PE\0\0` signature).
- **Archive signatures:** `PK\x03\x04` (7), `7z` (1 at `.data` `0x7C296D4`), `Rar!` (3), gzip (8), zstd (5), BZh (27). Context inspection found no valid archive structures; these occur in dense string/code/data regions or byte-coincidence. No standalone embedded ZIP/7z/RAR/gzip/zstd artifact is confirmed.
- Outer PE imports include `d3d11.dll`, `d3dcompiler_47.dll`, `wintrust.dll`, `setupapi.dll`, `advapi32.dll`, `shell32.dll`, `user32.dll`, `gdi32.dll`, `kernel32.dll`, `ntdll.dll`, plus Windows CRT/VCRUNTIME DLLs; these support the GUI/D3D11, signature/certificate verification, device enumeration, registry, and filesystem behavior.

---

## 14. Artifacts Produced

All paths are under `ocean_reverse\Unpacked\Ocean\`.

| Artifact | Data rows | Description |
|---|---:|---|
| `REPORT.md` | - | This report |
| `go_functions.tsv` | 101,123 | Parsed Go function table (RVA, offsets, name, metadata) |
| `go_packages.tsv` | 557 | Package function counts and examples |
| `go_pclntab_summary.json` | - | Pclntab header/parse summary |
| `go_filetab_strings.txt` | - | Raw file table strings blob |
| `package_map.tsv` | 557 | Package class, identity/role, evidence examples |
| `strings_classified.tsv` | 55,229 | All extracted literal events with package class/category |
| `app_strings.tsv` | 1,775 | Readable app_core-package literals (dedup) |
| `obfuscated_strings_candidates.tsv` | 2,777 | Readable literals from unresolved obfuscated packages |
| `ui_strings.tsv` | 23 | Curated UI/branding/palette strings with exact RVAs/offsets |
| `paths_files.tsv` | 232 | App path/file/extension inventory including decoded theme path |
| `json_schema.tsv` | 1,786 | Every JSON tag occurrence with RVA, field name, nearby type hint |
| `json_schema_unique.tsv` | 1,233 | Unique JSON key/options summary with counts/examples |
| `endpoints_urls.tsv` | 77 | Decoded/raw URL evidence and network/HTTP function evidence |
| `sql_inventory.tsv` | 12 | Decoded app SQL, SQLite driver registration, embedded engine note |
| `encrypted_strings_decoded.tsv` | 14 | Decoded strings with decoder RVAs, call sites, args, payloads |
| `function_symbols_app.tsv` | 52,337 | Function symbols/sizes for app_core packages |
| `magic_hits.tsv` | 353 | Signature hits with section/offset/context interpretation |
| `embedded_pe_hits.tsv` | 2 | Valid PE image headers (outer + embedded driver) |
| `embedded_pe_info.json` | - | Full parsed metadata/imports/sections for both valid PE images |
| `embedded_driver_Windows-Ice-Monitor_signed.bin` | - | Extracted signed embedded kernel driver (`0x5CA0` bytes, SHA-256 `4f412f9a...5917e`) |
| `embedded_pe_1_7d634c8.bin` | - | Extracted signed embedded driver PE image (`0x5CA0` bytes, same content as named copy) |
| Analysis scripts | - | `00`–`114` Python scripts for parsing, extraction, transcriptions and artifact generation |

Notable decoder scripts:

- `77_decrypt_str.py` — `gFSdKuVX.eTGMbGGE0lC` (theme URL)
- `94_vypz_decrypt.py` — `S9E4iM4.vYpZArx` (`virtualbox`)
- `98_decode_aegos1l.py` — `JgTvca8i66A.aEgOS1L` (decoy route token)
- `101_decode_aylcjo.py` — `vJtYm8.aYlcjo` (`ScanResult` query)
- `103_decode_yfp.py` — `vJtYm8.yfpJ7X` (`Path` query)
- `104_decode_schema5.py` — five PRAGMA decoders
- `105_decode_query_parts.py` — `mEpxMK7sWsLW` / `lYBADEm_` (SQL template/table name)
- `111_build_artifacts.py` — builds all classification/schema/path/artifact TSVs
- `112_curate_ui.py` — builds `ui_strings.tsv`
- `113_embed_pe.py`, `114_extract_driver.py` — embedded PE/driver extraction

---

## 15. Confirmed Facts vs Inference vs Unresolved

### Confirmed

- Target identity/hash/size, PE sections, Go pclntab structure (101,123 funcs, 557 package buckets).
- App name `Ocean`, branding `POWERED BY ANTICHEAT.AC`, ImGui/D3D11 GUI implementation, UI labels/palette.
- Decoded HTTPS endpoint `https://api.anticheat.ac/custom-gui/theme/%s`, its decoder/call site, and use of executable basename in format substitution.
- State path components `AppData\Local\Ocean\advent\scanner-theme.json` (root helper detail inferred).
- Anti-VM/sandbox checks and `virtualbox` decoded token.
- Scanner feature families: YARA/YARA-X, Lua 5.1, NTFS/EVTX/ESE/JET/registry/ShimCache/PE/SMBIOS/EDID/PCI/USB/Windows Update, Java/JVM/Minecraft/game scanners, memory/page-table engine.
- SQLite CGO driver `"sqlite3"`, 5 PRAGMAs, `ScanResult(Virus, Time, PathId)`, `Path(Id, Name)`, `PRAGMA table_info("%s")`, dynamic `SELECT ... FROM "SystemIndex_1_PropertyStore"`.
- Embedded signed kernel driver `Windows-Ice-Monitor` (IceCubes-Driver), PDB path, imports, offsets/hashes, Authenticode signature directory.
- 1,786 JSON tags / 1,233 unique keys stored in `.rdata`.
- Apparent `ServeMux.HandleFunc`/global `http.HandleFunc` sites pass nil handlers and are dead/decoy candidates, not valid routes.
- No standalone embedded archive or SQLite database file; no other app-specific plaintext/decoded endpoint recovered.

### Strong inference

- Executable basename is passed as `%s` to the theme URL and the response populates `scanner-theme.json`.
- `%LOCALAPPDATA%\Ocean\advent\scanner-theme.json` is the concrete theme cache path (root chosen by `ieKRKSl.Xdgr_q`/`B8QeKR5_BY`).
- `sRw3H4rRVief` is a process-memory/page-table scanning engine; embedded driver is deployed/used by the scanner (`VcLXdry.nmmOtKy` / `vJtYm8` functions reference its global slice).
- SQLite table `SystemIndex_1_PropertyStore` relates to Windows Search ESE data imported/queried by the scanner.
- Some unconfirmed-library packages (`aUshQ9KbD`, `B5SBq_Hf`, etc.) are third-party or helper libraries rather than core Ocean logic.

### Unresolved / limitations

- Full route/API surface of the HTTP protocol layer (listen address, port, valid paths, request/response encryption/encoding details, auth token/cookie semantics). Control-flow flattening + encrypted strings prevent complete route recovery without full devirtualization.
- Exact upstream identification for 426 randomized package buckets and exact roles for some helper packages (`VZZ_aibegEL`, `bXfcSV`, `c55uFFFi`, `Jlm5Tl5`, `PSCMPmvpx_`, etc.).
- Full mapping of JSON keys to enclosing struct types/field types (field/type names randomized; only tag + preceding field identifier + nearby type hint recovered).
- Complete hidden-string inventory and all SQL statements reached via un-decoded virtualized dispatchers.
- Exact driver deployment mechanism (file drop vs manual mapping) and the driver's device/IOCTL interface names (driver strings are minimal/possibly runtime-encrypted).
- Database DSN/filename passed to SQLite at runtime.

---

## 16. Reproduction Notes

- Use Python 3 with `pefile` and `capstone` (already used in analysis scripts).
- Important parsing safeguards validated during this work:
  - Do not read beyond a section's `SizeOfRawData` when converting RVA to file offset (notably `.data` BSS after `0x806F600`).
  - Existing literal TSVs contain escaped tabs/newlines; read them with `quoting=csv.QUOTE_NONE` (new generated TSVs sanitize tabs/newlines to literal `\t`/`\n`).
  - Go pclntab `entryOff` is corrupted; use functab `entryoff + 0x13E0`.
- Re-run `python 111_build_artifacts.py`, `python 112_curate_ui.py`, and `python 113_embed_pe.py` / `114_extract_driver.py` to regenerate all derived artifacts from the read-only dump.
