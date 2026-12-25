# AntiSSTool / Ocean Restored-Dump Static Analysis

Target: `ocean_reverse/VMP/out/AntiSSTool_vmplazy.exe`
Reference: `ocean_reverse/VMP/out/Ocean_vmplazy.exe`
Mode: **offline static analysis only**. Neither dump was executed, emulated, loaded, or run under a debugger; no network was used; no input file was modified. Both are untrusted rebuilt images.

- AntiSSTool dump SHA-256: `6bb270ea7db7c978f22051002e05ecde382e5875d002e93a8171173d4399424f` (161,329,152 bytes)
- Ocean dump SHA-256: `a734fd648a79b3a2ec92fcbe8c9ba81111584bd4c540c84e9882a6c9427f80a2` (183,086,592 bytes)

All outputs for this task are under `ocean_reverse/Unpacked/AntiSSToolB/`.

## 0. Evidence and conventions

- `RVA` = PE image-relative virtual address. `file` = file offset in the rebuilt dump.
- For both dumps in `.rdata`, `file = RVA - 0x1000`. In `.text`, `file = RVA - 0xC00`.
- **CONFIRMED** below means directly observed bytes, decoded instruction immediates, pclntab records, or PE/type metadata. **INFERENCE** is labelled separately in section 3.
- Most application literals are obfuscated/dynamically constructed. Raw printable runs in `.rdata` are often several unrelated Go literals concatenated without NULs. Code-referenced strings were therefore recovered with two complementary methods:
  1. RIP-relative `LEA` targets in `.text` -> exact or bounded printable runs in `.rdata`/`.data` (`LEA` scan in `string_targets.py`/`segment_targets.py`).
  2. Static decoding of byte/word/dword and `movabs` immediates written to the stack in `.text` (`recon_stack_strings.py`). These strings are split by opcodes in the raw file and do **not** appear as contiguous raw strings.
- `pclntab` names are heavily stripped in AntiSSTool (145,314 of 156,818 functions have empty pclntab names) but preserved in Ocean. Package/type names are also randomized independently in the two builds, so exact-name set differences are **not** a direct source-code delta.

## 1. Confirmed static facts

### 1.1 Go metadata and pclntab

| Item | AntiSSTool | Ocean |
|---|---|---|
| Go buildinfo | `.data` file `0x705FC00`, RVA `0x7061000`; magic `\xff Go buildinf:`, inline version string `unknown`; contains `\xff Go fipsinfo ` marker | `.data` file `0x7C29000`, RVA `0x7C2A000`; same `unknown` + `Go fipsinfo` markers |
| pclntab header file offset | `0x5068FC0` | `0x53C9A60` |
| pclntab magic (stored) | `4D B0 77 FF` (custom, not standard `0xFFFFFFF1`) | `A1 5B 6C 21` (custom) |
| `ptrSize`, `minLC` | 8, 1 | 8, 1 |
| `nfunc` | 156,818 | 101,123 |
| `nfiles` | 0 | 209,218 |
| `funcnameOffset` | `0x48` | `0x48` |
| `cuOffset` / `filetabOffset` / `pctabOffset` | `0x54B50` / `0x54B58` / `0x54B60` | `0x3E8B08` / `0x56C140` / `0x9F91B8` |
| `pclnOffset` | `0x38A098` | `0x12D7AB8` |
| `textStart` header field | 0 | 0 |
| Derived function text base RVA | `0x13E0` (matches relocated exception starts for 79.2% of entries; random alignment would be ~6-8%) | `0x13E0` (matches 94.0% of entries) |
| pclntab functions with names | 11,504 (unique 9,671) | 101,123 (unique 101,008) |
| pclntab functions with empty names | 145,314 | 0 |
| Non-empty `funcnametab` strings | 10,746 | 167,344 |
| Highest pclntab function RVA | `0x3A0DA40` | `0x344D120` |

Notes:
- The pclntab header magic is customized and `nfiles=0`/`textStart=0` in both dumps. Function RVAs in this report use `0x13E0 + entryOff` and were validated against the relocated exception directory.
- Go `funcnametab` strings include method names that are inlined or only referenced by runtime type metadata; thus AntiSSTool still exposes some method names not present as standalone pclntab functions (`CheckVMware`, `CheckDisplayRefreshRate`, etc.).
- The `Go fipsinfo` marker is consistent with Go 1.24+ (INFERENCE; exact Go version is scrubbed to `unknown`).

### 1.2 Application strings: branding, UI, and verification

| Sample | String / token | RVA | File | Evidence |
|---|---|---:|---:|---|
| Ocean | `POWERED BY ANTICHEAT.AC` | `0x4B0D1AE` | `0x4B0C1AE` | 23-byte direct LEA literal in `zYreqqACzF.APKShoB` (`0x12D6400`; LEA insn `0x12D65B2`) |
| Ocean | `privacy` | `0x4AB2154` | `0x4AB1154` | LEA literal in `zYreqqACzF.XSZ3xHyah9` (`0x130C0E0`; LEA `0x130E286`) |
| Ocean | `Decline` | `0x4AB215B` | `0x4AB115B` | LEA literal in `zYreqqACzF.XSZ3xHyah9` (`0x130E771`) |
| Ocean | `#3B82F6`, `#E6F0FF`, `#60A5FA`, `#93C5FD`, `#99BBEE`, `#9CC3FF`, `#1F2A44` | `0x4AB2162`-`0x4AB218C` | `0x4AB1162`-`0x4AB118C` | Hex color tokens in the privacy/UI palette literal run read by `zYreqqACzF.XSZ3xHyah9` |
| Ocean | `Accept` | `0x4AB016D` | `0x4AAF16D` | Direct LEA literal used by both the debugger/tool-name area and `zYreqqACzF.XSZ3xHyah9` |
| Both | `Ocean` | A `0x4E3C878`, O `0x4AAEC40` | A `0x4E3B878`, O `0x4AADC40` | Direct LEA literal; product-name string |

No AntiSSTool equivalent of `POWERED BY ANTICHEAT.AC`, `privacy`, `Decline`, or the color palette was found (raw search count 0).

### 1.3 Anti-streamproof / anti-screenshot package (stack-reconstructed strings)

Both dumps contain a dedicated package whose strings are built from stack writes and `movabs` immediates:

| Sample | Package | Named pclntab functions |
|---|---|---:|
| AntiSSTool | `Slpuo6mPXsg6` | 80 |
| Ocean | `ZYshDsxaJ` | 102 |

Key reconstructed strings (static instruction decode; exact algorithm in `recon_stack_strings.py`):

| Sample | Function RVA (file) | Reconstructed string |
|---|---|---|
| AntiSSTool | `0x105CBA0` (file `0x105BFA0`) | `C:\Users\%s\AppData\Local\NVIDIA\NvBackend\backend.log` |
| Ocean | `0xD40B60` (file `0xD3FF60`) | `C:\Users\%s\AppData\Local\NVIDIA\NvBackend\backend.log` |
| AntiSSTool | `0x105CC40` | `Generic Streamproof Application:::Boot instance:::.:::The user executed a StreamProof Application (Avoiding Screenshare softwares, Recorders, etc.)` |
| Ocean | `0xD40C00` | same |
| AntiSSTool | `0x105CDC0` | `NVFBC_ERROR_PROTECTED_CONTENT` |
| Ocean | `0xD40D80` | same |
| AntiSSTool | `0x105CE40` | `C:\\ProgramData\\NVIDIA Corporation\\ShadowPlay\\CaptureCore.log` (two backslashes are stored verbatim; no separator between `Capture` and `Core.log`) |
| Ocean | `0xD40E00` | same |
| AntiSSTool | `0x105D380` | `github.com/kbinani/screenshot` |
| Ocean | `0xD413A0` | same |
| AntiSSTool | `0x105D520` | `Folder Modification:::Boot instance:::The user modified %s since last boot:::Folder: %s %s ago` |
| Ocean | `0xD41940` | same |
| AntiSSTool | `0x105D620` | `UI Application Executed and Deleted:::Boot instance:::%s:::The user executed A UI Interface (%s) and deleted it after.` |
| Ocean | `0xD41AC0` | same |
| Ocean | `0xD41660` | `auditpol /set /subcategory:{0CCE922B-69AE-11D9-BED3-505054503030},{0CCE922C-69AE-11D9-BED3-505054503030}/success:enable /failure:enable` |
| Ocean | `0xD41A40` | `Fileless Execution:::Boot instance:::%s:::%s` |
| Ocean | `0xD41C00` | `%s Unloaded:::In instance:::%s:::Removed %s:::Removed %s:::%s` |
| Ocean | `0xD41040` | `JDetections` |
| Ocean | `0xD42340` | `github.com/yusufpapurcu/wmi` |

Other reconstructed detection keys/categories in both packages include `PanicLogs`, `USBLogs`, `Journal`, `anydesk_ss`, `screenshot`, `discord`, `hwid`, `game`, `SCREENSHOT`, `RECORDING`, `SUSPICIOUS`, `ANTIVIRUS`, `FILE_HASHES`, `WINDOWS_VERSION`, `BOOT_TIME`, `SCAN_TIME`, `EXEC_LIST`, `CONNECTED_SERVER`, `DEBUG_DETECTIONS`, `KERNEL_LOGGER_EVENTS`, `RAMDUMP`, `MOD_FOLDERS`, `InstallDate`, `INTERACTION`, `EXPERIMENTAL`, `DETECTS`, `WARNINGS`, `INFORMATION`. Full list: `AntiSSTool_stack_strings.tsv` (73 function-string rows / 72 unique) and `Ocean_stack_strings.tsv` (81 rows / 80 unique). Delta: `streamproof_stack_strings_delta.tsv` - **72 shared unique strings; 0 AntiSSTool-only; 8 Ocean-only**.

Related packed `.rdata` capture-process keywords (both unless noted; token boundaries are inferred inside concatenated keyword blobs):

- Both: `obs.exe`, `dwm.exe`, `vlc.exe`, `directxpresent`, `glbegin`, `Discord`.
- AntiSSTool-only: `nvspapicmd.exe` at RVA `0x4E431F0` (file `0x4E421F0`).
- Ocean-only: lowercase `discord` (`0x4AB276D`), `spotify` (`0x4AB2774`), `scenes` (`0x4AB2782`), `rar.exe` (`0x4AB2789`).

### 1.4 Anti-VM / environment checks

Both samples contain the same **18 environment/VM check method names**, plus `CheckRemoteDebugger`:

`CheckVMware`, `CheckVirtualBox`, `CheckKVM`, `CheckQEMU`, `CheckParallels`, `CheckVMFiles`, `CheckAnyRun`, `CheckDisplayRefreshRate`, `CheckPortConnectors`, `CheckScreenSize`, `CheckUSBDevices`, `CheckBlacklistedUsernames`, `CheckSandboxie`, `CheckComodoSandbox`, `CheckQihoo360Sandbox`, `CheckCuckooSandbox`, `CheckWine`, `CheckNamedPipes`, and `CheckRemoteDebugger`.

| Sample | Where check names survive |
|---|---|
| AntiSSTool | `M3vQa1ipF8.(*KRS23ku0YMpO).*`: 6 checks are standalone named pclntab functions (`CheckVirtualBox 0x34E35A0`, `CheckKVM 0x34E3620`, `CheckQEMU 0x34E3720`, `CheckParallels 0x34E3860`, `CheckVMFiles 0x34E39A0`, `CheckAnyRun 0x34E3B00`); `CheckVMware` and `CheckDisplayRefreshRate` survive only in funcnametab / runtime metadata; the other 10 appear as runtime type-metadata method-name strings (e.g. `CheckScreenSize` RVA `0x68BC69E`, `CheckUSBDevices 0x68BC6AF`, `CheckSandboxie 0x68BAF82`, `CheckComodoSandbox 0x68C2EFF`, `CheckNamedPipes 0x68BC68D`). `CheckRemoteDebugger` appears in metadata at RVA `0x68C7790`. |
| Ocean | All 18 are standalone named functions in package `S9E4iM4.(*G7Pw6hF7)` (RVAs `0x2752B00`-`0x2754500`); `CheckRemoteDebugger` is in `jMm2R3Zvf.(*QkfjLbZFWD)` at RVA `0x2746CA0`. |

Direct literal evidence and cross-references:

| Sample | Literal | RVA (file) | Referencing code |
|---|---|---:|---|
| AntiSSTool | `vmware` | `0x4E3F540` (`0x4E3E540`) | `eB9Os1ht4ni.I4MajR27GgA` at `0x37AD180`, LEA `0x37AD732`; this function also calls `M3vQa1ipF8.A_4bfE1` (`0x34E1880`) and `CheckVirtualBox` |
| AntiSSTool | `qemu-ga`, `qemuwm`, `prl_sf`, `prl_tg`, `prl_ethmpr.dll` | `0x4E439BB`, `0x4E439C2`, `0x4E3FF96`, `0x4E3FF9C`, `0x4E439C9` | `M3vQa1ipF8.A_4bfE1` (`0x34E1880`; LEAs `0x34E2E92`, `0x34E2EA5`, `0x34E2EB8`, `0x34E2ECE`, `0x34E2EE7`) |
| AntiSSTool | `wine_get_version` | `0x4E565A3` (`0x4E555A3`) | No pclntab name at target; LEA in stripped function code |
| Ocean | `vmware` | `0x4AB0869` (`0x4AAF869`) | `S9E4iM4.(*G7Pw6hF7).CheckVMware` (`0x2753020`): `lea rax,[rip+...]` at `0x275302E`, `mov ebx,6`, call helper `0x2752F80` |
| Ocean | `qemu-ga`, `qemuwm`, `prl_sf`, `prl_tg`, `prl_eth` | `0x4AB2C9F`, `0x4AB2CA6`, `0x4AB0C17`, `0x4AB0C1D`, `0x4AB2CAD` | `S9E4iM4.KMg0taamxTJ1` (`0x27511E0`; LEAs `0x27528A8`...`0x27528FD`), called from `tVSorL` functions |
| Ocean | `Sandboxmpr.dll` | `0x4AB2CC9` (`0x4AB1CC9`) | `S9E4iM4.(*G7Pw6hF7).CheckBlacklistedUsernames` (`0x2753D60`; LEA `0x2753F80`) |
| Ocean | `wine_get_version`, `wine_get_unix_file_name`, `VBoxGuest`, `VBoxMouse`, `VBoxSF` | `0x7922B38`, `0x7922B50`, `0x7922E08`, `0x7922E18`, `0x7922E24` | Code around `0x4911C0B` / `0x4911C47` and table-referenced data |

**Ocean-only plaintext VM fingerprint table:** RVA `0x791E180`-`0x791E7E4` (file `0x791D180`-`0x791D7E4`). 101 printable entries exist in the raw range; **77** are directly referenced by LEA instructions (table in `ocean_vm_table_xrefs.tsv`). Examples:

- `VirtualBox` `0x791E180` <- LEA `0x49230FF`; `VMware` `0x791E18C` <- `0x4923107`; `VMware Express` `0x791E198`; `VMware ESX` `0x791E1A8`; `VMware Workstation` `0x791E1C8`; `VMware Fusion` `0x791E1E0`; `VMware (with VmwareHardenedLoader)` `0x791E1F0`; `QEMU` `0x791E220`; `QEMU+KVM` `0x791E228`; `KVM Hyper-V Enlightenment` `0x791E238`; `Parallels` `0x791E2B0`; `Sandboxie` `0x791E2F0`; `Wine` `0x791E304`; `CWSandbox` `0x791E340`; `Bochs` `0x791E354`; `Cuckoo` `0x791E3B8`; `BlueStacks` `0x791E3C0`; `Google Compute Engine (KVM)` `0x791E478`; `KubeVirt (KVM)` `0x791E4A8`; `AWS Nitro System EC2 (KVM-based)` `0x791E4B8`; `Qihoo 360 Sandbox` `0x791E580`.
- CPUID/hypervisor brand strings at `0x791E618`-`0x791E7E4`: `AMD Ryzen` (`0x791E618`, LEA `0x491C774`), `Microsoft Hv` (`0x791E628`, LEA `0x491C972`), `VMwareVMware`, `VBoxVBoxVBox`, `TCGTCGTCGTCG`, `XenVMMXenVMM`, `Linux KVM Hv`, ` prl hyperv `, ` lrpepyh  vr`, `bhyve bhyve `, `BHyVE BHyVE `, `ACRNACRNACRN`, ` QNXQVMBSQG `, `___ NVMM ___`, `OpenBSDVMM58`, `HAXMHAXMHAXM`, `UnisysSpar64`, `SRESRESRESRE`, `EVMMEVMMEVMM`, `Barevisor!`, `IntelTDX    `, `LKVMLKVMLKVM`, `NoirVisor ZT`, `Insignia 586`, `ConnectixCPU`, `QXNQSBMV`, `PpyH`.
- None of these exact strings were found in AntiSSTool. AntiSSTool's shorter literal delta includes `prl_ethmpr.dll`/`prl_ethmpr`; Ocean uses `prl_eth` in the shortened VM token set and contains the larger signature table.

### 1.5 Minecraft / Java / game / cheat keyword corpus

Both samples contain large packed keyword blobs in early `.rdata` for game directory/launcher/process and cheat-client detection. Representative shared tokens and target RVAs:

- Game/install directories: `Hytale` (A `0x4E3F4B6`; O `0x4AB03E9`/`Hytale*` `0x4AB20D6`), `GLFW30`/`glfw30`, `SA-MP*`, `\samp\`, `\scum\`, `\redm\`, `alt:V*`, `\altv\`, `\dayz\`, `FiveM*`, `\fivem\`, `ragemp`, `roblox`, `\mods\`, `/xray/`, `\xray\`, `\mods\Dqrkis`, `.fabric`.
- Java/mod/instrumentation: `JVM `, `JVMFlag`, `DLLMap`, `jvm.dll`, `javaw`, `java`, `jdk/`, `jre-`, `jdk-`, `zulu`, `lunar`, `forge`, `fabric`, `sodium`, `labymod`, `badlion`, `feather`, `iris`, `c2me`, `jade`, `-XDEBUG`, `-xdebug`, `loaders`, `pvpunk`, `mc.pvpunk`, `minebothxray`, `JAVA_IPtexture`, `X_RAY`, `x-ray`, `XRay`, `xray`, `jansi`, `jline`, `netty`, `scala`, `Proxymedium`.
- Cheat-feature/client keywords include: `Aimbot`, `NoFall`, `HitBox`, `Trigon`, `Slinky`, `Impact`, `Meteor`, `SalHack`, `Seppuku`, `EvaWare`, `WexSide`, `Krypton`, `Vape`/`vape.gg`, `Asterias`, `alhack`, `Wurst`, `Raven`, `Future`, `Intent`, `Tracers`, `AutoPot`, `AntiBot`, `FakeLag`, `Spammer`, `Clicker`, `Exploit`, `Freecam`, `BoatFly`, `holeesp`, `Nuker`, `Blink`, `Sigma`, `Ariza`, `Medal`, `Beepa`, `Refill`, `Vanish`, `Noclip`, `Vector`, `Glazed`, `Lambda`, `Phobos`, `Lumina`, `Myriad`, `Gamble`.
- Representative exact token offsets (AntiSSTool): `JVMTI` RVA `0x4E3CE27`, `javaws` `0x4E3FBF4`, `bcd.dll` `0x4E435A8`, `pvpunk` `0x4E3AB03`, `X_RAY` `0x4E3CE45`, `sodium` `0x4E3FD02`, `forge` `0x4E3CE63`, `feather` `0x4E4366C`, `badlion` `0x4E43618`, `labymod` `0x4E436A4`. Ocean counterparts include `X_RAY` `0x4AAF2E9`, `sodium` `0x4AB092F`, `forge` `0x4AAF311`, `feather` `0x4AB28D9`, `badlion` `0x4AB2885`, `labymod` `0x4AB290A`.
- Exact-set deltas among curated tokens: AntiSSTool-only plaintext tokens include `JVMTI`, `javaws`, `prl_ethmpr`/`prl_ethmpr.dll`, `bcd.dll`, `ocean-`, `C0LD`; Ocean-only tokens include lowercase `hitbox` (A has `HitBox` capitalised in a blob), `bearersealed`, `commonbypass`, `Wexize`, `gengar`, `nexora`, `keller`, `wine_get_unix_file_name`, `Sandboxmpr.dll`.
- Full offset-level inventory: `AntiSSTool_app_strings.tsv` (145 rows) and `Ocean_app_strings.tsv` (225 rows), with categories `minecraft_java`, `cheat_client_keywords`, `game_dirs`, `anti_capture`, `anti_vm`, `debug_tools`, `branding_ui`, `driver_service_repair`, `vm_fingerprint_table`.

### 1.6 AntiSSTool-only driver/service/repair package

AntiSSTool exports (through pclntab) package `R03XfDPwLkG`, which has no plaintext/method counterpart in Ocean:

| Method / string | AntiSSTool RVA / file | Notes |
|---|---|---|
| `R03XfDPwLkG.(*MEmmX4hzC8).DriverPresent` | `0x1E18620` | pclntab ftab |
| `R03XfDPwLkG.(*MEmmX4hzC8).DriverMatches` | `0x1E185E0` | pclntab ftab |
| `R03XfDPwLkG.(*FlwybB2aOv8).WindowsBirthTime` | `0x1E0BD20` | pclntab ftab |
| `PendingRebootDuring` / `PendingRebootRecorded` / `Reinstalled` / `AddHistory` | `0x1E0BC40` / `0x1E0BD00` / `0x1E0BD80` / `0x1E0B9E0` | pclntab ftab |
| `R03XfDPwLkG.(*Y8rL_oR).Findings` | `0x1DF2B00` | pclntab ftab |
| `R03XfDPwLkG.LYaKxv.ExePath` / `DrvPath` / `CfgPath` | `0x1E0D020` / `0x1E0D140` / `0x1E0D260` | pclntab ftab |
| `HvorsE.(*WYm_vdVKKKPK).SendLog` / `SetProgress` | `0x183DC80` / `0x183DB60` | A-only reporting/logging symbols |
| `apply_config` | `0x4E532E4` (`0x4E522E4`) | LEA literal in `R03XfDPwLkG.BrEa2AqwKT`, LEA insn `0x1DB0D42` |
| `restore_files` | `0x4E5410E` (`0x4E5310E`) | LEA literal, source `R03XfDPwLkG.BrEa2AqwKT`/`P9fRDKd4` |
| `enable_service` / `enable_services` | `0x4E55D04` (`0x4E54D04`) | LEA literals |
| `start_services` | `0x4E54EFF` (`0x4E53EFF`) | LEA literal |
| `tamper` | `0x4E402D8` (`0x4E3F2D8`) | LEA literal |
| `installmeasure` | `0x4E43298` (`0x4E42298`) | Present in both dumps (shared token) |

Ocean raw search counts for `DriverPresent`, `DriverMatches`, `WindowsBirthTime`, `PendingRebootDuring`, `PendingRebootRecorded`, `Reinstalled`, `AddHistory`, `DrvPath`, `CfgPath`, `Findings`, `SendLog`, `SetProgress`, `apply_config`, `restore_files`, `enable_service`, `enable_services`, `start_services`, `tamper` are all **0**.

### 1.7 Ocean-only entry/verification workflow package

Ocean package `zYreqqACzF` contains a named workflow package with no matching names or literals in AntiSSTool's surviving pclntab/type-metadata strings:

| Method | Ocean RVA |
|---|---:|
| `zYreqqACzF.(*BHSZp3a).PrepareForEntry` | `0x12F5760` |
| `zYreqqACzF.(*BHSZp3a).CheckAutoScan` | `0x12F5B20` |
| `zYreqqACzF.(*BHSZp3a).CheckExecutableName` | `0x12F59C0` |
| `zYreqqACzF.(*BHSZp3a).CheckClipboard` | `0x12F1640` |
| `zYreqqACzF.(*BHSZp3a).StartVerification` | funcnametab only |
| `zYreqqACzF.(*BHSZp3a).StartPasteAnimation` / `SetValidator` / `Reset` / `UpdateAnimation` | funcnametab/type metadata |
| `zYreqqACzF.(*M8HgpMcryfO).BeginVerify` / `BeginFinish` | funcnametab |
| `zYreqqACzF.(*CldK3U7xdv).BeginExit` | funcnametab |
| `zYreqqACzF.(*KFNHuqUa).ShowTitle` / `Show` | `0x12D9840` / funcnametab |
| `zYreqqACzF.(*FgMaNHuy7d).AddNotification` | `0x12ED320` |
| `zYreqqACzF.(*Yz4afrirx).SetNotice` | funcnametab |
| `zYreqqACzF.(*WObh8I).ChangeProgress` / `GetProgress` / `IsComplete` | funcnametab |
| `zYreqqACzF.CZ4AbsZku.Overlay` / `YJR04sKO.Overlay` | `0x12E82C0` / `0x12E8DC0` |

Static call/code observations:
- `EGIdVaS7m0.GEdjrtWh` (`0x15F1640`) calls `PrepareForEntry` and `CheckAutoScan`.
- `CheckAutoScan` (`0x12F5B20`) calls `CheckExecutableName`; if false, it calls `CheckClipboard`.
- `zYreqqACzF.APKShoB` (`0x12D6400`) loads the 23-byte `POWERED BY ANTICHEAT.AC` string and iterates over its bytes/runes with float calculations (consistent with UI text layout/rendering; INFERENCE).
- The checked executable name/clipboard values are runtime-obfuscated; no plaintext regex/whitelist values were found.

`Overlay` names elsewhere are PE overlay parsing (`NewOverlayReader`/`Overlay`/`OverlayLength` in PE-parser packages) or ImGui demo literals (`Simple overlay`), **not** proof of screen-overlay capture logic.

### 1.8 JSON schema delta (Go runtime type metadata)

Counts of exact `json:"..."` tag values found in `.rdata`/`.data`:

| Set | Total unique | Non-hash-like | Hash-like |
|---|---:|---:|---:|
| AntiSSTool | 1,156 | 1,156 | 0 |
| Ocean | 1,233 | 1,232 | 1 |
| Shared | 1,058 | 1,012 | 46 |
| AntiSSTool-only | 98 | 98 | 0 |
| Ocean-only | 175 | 174 | 1 |

(`json_key_delta.tsv` contains every tag, delta, count, and first file/RVA; `AntiSSTool_jsontags.tsv`/`Ocean_jsontags.tsv` hold all occurrences.)

AntiSSTool-only keys are strongly application/diagnostic-schema-shaped (98 non-hash tags). Representative groups with first offsets:

- Driver/service/install state: `driver_loaded` (file `0x68E8998`, RVA `0x68E9998`), `driver_service` (`0x68E21B2`), `start_type` (`0x68DCF92`), `reactivations` (`0x68E2195`), `legacy_drv,omitempty` (`0x68EDD07`), `legacy_exe,omitempty` (`0x68EC7EB`), `drv_sha256,omitempty` (`0x68EB2C3`), `exe_sha256,omitempty` (`0x68EFD86`), `cfg`, `cfg_sha256,omitempty`, `config_embedded` (`0x68E89DC`), `config_pinned` (`0x68E735F`).
- Reboot/EVTX/history: `pending_reboot,omitempty` (`0x68F1D30`), `pending_reboot_boot,omitempty` (`0x68F58DF`), `pending_reboot_reason,omitempty` (`0x68FBFA8`), `evtx_last_record,omitempty` (`0x68F58B3`), `evtx_last_event,omitempty` (`0x68F0BBD`), `evtx_created,omitempty`, `evtx_records,omitempty`, `channel_registered`, `max_record,omitempty`, `total_events_parsed,omitempty`, `windows_birth,omitempty` (`0x68F2CC5`), `windows_birth_src,omitempty` (`0x68F3A0F`).
- Page/memory scan detail: `page_rva` (`0x68DE147`), `page_rva_hex`, `phys,omitempty` (`0x68E545B`), `phys_hex,omitempty`, `offset_in_page`, `offset_in_page_hex`, `covers_start` (`0x68E2B4F`), `covers_end` (`0x68E2B70`), `mac_only,omitempty` (`0x68E9F74`), `records_exact` (`0x68E72D7`), `granularity`, `snapshot`.
- Event/Sysmon-like fields: `RuleName` (`0x68DB845`), `SourceImage` (`0x68DFCE2`), `TargetImage` (`0x68DE320`), `SourceProcessId`, `TargetProcessId`, `SourceProcessGuid`, `TargetProcessGuid`, `NewThreadId`, `StartAddress`, `StartFunction`, `StartModule`, `UtcTime`, `SourceUser`, `TargetUser`.
- Other: `action`/`actions`, `evtx`, `records`, `parsed`, `expected`, `first_event`/`last_event`, `first_seen`/`last_seen`, `file_first`/`file_last`, `install`/`installs`, `pending_reboot...`, `state_present`, `ran`, `root`, `running`, `issues`, `history`, `image_path`, `url`, `sha256`, etc.

Ocean-only keys (175; 174 non-hash) mix likely application fields and third-party/telemetry/UI schema (classification is INFERENCE where stated):

- Likely application-specific: `BitLockerEnabled` (file `0x74DE8A8`), `BitLockerEncrypted` (`0x74E87CE`), `BitLockerRecoveryInfo,omitempty` (`0x74F2EDA`), `scannerTheme` (`0x74D89FB`), `sensorKey` (`0x74D0F52`), `sensorTemperature` (`0x74E513F`), `sensorCritical` (`0x74DD361`), `sensorHigh` (`0x74D4035`), `findings` (`0x74D9125`), `verdict,omitempty` (`0x74E0D83`), `header_svgs_count,omitempty` (`0x74EE5D4`), `icon_svgs_count,omitempty` (`0x74ED536`), `AdventTheme` (`0x74D7000`), `resolution`/`resolutions`, `DHCPEnabled`, `IPAddresses`, `MACAddress`, `DriveName`, `FileSystem`, `FreeSpace`, `MemoryType`.
- Likely third-party time-series/UI/stat schema (not proof of app code): `readCount`/`writeCount`/`readBytes`/`writeBytes`/`packetsRecv`/`bytesRecv`/`inodesFree`/`iopsInProgress` and related gopsutil-like fields; ImGui-like theme tags (`BackgroundColor`, `Colors`, `Settings`, `NumBubbles`, `NumParticles`, `NumRays`, etc.).

Shared tags (1,058 unique; 46 hash-like) include much of the shared app/event/driver/memory schema plus library tags; see `json_key_delta.tsv`.

### 1.9 Negative / limited findings (endpoints, paths, SQL, YARA, Lua)

- **No application endpoints/domains/IPs/ports/authorization headers/tokens/update URLs/licensing URLs were found in plaintext** in either restored dump's `.text/.rdata/.data`. URL-like strings are library/doc/certificate URLs: Go docs (`go.dev`), protobuf docs (`developers.google.com`), W3C XML namespaces, ImGui/ImPlot docs (`github.com/ocornut/imgui`, `dearimgui.com`), YARA-X/Wasmtime security/docs (`virustotal.github.io/yara-x`, `bytecodealliance.org`), Mandiant import-hash docs, Microsoft PKI/CRL URLs, and malformed artifacts from merged string runs (`http://chunked...`, `http://upgrade...`). Hosts/counts: `urls_hosts.txt`; full context: `*_context_patterns.tsv`.
- **No concrete application file/config/database path or registry key** was found in plaintext. Visible paths are generic Go/library forms or the anti-capture detection targets listed in 1.3; registry hits are generic (`HKLM\%s`, `HKU\%s`, Go time-zone paths). No `%APPDATA%`, `%LOCALAPPDATA%`, `%PROGRAMDATA%`, `CurrentControlSet`, `config.json`, or `config.db` app literals were found.
- **SQL:** all `CREATE TABLE` / `SELECT` / `INSERT` / `UPDATE` / `DELETE` strings found are SQLite internal schema/queries (18 CREATE TABLE, 9 INSERT, 35/36 SELECT, 19 DELETE, 1 UPDATE by dump). No application table names or app query strings are readable. SQLite callbacks and `sqlite3` strings are present in both.
- **Lua:** golua/Lua 5.1 API names and library error strings are present, but no Lua source/script (`function ...`, `require(...)`, `setmetatable(...)`) was found in plaintext (`lua_ref` hits 0; `lua_func` hits are SQLite error text).
- **YARA:** YARA-X/YARA callbacks and library strings are present, but no YARA rule text (`rule <name> { ... }`) was found in plaintext (`yara_rule` hits 0). Ocean also contains YARA-X docs URLs; this is library/version evidence, not an app rule inventory.
- **Obfuscation caveat:** application string literals that are neither LEA-referenced nor stack/movabs-decoded may still exist dynamically. Absence of plaintext evidence is not proof of absence of a feature (notably for AntiSSTool where pclntab names are stripped).

## 2. Delta quantification

| Metric | AntiSSTool | Ocean | Shared / note |
|---|---:|---:|---|
| Rebuilt dump size | 161,329,152 | 183,086,592 | Ocean +21.8 MB |
| `.text` raw / `.rdata` raw / `.data` raw | 82,021,376 / 35,810,304 / 3,790,336 | 78,298,112 / 51,892,224 / 4,417,024 | Ocean has much larger `.rdata` |
| pclntab `nfunc` | 156,818 | 101,123 | A has more function entries |
| pclntab named / unnamed | 11,504 / 145,314 | 101,123 / 0 | A names heavily stripped |
| `funcnametab` non-empty strings | 10,746 | 167,344 | Ocean retains type/method names |
| Code-referenced printable LEA targets (rows / unique strings) | 168,348 / 21,219 | 124,101 / 24,196 | `string_targets.tsv` |
| Strict LEA+length hits (unique strings) | 9,879 | 11,769 | `string_refs.tsv` |
| NUL-terminated strings in `.rdata/.data` (unique) | 71,592 | 483,866 | metadata-rich; not all app strings |
| Exact JSON tags (unique; shared/A-only/O-only) | 1,156; 98 A-only | 1,233; 175 O-only | 1,058 shared; `json_key_delta.tsv` |
| Reconstructed stack/movabs strings (rows / unique) | 73 / 72 | 81 / 80 | 72 shared unique; 0 A-only; 8 O-only |
| Anti-VM check method names | 18 + `CheckRemoteDebugger` | same 18 + `CheckRemoteDebugger` | A: 6 in ftab + 2 more only in funcnametab (remaining method names in metadata); Ocean names all 18 in ftab |
| Ocean VM fingerprint strings | 0 (absent plaintext) | 77 code-referenced (101 raw) | RVAs `0x791E180`-`0x791E7E4` |
| Curated app-string evidence rows | 145 | 225 | includes 77 O-only VM table entries |
| Curated process/anti-capture tokens | 7 (`anti_capture`) | 10 | plus 73/81 stack-string rows |

Application-feature deltas from static evidence:

- **AntiSSTool-only visible app capability:** driver/service tamper-repair package `R03XfDPwLkG` (`apply_config`, `restore_files`, `enable_service(s)`, `start_services`, `DriverPresent`, `DriverMatches`, `WindowsBirthTime`, pending-reboot/reinstall history), plus `HvorsE.SendLog`/`SetProgress`, `ocean-` token, `nvspapicmd.exe` token, `prl_ethmpr.dll` literal, `JVMTI`, `javaws`, `bcd.dll`, and 98 unique JSON schema tags (driver/EVTX/recovery/memory).
- **Ocean-only visible app capability:** anti-streamproof telemetry extras (`auditpol` process-creation/termination auditing command, `github.com/yusufpapurcu/wmi`, `Fileless Execution`, `%s Unloaded...`), verification/entry workflow package `zYreqqACzF` (`CheckClipboard`, `CheckExecutableName`, `CheckAutoScan`, `PrepareForEntry`, `StartVerification`, notifications/title/progress), watermark `POWERED BY ANTICHEAT.AC`, privacy/consent palette block, 77-entry VM/hypervisor/cloud/sandbox signature table, `wine_get_unix_file_name`, `Sandboxmpr.dll`, lower-case `discord`/`spotify`/`scenes`/`rar.exe`, and 175 unique JSON tags (mixed app + library).
- **Shared visible app capability:** anti-streamproof package (`Generic Streamproof Application...`, NVIDIA ShadowPlay/NvBackend paths, `NVFBC_ERROR_PROTECTED_CONTENT`, `github.com/kbinani/screenshot`, `SCREENSHOT`/`RECORDING`/`SUSPICIOUS`/`DEBUG_DETECTIONS`/`ANTIVIRUS` keys), same 18 VM-environment check names, scan engine (`ScanMemory`, `PrintResults`, `RunAnalysis`, `AnalyzeTexturePack`), Minecraft/Java/cheat-client keyword corpus (JVM/JVMTI/JVMFlag/DLLMap, X-Ray/mods/game dirs, cheat client names), OBS/DWM/VLC/DirectX-Present/GL-begin/Discord keywords, and shared JSON schema tags.

## 3. Inferences (not directly executed)

1. **AntiSSTool is the repair/remediation-oriented build; Ocean is the verification/telemetry/UI-oriented build.** AntiSSTool's driver/service tamper-repair strings and `DriverPresent`/`DriverMatches`/pending-reboot/reinstall/Findings symbols suggest it can detect and repair a tampered driver/service configuration (`apply_config`, `restore_files`, `enable_service(s)`, `start_services`). Ocean contains a user-facing entry/verification workflow and `auditpol`/WMI/Fileless-Execution telemetry instead. This is inferred from static literals and symbol names; no behavior was executed.
2. **Both implement anti-streamproof/anti-screenshot detection.** The `Slpuo6mPXsg6`/`ZYshDsxaJ` package builds explicit StreamProof detection text, queries NVIDIA ShadowPlay/NvBackend log paths, references `NVFBC_ERROR_PROTECTED_CONTENT` and `github.com/kbinani/screenshot`, and includes screenshot/recording/detection constants. Ocean appears to add WMI plus process-creation/termination audit policy setup; AntiSSTool retains the same core detection package with fewer reconstructed strings.
3. **Both implement broad Java/Minecraft/game/cheat-client scanning.** The `JVM`/`JVMTI`/`JVMFlag`/`DLLMap`/`X_RAY`/`xray`/mod/launcher/cheat-client tokens plus `AnalyzeTexturePack` and `ScanMemory`/`PrintResults`/`RunAnalysis` strongly suggest scanning of JARs/resource packs, Java processes/agents, and game installs for X-ray/cheat artifacts. AntiSSTool's stripped pclntab prevents counting how much of this logic is shared at function level.
4. **Ocean has a richer plaintext VM fingerprint table; AntiSSTool's anti-VM capabilities still exist but their long fingerprint data is absent/different in plaintext.** The 18 check method names are present in both, so the absence of the `VMware ESX`/`KubeVirt` table in AntiSSTool should be read as a data/build difference, not proof that AntiSSTool lacks anti-VM checks.
5. **Most application literals are runtime-constructed/obfuscated.** The pclntab name stripping, custom pclntab magic, `unknown` Go buildinfo, obfuscated package/type names, and stack-split literals point to a Go obfuscator/garble-style pipeline (possibly combined with VMProtect on the packed input). Exact Go version (Go 1.24+ by `Go fipsinfo`) and package original names cannot be proven from these dumps.

## 4. Artifact index (`ocean_reverse/Unpacked/AntiSSToolB/`)

Primary inventories and reports:
- `REPORT.md` - this report.
- `AntiSSTool_app_strings.tsv` / `Ocean_app_strings.tsv` - curated app string evidence with category, exact string, RVA/file offset, LEA/target/source function.
- `streamproof_stack_strings_delta.tsv`, `AntiSSTool_stack_strings.tsv`, `Ocean_stack_strings.tsv` - reconstructed stack/movabs application strings and delta.
- `json_key_delta.tsv` - all JSON tags, shared/A-only/O-only, counts and first offsets; `AntiSSTool_jsontags.tsv`/`Ocean_jsontags.tsv`.
- `app_symbols_key.tsv` - key app methods, pclntab/metadata presence, RVAs; `AntiSSTool_gosymbols.tsv`/`Ocean_gosymbols.tsv`, `*_named_funcs.tsv`, `*_funcnametab.txt`.
- `ocean_vm_table_xrefs.tsv` - Ocean VM/sandbox signature table entries with LEA xrefs.
- `AntiSSTool_target_segments.tsv` / `Ocean_target_segments.tsv`, `*_string_targets.tsv`, `*_string_refs.tsv`, `*_context_patterns.tsv`, `*_nul_strings.tsv` - raw extraction/inventory tables.
- `*_app_strings.tsv` counts: AntiSSTool 145 rows; Ocean 225 rows.

Supporting analysis/scripts:
- `parse_gosymbols.py` (pclntab parsing), `string_targets.py` + `segment_targets.py` (LEA target extraction), `recon_stack_strings.py` (stack/movabs string reconstruction), `decode_movabs.py`, `build_evidence.py`, `tag_delta.py`, `build_symbols_key.py`.
- `urls_hosts.txt`, `feature_token_presence.txt`, `check_like_names_raw.txt`, `check_method_offsets.txt`, `app_term_lookup.txt`, `package_method_mapping.txt`, `summary` JSONs, and other raw stdout/TSV working files.
- No sample or dump was executed; no network was used; no input file was modified.
