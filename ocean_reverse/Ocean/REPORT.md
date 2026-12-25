# Ocean-I7J9S0X1.exe — Offline Static Recon Report

**Target:** `<local-files>\Ocean-I7J9S0X1.exe`
**Size:** 44,196,664 bytes (`0x2A26338`)
**MD5:** `f1777a1083abadd9ad6374a3790994b9`
**SHA1:** `c1d351c194fa061595ec7ecb5534a41620626a48`
**SHA256:** `7a989530b2a37921be98e10e8e1527535b01c745e461fa77e5efa98167c91fdc`
**Analysis mode:** offline static only. Target was never executed/emulated; no network used. All artifact writes confined to `ocean_reverse\Ocean\`.

---

## 1. Bottom line

| Question | Answer |
|---|---|
| What is it? | **"Ocean Anti-Cheat" v1.0.0.0** GUI client/scanner (vendor `anticheat.ac`), built as a **Go (cgo) EXE** with embedded Lua 5.1, YARA, SQLite and Dear ImGui (D3D11 backend) |
| Protector | **VMProtect 3.x packer + import protection** (layout/signature identical to confirmed **VMProtect Ultimate 3.12** sample `detect_scan.exe`; exact build not embedded) |
| Packed? | **Yes** — original 6 sections are raw-zero; payload compressed/encrypted in VMP section `./?n`; `vmp0` is raw-zero RX (restored at runtime) |
| Overlay | **None other than the Authenticode WIN_CERTIFICATE table** at file `0x2A23800`, size `0x2B38` (11,064 bytes). File ends exactly at cert end |
| Signature | **Valid Authenticode**, SHA-256/RSA; signer **Gaston Dallavalle** (Córdoba, Argentina), issued by **SSL.com Code Signing Intermediate CA RSA R1**; RFC3161 timestamp **2026-12-24 04:43:13 UTC** |
| PE timestamp | `0x6B2C99EA` = **2026-12-24 04:04:58 UTC** (signed ~38 min later) |
| Entry point | RVA `0xB7B59D3` / VA `0x14B7B59D3` (inside VMP `./?n`) — mutated VMP stub → call `0x14B7DE5FF` |
| Compiler | Go linker (`a.out.exe` export name, cgo `//export` tables) + MSVC/UCRT C/C++ runtime (`VCRUNTIME140`, `VCRUNTIME140_1`, `api-ms-win-crt-*`); linker field 14.0 |
| Readability | Resources/version/manifest/icons + export/import names are plaintext. **No** payload strings (URLs, registry, PDB, Go build info, error text) are readable — the 78 MB `.text`, 52 MB `.rdata`, 39 MB `.data` are packed |

---

## 2. PE layout

### 2.1 Headers

- `e_lfanew = 0x78`; standard MSVC-style DOS stub (`0x40..0x80`: `This program cannot be run in DOS mode.$`).
- **Rich header: absent** (no `Rich`, no `DanS` anywhere in file; typical of Go/linker output and/or VMP header rebuild).
- Header slack `0x310..0x400` is all zero.
- COFF: Machine `0x8664` (x64), 10 sections, TimeDateStamp `0x6B2C99EA` (2026-12-24 04:04:58 UTC), PointerToSymbolTable 0, Characteristics `0x0022` (EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE).
- Optional header: PE32+ (`0x20B`), Linker 14.0, SizeOfCode `0x4AABC00`, SizeOfInitializedData `0x388D400`, SizeOfUninitializedData 0, **Entry RVA `0xB7B59D3`**, BaseOfCode `0x1000`, ImageBase `0x140000000`, SectionAlign `0x1000`, FileAlign `0x200`, OS 10.0, Image 0.0, Subsystem 10.0, **SizeOfImage `0xCE84000` (216,547,328 = 206.5 MiB)**, SizeOfHeaders `0x400`, CheckSum `0x2A32494` (**matches computed checksum**), Subsystem 2 (GUI), DllCharacteristics `0x8120` (HIGH_ENTROPY_VA, NX_COMPAT, TERMINAL_SERVER_AWARE; **no** DYNAMIC_BASE, no CFG, no FORCE_INTEGRITY), stack/heap reserve 1 MiB / commit 4 KiB.

### 2.2 Sections (raw-zero sections have no file bytes)

| # | Name | RVA/VA | VirtualSize | RawPtr | RawSize | Characteristics | Entropy | Role |
|---|---|---|---|---|---|---|---|---|
| 0 | `.text` | `0x1000` | `0x4AABBC6` (78.3 MB) | 0 | 0 | `0x60000020` RX code | — | original Go/C/C++ code (packed) |
| 1 | `.rdata` | `0x4AAD000` | `0x317CF10` (51.8 MB) | 0 | 0 | `0x40000040` R data | — | original rodata / pclntab / unwind info (packed) |
| 2 | `.data` | `0x7C2A000` | `0x24E8978` (38.6 MB) | 0 | 0 | `0xC0000040` RW data | — | original data (packed) |
| 3 | `.pdata` | `0xA113000` | `0x1D7FF0` (1.93 MB) | 0 | 0 | `0x40000040` R data | — | original RUNTIME_FUNCTION table = 161,108 × 12 B (relocated copy in dir #3) |
| 4 | `.text` (dup name) | `0xA2EB000` | `0x111` | 0 | 0 | `0x40000040` R data | — | small RO original section (not code despite name) |
| 5 | `.tls` | `0xA2EC000` | `0x7C9` | 0 | 0 | `0xC0000040` RW data | — | original TLS template |
| 6 | `.L^R` (**vmp0**) | `0xA2ED000` | `0x17172D` (1.51 MB) | 0 | 0 | `0x60000020` RX | — | VMP runtime code, restored from pack |
| 7 | `.REp` (**vmp1**) | `0xA45F000` | `0x9A0` | `0x400` | `0xA00` | `0xC0000040` RW | 0.7554 | IAT + TLS raw + TLS dir/callbacks + VMP tables |
| 8 | `./?n` (**vmp2**) | `0xA460000` | `0x29BE554` (43.8 MB) | `0xE00` | `0x29BE600` | `0x68000060` (CODE\|INIT_DATA\|NOT_PAGED\|EXEC\|READ) | 7.9928 | VMP loader + packed/encrypted original image + relocated dirs |
| 9 | `.rsrc` | `0xCE1F000` | `0x643AC` | `0x29BF400` | `0x64400` | `0x40000040` R data | 7.9495 | resources (PNG icons dominate → high entropy, but plaintext/parsable) |

- File is fully contiguous: `.rsrc` raw ends `0x2A23800` = SECURITY dir offset; cert table ends `0x2A26338` = EOF. **No gaps, no residual overlay.**
- 64 KB entropy profile: vmp2 mean 7.899 (min 5.766, max 7.998); only low-entropy chunks are the tail `0xCC40000+` (exception table). vmp2 is compressed/encrypted except relocated tables and scattered import-name stubs.

### 2.3 Data directories

| # | Directory | RVA | Size | Notes |
|---|---|---|---|---|
| 0 | EXPORT | `0xB836F50` | `0x61B` | in vmp2; file off `0x13D7D50`; DLL name `a.out.exe` |
| 1 | IMPORT | `0xB7C1928` | `0x21C` | in vmp2; file off `0x1362728`; 26 descriptors + terminator |
| 2 | RESOURCE | `0xCE1F000` | `0x643AC` | `.rsrc`, unpacked plaintext tree |
| 3 | EXCEPTION | `0xCC43C60` | `0x1DA8F4` | file off `0x27E4A60`; 161,983 RUNTIME_FUNCTION entries |
| 4 | SECURITY | `0x2A23800` | `0x2B38` | **file offset** (not RVA); WIN_CERTIFICATE |
| 5 | BASERELOC | 0 | 0 | stripped |
| 6 | DEBUG | 0 | 0 | no PDB/debug directory |
| 7 | ARCHITECTURE | 0 | 0 | |
| 8 | GLOBALPTR | 0 | 0 | |
| 9 | TLS | `0xA465138` | `0x28` | file off `0x5F38` (inside `.REp`, inside TLS raw range) |
| 10 | LOAD_CONFIG | `0xCC43B20` | `0x140` | file off `0x27E4920`; sanitized stub |
| 11 | BOUND_IMPORT | 0 | 0 | |
| 12 | IAT | `0xA45F000` | `0x1B0` | file off `0x400`; 27 thunks + separators |
| 13 | DELAY_IMPORT | 0 | 0 | |
| 14 | COM_DESCRIPTOR | 0 | 0 | |
| 15 | RESERVED | 0 | 0 | |

### 2.4 Entry point / loader stub (static disassembly)

RVA `0xB7B59D3` (VA `0x14B7B59D3`, file `0x13567D3`):

```asm
14b7b59d3  push r11
14b7b59d5  movabs r11, 0x75a0469561af703d
14b7b59df  pushfq
14b7b59e0  shl r11d, 0x30
14b7b59e4  jae 0x14b7b59d5           ; opaque predicate loop
14b7b59ea  mov r11, [rsp + r11 - 0x703cfff8]
14b7b59f2  mov qword ptr [rsp+8], 0x424c08f0
14b7b59fb  push qword ptr [rsp]
14b7b59ff  popfq
14b7b5a00  lea rsp, [rsp+8]
14b7b5a05  call 0x14b7de5ff          ; -> VMP loader (RVA 0xB7DE5FF, file 0x137F3FF); rest is junk
```

Call target `0x14B7DE5FF` is obfuscated mutated code (`call $+5; mov [rsp],rcx; push imm; mov [rsp],rsi; jmp $+5; ...`), classic VMP 3.x loader entry. Bytes after `call` are not a real return path.

### 2.5 TLS

- TLS directory at RVA `0xA465138` (file `0x5F38`, `.REp`): RawStart `0x14A45F1B0` (raw `0x5B0`), RawEnd `0x14A45F970` (raw `0xD70`), length `0x7C0`; AddressOfIndex `0x14A10FF90` (in original `.data`, offset `0x24E5F90`); AddressOfCallbacks `0x14A465160` (file `0x5F60`); ZeroFill 0; Characteristics `0x400000`.
- Callback array (5 pointers + NULL):
  1. `0x14B8323FE` (RVA `0xB8323FE`, **in vmp2**, VMP-added): `cmp edx,1; jne ret; sub rsp,0x28; call 0x14CC3876A; add rsp,0x28; ret` — triggers on DLL_PROCESS_ATTACH → target `0x14CC3876A` calls `0x14B7DAE4C` (mutated VMP code).
  2. `0x144A033E0` (orig `.text`, RVA `0x4A033E0`)
  3. `0x144900AF8` (orig `.text`, RVA `0x4900AF8`)
  4. `0x144900AF8` (duplicate of #3)
  5. `0x144953990` (orig `.text`, RVA `0x4953990`)
- Overlap: TLS dir + callbacks + VMP RVA tables (`0x5F90..0xD70`) are placed **inside** the TLS raw-data range `0xA45F1B0..0xA45F970` in `.REp`; IAT ends exactly at `0xA45F1B0`.

### 2.6 Load config

RVA `0xCC43B20` (`0x140` bytes): `Size=0x140`, `GuardFlags=0x800` (SECURITY_COOKIE_UNUSED), **all other fields zero** (SecurityCookie 0, Guard tables 0, no CHPE/CFG metadata). Sanitized/replaced by VMP.

### 2.7 Exception directory

RVA `0xCC43C60`, size `0x1DA8F4`, **161,983 entries**, sorted ascending:

| Index range | Count | BeginAddress region | UnwindInfo region | Meaning |
|---|---|---|---|---|
| 0 – 161,107 | 161,108 | `0x1000..0x4AAA950` (orig `.text`) | `0x79BDBE8..0x7C29EF4` (orig `.rdata`) | relocated copy of the original `.pdata` (exactly `0x1D7FF0 / 12`) |
| 161,108 – 161,949 | 842 | `0xA2ED000..0xA44E6C9` (vmp0) | vmp0 | VMP runtime functions |
| 161,950 – 161,982 | 33 | `0xB7BCDC3..0xB82CCD6` (vmp2) | vmp2/vmp0 | VMP runtime functions near imports/exports |
| **Total VMP** | **875** | | | compare: `detect_scan.exe` (VMP 3.12) had 873 VMP entries |

---

## 3. Exports (53, all plaintext; all function RVAs in original `.text`)

Export dir RVA `0xB836F50` size `0x61B`; DLL name **`a.out.exe`** (RVA `0xB837561`, file `0x13D8361`; Go linker default output name); Base 1; 53 functions / 53 names; TimeDateStamp 0. Tables: AddressOfFunctions RVA `0xB836F78`, AddressOfNames `0xB8370B6`, AddressOfNameOrdinals `0xB83704C`; strings at file `0x13D7F8A..0x13D836B`.

Grouped by likely origin (identification from symbol naming conventions, not from symbols in image):

- **Project/core (5):** `DMPUTILS_START` 0x490B050, `DMPUTILS_START_VERBOSE` 0x490B060, `MARCHSIMPSON` 0x490B070, `ScanProcessToJson` 0x4950910, `TENGOELAVALDELTRAP` 0x490B410.
- **SQLite callback trampolines (9):** `authorizerTrampoline` 0x3586B10, `callbackTrampoline` 0x3586770, `commitHookTrampoline` 0x3586990, `compareTrampoline` 0x35868F0, `doneTrampoline` 0x3586890, `preUpdateHookTrampoline` 0x3586BC0, `rollbackHookTrampoline` 0x3586A00, `stepTrampoline` 0x3586800, `updateHookTrampoline` 0x3586A60.
- **YARA bindings (24):** `compilerCallback` 0x344F800, `includeCallback` 0x344F8C0, `freeCallback` 0x344F960, `memoryBlockFetch` 0x344F9D0, `memoryBlockFetchNull` 0x344FA40, `memoryBlockIteratorFirst` 0x344FAB0, `memoryBlockIteratorNext` 0x344FB20, `memoryBlockIteratorFilesize` 0x344FB90, `scanCallbackFunc` 0x344FC00, `streamRead` 0x344FC90, `streamWrite` 0x344FD30, `importCallback` 0x3580C40, `ruleCallback` 0x3580BD0, `tagCallback` 0x3580CB0, `metadataCallback` 0x3580D90, `patternCallback` 0x3580D20, `matchCallback` 0x3580E00, `onMatchingRule` 0x3580E70, `slowestRulesCallback` 0x3580EE0, `oyxGoOnMatch` 0x357E4C0, `oyxGoOnMeta` 0x357E3E0, `oyxGoOnPattern` 0x357E450, `oyxGoOnRule` 0x357E300, `oyxGoOnTag` 0x357E370.
- **Lua 5.1 (aarzilli/golua-style) cgo exports (10):** `go_panic_msghandler` 0x3582F00, `golua_callallocf` 0x3582E60, `golua_callgofunction` 0x3582A00, `golua_callgohook` 0x3582A80, `golua_callpanicfunction` 0x3582CA0, `golua_cfunctiontointerface` 0x3582DC0, `golua_gchook` 0x3582C20, `golua_idtointerface` 0x3582D20, `golua_interface_index_callback` 0x3582B80, `golua_interface_newindex_callback` 0x3582AE0.
- **Dear ImGui / cimgui-go (5):** `iggAssert` 0x3456900, `iggInputTextCallback` 0x3456990, `iggPlatformIoGetClipboardText` 0x3456A70, `iggPlatformIoSetClipboardText` 0x3456AE0, `listClipperDraw` 0x3456A00.
  (5 + 9 + 24 + 10 + 5 = 53.)

Family note: the sibling sample `AntiSSTool-I7J9S0X1.exe` (static read only) exposes the **identical 53 export names** and identical version resource hash, with the same `a.out.exe` export name — these exports come from a shared codebase/SDK.

---

## 4. Imports (26 DLLs, 27 functions — VMP import protection)

- Import directory RVA `0xB7C1928` (file `0x1362728`), 26 descriptors + terminator. IAT RVA `0xA45F000` (file `0x400`, `.REp`), size `0x1B0`; initial thunks hold hint/name RVAs in vmp2.
- Each DLL exposes only **one** decoy/first API (kernel32 two); real calls are resolved by the VMP loader. Names are deliberately scattered across vmp2 (e.g., `kernel32.dll` at RVA 0xB5C32E6, `ntdll.dll` at 0xA64D5EA, `AdjustTokenPrivileges` at 0xB8346B8), often embedded after small code stubs.

| DLL | Imported API(s) |
|---|---|
| kernel32.dll | `GetVersionExA`, `GetVersionExW` |
| wintrust.dll | `CryptCATAdminAcquireContext` |
| d3d11.dll | `D3D11CreateDevice` |
| d3dcompiler_47.dll | `D3DCompile` |
| advapi32.dll | `AdjustTokenPrivileges` |
| user32.dll | `CloseClipboard` |
| shell32.dll | `ShellExecuteW` |
| VCRUNTIME140.dll | `_CxxThrowException` |
| VCRUNTIME140_1.dll | `__CxxFrameHandler4` |
| ntdll.dll | `NtReadFile` |
| bcryptprimitives.dll | `ProcessPrng` |
| gdi32.dll | `GetDeviceCaps` |
| setupapi.dll | `SetupDiDestroyDeviceInfoList` |
| api-ms-win-crt-stdio-l1-1-0.dll | `__acrt_iob_func` |
| api-ms-win-crt-runtime-l1-1-0.dll | `__p___argc` |
| api-ms-win-crt-string-l1-1-0.dll | `__strncnt` |
| api-ms-win-crt-locale-l1-1-0.dll | `___lc_codepage_func` |
| api-ms-win-crt-time-l1-1-0.dll | `_Getdays` |
| api-ms-win-crt-math-l1-1-0.dll | `__setusermatherr` |
| api-ms-win-crt-convert-l1-1-0.dll | `_strtod_l` |
| api-ms-win-crt-heap-l1-1-0.dll | `_aligned_free` |
| api-ms-win-crt-utility-l1-1-0.dll | `qsort` |
| api-ms-win-crt-filesystem-l1-1-0.dll | `_fstat64` |
| api-ms-win-crt-environment-l1-1-0.dll | `__p__environ` |
| api-ms-win-crt-multibyte-l1-1-0.dll | `_mbtowc_l` |
| api-ms-win-core-synch-l1-2-0.dll | `WaitOnAddress` |

- This API mix is exactly the classic Go runtime/cgo import set (crt `__acrt_iob_func`, `__p___argc`, `__strncnt`, `___lc_codepage_func`, `_Getdays`, `__setusermatherr`, `_strtod_l`, `_aligned_free`, `qsort`, `_fstat64`, `__p__environ`, `_mbtowc_l`; `GetVersionExA/W`, `ProcessPrng`, `WaitOnAddress`, `NtReadFile`) plus app/lib imports (D3D11, D3DCompiler, WinTrust, SetupAPI, GDI, ShellExecuteW, AdjustTokenPrivileges, clipboard).
- One extra plaintext loader string exists in vmp2 outside the visible descriptors: **`GetSystemTimeAsFileTime`** at file `0x1341F7C` (RVA `0xB821F7C`), in the same scattered stub style; likely VMP-loader import metadata (also present in sibling sample).

---

## 5. Resources (56 leaves; all extracted)

`.rsrc` RVA `0xCE1F000`, raw `0x29BF400..0x2A23800`. Tree structures ~`0xA38` bytes at start; resource data sum 407,702 B; trailing padding `0x54` bytes zero; no hidden/nonzero uncovered data. Types present: `RT_ICON` (45), `RT_GROUP_ICON` (9), `RT_VERSION` (1), `RT_MANIFEST` (1). **No** dialogs, bitmaps, menus, RCDATA, embedded archives/PEs/scripts.

### 5.1 RT_VERSION (type 16, name 1, lang 1033)
RVA `0xCE82BA8`, file `0x2A22FA8`, size `0x398` (920 B), SHA256 `9bc66ed08446291352892a4fba7b9b0bf3b0e72b94675ffeafcc9a4ef6dac08f`.
FileVersion/ProductVersion `1.0.0.0`, flags 0, FileOS `0x40004` (NT/Win32), FileType 1 (APP), Translation `0x0409 0x04B0` (en-US, Unicode).

| Field | Value |
|---|---|
| Comments | `Ocean Anti-Cheat` |
| CompanyName | `Ocean @ anticheat.ac` |
| FileDescription | `Ocean Anti-Cheat` |
| FileVersion | `1.0.0.0` |
| InternalName | `ocean` |
| LegalCopyright | `Copyright (C) 2026 anticheat.ac` |
| LegalTrademarks / PrivateBuild / SpecialBuild | empty |
| OriginalFilename | `ocean.exe` |
| ProductName | `Ocean Anti-Cheat` |
| ProductVersion | `1.0.0.0` |

### 5.2 RT_MANIFEST (type 24, name 1, lang 1033)
RVA `0xCE82F40`, file `0x2A23340`, size `0x46C` (1,132 B), SHA256 `9c95b272dc65c6fdb43de2e81490c2a1a0e555d5d7f8d0d87527ce6932c814d9`.
Key contents: `assemblyIdentity type="win32" name="Ocean" version="10.0.0.0" processorArchitecture="*"`; `description: Ocean Anti-Cheat`; supportedOS Win10 GUID `{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}`; `dpiAware=true`, `dpiAwareness=system`; **`autoElevate=true`**; **`requestedExecutionLevel level="requireAdministrator" uiAccess="false"`**; no Common Controls dependency.

### 5.3 Icons — 45 PNG RT_ICONs in 9 groups of 5 sizes
- Each group has 256×256, 64×64, 48×48, 32×32, 16×16 RGBA PNGs (valid PNG, only IHDR/IDAT/IEND chunks, no text/metadata, no trailing data).
- RT_GROUP_ICON resources: name **`APP`**, language IDs **0..8**, each 0x4C bytes (GRPICONDIR with 5 entries, 32 bpp), sequential RT_ICON IDs `5k+1..5k+5`.
- Group icons at RVA `0xCE828D8 + 0x50*k` (file `0x2A22CD8 + 0x50*k`), size `0x4C`.

| Set (lang) | 256 px id / bytes | 64 px | 48 px | 32 px | 16 px |
|---|---|---|---|---|---|
| 0 | 1 / 11,309 (0x2C2D) | 2 / 2,764 | 3 / 1,937 | 4 / 1,202 | 5 / 503 |
| 1 | 6 / 22,873 (0x5959) | 7 / 3,066 | 8 / 2,041 | 9 / 1,241 | 10 / 480 |
| 2 | 11 / 29,634 (0x73C2) | 12 / 2,874 | 13 / 2,143 | 14 / 1,314 | 15 / 483 |
| 3 | 16 / 33,580 (0x832C) | 17 / 3,780 | 18 / 2,031 | 19 / 1,323 | 20 / 509 |
| 4 | 21 / 38,696 (0x9728) | 22 / 4,201 | 23 / 2,609 | 24 / 1,363 | 25 / 489 |
| 5 | 26 / 41,133 (0xA0AD) | 27 / 4,332 | 28 / 2,777 | 29 / 1,326 | 30 / 513 |
| 6 | 31 / 48,683 (0xBE2B) | 32 / 4,809 | 33 / 3,060 | 34 / 1,625 | 35 / 525 |
| 7 | 36 / 48,893 (0xBEFD) | 37 / 4,687 | 38 / 2,976 | 39 / 1,646 | 40 / 533 |
| 8 | 41 / 54,112 (0xD360) | 42 / 5,263 | 43 / 3,292 | 44 / 1,788 | 45 / 548 |

Visual: white pixel-art glyph **`( ✳ ) >`** — parentheses around an 8-point starburst/asterisk followed by a chevron (looks like an eye/focus/target + arrow); frames 0→8 become progressively blurred/glowing at 256 px (animated tray/loading icon sequence; same motif at all sizes).

---

## 6. Authenticode / certificate table (the "overlay")

- Security dir: file offset `0x2A23800`, size `0x2B38` = EOF. `WIN_CERTIFICATE`: `dwLength=0x2B38`, `wRevision=0x0200` (2.0), `wCertificateType=0x0002` (PKCS#7 SignedData). PKCS#7 blob `0x2B30` bytes at `0x2A23808`; SHA256 `f870cfe5bc1b417dfef09f057654a6011b58dff98df8fd4126a11a054d4e529f`; full table SHA256 `7994030d6fa049dc7902a8b16f6d62b4acbd93e79b03542968483c405289aacd`.
- **Digest check:** SpcIndirectDataContent (OID `1.3.6.1.4.1.311.2.1.4`) digestAlgorithm SHA-256, digest `40c88859e8f774469d0527275da75519198fd44a027dc6bbb1ca9e37c129cc73` **== computed Authenticode SHA-256** of the PE (with checksum + cert table excluded). `Get-AuthenticodeSignature` (offline, local trust store): **Status = Valid**, SignatureType = Authenticode.
- **Signed attributes:** contentType = SpcIndirectData; OID `1.3.6.1.4.1.311.2.1.12` (SpcSpOpusInfo) contains **only an empty program-name string** (`30 04 A1 02 80 00`) → **no signature program name / moreInfo URL**; statement type individual code signing; CMS algorithm protection (SHA-256 + sha256WithRSAEncryption); messageDigest `ee71006d4c398b62a61c6721d1357ddbd14d07f77aed05a5c14ab59efc9b96bf`.

### Certificates in the main PKCS#7

| Role | Subject | Issuer | Serial | Validity (UTC) | Key / SHA1 |
|---|---|---|---|---|---|
| **Signer** | `CN=Gaston Dallavalle, O=Gaston Dallavalle, L=Córdoba, ST=Córdoba Province, C=AR` | `CN=SSL.com Code Signing Intermediate CA RSA R1, O=SSL Corp, L=Houston, ST=Texas, C=US` | `0x00DAB5FF80EA92549ED0649EAAF1A48B` | 2026-11-03 00:01:03 → 2027-11-03 00:01:03 | RSA 3072, sha256WithRSA; EKU codeSigning; SHA1 `1DBA93477F0B5618052EDF2ADED66A4D0B61D93B`; SHA256 `35391d6563859808193f867575b56ae72bdae40095637fd0c0ca580781242a4e` |
| Intermediate | `CN=SSL.com Code Signing Intermediate CA RSA R1, O=SSL Corp, L=Houston, ST=Texas, C=US` | `CN=SSL.com Root Certification Authority RSA, O=SSL Corporation, ...` | `0x643351D3C7389F08` | 2016-06-24 20:44:30 → 2031-06-24 20:44:30 | RSA 4096; SHA1 `bc1e0ff366eead57f872622a0a5903706b7420f4` |
| Root | `CN=SSL.com Root Certification Authority RSA, O=SSL Corporation, L=Houston, ST=Texas, C=US` | self | `0x7B2C9BD316803299` | 2016-02-12 17:39:39 → 2041-02-12 17:39:39 | RSA 4096; SHA1 `b7ab3308d1ea4477ba1480125a6fbda936490cbb` |

### Timestamp (unsigned attr OID `1.3.6.1.4.1.311.3.3.1`, nested PKCS#7 / RFC3161 TSTInfo)

- **genTime: `20261224044313Z` = 2026-12-24 04:43:13 UTC** (38 min 15 s after PE TimeDateStamp); TSA `signingTime` same; policy `1.3.6.1.4.1.38064.1.3.6.1`; serial `0x1F03E1FCA630FA2B`; nonce `0x01A2A65C3EE6`; SHA-256 messageImprint `cb846023f8d7de915e7d8a0438762fbb35f9dde66f551bb449e354d0849b9b88`.
- **TSA signer cert:** `CN=SSL.com Timestamping Unit 2026 E1, O=SSL Corp, L=Houston, ST=Texas, C=US`, issuer `CN=SSL.com Timestamping Issuing RSA CA 2` (SSL Corp), serial `0x5443F837BD5AEE18018472B85CDA8EE3`, validity 2026-06-12 17:22:46 → 2036-06-09 17:22:45 UTC, SHA1 `A36D86D3320769E6737653F05811887CF4D18D88`.
- TSA chain in token: `SSL.com Timestamping Unit 2026 E1` ← `SSL.com Timestamping Issuing RSA CA 2` (serial `0x529DBBC2B88987F58380E0B0EBA20636`, 2026-06-12 16:42:15 → 2041-02-12 17:39:39) ← SSL.com Root RSA.
- Certificate AIA/CRL URLs (ssl.com) are the only URLs in the cert: `http://ocsps.ssl.com`, `http://cert.ssl.com/SSLcom-SubCA-CodeSigning-RSA-4096-R1.cer`, `http://crls.ssl.com/SSLcom-SubCA-CodeSigning-RSA-4096-R1.crl`, `https://www.ssl.com/repository`, `http://cert.ssl.com/SSL.com-timeStamping-I-R2.cer`, `http://crls.ssl.com/SSL.com-timeStamping-I-R2.crl`, `http://cert.ssl.com/SSLcom-RootCA-RSA-4096-R1.cer`, `http://crls.ssl.com/SSLcom-RootCA-RSA-4096-R1.crl`.
- **No other overlay data** after the cert table.

---

## 7. Strings & identifiers

Because `.text/.rdata/.data` and the payload are packed, the only genuine plaintext is in resources, export/import metadata, and VMP loader stubs. Scanning vmp2 yields ~183k ASCII runs ≥5 chars, but the random printable-run expectation in 44 MB of 7.99-entropy data is ~190k — all inspected long/camel-case candidates resolve to the 26 DLL names, 27 hint/name strings, `GetSystemTimeAsFileTime`, the 53 export names, and a handful of chance strings (e.g., `miqEWqYNuS`, `PDB` triples at 0x532474/0xD3D1F1/0x263A8DD). No hidden text payload found.

| Category | Findings |
|---|---|
| Product / names | `Ocean Anti-Cheat`, `Ocean @ anticheat.ac`, `ocean`, `ocean.exe`, `Ocean` (manifest), versions `1.0.0.0` / manifest `10.0.0.0`, copyright 2026 `anticheat.ac`, export DLL name `a.out.exe` |
| Domains / URLs | `anticheat.ac` (vendor domain, version resource only); manifest XML namespace URLs `http://schemas.microsoft.com/SMI/2005/WindowsSettings`, `http://schemas.microsoft.com/SMI/2016/WindowsSettings`; ssl.com cert AIA/CRL URLs. **No application/C2/API URLs** |
| Registry paths | none readable |
| File paths | none readable except original filename `ocean.exe`, export name `a.out.exe`; no PDB path (`RSDS`/`.pdb` absent), no Go build info (`\xff Go buildinf:`/`go1.` absent) |
| API names | 27 imported APIs (§4) + `GetSystemTimeAsFileTime` loader string; plus API-like export names |
| Exports | 53 names (§3): `ScanProcessToJson`, `DMPUTILS_START`, `DMPUTILS_START_VERBOSE`, `MARCHSIMPSON`, `TENGOELAVALDELTRAP`, SQLite trampolines, YARA callbacks (`oyxGoOn*`, `memoryBlock*`, `stream*`, `*Callback`), `golua_*`, `go_panic_msghandler`, `igg*`, `listClipperDraw` |
| Anti-cheat / overlay / streamproof / anti-screenshot | Only anti-cheat branding (`Ocean Anti-Cheat`). **No** readable `overlay`, `streamproof`, `screenshot`, `OBS`, `Discord`, `DWM`, `SetWindowDisplayAffinity`, `WDA_*`, anti-debug, hypervisor or driver strings in Ocean. (Sibling binary is named **AntiSSTool-I7J9S0X1.exe** and shares the exact 53 exports/resources → same product family, likely companion anti-screenshot tool.) |
| Error messages | none readable (only `This program cannot be run in DOS mode.$` stub, CRT symbol names `_CxxThrowException`, `go_panic_msghandler`) |
| Build IDs | PE TimeDateStamp 2026-12-24 04:04:58Z; cert signing 2026-12-24 04:43:13Z; version 1.0.0.0; no Go build ID/PDB |

---

## 8. Protector analysis — VMProtect 3.x (3.12-generation)

Evidence:
1. **Section layout** matches VMProtect 3.12 packed output exactly (reference `detect_scan.exe` confirmed as VMP Ultimate 3.12.0.2889): originals raw-zero (`.text/.rdata/.data/.pdata` + tiny extras `.text` RO / `.tls`), followed by three randomized-name sections: vmp0 RX with **zero raw** (`.L^R`, 0x17172D), vmp1 tiny RW (`.REp`, RAW 0x400/0xA00), vmp2 **`0x68000060`** RX/not-paged ( `./?n`, raw 0xE00/0x29BE600). Same characteristics constants (`0x68000060`) as detect_scan.
2. **Entry stub** in vmp2: `push r11 / movabs / pushfq / shl r11d,0x30 / jae loop / ... / pushfq / popfq / call mutated_target`; target is obfuscated mutated code.
3. **Exception directory relocated** into vmp2: 161,108 original `.pdata` entries + **875 VMP-added entries** (842 upstream vmp0 + 33 vmp2); detect_scan VMP 3.12 had 2,516 original + 873 VMP entries — nearly identical VMP runtime entry count.
4. **TLS** moved into vmp1 (`.REp`, inside TLS raw template), VMP TLS callback (`0xB8323FE`) prepended to the original callbacks; callback only calls loader init on `DLL_PROCESS_ATTACH`.
5. **Load config** replaced by 0x140-byte stub with only `GuardFlags=0x800`; original security cookie/CFG tables erased.
6. **Import protection**: IAT/dll descriptors reduced to 1 API per DLL (26 DLLs / 27 functions); descriptors in vmp2; DLL/API hint-name strings scattered through vmp2 code stubs; IAT placed in vmp1; extra loader string `GetSystemTimeAsFileTime`.
7. **Resources NOT protected**: `.rsrc` stays outside vmp2 and is fully readable.

**Protection mode assessment:** Packer + Import Protection + VMP loader runtime, consistent with VMP 3.12-class **"Packer + Import Protection"** (resources unprotected). Whether user functions were individually virtualized/mutated cannot be determined statically: vmp0 is only 1.51 MB while exports still point into original `.text`; likely limited/no user-function virtualization (mostly packing), but that requires unpacking to confirm. Anti-debug/anti-VM/CRC checks known to exist in the 3.12 runtime (observed in the prior detect_scan analysis) are probably present here too but are not statically visible in packed code.

---

## 9. Compiler / runtime / libraries

- **Go toolchain + cgo** (EXE, not DLL): export name `a.out.exe` (Go linker default output), `go_panic_msghandler`, library `//export` callbacks, Go's CRT import signature (`__acrt_iob_func`, `__p___argc`, `__strncnt`, `___lc_codepage_func`, `_Getdays`, `__setusermatherr`, `_strtod_l`, `_aligned_free`, `qsort`, `_fstat64`, `__p__environ`, `_mbtowc_l`) plus `ProcessPrng` / `WaitOnAddress` (modern Go runtime, likely Go 1.21+; exact version not statically readable — Go build info is inside packed `.rdata`). 161,108 original functions, virtual original image ~170 MB.
- **C/C++ MSVC/UCRT runtime** linked via cgo: `VCRUNTIME140.dll!CxxThrowException`, `VCRUNTIME140_1.dll!__CxxFrameHandler4`, all `api-ms-win-crt-*`; header linker 14.0, OS 10.0.
- **Lua 5.1** via `golua_*` cgo callbacks (matches aarzilli/golua).
- **YARA** via cgo callbacks (`oyxGoOn*`, `memoryBlock*`, `stream*`, compiler/scanner callbacks) — two callback clusters, likely go-yara-style wrappers.
- **SQLite** callback trampolines (mattn/go-sqlite3-style).
- **Dear ImGui** via cimgui-go (`igg*`, `listClipperDraw`, clipboard callbacks), rendered through D3D11 (`D3D11CreateDevice`, `D3DCompile`).
- No Go build ID/PDB/version string visible.

---

## 10. High-level functionality inference (from imports/exports/resources only)

**High confidence:**
- It is a **GUI anti-cheat/scanning client for Windows** branded "Ocean Anti-Cheat", requires administrator rights (`requireAdministrator` + `autoElevate`), x64 GUI, single EXE, signed by an individual developer (Argentina) via SSL.com, built Dec 2026.
- It embeds a **custom ImGui UI** (D3D11 backend), **YARA** scanning engine with custom memory-block/stream callbacks, **Lua** scripting, and **SQLite** storage: a rules-driven scanner with scripting/UI rather than a kernel driver. No driver files/services are visible (could be delivered at runtime; not statically visible).
- **Process/memory scanning and reporting**: `ScanProcessToJson`, `DMPUTILS_START`, `DMPUTILS_START_VERBOSE` exports, YARA memory callbacks, `AdjustTokenPrivileges` (enable debug privilege), `NtReadFile` hint → opens/scans processes and produces JSON reports/dumps.
- **System/driver inspection**: `wintrust!CryptCATAdminAcquireContext` (catalog signature verification — typical for checking drivers), `setupapi!SetupDiDestroyDeviceInfoList` (device/driver enumeration), `gdi32!GetDeviceCaps` (display/GPU info), `GetVersionExA/W`.
- **Desktop integration**: clipboard callbacks/`CloseClipboard`, `ShellExecuteW` (open URL/launch tool/run elevated child), D3D11+D3DCompiler for UI rendering.

**Moderate / uncertain:**
- Likely used as a server-admin "player PC scan" tool or anti-cheat client that collects scan results (JSON) and possibly uploads them (no endpoints readable; Lua scripts/config could define them, stored/obfuscated in packed data).
- `MARCHSIMPSON`, `TENGOELAVALDELTRAP` are non-descriptive/randomized export names from shared code; purpose unknown.
- **Anti-screenshot/streamproof/overlay-detection capability is not statically evidenced in Ocean** (no related strings/APIs readable; no DWM/DXGI/WDA imports visible). The companion `AntiSSTool-I7J9S0X1.exe` shares the same SDK exports/resources, so the vendor ships an anti-screenshot-related tool, but Ocean's own screenshot/overlay logic (if any) is hidden in the packed payload.

---

## 11. Key offsets / RVAs / hashes

| Blob | RVA / VA | File offset | Size | SHA256 |
|---|---|---|---|---|
| Whole file | — | 0 | 0x2A26338 | `7a989530…c91fdc` |
| Entry stub | RVA `0xB7B59D3` | `0x13567D3` | — | — |
| Import directory | RVA `0xB7C1928` | `0x1362728` | `0x21C` | — |
| Export directory | RVA `0xB836F50` | `0x13D7D50` | `0x61B` | — |
| Exception directory | RVA `0xCC43C60` | `0x27E4A60` | `0x1DA8F4` | — |
| Load config | RVA `0xCC43B20` | `0x27E4920` | `0x140` | — |
| TLS directory | RVA `0xA465138` | `0x5F38` | `0x28` | — |
| TLS callbacks | RVA `0xA465160` | `0x5F60` | `0x30` | — |
| IAT | RVA `0xA45F000` | `0x400` | `0x1B0` | — |
| RT_VERSION | RVA `0xCE82BA8` | `0x2A22FA8` | `0x398` | `9bc66ed08446291352892a4fba7b9b0bf3b0e72b94675ffeafcc9a4ef6dac08f` |
| RT_MANIFEST | RVA `0xCE82F40` | `0x2A23340` | `0x46C` | `9c95b272dc65c6fdb43de2e81490c2a1a0e555d5d7f8d0d87527ce6932c814d9` |
| Cert table (overlay) | file off `0x2A23800` | `0x2A23800` | `0x2B38` | `7994030d6fa049dc7902a8b16f6d62b4acbd93e79b03542968483c405289aacd` |
| PKCS#7 SignedData | — | `0x2A23808` | `0x2B30` | `f870cfe5bc1b417dfef09f057654a6011b58dff98df8fd4126a11a054d4e529f` |
| Authenticode digest | — | — | 32 | `40c88859e8f774469d0527275da75519198fd44a027dc6bbb1ca9e37c129cc73` (computed = signed) |

All 45 icon hashes, RVAs and sizes are in `resources_index.tsv`; exports in `exports.tsv`; imports in `imports.tsv`.

---

## 12. Artifacts saved (all under `ocean_reverse\Ocean\`)

- `REPORT.md` — this report
- `overlay_cert_table.bin` (11,064 B raw WIN_CERTIFICATE/overlay), `auth_signature_pkcs7.der` (11,056 B PKCS#7)
- `certificates/` — signer/intermediate/root DER+PEM (`signer_Gaston_Dallavalle.pem`, `intermediate_SSLcom_CodeSigning_RSA_R1.pem`, `root_SSLcom_Root_RSA.pem`, …)
- `resources/icon_<id>_0.png` (45 PNGs), `resources/version_1_1033.bin`, `resources/manifest_1033.xml`, plus duplicate raw `res_RT_*` files
- `resources_index.tsv`, `exports.tsv`, `imports.tsv`, `version_info_parsed.json`
- `icons_256_contact_sheet.png`, `icons_32_contact_sheet.png` (visual overview of 9 icon frames)
- Raw outputs: `recon_out.txt`, `dirs_out.txt`, `resources_out.txt`, `cert_out.txt`, `certs_full_out.txt`, `sigcheck_out.txt`, `verify_pe_out.txt`, `disasm_out.txt`, `loader_disasm_out.txt`, `probe_regions_out.txt`, `cover_out.txt`, `strings_out.txt`, `termsearch_out.txt`, `longstr_out.txt`, `api_candidates.txt`, `cert_asn1_tree.txt`, `cert_asn1_interests.txt`
- Analysis scripts: `recon.py`, `dirs.py`, `resources.py`, `icons_sheet.py`, `cert.py`, `certs_full.py`, `asn1dump.py`, `verify_pe.py`, `strscan.py`, `termsearch.py`, `longstr.py`, `probe_regions.py`, `disasm.py`, `loader_disasm.py`, `cover.py`, `summary_tables.py`
- Large dumps: `strings_all.txt` (6 MB), `strings_all.json` (14 MB)

## 13. Uncertainty / limitations

- No unpacking/emulation performed (per instructions): original `.text/.rdata/.data`, Go build info/version, actual string table, Lua scripts/YARA rules/SQLite schema, network endpoints, and any anti-debug/anti-VM/anti-screenshot logic inside the packed payload remain unverified.
- VMP exact build cannot be read from the file; 3.12-generation is inferred from layout/signature/structure matching the confirmed 3.12 sample (same vmp0/vmp1/vmp2 shape, `0x68000060` vmp2, relocated exception dir with ~875 VMP entries, TLS callback pattern, sanitized load config).
- Library attributions (aarzilli/golua, go-yara, mattn/go-sqlite3, cimgui-go) are based on exported C-callback naming patterns; exact package versions/fork origins are not determinable statically.
- `AntiSSTool-I7J9S0X1.exe` was only statically peeked at for family context (same 53 exports / same version resource hash); it was not modified, executed, or analyzed beyond that.
