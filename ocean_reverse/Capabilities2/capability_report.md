# Static capability analysis — AntiSSTool and Ocean

Scope: offline static inspection only. The samples were hashed and parsed as PE files; they were never executed, emulated, debugged, loaded, or transmitted. No network access was used. All addresses below are PE RVAs and file offsets (`off`) in the on-disk sample unless stated otherwise.

## 1. File and PE facts

| Attribute | AntiSSTool-I7J9S0X1.exe | Ocean-I7J9S0X1.exe |
|---|---|---|
| Size | 35,286,016 bytes (`0x21a6c00`) | 44,196,664 bytes (`0x2a26338`) |
| SHA-256 | `ea8e9433310d43ef49b00e2e65529e66e71b408ade26ba7ed99823f07b227e99` | `7a989530b2a37921be98e10e8e1527535b01c745e461fa77e5efa98167c91fdc` |
| Architecture / format | AMD64 (`0x8664`), PE32+ (`0x20b`) | AMD64 (`0x8664`), PE32+ (`0x20b`) |
| Subsystem | Windows GUI (2) | Windows GUI (2) |
| Linker version | 14.0 | 14.0 |
| COFF TimeDateStamp | `0` (zeroed) | `0x6b2c99ea` = 2026-12-24 04:04:58 UTC |
| ImageBase / EP | `0x140000000` / `0x9af33a8` (off `0x2f81a8`) | `0x140000000` / `0xb7b59d3` (off `0x13567d3`) |
| SizeOfImage | `0xb9a3000` (194,654,208) | `0xce84000` (216,547,328) |
| Characteristics | `0x23` = RELOCS_STRIPPED, EXECUTABLE_IMAGE, LARGE_ADDRESS_AWARE | same |
| DllCharacteristics | `0x8120` = TERMINAL_SERVER_AWARE, NX_COMPAT, HIGH_ENTROPY_VA (no DYNAMIC_BASE, no GUARD_CF) | same |
| CheckSum | stored `0`; computed `0x21b6b0e`; invalid | stored `0x2a32494`; valid |
| Sections | 9 | 10 |
| Export directory | RVA `0x982b790`, size `0x61b`, off `0x30590` | RVA `0xb836f50`, size `0x61b`, off `0x13d7d50` |
| Import directory | RVA `0x9a78b58`, size `0x1f4`, off `0x27d958` | RVA `0xb7c1928`, size `0x21c`, off `0x1362728` |
| Resource directory | RVA `0xb93e000`, size `0x643ac`, off `0x2142800` | RVA `0xce1f000`, size `0x643ac`, off `0x29bf400` |
| Exception directory | RVA `0xb71ca80`, size `0x220ed8`, off `0x1f21880`; 186,002 entries | RVA `0xcc43c60`, size `0x1da8f4`, off `0x27e4a60`; 161,983 entries |
| TLS directory | RVA `0xb5e3488`, off `0x1de8288` | RVA `0xa465138`, off `0x5f38` |
| Load Config | RVA `0xb71c940`, off `0x1f21740`; GuardFlags `0x800` | RVA `0xcc43b20`, off `0x27e4920`; GuardFlags `0x800` |
| Security directory | absent | file offset `0x2a23800`, size `0x2b38` |
| Overlay | none (file ends at end of `.rsrc`) | `0x2a23800..0x2a26338` = the Authenticode certificate table only |
| Rich header | none | none |
| Debug / reloc / bound import / delay import / CLR | all absent | all absent |

### Sections

| Sample | Section | VA | VSize | Raw off | Raw size | Chars | Entropy |
|---|---|---|---:|---:|---:|---|---:|
| Anti | `.text` | `0x1000` | `0x4e38ae6` | 0 | 0 | `0x60000020` | 0 |
| Anti | `.rdata` | `0x4e3a000` | `0x2226b8c` | 0 | 0 | `0x40000040` | 0 |
| Anti | `.data` | `0x7061000` | `0x241fde8` | 0 | 0 | `0xc0000040` | 0 |
| Anti | `.pdata` | `0x9481000` | `0x21e5d4` | 0 | 0 | `0x40000040` | 0 |
| Anti | `.tls` | `0x96a0000` | `0x791` | 0 | 0 | `0xc0000040` | 0 |
| Anti | `.W@l` | `0x96a1000` | `0x1598bb` | 0 | 0 | `0x60000020` | 0 |
| Anti | `.a:$` | `0x97fb000` | `0x948` | `0x400` | `0xa00` | `0xc0000040` | 0.5059 |
| Anti | `.I7H` | `0x97fc000` | `0x2141958` | `0xe00` | `0x2141a00` | `0x68000060` | 7.9854 |
| Anti | `.rsrc` | `0xb93e000` | `0x643ac` | `0x2142800` | `0x64400` | `0x40000040` | 7.9495 |
| Ocean | `.text` | `0x1000` | `0x4aabbc6` | 0 | 0 | `0x60000020` | 0 |
| Ocean | `.rdata` | `0x4aad000` | `0x317cf10` | 0 | 0 | `0x40000040` | 0 |
| Ocean | `.data` | `0x7c2a000` | `0x24e8978` | 0 | 0 | `0xc0000040` | 0 |
| Ocean | `.pdata` | `0xa113000` | `0x1d7ff0` | 0 | 0 | `0x40000040` | 0 |
| Ocean | `.text` (extra) | `0xa2eb000` | `0x111` | 0 | 0 | `0x40000040` | 0 |
| Ocean | `.tls` | `0xa2ec000` | `0x7c9` | 0 | 0 | `0xc0000040` | 0 |
| Ocean | `.L^R` | `0xa2ed000` | `0x17172d` | 0 | 0 | `0x60000020` | 0 |
| Ocean | `.REp` | `0xa45f000` | `0x9a0` | `0x400` | `0xa00` | `0xc0000040` | 0.7554 |
| Ocean | `./?n` | `0xa460000` | `0x29be554` | `0xe00` | `0x29be600` | `0x68000060` | 7.9928 |
| Ocean | `.rsrc` | `0xce1f000` | `0x643ac` | `0x29bf400` | `0x64400` | `0x40000040` | 7.9495 |

Observations:
- In both files the original code/data sections have `RawSize=0` and only virtual size; their content is inside the high-entropy packed section (`0x68000060` = CODE|INITIALIZED_DATA|MEM_NOT_PAGED|MEM_EXECUTE|MEM_READ). The packer also leaves a virtual-only executable section (`.W@l` 1.36 MiB in Anti; `.L^R` 1.45 MiB in Ocean).
- `.a:$` / `.REp` hold the static IAT (file `0x400`) and the TLS raw-data template. Original `.tls` virtual sections are `0x791` / `0x7c9` bytes.
- The exception directory is larger than the original `.pdata` virtual section by exactly 875 `RUNTIME_FUNCTION` entries in both samples (Anti: 186,002 - 185,127; Ocean: 161,983 - 161,108), consistent with a shared protector runtime adding functions.
- The protector/packer itself has no plaintext product banner; exact product/version is not established. The layout is consistent with a commercial-style protector. The DOS stub is only `0x38` bytes (`e_lfanew=0x78`), no Rich header, and the export module name is `a.out.exe`; these are toolchain/build observations, not proof of a specific compiler.

### TLS callbacks

- AntiSSTool: callback array RVA `0xb5e34b0` (off `0x1de82b0`):
  1. `0x9a68517` (protector callback, off `0x26d317`; starts `cmp edx,1; jne; ...`)
  2. `0x4499f70`
  3. `0x4dbde70`
  4. `0x4d24f18`
  5. `0x4d24f18` (duplicate)
  6. `0x4d37bc0`
  Callbacks 2-6 target original `.text` (raw-zero on disk; restored at runtime).
- Ocean: callback array RVA `0xa465160` (off `0x6560`):
  1. `0xb8323fe` (same protector-callback prologue, off `0x13d31fe`)
  2. `0x4a033e0`
  3. `0x4900af8`
  4. `0x4900af8` (duplicate)
  5. `0x4953990`
  Callbacks 2-5 target original `.text`.
- TLS index/data: Anti raw `0x97fb190..0x97fb918`, index RVA `0x947f240`; Ocean raw `0xa45f1b0..0xa45f970`, index RVA `0xa10ff90`.

## 2. Imports and loaded API names

Both samples import exactly one function per DLL (two for kernel32). All 25 AntiSSTool functions/DLLs also occur in Ocean except two minor CRT substitutions. Full per-function hint/name and IAT RVA/off are in `imports_full.tsv`.

### All imports grouped by feature

- **Display / Direct3D / shader compilation**
  - `d3d11.dll!D3D11CreateDevice` (both)
  - `d3dcompiler_47.dll!D3DCompile` (both)
  - `gdi32.dll!GetDeviceCaps` (**Ocean only**)
- **Clipboard / UI / shell**
  - `user32.dll!CloseClipboard` (both)
  - `shell32.dll!ShellExecuteW` (both)
- **Privilege / catalog-document verification**
  - `advapi32.dll!AdjustTokenPrivileges` (both)
  - `wintrust.dll!CryptCATAdminAcquireContext` (both)
- **Hardware / device / OS / RNG**
  - `setupapi.dll!SetupDiDestroyDeviceInfoList` (**Ocean only**)
  - `kernel32.dll!GetVersionExA`, `kernel32.dll!GetVersionExW` (both)
  - `bcryptprimitives.dll!ProcessPrng` (both)
- **File / threading / C/C++ runtime**
  - `ntdll.dll!NtReadFile` (both)
  - `api-ms-win-core-synch-l1-2-0.dll!WaitOnAddress` (both)
  - `VCRUNTIME140.dll!_CxxThrowException`, `VCRUNTIME140_1.dll!__CxxFrameHandler4` (both)
  - `api-ms-win-crt-stdio-l1-1-0.dll!__acrt_iob_func` (both)
  - `api-ms-win-crt-runtime-l1-1-0.dll!__p___argc` (both)
  - `api-ms-win-crt-locale-l1-1-0.dll!___lc_codepage_func` (both)
  - `api-ms-win-crt-math-l1-1-0.dll!__setusermatherr` (both)
  - `api-ms-win-crt-convert-l1-1-0.dll!_strtod_l` (both)
  - `api-ms-win-crt-heap-l1-1-0.dll!_aligned_free` (both)
  - `api-ms-win-crt-utility-l1-1-0.dll!qsort` (both)
  - `api-ms-win-crt-filesystem-l1-1-0.dll!_fstat64` (both)
  - `api-ms-win-crt-environment-l1-1-0.dll!__p__environ` (both)
  - `api-ms-win-crt-multibyte-l1-1-0.dll!_mbtowc_l` (both)
  - `api-ms-win-crt-string-l1-1-0.dll!_isctype_l` (**Anti only**) vs `__strncnt` (**Ocean only**)
  - `api-ms-win-crt-time-l1-1-0.dll!_difftime64` (**Anti only**) vs `_Getdays` (**Ocean only**)

### Feature-relevant import evidence (`name RVA/off`, IAT `RVA/off`)

| DLL!API | AntiSSTool | Ocean |
|---|---|---|
| `kernel32.dll!GetVersionExA` | name `0x9a7ae74/0x27fc74`; IAT `0x97fb000/0x400` | name `0xb5bbbec/0x115c9ec`; IAT `0xa45f000/0x400` |
| `kernel32.dll!GetVersionExW` | name `0x9ae54ec/0x2ea2ec`; IAT `0x97fb008/0x408` | name `0xb61f8ce/0x11c06ce`; IAT `0xa45f008/0x408` |
| `wintrust.dll!CryptCATAdminAcquireContext` | name `0x9af9c5a/0x2fea5a`; IAT `0x97fb018/0x418` | name `0xb5c15f6/0x11623f6`; IAT `0xa45f018/0x418` |
| `d3d11.dll!D3D11CreateDevice` | name `0x9831a12/0x36812`; IAT `0x97fb028/0x428` | name `0xb7c732e/0x136812e`; IAT `0xa45f028/0x428` |
| `d3dcompiler_47.dll!D3DCompile` | name `0xb716b12/0x1f1b912`; IAT `0x97fb038/0x438` | name `0xb5f1228/0x1192028`; IAT `0xa45f038/0x438` |
| `advapi32.dll!AdjustTokenPrivileges` | name `0x9af13f4/0x2f61f4`; IAT `0x97fb048/0x448` | name `0xb8346ba/0x13d54ba`; IAT `0xa45f048/0x448` |
| `user32.dll!CloseClipboard` | name `0xaf0cf9a/0x1711d9a`; IAT `0x97fb058/0x458` | name `0xb7c4e18/0x1365c18`; IAT `0xa45f058/0x458` |
| `shell32.dll!ShellExecuteW` | name `0x9a766c0/0x27b4c0`; IAT `0x97fb068/0x468` | name `0xb5f636e/0x119716e`; IAT `0xa45f068/0x468` |
| `bcryptprimitives.dll!ProcessPrng` | name `0x981eb66/0x23966`; IAT `0x97fb118/0x518` | name `0xb5c1614/0x1162414`; IAT `0xa45f128/0x528` |
| `api-ms-win-core-synch-l1-2-0.dll!WaitOnAddress` | name `0x9c2b576/0x430376`; IAT `0x97fb128/0x528` | name `0xb60c944/0x11ad744`; IAT `0xa45f138/0x538` |
| `ntdll.dll!NtReadFile` | name `0xb717d46/0x1f1cb46`; IAT `0x97fb138/0x538` | name `0xa64d834/0x1ee634`; IAT `0xa45f118/0x518` |
| `gdi32.dll!GetDeviceCaps` | **absent** | name `0xcc297b8/0x27ca5b8`; IAT `0xa45f178/0x578` |
| `setupapi.dll!SetupDiDestroyDeviceInfoList` | **absent** | name `0xb615812/0x11b6612`; IAT `0xa45f188/0x588` |

- Non-imported plaintext API name in both payloads: `GetSystemTimeAsFileTime` at Anti RVA `0x981959c`/off `0x1e39c`; Ocean RVA `0xb7a117c`/off `0x1341f7c`. It is null-terminated and surrounded by high-entropy data, and is not referenced by any import descriptor. Inference: a runtime-resolved API name or loader/CRT-related import string.
- A full export-name dictionary built from 4,343 System32 binaries (86,319 unique exported names) matched only the declared import function names plus `GetSystemTimeAsFileTime`. No other plaintext API names were found.
- Caution: only one function is imported per DLL, and several make little sense as complete call sites (e.g. only `CloseClipboard`, only `SetupDiDestroyDeviceInfoList`). The rest of the API surface is very likely resolved dynamically / hidden by the protector; absence of an API name in the static import table is not evidence that the original program never calls it.

## 3. Exports

Both files have 53 named exports, ordinal base 1, no forwarders. Export module name is `a.out.exe` in both:
- Anti: export directory RVA `0x982b790` (off `0x30590`), module name RVA `0x982bda1`/off `0x30ba1`.
- Ocean: export directory RVA `0xb836f50` (off `0x13d7d50`), module name RVA `0xb837561`/off `0x13d8361`.

Full per-export function RVA and name-string RVA/off are in `exports_full.tsv`. Key exports and grouped ranges:

| Group / export | Ordinal | Anti func RVA / name off | Ocean func RVA / name off |
|---|---:|---|---|
| `DMPUTILS_START` | 1 | `0x4d2f370` / `0x307ca` | `0x490b050` / `0x13d7f8a` |
| `DMPUTILS_START_VERBOSE` | 2 | `0x4d2f380` / `0x307d9` | `0x490b060` / `0x13d7f99` |
| `MARCHSIMPSON` | 3 | `0x4d2f390` / `0x307f0` | `0x490b070` / `0x13d7fb0` |
| `ScanProcessToJson` | 4 | `0x4d34b40` / `0x307fd` | `0x4950910` / `0x13d7fbd` |
| `TENGOELAVALDELTRAP` | 5 | `0x4d2f730` / `0x3080f` | `0x490b410` / `0x13d7fcf` |
| YARA-style callback group (24 names) | 10, 12, 27, 28, 30-43, 46-48, 50-52 | funcs `0x3a0fd40..0x3a14f70`; names `0x30871..0x30b80` | funcs `0x344f800..0x3580ee0`; names `0x13d8031..0x13d8340` |
| Go/Lua group (10 names) | 13-22 | funcs `0x3a16a20..0x3a16f20`; names `0x3089e..0x3095c` | funcs `0x3582a00..0x3582f00`; names `0x13d805e..0x13d811c` |
| `oyxGoOn*` group (5 names) | 38-42 | funcs `0x3a125b0..0x3a12770`; names `0x30aa9..0x30add` | funcs `0x357e300..0x357e4c0`; names `0x13d8269..0x13d829d` |
| ImGui-like group (5 names) | 23-26, 29 | funcs `0x3b505d0..0x3b507b0`; names `0x3097e..0x309bb` | funcs `0x3456900..0x3456ae0`; names `0x13d813e..0x13d817b` |
| Hook/trampoline group (9 names) | 6-9, 11, 44, 45, 49, 53 | funcs `0x3a1a790..0x3a1abe0`; names `0x30822..0x30b8c` | funcs `0x3586770..0x3586bc0`; names `0x13d7fe2..0x13d834c` |

- YARA-style names: `compilerCallback`, `freeCallback`, `includeCallback`, `memoryBlockFetch`, `memoryBlockFetchNull`, `memoryBlockIteratorFirst`, `memoryBlockIteratorNext`, `memoryBlockIteratorFilesize`, `scanCallbackFunc`, `streamRead`, `streamWrite`, `oyxGoOnRule`, `oyxGoOnTag`, `oyxGoOnMeta`, `oyxGoOnPattern`, `oyxGoOnMatch`, `ruleCallback`, `importCallback`, `tagCallback`, `patternCallback`, `metadataCallback`, `matchCallback`, `onMatchingRule`, `slowestRulesCallback`.
- Go/Lua names: `go_panic_msghandler`, `golua_callallocf`, `golua_callgofunction`, `golua_callgohook`, `golua_callpanicfunction`, `golua_cfunctiontointerface`, `golua_gchook`, `golua_idtointerface`, `golua_interface_index_callback`, `golua_interface_newindex_callback`.
- ImGui-like names: `iggAssert`, `iggInputTextCallback`, `iggPlatformIoGetClipboardText`, `iggPlatformIoSetClipboardText`, `listClipperDraw`.
- Hook/trampoline names: `authorizerTrampoline`, `callbackTrampoline`, `commitHookTrampoline`, `compareTrampoline`, `doneTrampoline`, `preUpdateHookTrampoline`, `rollbackHookTrampoline`, `stepTrampoline`, `updateHookTrampoline` (names resemble SQLite authorizer/commit/update-hook trampolines; that association is inference only).

## 4. Resources, version information, manifest

All 56 resource payloads are byte-identical between the two samples (data hashes match; only RVAs shift). Full list is in `resources_full.tsv`.

| Resource | Anti RVA / off / size | Ocean RVA / off / size | Notes |
|---|---|---|---|
| RT_ICON IDs 1-45 | first ID 1: `0xb93ea38/0x2143238`, size `0x2c2d`; last ID 45: `0xb9a16b0/0x21a5eb0`, size `0x224` | first ID 1: `0xce1fa38/0x29bfe38`, size `0x2c2d`; last ID 45: `0xce826b0/0x2a22ab0`, size `0x224` | 45 PNG icons |
| RT_GROUP_ICON `APP`, languages 0-8 | `0xb9a18d8/0x21a60d8` .. `0xb9a1b58/0x21a6358` | `0xce828d8/0x2a22cd8` .. `0xce82b58/0x2a22f58` | 9 groups x 5 icons; each group: 256, 64, 48, 32, 16 px, 32 bpp PNG |
| RT_VERSION 1, lang 1033 | `0xb9a1ba8/0x21a63a8`, size `0x398` | `0xce82ba8/0x2a22fa8`, size `0x398` | SHA-256 `9bc66ed0…` both |
| RT_MANIFEST 1, lang 1033 | `0xb9a1f40/0x21a6740`, size `0x46c` | `0xce82f40/0x2a23340`, size `0x46c` | SHA-256 `9c95b272…` both |

Group icons are named `APP` with language IDs 0-8; each maps to 5 consecutive RT_ICON IDs (group 0 -> 1..5, ..., group 8 -> 41..45). Extracted 256 px icons are in `icons/` with `icons/icon_contact_sheet.png`; they show a stylized white logo (C/bracket + asterisk/star + angle/arrow), not text.

### Version metadata (identical in both)

Comments = `Ocean Anti-Cheat`; CompanyName = `Ocean @ anticheat.ac`; FileDescription = `Ocean Anti-Cheat`; FileVersion = `1.0.0.0`; InternalName = `ocean`; LegalCopyright = `Copyright (C) 2026 anticheat.ac`; LegalTrademarks = empty; OriginalFilename = `ocean.exe`; PrivateBuild = empty; ProductName = `Ocean Anti-Cheat`; ProductVersion = `1.0.0.0`; SpecialBuild = empty. Translation `040904b0`.

Notably AntiSSTool carries the same Ocean product metadata and `ocean.exe` original filename.

### Manifest (identical in both)

- `assemblyIdentity`: name `Ocean`, version `10.0.0.0`, type `win32`, `processorArchitecture="*"`; description `Ocean Anti-Cheat`.
- `supportedOS`: `{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}` (Windows 10).
- `dpiAware` = `true`; `dpiAwareness` = `system`; `autoElevate` = `true`.
- `requestedExecutionLevel level="requireAdministrator" uiAccess="false"`.
- Manifest ASCII offsets: Anti `requireAdministrator` at off `0x21a6b3a` (RVA `0xb9a1f40+0x3fa`), Ocean at `0x2a2373a`; `autoElevate` at `0x21a6a2a` / `0x2a2362a`.

## 5. Certificates, checksum, overlay

- AntiSSTool: Security data directory is zero. No Authenticode table, no certificate, no overlay. Stored PE checksum is 0 and invalid; timestamp is 0.
- Ocean: Security data directory entry = file offset `0x2a23800`, size `0x2b38`. That region runs exactly to EOF (`0x2a26338`), so the entire overlay is the WIN_CERTIFICATE table (no other appended data).
  - `WIN_CERTIFICATE` at `0x2a23800`: `dwLength=0x2b38` (includes 8-byte header), `wRevision=0x0200`, `wCertificateType=0x0002` (PKCS_SIGNED_DATA). PKCS#7 blob starts at `0x2a23808`; DER object length 11,050 bytes (`0x2b2a`) followed by 6 zero padding bytes to the 8-byte table boundary.
  - PE checksum `0x2a32494` is valid.
  - Authenticode hash (SHA-256, excluding checksum/security entry/certificate table) = `40c88859e8f774469d0527275da75519198fd44a027dc6bbb1ca9e37c129cc73`, matching the SHA-256 digest inside `SpcIndirectDataContent`.
  - Signer certificate: subject `CN=Gaston Dallavalle, O=Gaston Dallavalle, L=Córdoba, ST=Córdoba Province, C=AR`; issuer `CN=SSL.com Code Signing Intermediate CA RSA R1, O=SSL Corp, L=Houston, ST=Texas, C=US`; serial `0xdab5ff80ea92549ed0649eaaf1a48b`; validity 2026-11-03 00:01:03 UTC to 2027-11-03 00:01:03 UTC; RSA 3072; EKU codeSigning; SHA-256 fingerprint `35391d6563859808193f867575b56ae72bdae40095637fd0c0ca580781242a4e`.
  - Included chain: leaf -> `SSL.com Code Signing Intermediate CA RSA R1` (serial `0x643351d3c7389f08`, valid 2016-06-24..2031-06-24, SHA-256 `8f6d67c6f8fc5159a8e77a17099b74b9c96c0a7e1bc7d8eb86a08e0dc7681598`) -> `SSL.com Root Certification Authority RSA` (serial `0x7b2c9bd316803299`, valid 2016-02-12..2041-02-12, SHA-256 `85666a562ee0be5ce925c1d8890a6f76a87ec16d4d7d5f29ea7419cf20123b69`). The outer RSA signature over the signed attributes verifies with the leaf key, and each included cert's signature verifies with its included issuer.
  - RFC3161 timestamp token OID `1.3.6.1.4.1.311.3.3.1` under unsigned attrs: TSA leaf `CN=SSL.com Timestamping Unit 2026 E1, O=SSL Corp, L=Houston, ST=Texas, C=US`, serial `0x5443f837bd5aee18018472b85cda8ee3`, ECDSA-SHA256, validity 2026-06-12 17:22:46 UTC..2036-06-09 17:22:45 UTC; `genTime=2026-12-24 04:43:13 UTC`; TSTInfo messageImprint = SHA-256 of the signer's encrypted digest (matches); TSA messageDigest = SHA-256(TSTInfo DER) (matches); TSA ECDSA signature verifies. Embedded TSA chain also verifies internally.
  - Certificate-derived URLs found in the blob are certificate metadata only, not application endpoints: `http://ocsps.ssl.com`, `http://cert.ssl.com/SSLcom-SubCA-CodeSigning-RSA-4096-R1.cer`, `http://crls.ssl.com/SSLcom-SubCA-CodeSigning-RSA-4096-R1.crl`, `https://www.ssl.com/repository`, `http://crls.ssl.com/ssl.com-rsa-RootCA.crl`, plus timestamping cert/CRL URLs.
  - Offline scope: trust-store membership and revocation were not checked; the cryptographic signature/timestamp consistency above was verified solely from embedded data.

## 6. String extraction and feature grouping

Extraction: ASCII `[\x20-\x7e]{4,}` and UTF-16LE printable runs across the full raw files, with file offset and mapped RVA. Raw counts:
- AntiSSTool: 391,139 runs = 391,105 ASCII + 34 UTF-16LE (`.I7H`: 386,423 ASCII + 4 UTF-16LE; `.rsrc`: 4,672 ASCII + 30 UTF-16LE; headers: 10 ASCII).
- Ocean: 500,656 runs = 500,622 ASCII + 34 UTF-16LE (`./?n`: 495,760 ASCII + 4 UTF-16LE; `.rsrc`: 4,672 ASCII + 30 UTF-16LE; headers: 11 ASCII; certificate/overlay region: 179 ASCII).
- The overwhelming majority of runs in the high-entropy sections and icon data are random printable noise. The meaningful sets are metadata/import/export strings, version info (UTF-16), manifest (ASCII), and certificate fields (ASCII). `AntiSSTool_strings.txt/.json` and `Ocean_strings.txt/.json` retain all raw runs; validated findings are below. Isolated short raw hits inside the packed section lack readable context and are not treated as evidence; for example, Ocean has a lone 4-byte `Hwid` at off `0x888b20` (RVA `0xace7d20`) entirely surrounded by non-printable high-entropy bytes, and other short hits (`obs`, `wgc`, `vm`, `.ac`) are similarly isolated random substrings.

Meaningful string categories:
- **Product/anti-cheat branding**: UTF-16 version strings (`Ocean Anti-Cheat`, `Ocean @ anticheat.ac`, `ocean.exe`, `Copyright (C) 2026 anticheat.ac`, etc.) at Anti RVA `0xb9a1ba8`/off `0x21a63a8`, Ocean `0xce82ba8`/off `0x2a22fa8`; manifest ASCII XML (Anti `0xb9a1f40`/off `0x21a6740`, Ocean `0xce82f40`/off `0x2a23340`); ASCII export module name `a.out.exe` (Anti off `0x30ba1`, Ocean off `0x13d8361`).
- **Process scanning / JSON**: `ScanProcessToJson` (see exports); `DMPUTILS_START`, `DMPUTILS_START_VERBOSE`; YARA-style callback names. No plaintext `ReadProcessMemory`, `OpenProcess`, `CreateToolhelp32Snapshot`, `NtQuerySystemInformation`, or JSON keys remain readable.
- **Anti-screenshot / streamproof / overlay / capture**: No readable `screenshot`, `streamproof`, `overlay`, `capture`, `screen`, `WDA_EXCLUDEFROMCAPTURE`, `SetWindowDisplayAffinity`, `BitBlt`, `PrintWindow`, `DXGI`, or `Windows.Graphics.Capture` strings or API names. Only the filename `AntiSSTool` and the shared Direct3D/ImGui-like surface point in this direction. Not confirmed by strings/imports.
- **Direct3D**: `d3d11.dll` + `D3D11CreateDevice`, `d3dcompiler_47.dll` + `D3DCompile` (both). Confirms D3D11 entry point and shader compiler dependency; does not distinguish rendering, overlay, screenshot capture, or anti-capture use.
- **Clipboard**: `user32.dll!CloseClipboard` and exports `iggPlatformIoGetClipboardText` / `iggPlatformIoSetClipboardText` (ordinals 25/26; Anti func `0x3b50740`/`0x3b507b0`, name off `0x3099d`/`0x309bb`; Ocean func `0x3456a70`/`0x3456ae0`, name off `0x13d815d`/`0x13d817b`). `OpenClipboard`/`GetClipboardData`/`SetClipboardData`/`EmptyClipboard` are not in the static import table.
- **Hardware / display / SetupAPI**: Ocean-only `gdi32.dll!GetDeviceCaps` and `setupapi.dll!SetupDiDestroyDeviceInfoList`; shared `GetVersionExA/W`. No readable hardware-ID strings, SMBIOS/WMI/registry hardware-query strings, or related API names; the isolated Ocean `Hwid` byte hit at off `0x888b20` is surrounded by high-entropy bytes and is not treated as evidence.
- **Registry**: No registry API names (e.g. `RegOpenKey*`, `RegQueryValue*`) or strings such as `SOFTWARE\`, `SYSTEM\`, `CurrentControlSet` are present in the readable set.
- **Driver / signature**: `wintrust.dll!CryptCATAdminAcquireContext` (catalog admin context, used with catalog-based signature verification). No `CreateService`, `StartService`, `NtLoadDriver`, `\\.\` device path, or `.sys` string visible. `AdjustTokenPrivileges` and requireAdministrator indicate elevation/privilege handling, not driver loading by themselves.
- **Network / auth / update / error messages**: No plaintext application URL/domain, socket/WinHTTP/WinINet API, auth/token/license/update strings, or error messages are present in the readable set. The only URLs are certificate AIA/CRL/OCSP URLs in Ocean's signature. No readable UTF-16 text other than version metadata.
- **Shell / runtime**: `shell32.dll!ShellExecuteW` (both; target not recoverable). `ProcessPrng` (cryptographic RNG), `WaitOnAddress` (synchronization), `NtReadFile` (file read), UCRT/VCRUNTIME C/C++ runtime functions.
- **Scripting / GUI / Go bridge**: see exports above (`golua_*`, `go_panic_msghandler`, `oyxGoOn*`, `igg*`, `listClipperDraw`, callbacks/trampolines).

## 7. Capability matrix

Legend: **Confirmed** = directly present in readable PE metadata; **Inferred** = strong symbol/import-based inference, body is packed; **Unresolved** = not visible statically (could be hidden in the packed/encrypted payload).

| Capability | AntiSSTool | Ocean | Verdict / evidence |
|---|---|---|---|
| Ocean Anti-Cheat product identity | Confirmed | Confirmed | Version info + manifest identical: Anti `0xb9a1ba8/0x21a63a8` (ver), `0xb9a1f40/0x21a6740` (manifest); Ocean `0xce82ba8/0x2a22fa8`, `0xce82f40/0x2a23340` |
| Requires admin / elevation | Confirmed | Confirmed | Manifest `requireAdministrator` + `autoElevate` (Anti off `0x21a6b3a`/`0x21a6a2a`; Ocean `0x2a2373a`/`0x2a2362a`) |
| Token privilege adjustment | Confirmed import; intent inferred | Same | `AdjustTokenPrivileges` name/IAT in §2; `LookupPrivilegeValue*` not plaintext |
| Process scan to JSON | Confirmed export symbol | Confirmed export symbol | `ScanProcessToJson` func Anti `0x4d34b40`/name off `0x307fd`; Ocean `0x4950910`/name off `0x13d7fbd` |
| Dump/utility entry points | Confirmed symbols; opaque | Same | `DMPUTILS_START`/`_VERBOSE`, `MARCHSIMPSON`, `TENGOELAVALDELTRAP` (RVAs in §3) |
| YARA-style scanning engine interface | Inferred (strong) | Inferred (strong) | 24 exports (ordinals 10,12,27,28,30-43,46-48,50-52): `compilerCallback`, `ruleCallback`, `matchCallback`, `metadataCallback`, `patternCallback`, `tagCallback`, `includeCallback`, `importCallback`, `scanCallbackFunc`, `streamRead/Write`, `memoryBlock*`, `oyxGoOn*`; func range Anti `0x3a0fd40..0x3a14f70`, Ocean `0x344f800..0x3580ee0` |
| Embedded Lua runtime / Go bridge | Inferred (strong) | Inferred (strong) | `golua_*` (10 exports, ord 13-22) and `go_panic_msghandler`; e.g. `golua_callgofunction` func `0x3a16a20`/`0x3582a00`, name off `0x308c3`/`0x13d8083`; `go_panic_msghandler` `0x3a16f20`/`0x3582f00`, off `0x3089e`/`0x13d805e` |
| ImGui-style GUI / overlay surface | Inferred (strong) | Inferred (strong) | `iggAssert`, `iggInputTextCallback`, `iggPlatformIoGetClipboardText/SetClipboardText`, `listClipperDraw` (ord 23-26,29; func Anti `0x3b505d0..0x3b507b0`, Ocean `0x3456900..0x3456ae0`) |
| Direct3D 11 rendering / shader compilation | Confirmed dependency; purpose inferred | Same | `D3D11CreateDevice` (`0x9831a12/0x36812` + IAT `0x97fb028/0x428` Anti; `0xb7c732e/0x136812e` + IAT `0xa45f028/0x428` Ocean); `D3DCompile` (`0xb716b12/0x1f1b912` + IAT `0x97fb038/0x438`; `0xb5f1228/0x1192028` + IAT `0xa45f038/0x438`) |
| Clipboard access | Confirmed names; full access inferred | Same | `CloseClipboard` import + Ig clipboard text get/set exports; `OpenClipboard` etc. not plaintext |
| Display metrics / SetupAPI device handling | Not visible | **Confirmed new DLL/API dependencies**; intent inferred | Ocean-only `gdi32.dll!GetDeviceCaps` (`0xcc297b8/0x27ca5b8`, IAT `0xa45f178/0x578`) and `setupapi.dll!SetupDiDestroyDeviceInfoList` (`0xb615812/0x11b6612`, IAT `0xa45f188/0x588`) |
| Catalog / signature verification | Confirmed import; purpose inferred | Same | `CryptCATAdminAcquireContext` name Anti `0x9af9c5a/0x2fea5a`, Ocean `0xb5c15f6/0x11623f6` |
| Shell launch / URL opening primitive | Confirmed import; target unknown | Same | `ShellExecuteW` Anti `0x9a766c0/0x27b4c0`, Ocean `0xb5f636e/0x119716e` |
| Cryptographic RNG / sync / file read | Confirmed imports | Same | `ProcessPrng`, `WaitOnAddress`, `NtReadFile` (offsets in §2) |
| Anti-screenshot / streamproof / capture blocking | Unresolved; not confirmed | Unresolved; not confirmed | No explicit API/string; filename `AntiSSTool` is only direct hint; D3D/ImGui present in both |
| Registry access | Unresolved / not visible | Unresolved / not visible | No registry API names or path strings readable |
| Network / auth / update | Unresolved / not visible | Unresolved / not visible | No app endpoints, socket/WinHTTP names, auth/token/license/update/error strings; cert URLs are signature metadata only |
| Driver loading | Unresolved / not visible | Unresolved / not visible | No service/driver-load API or `.sys`/`\\\\.\\` strings; catalog verification + admin token only |
| Code signing / integrity | **Unsigned**, checksum 0, timestamp 0 | **Signed**, valid checksum, timestamped | See §5: Ocean Authenticode table at off `0x2a23800`, size `0x2b38`; signer + TSA validated |
| Resource/branding set | 56 identical payloads | 56 identical payloads | 45 PNG icons in 9 groups + version + manifest, `resources_full.tsv` |

## 8. Ocean vs AntiSSTool deltas and likely extra features

Confirmed deltas:
1. **New dependencies/APIs in Ocean**: `gdi32.dll!GetDeviceCaps` and `setupapi.dll!SetupDiDestroyDeviceInfoList` (import dir size `0x1f4` -> `0x21c`, DLLs 24 -> 26, functions 25 -> 27).
2. **CRT substitutions**: Anti `_isctype_l`, `_difftime64`; Ocean `__strncnt`, `_Getdays` (same CRT role; not a feature claim).
3. **Size/layout**: file +8,910,648 bytes (`0x87f738`, 8.50 MiB); SizeOfImage +`0x14e1000` (20.88 MiB); `.rdata` +`0xf56384` (15.34 MiB); `.data` +`0xc8b90`; `.text` -`0x38cf20`; `.pdata` -`0x465e4`; packed raw section +`0x87cc00`; protector virtual section +`0x17e72`; extra original `.text` section of VSize `0x111` at RVA `0xa2eb000` (read-only initialized data; raw zero). Resources and version/manifest size unchanged.
4. **Metadata/trust**: Ocean has non-zero COFF timestamp (2026-12-24 04:04:58 UTC), valid PE checksum, Authenticode signature + RFC3161 timestamp; AntiSSTool has timestamp 0, checksum 0, no certificate.
5. **TLS/exception counts**: Anti has 5 original TLS callbacks (one duplicate) vs Ocean 4 (one duplicate), plus one protector callback each; exception entries 186,002 vs 161,983 (both include exactly 875 extra protector entries).
6. **All 53 export names, 56 resource payloads, product/version strings, manifest, and the 25 shared import functions are the same** in name/content. Exact export RVAs and most import string RVAs differ because the builds are distinct.

Inference (not confirmed):
- Ocean has at least one additional feature family involving **display metrics and SetupAPI device-information-set handling**, consistent with hardware/device/display inventory, anti-VM/hardware fingerprinting, or display-aware overlay/UI setup. The specific use is hidden. `SetupDiDestroyDeviceInfoList` proves SetupAPI usage only in the sense that a device-info set is managed/destroyed; it strongly implies companion SetupAPI calls resolved at runtime.
- Ocean's +15.3 MiB `.rdata` and +8.5 MiB packed payload are consistent with **additional embedded data/rules/scripts/assets or expanded feature data**, but the content is not recoverable. Ocean's `.text` is smaller, so "more features" is not equivalent to more code; build/layout differences also contribute.
- Filename `AntiSSTool` suggests an anti-screenshot / stream-proof variant; both binaries are the same Ocean product family and share D3D11/ImGui/clipboard surface. Build order cannot be proven from metadata (Anti's timestamp is zeroed and unsigned). Ocean looks like the broader/full build, AntiSSTool like a subset or specialized sibling, but neither a strict subset nor chronology is proven.
- No evidence in the readable surface adds specific network, auth/licensing, update, registry, or driver-loading features to Ocean; those remain unresolved due to packing.

## 9. Likely purpose and architecture (evidence-only)

Confirmed:
- Both are 64-bit Windows GUI executables branded **Ocean Anti-Cheat 1.0.0.0** (anticheat.ac, 2026), requiring administrator elevation.
- Both are protected/packed: original code/data sections raw-zero, high-entropy packed RX section, obfuscated entry-point loader, virtual-only protector runtime section, TLS callbacks pointing into packed original `.text`, and scattered/partially hidden imports.
- Both expose native symbols for process scan-to-JSON and dump utilities, plus a large callback surface whose names map to YARA, Go/Lua, ImGui-style UI, and hook/trampoline functionality.
- Both statically depend on D3D11 + D3DCompiler, clipboard close, token privileges, catalog-admin APIs, shell execute, version queries, RNG, sync, file read, and standard C/C++ runtime. Ocean additionally depends on GDI display capabilities and SetupAPI device-info cleanup.

Inferred architecture:
- A hybrid native + Go build: a C/C++ (MSVC/UCRT/VCRUNTIME) host/exe with Go runtime exports (`go_panic_msghandler`, `golua_*`, `oyxGoOn*`), likely linked via Go c-archive/c-shared bridging. Lua scripting (`golua_*`) and YARA-style engine callbacks are part of the original program's interface. The native side exposes `ScanProcessToJson`/dump entry points and uses D3D11/D3DCompiler with an ImGui-like immediate-mode UI layer.
- Functional intent consistent with the symbols: an admin anti-cheat / process-and-memory scanning toolkit with YARA rules and Lua scripting, a GUI/overlay-style interface rendered via Direct3D 11, clipboard integration, catalog/signature checking, privilege handling, and (Ocean only) hardware/display/SetupAPI enumeration. Body-level control flow and exact data flow are not recoverable without unpacking/execution, which was out of scope.
- The protector appears to be the same family/configuration in both builds (same section-template layout, same +875 exception entries, same one-API-per-DLL import pattern, same first TLS callback prologue), with randomized section names and different payload sizes.

## 10. Analysis artifacts in this directory

- `AntiSSTool_imports.json`, `Ocean_imports.json`; `imports_full.tsv` — per-import hint/name and IAT RVAs/offsets.
- `exports_full.tsv` — all 53 exports per sample with function RVA, name-string RVA/off.
- `resources_full.tsv` — all 56 resource payloads per sample with RVA/off/size/SHA-256.
- `AntiSSTool_strings.txt/.json`, `Ocean_strings.txt/.json` — raw ASCII/UTF-16LE extraction with offsets/RVAs.
- `system_export_index.json` — System32 export-name dictionary used to validate plaintext API names.
- `icons/` — extracted 256 px icon variants and contact sheet.
- `capability_report.md` — this report.
