# VMProtect Protection-Layer Analysis — AntiSSTool and Ocean

**Scope:** offline static parsing/disassembly plus clearly non-executing software emulation of the loader. No native execution of either sample, no network, samples unmodified. All artifacts are under `ocean_reverse\VMP\`.

**Targets**

| Name | Path | Size | SHA-256 | MD5 | imphash |
|---|---|---:|---|---|---|
| AntiSSTool | `<local-files>\AntiSSTool-I7J9S0X1.exe` | 35,286,016 (`0x21a6c00`) | `EA8E9433310D43EF49B00E2E65529E66E71B408ADE26BA7ED99823F07B227E99` | `3765D74F60619BE7B687A43E42F1CB58` | `85c190772c178179e6a9db80f4aaa1a1` |
| Ocean | `<local-files>\Ocean-I7J9S0X1.exe` | 44,196,664 (`0x2a26338`) | `7A989530B2A37921BE98E10E8E1527535B01C745E461FA77E5EFA98167C91FDC` | `F1777A1083ABADD9AD6374A3790994B9` | `bfa3421764352a27a42f3b166927e3d0` |

Both are PE32+ x64 GUI EXEs, ImageBase `0x140000000`, FileAlignment `0x200`, SectionAlignment `0x1000`, `SizeOfHeaders=0x400`, linker 14.0, subsystem version 10.0, `DllCharacteristics=0x8120`.

---

## 1. Bottom line

| Question | AntiSSTool | Ocean |
|---|---|---|
| Protector | **VMProtect 3.12+ family** (high confidence; **3.12.0.2889-consistent**, exact build not provable from bytes alone) | same |
| Protection options observed | **Packed + Import Protection + VMProtect anti-debug/anti-VM/self-integrity runtime** | same, plus extra firmware/SMBIOS + 3× TF/CPUID probes |
| Resource protection? | **No** — `.rsrc` is plaintext and fully recoverable without unpacking | same |
| User virtualization? | **No broad virtualization.** 185,125 / 185,127 `.text` functions and all 53 exports are native; only two small `.text` regions call into `vmp0`: RVA `0x1000` (30-byte first function, likely original Go entry shim) and RVA `0x4d37be0` (346-byte function after the last original TLS callback) | 161,106 / 161,108 native; only RVA `0x1000` and RVA `0x49539b0` call into `vmp0` |
| Packed EP | RVA `0x9af33a8` (file `0x2f81a8`) in `vmp2` `.I7H` | RVA `0xb7b59d3` (file `0x13567d3`) in `vmp2` `./?n` |
| Loader VM entry | RVA `0x9a99c47`; dispatcher `0x9a99e10`; 256-entry handler table RVA `0x9ac1fe4` | VM entry RVA `0xb7de5ff`; dispatcher `0xb7de7d3`; 256-entry handler table RVA `0xb805d88` |
| Relocated exception table | RVA `0xb71ca80`, size `0x220ed8` (186,002 entries = 185,127 original + 875 VMP) | RVA `0xcc43c60`, size `0x1da8f4` (161,983 entries = 161,108 original + 875 VMP) |
| First restored `vmp0` entry reached by emulator | RVA `0x96c2208` (`0x1496c2208`, `.W@l`) | RVA `0xa30e208` (`0x14a30e208`, `.L^R`) |
| True OEP reached? | **No** (emulator stops on first `vmp0` entry; header still has VMP EP) | **No** |
| Offline emulation recovery | **Successful** with `vmp-lazy-unpack` after adding one catalog API-set mapping | **Successful after one local import-rebuild patch** (drop one false-positive overlapping patch) |
| Recovered real imports | **502 APIs / 24 DLLs** | **588 APIs / 26 DLLs** |
| Resources | 56 entries (45 PNG icons, 9 icon groups, version, manifest), byte-identical payloads across both samples | same |
| Certificate / overlay | No certificate, no overlay | Authenticode PKCS#7 cert table `0x2b38` bytes at file `0x2a23800`; no overlay beyond it |

**Primary deliverable report:** this file. **Primary raw evidence:** `out\*_static.json`, `out\*_rsrc.json`, `out\*_layer_disasm.txt`, `out\*_trace_summary.json`, `out\*_unpacked_analysis.json`, `out\*_vmplazy.exe` + `.imports.json`, and logs in `out\`.

---

## 2. Packed PE layout

Original sections have `PointerToRawData=0` / `SizeOfRawData=0`; all packed data is in the three randomized VMP sections plus a raw `.rsrc` tail section.

### 2.1 AntiSSTool (9 sections, EP RVA `0x9af33a8`, SizeOfImage `0xb9a3000`)

| # | Name | VA/RVA | VirtualSize | RawPtr | RawSize | Chars | Entropy | Role |
|---:|---|---:|---:|---:|---:|---:|---:|---|
| 0 | `.text` | `0x1000` | `0x4e38ae6` | 0 | 0 | `0x60000020` | – | original RX code (packed) |
| 1 | `.rdata` | `0x4e3a000` | `0x2226b8c` | 0 | 0 | `0x40000040` | – | original R data (packed) |
| 2 | `.data` | `0x7061000` | `0x241fde8` | 0 | 0 | `0xc0000040` | – | original RW data (packed) |
| 3 | `.pdata` | `0x9481000` | `0x21e5d4` | 0 | 0 | `0x40000040` | – | original exception-info slot (still VMP-mutated at runtime) |
| 4 | `.tls` | `0x96a0000` | `0x791` | 0 | 0 | `0xc0000040` | – | original TLS data (packed) |
| 5 | `.W@l` | `0x96a1000` | `0x1598bb` | 0 | 0 | `0x60000020` | – | **vmp0**, RX, restored at runtime (VMP runtime/VM handlers) |
| 6 | `.a:$` | `0x97fb000` | `0x948` | `0x400` | `0xa00` | `0xc0000040` | 0.506 | **vmp1**, RW: decoy IAT + TLS raw data |
| 7 | `.I7H` | `0x97fc000` | `0x2141958` | `0xe00` | `0x2141a00` | `0x68000060` | 7.985 | **vmp2**, RX + not-paged: loader VM, tables, packed payload |
| 8 | `.rsrc` | `0xb93e000` | `0x643ac` | `0x2142800` | `0x64400` | `0x40000040` | 7.950 | original resources, **not protected/compressed** (PNG icons raise entropy) |

File ends exactly at `.rsrc` raw end `0x21a6c00`; no overlay. File header `TimeDateStamp=0`, optional-header checksum `0`.

### 2.2 Ocean (10 sections, EP RVA `0xb7b59d3`, SizeOfImage `0xce84000`)

| # | Name | VA/RVA | VirtualSize | RawPtr | RawSize | Chars | Entropy | Role |
|---:|---|---:|---:|---:|---:|---:|---:|---|
| 0 | `.text` | `0x1000` | `0x4aabbc6` | 0 | 0 | `0x60000020` | – | original RX code (packed) |
| 1 | `.rdata` | `0x4aad000` | `0x317cf10` | 0 | 0 | `0x40000040` | – | original R data (packed) |
| 2 | `.data` | `0x7c2a000` | `0x24e8978` | 0 | 0 | `0xc0000040` | – | original RW data (packed) |
| 3 | `.pdata` | `0xa113000` | `0x1d7ff0` | 0 | 0 | `0x40000040` | – | original exception-info slot (VMP-mutated at runtime) |
| 4 | `.text` (2nd) | `0xa2eb000` | `0x111` | 0 | 0 | `0x40000040` | – | original read-only data section with duplicate name (not VMP) |
| 5 | `.tls` | `0xa2ec000` | `0x7c9` | 0 | 0 | `0xc0000040` | – | original TLS data (packed) |
| 6 | `.L^R` | `0xa2ed000` | `0x17172d` | 0 | 0 | `0x60000020` | – | **vmp0**, RX, restored at runtime |
| 7 | `.REp` | `0xa45f000` | `0x9a0` | `0x400` | `0xa00` | `0xc0000040` | 0.755 | **vmp1**, RW: decoy IAT + TLS raw data |
| 8 | `./?n` | `0xa460000` | `0x29be554` | `0xe00` | `0x29be600` | `0x68000060` | 7.993 | **vmp2**, RX + not-paged: loader VM, tables, packed payload |
| 9 | `.rsrc` | `0xce1f000` | `0x643ac` | `0x29bf400` | `0x64400` | `0x40000040` | 7.950 | original resources, **unprotected** |

File raw sections end at `0x2a23800`; the certificate table starts there and occupies `0x2b38` bytes, ending exactly at EOF `0x2a26338`. No other overlay. File header `TimeDateStamp=0x6b2c99ea` (2026-12-24 04:04:58 UTC), optional-header checksum `0x2a32494`.

`0x68000060` is `CODE|INITIALIZED_DATA|MEM_NOT_PAGED|MEM_EXECUTE|MEM_READ` — **RX, not writable** (often mislabeled RWX).

### 2.3 Entropy map of `vmp2`

Most of `vmp2` is near-random (`~7.997` bits/byte), consistent with encrypted/compressed payload. The plaintext code/table islands found by 64 KiB entropy scanning are:

- **AntiSSTool `.I7H`:** `0x9a8c000..0x9aec000` (entropy 6.54–7.62; contains VM entry `0x9a99c47`, dispatcher, table `0x9ac1fe4`); `0x9bfc000..0x9c1c000` (6.36–7.35; another low-entropy loader/code island, not individually characterized); `0xb71c000..0xb93d958` tail (5.67–6.56; exception table + load config + tail data). EP `0x9af33a8` is a tiny island in an otherwise high-entropy chunk after `0x9aec000`.
- **Ocean `./?n`:** `0xb5d0000..0xb5f0000` (6.86–6.98; low-entropy island around the TLS directory at `0xb5e3488`); `0xb7d0000..0xb830000` (6.56–7.74; contains VM entry target `0xb7de5ff`, dispatcher, table `0xb805d88`); `0xcc40000..0xce1f554` tail (5.77–6.67; exception table/load config, running to the end of `vmp2`). EP `0xb7b59d3` is a small island in a high-entropy chunk before `0xb7d0000`.

---

## 3. Protector version / options

Evidence:

1. **Independent static classifier (same tool used in the reference detect_scan analysis):**
   - `out\AntiSSTool_vmpstatic.log`: `Detected: VMProtect 3.12+ (options: Packed, ImportProtection)`; its own emulator then aborts at `loader called ExitProcess(3735929054)` (`0xDEADC0DE` anti-debug branch).
   - `out\Ocean_vmpstatic.log`: identical detection/options and identical emulator abort.
2. **Section layout** is the VMProtect 3.x 3-section randomized layout: raw-zero RX `vmp0`, small raw RW `vmp1` holding IAT + TLS template, large raw RX `vmp2` with characteristics `0x68000060`, leaving original section headers intact and `.rsrc` as a raw tail section. This matches the installed VMProtect 3.12.0.2889 output used in the reference report.
3. **Exception-entry shape:** both samples add exactly **875 VMP entries = 842 in `vmp0` + 33 in `vmp2`** to the relocated exception table (total entries = original `.pdata` count + 875). Reference pack-only controls add only 32; full-protection controls add hundreds. This is a full runtime, not pack-only.
4. **Loader architecture:** final entry target is a virtualized 256-handler VM (`movzx` opcode fetch + rolling-key decrypt + `movsxd` table lookup + `jmp` handler). Both samples have identical relative `vmp0` runtime layout (`vmp0+0x21208` first restored entry, `vmp0+0x22ab8` TF exception handler) and the first 0x1000 bytes of the TF handler at `vmp0+0x22ab8` are 99.9% byte-identical between the two samples.
5. **Runtime behavior (offline emulation trace):** anti-debug/anti-VM/TF/CPUID, self-integrity mapping, clean `ntdll` mapping, hidden import resolution.

**Version judgment:** **VMProtect 3.12+ (3.12.x)** with high confidence; consistent with the reference **VMProtect Ultimate 3.12.0.2889**. Exact build number/edition cannot be proven from file bytes alone. The three VMProtect option families definitely enabled are **Packing**, **Import Protection**, and the **VMProtect runtime anti-debug/anti-VM checks**. Resource Protection is not applied to `.rsrc`.

---

## 4. Entry stub → loader VM (static disassembly)

Full disassembly: `out\AntiSSTool_layer_disasm.txt`, `out\Ocean_layer_disasm.txt`.

### 4.1 AntiSSTool entry chain

| Stage | RVA / VA | File offset | Bytes / key instruction |
|---|---|---|---|
| Packed EP | RVA `0x9af33a8` / VA `0x149af33a8` | `0x2f81a8` | `e8 7c df d2 ff` → `call 0x149821329`; following bytes are junk |
| Chain 1 | RVA `0x9821329` / `0x149821329` | `0x26129` | `e8 df 62 db 01` → `call 0x14b5d760d`; then junk |
| Chain 2 | RVA `0xb5d760d` / `0x14b5d760d` | `0x1ddc40d` | `e8 45 94 26 fe` → `call 0x149840a57`; then junk |
| VM-entry thunk | RVA `0x9840a57` / `0x149840a57` | `0x45857` | pushes flags/constants, adjusts stack, then `e8 c9 91 25 00` → `call 0x149a99c47` |
| **VM entry** | RVA `0x9a99c47` / `0x149a99c47` | `0x29ea47` | register-save/stack-obfuscation prologue into the loader VM |
| Dispatcher | RVA `0x9a99e10` / `0x149a99e10` | `0x29ec10` | `movzx r11d, byte ptr [rbx]` … rolling key in `r9b`, `movsxd r10, dword ptr [r8+r11*4]`, `add r10,r8`, `jmp r10` (`0x9a99e9a`) |
| Handler table | RVA `0x9ac1fe4` / `0x149ac1fe4` | `0x2c6de4` | `lea r8,[rip+0x281d4]` at `0x9a99e09`; 256 signed rel32 entries → 256 unique handlers RVA `0x9a99f68..0x9ac1f79`, all in `vmp2` |

### 4.2 Ocean entry stub

| Item | RVA / VA | File offset | Details |
|---|---|---|---|
| Packed EP | RVA `0xb7b59d3` / VA `0x14b7b59d3` | `0x13567d3` | `push r11; movabs r11,0x75a0469561af703d; pushfq; shl r11d,0x30; jae back; mov r11,[rsp+r11-0x703cfff8]; mov qword [rsp+8],0x424c08f0; push [rsp]; popfq; lea rsp,[rsp+8]; call 0x14b7de5ff` |
| **VM entry** | RVA `0xb7de5ff` / `0x14b7de5ff` | `0x137f3ff` | begins `call $+5`, spills registers/obfuscates stack, then sets up `rbp` = VIP, `dil` = rolling key, `r9` = handler table |
| Dispatcher | RVA `0xb7de7d3` / `0x14b7de7d3` | `0x137f5d3` | fetch at `0xb7de7f0` (`movzx eax, byte ptr [rbp]`), decrypt with `xor al,dil`, table lookup at `0xb7de84c` (`movsxd rcx, dword ptr [r9+rax*4]`), `add rcx,r9` (`0xb7de85a`), `jmp rcx` (`0xb7de86c`) |
| Handler table | RVA `0xb805d88` / `0x14b805d88` | `0x13a6b88` | `lea r9,[rip+0x275b5]` at `0xb7de7cc`; 256 unique handlers RVA `0xb7de972..0xb805ccc`, all in `vmp2` |

The junk bytes after the initial `call` in each EP stub are not normal return paths; they decode as invalid/privileged/random instructions and are not executed.

### 4.3 VMProtect-added TLS callback

Both samples have a VMP-added TLS callback at **index 0** of the TLS callback array:

- **AntiSSTool:** TLS dir RVA `0xb5e3488` (file `0x1de8288`); callback array RVA `0xb5e34b0` (file `0x1de82b0`); VMP callback VA `0x149a68517` (RVA `0x9a68517`, file `0x26d317`):
  ```asm
  cmp edx, 1
  jne ret
  sub rsp, 0x28
  call 0x14983f334        ; RVA 0x983f334, vmp2
  add rsp, 0x28
  ret
  ```
  `0x983f334` immediately calls RVA `0x9c26eb5` (and has junk after the call).
- **Ocean:** TLS dir RVA `0xa465138` (file `0x5f38`); callback array RVA `0xa465160` (file `0x5f60`); VMP callback VA `0x14b8323fe` (RVA `0xb8323fe`, file `0x13d31fe`):
  ```asm
  cmp edx, 1
  jne ret
  sub rsp, 0x28
  call 0x14cc3876a        ; RVA 0xcc3876a, vmp2
  add rsp, 0x28
  ret
  ```
  `0xcc3876a` immediately calls RVA `0xb7dae4c`.

The callback array also contains the original app callbacks, with one duplicated entry in each:

- AntiSSTool: `0x149a68517` (VMP), then `0x144499f70`, `0x144dbde70`, `0x144d24f18`, `0x144d24f18`, `0x144d37bc0`.
- Ocean: `0x14b8323fe` (VMP), then `0x144a033e0`, `0x144900af8`, `0x144900af8`, `0x144953990`.

TLS raw template ranges: AntiSSTool RVA `0x97fb190..0x97fb918` (in `vmp1`), index at RVA `0x947f240` (in original `.data`); Ocean RVA `0xa45f1b0..0xa45f970` (in `vmp1`), index at RVA `0xa10ff90` (in original `.data`). `vmp-lazy-unpack` starts x64 emulation at EP and does **not** run this x64 TLS callback; unpack still succeeds, so the callback is auxiliary to unpacking but should be considered by any native-fidelity execution analysis.

---

## 5. Loader stages observed by safe offline emulation

`vmp-lazy-unpack` (`x86rc-emu` software CPU, no sample process launched, no network) was run with `--verbose`. Traces are under `out\*_trace_events.jsonl` and summarized in `out\*_trace_summary.json`.

### 5.1 Common stages (both samples)

1. **Early setup / clean ntdll:** PEB reads, `HeapAlloc(424)`, `ZwOpenSection("\\KnownDlls\\ntdll.dll")` → `ZwMapViewOfSection` → `ZwUnmapViewOfSection` → `ZwClose`.
2. **Anti-debug / anti-hook checks:**
   - `NtSetInformationProcess(ProcessInstrumentationCallback=40)` once.
   - `NtOpenFile("\\??\\TitanHide")` → failure (anti-anti-debug driver probe).
   - `NtQueryInformationProcess` ×6: `ProcessDebugPort=7` twice and `ProcessDebugObjectHandle=30` four times (including malformed/zero-length output probes).
   - `NtCreateDebugObject`; `NtQueryObject(ObjectTypeInformation=2)` ×3; `NtClose`.
   - `NtSetInformationThread(ThreadHideFromDebugger=17)` ×2, `NtQueryInformationThread(17)` ×1.
   - `NtQuerySystemInformation(SystemKernelDebuggerInformation=35)` ×1.
   - `GetModuleHandleA` probe(s) (Ocean has one NULL return; arguments are not logged in the event).
3. **Self-integrity:** `NtOpenFile(<own exe path>)` → `NtCreateSection` → `NtMapViewOfSection` → `NtUnmapViewOfSection` → `NtClose`, then `NtProtectVirtualMemory` ×5 (AntiSSTool) / ×6 (Ocean).
4. **TF/CPUID anti-debug probes:** `single_step_dispatch`/`single_step_unwind`/`cpuid(leaf 1)` events; `ZwClose(0xDEADC0DE)` invalid-handle probe.
5. **Unpack/decrypt/restore:** `HeapAlloc(15980)` / `HeapFree`; large memory-write phase (trace reports `written_page_count=30584` Anti, `33708` Ocean); restored `.text`, `.rdata`, `.data`, `.tls`, and `vmp0`; imports resolved/written.
6. **Stop:** emulator stops on first execution in restored `vmp0` (not true OEP):
   - AntiSSTool: `0x1496c2208`, RVA `0x96c2208`, section `.W@l` (`vmp0+0x21208`), bytes `e9 ff 2d 0d 00` → `jmp 0x14979500c`.
   - Ocean: `0x14a30e208`, RVA `0xa30e208`, section `.L^R` (`vmp0+0x21208`), bytes `e8 ab d2 10 00` → `call 0x14a41b4b8`.
   - Event details: `at_pe_entry=false`, `first_block=false`, `observed_write=true`.

### 5.2 Differences

- **Ocean** has three TF+CPUID probes at RVAs `0xb7beb51`, `0xb7beb7b`, `0xb7bebbf` (handler VA `0x14a30fab8`, RVA `0xa30fab8` = `vmp0+0x22ab8`) and five `NtQuerySystemInformation(SystemFirmwareTableInformation=76)` calls (provider signatures `0x4649524d` / `0x52534d42` = firmware/SMBIOS checks, with output sizes 16/20/104).
- **AntiSSTool** has one TF dispatch at `0x14af107a2` (RVA `0xaf107a2` in `vmp2`; target IP RVA `0xaf107ad`; handler VA `0x1496c3ab8`, RVA `0x96c3ab8` = `vmp0+0x22ab8`) plus one trailing CPUID leaf 1. The TF handler code at `vmp0+0x22ab8` is byte-identical in its first 0x1000 bytes (4092/4096 bytes equal) between the two samples, confirming the same runtime template/protector build family.

---

## 6. Relocated exception metadata, `.pdata`, load config, exports

### 6.1 Exception directory (relocated to `vmp2`)

| Sample | Dir RVA / file offset / size | Total entries | Original `.text` entries | VMP entries |
|---|---|---:|---:|---|
| AntiSSTool | `0xb71ca80` / `0x1f21880` / `0x220ed8` | 186,002 | 185,127 (matches `.pdata` VS `0x21e5d4` / 12) | 842 in `.W@l` + 33 in `.I7H` = **875** |
| Ocean | `0xcc43c60` / `0x27e4a60` / `0x1da8f4` | 161,983 | 161,108 (matches `.pdata` VS `0x1d7ff0` / 12) | 842 in `.L^R` + 33 in `./?n` = **875** |

All entries are sorted by BeginAddress, have `EndAddress > BeginAddress`, and unwind RVAs inside the image. First original entries are normal (e.g. `0x1000..0x101e`, unwind RVA `0x6e27f28` Anti; `0x1000..0x101e`, unwind `0x79bdbe8` Ocean).

Only the 33 VMP entries in `vmp2` have unwind records in raw file data (`out\*_static.json`: `unwind_version_flags_hist_raw_targets_only`: 33 records for both); the remaining **185,969** (AntiSSTool) / **161,950** (Ocean) unwind records point into raw-zero sections (`.text` unwind data is in packed `.rdata`; `vmp0` unwind data is in raw-zero `vmp0`). That is why pre-unpack unwind parsing is not meaningful for original functions.

**In-place `.pdata` is not restored to the original table.** In both unpacked dumps, the first `N*12` bytes of `.pdata` have **0 / N** entries equal to the relocated original table (Anti N=185,127; Ocean N=161,108); `.pdata` entropy remains ~8.0 and its first triples look random (e.g. Anti `0xffc49470, 0x3aaf3aea, 0x8cc75f10`). Use the relocated exception directory, not in-place `.pdata`.

### 6.2 Load config

- AntiSSTool: RVA `0xb71c940`, file offset `0x1f21740`, size `0x140`.
- Ocean: RVA `0xcc43b20`, file offset `0x27e4920`, size `0x140`.
- Both contain only `Size=0x140` and `GuardFlags=0x800`; every other field (SecurityCookie, CFG check/dispatch pointers, CFG function table/count, EH continuation table, etc.) is zero. No usable CFG table or security-cookie pointer leaked.

### 6.3 Export directory (plaintext in `vmp2`)

| Sample | Export dir RVA / file offset / size | DLL name | Count |
|---|---|---|---:|
| AntiSSTool | `0x982b790` / `0x30590` / `0x61b` | `a.out.exe` | 53 functions / 53 names |
| Ocean | `0xb836f50` / `0x13d7d50` / `0x61b` | `a.out.exe` | 53 functions / 53 names |

The same 53 export names appear in both; all point into original `.text` RVAs (packed in-place), so they leak function names and original RVAs. Examples: `DMPUTILS_START` (Anti RVA `0x4d2f370`, Ocean `0x490b050`), `DMPUTILS_START_VERBOSE`, `MARCHSIMPSON`, `ScanProcessToJson` (Anti `0x4d34b40`, Ocean `0x4950910`), `TENGOELAVALDELTRAP`, `authorizerTrampoline`, `callbackTrampoline`, `compilerCallback`, `go_panic_msghandler`, `golua_*`, `igg*`, `memoryBlock*`, `oyxGoOn*`, `*Callback`, `streamRead`, `streamWrite`, etc. Full list: `out\*_static.json` → `exports`.

---

## 7. Imports, resources, certificate, overlay, leftover original data

### 7.1 Imports (thinning / Import Protection)

Packed PE import directory contains only decoy imports, one API per DLL (two for `kernel32.dll`):

| Sample | Import dir RVA / file offset / size | IAT dir | Decoy DLLs / APIs | Real APIs recovered from emulation |
|---|---|---|---:|---|
| AntiSSTool | `0x9a78b58` / `0x27d958` / `0x1f4` | RVA `0x97fb000`, size `0x190`, raw `0x400` in `.a:$` | 24 / 25 | **502 / 24** |
| Ocean | `0xb7c1928` / `0x1362728` / `0x21c` | RVA `0xa45f000`, size `0x1b0`, raw `0x400` in `.REp` | 26 / 27 | **588 / 26** |

Decoy examples: `kernel32!GetVersionExA/GetVersionExW`, `wintrust!CryptCATAdminAcquireContext`, `d3d11!D3D11CreateDevice`, `ntdll!NtReadFile`, `VCRUNTIME140!_CxxThrowException`, API-set CRT imports, etc. Ocean additionally decoys `gdi32!GetDeviceCaps`, `setupapi!SetupDiDestroyDeviceInfoList`, and differs in a few decoy choices (`__strncnt`, `_Getdays` vs Anti `_isctype_l`, `_difftime64`).

Recovered real import counts (from `out\*_recovered_imports_full.json`):

- AntiSSTool top DLLs: `kernel32.dll` 236, `api-ms-win-crt-string-l1-1-0.dll` 52, `api-ms-win-crt-stdio-l1-1-0.dll` 51, `api-ms-win-crt-math-l1-1-0.dll` 33, `api-ms-win-crt-runtime-l1-1-0.dll` 24, `api-ms-win-crt-convert-l1-1-0.dll` 18, `VCRUNTIME140.dll` 16, `advapi32.dll` 11, `api-ms-win-crt-heap` 8, `api-ms-win-crt-locale` 8, `user32.dll` 8, `wintrust.dll` 7, `api-ms-win-crt-time` 7, plus smaller counts (total 502 across 24 DLLs).
- Ocean top DLLs: `kernel32.dll` 277, `api-ms-win-crt-string` 56, `api-ms-win-crt-stdio` 52, `api-ms-win-crt-math` 35, `api-ms-win-crt-runtime` 30, `VCRUNTIME140.dll` 24, `api-ms-win-crt-convert` 20, `api-ms-win-crt-time` 15, `advapi32.dll` 12, `api-ms-win-crt-locale` 12, `user32.dll` 10, `api-ms-win-crt-heap` 8, `wintrust.dll` 7, `setupapi.dll` 6, etc. (total 588 across 26 DLLs).

`vmp-lazy-unpack` logs for import reconstruction:

- AntiSSTool: `502 iat entries`, `1602 calls 342 jumps`, `62691 resolutions`.
- Ocean: `588 iat entries`, `1739 calls 462 jumps`, `67522 resolutions`.

(`resolutions` is the tool's total patch-record count, not a unique-API count.) No delay imports, bound imports, or base relocation directory survive in the packed headers.

### 7.2 Resources (`/.rsrc`), fully recoverable statically

- AntiSSTool: resource RVA `0xb93e000`, file offset `0x2142800`, dir size `0x643ac`, raw size `0x64400`.
- Ocean: resource RVA `0xce1f000`, file offset `0x29bf400`, dir size `0x643ac`, raw size `0x64400`.
- Both: 56 leaf entries — **45 × RT_ICON (`3`, PNG)**, **9 × RT_GROUP_ICON (`14`, name `APP`)**, **1 × RT_VERSION (`16`, lang 1033)**, **1 × RT_MANIFEST (`24`, lang 1033)**.
- **All 56 leaf payloads are byte-identical between the two samples** (same path/size/SHA-256); only the resource data-entry RVAs differ. The `.rsrc` section is plaintext and unchanged in the unpacked dumps.
- High `.rsrc` entropy (7.950) is from 45 compressed PNG icons, not encryption/compression by VMP.
- Key entries:
  - AntiSSTool version `['16','1','1033']`: RVA `0xb9a1ba8`, file `0x21a63a8`, 920 bytes, SHA-256 `9bc66ed08446291352892a4fba7b9b0bf3b0e72b94675ffeafcc9a4ef6dac08f`; manifest `['24','1','1033']`: RVA `0xb9a1f40`, file `0x21a6740`, 1132 bytes, SHA-256 `9c95b272dc65c6fdb43de2e81490c2a1a0e555d5d7f8d0d87527ce6932c814d9`.
  - Ocean version: RVA `0xce82ba8`, file `0x2a22fa8`, same hash; manifest RVA `0xce82f40`, file `0x2a23340`, same hash.
  - Extracted copies: `out\AntiSSTool_rsrc\54_16_1_1033_920.bin`, `55_24_1_1033_1132.bin`, and same in `out\Ocean_rsrc\`.
- Both version resources say: **Ocean Anti-Cheat**, `ocean.exe`, `ocean`, `1.0.0.0`, `Ocean @ anticheat.ac`, `Copyright (C) 2026 anticheat.ac`. Even AntiSSTool carries the same Ocean resource metadata.
- Both manifests: identity `Ocean` version `10.0.0.0`, description `Ocean Anti-Cheat`, `dpiAware=true`, `dpiAwareness=system`, **`autoElevate=true`**, **`requestedExecutionLevel level="requireAdministrator"`**.
- Full resource tree with exact RVAs/file offsets/hashes: `out\*_rsrc.json`; extracted payloads in `out\*_rsrc\`.

### 7.3 Certificate and overlay

- **AntiSSTool:** no security directory; file ends at `.rsrc` raw end; no overlay.
- **Ocean:** security directory points to file offset **`0x2a23800`**, size **`0x2b38`**, right after `.rsrc`. One `WIN_CERTIFICATE` (`dwLength=0x2b38`, `wRevision=0x200`, `wCertificateType=2`). PKCS#7 DER length 11,056 (`out\Ocean_cert_pkcs7.der`, `out\Ocean_cert.bin`). Decoded certificate chain:
  - Root: `CN=SSL.com Root Certification Authority RSA, O=SSL Corporation` (self-signed, valid 2016-02-12..2041-02-12, thumbprint `B7AB3308D1EA4477BA1480125A6FBDA936490CBB`).
  - Intermediate: `CN=SSL.com Code Signing Intermediate CA RSA R1, O=SSL Corp` (valid 2016-06-24..2031-06-24, thumbprint `BC1E0FF366EEAD57F872622A0A5903706B7420F4`).
  - Leaf signer: `CN=Gaston Dallavalle, O=Gaston Dallavalle, L=Córdoba, S=Córdoba Province, C=AR` (valid 2026-11-03..2027-11-03, RSA-3072, code-signing EKU, serial `00DAB5FF80EA92549ED0649EAAF1A48B`, thumbprint `1DBA93477F0B5618052EDF2ADED66A4D0B61D93B3`).
  - One SignerInfo, digest/SHA-256/RSA. Structure decoded only; signature validity was **not** verified.
- No trailing data after the certificate table; `pefile` reports overlay start at `0x2a23800` only because it excludes the certificate table.

### 7.4 Original data left in packed raw sections

- **Only one `MZ`/`PE` image exists** (the outer file at offset 0); no embedded PE found in `vmp2`/`vmp1`/`.rsrc`.
- No original `.text/.rdata/.data/.pdata/.tls` bytes are in their section slots (all raw=0).
- **Plaintext metadata leaks:** original PE section headers/VAs/VS/characteristics; export directory with 53 named exports + RVAs; decoy imports; TLS directory/callbacks; relocated exception table with all original `.pdata` records; minimal load config; raw `.rsrc` resources.
- **Not present:** Rich header, debug directory/PDB path, symbol table, base reloc directory, bound/delay imports, CLR header. No section-name or plaintext strings of original `.text`/`.rdata` code.
- Internal packed-payload descriptors/streams are **not plaintext**; `vmp2` is ~7.99 bits/byte outside loader islands and no simple per-section compressed stream table is visible. The original section table is the only plaintext layout descriptor.

---

## 8. Offline emulation / unpacking result and feasibility

### 8.1 Tooling changes required

The reference `vmp-lazy-unpack` artifact is a pure software emulator (`x86rc-emu`); source inspection confirmed it maps the PE into an emulated process and handles API/syscalls without launching the sample. Native host execution and network were not used.

The unmodified tool failed on these samples for two local catalog/tooling reasons:

1. **Missing API-set mapping:** `api-ms-win-core-synch-l1-2-0.dll` is a decoy import but was absent from the bundled catalog. Copied catalog (`VMP\catalog\catalog.json` + `ntdll.dll`) into the workspace and added mapping **`api-ms-win-core-synch-l1-2-0.dll` → `kernelbase.dll`** (no reference workspace changes).
2. **Ocean import-rebuild overlap bug:** after Ocean reached the unpacked entry, `vmp-lazy-unpack` failed `export failed overlapping candidate import instructions`. Diagnostic showed exactly one overlap group:
   - accepted `EncodedWrapper` call at VA `0x1435806e0` (RVA `0x35806e0`), size 6, for `advapi32.dll!AdjustTokenPrivileges`;
   - false-positive `Reference` decoded inside that instruction's immediate at VA `0x1435806e5`, size 7, for `kernel32.dll!GetLastError`.
   - Local patched copy at `VMP\vmp-lazy-unpack-patched\source\imports\rebuild.rs` (around line 492) now sorts patches and drops later patches whose instruction starts inside the previous patch, logging `SKIP OVERLAP`. Built offline with `CARGO_NET_OFFLINE=true cargo build --release --offline` (log `out\vmp_lazy_build.log`).

### 8.2 Observed run results

| Sample | Log | Entry reached | Dump | IAT/imports | Patch stats | Elapsed |
|---|---|---|---|---:|---|---:|
| AntiSSTool | `out\AntiSSTool_vmplazy.log` / `_verbose.log` | `0x1496c2208` `.W@l` in ~7–8 s | `out\AntiSSTool_vmplazy.exe` (161,329,152 bytes) | 502 / 24 DLLs | 1,602 calls, 342 jumps, 62,691 resolutions | ~18–21 s |
| Ocean | `out\Ocean_vmplazy_patched.log` / `_verbose.log` | `0x14a30e208` `.L^R` in ~8–10 s | `out\Ocean_vmplazy.exe` (183,086,592 bytes) | 588 / 26 DLLs | 1,739 calls, 462 jumps, 67,522 resolutions | ~19–21 s |

`VMPStatic v2` detection works on both but its own emulator aborts on the `ExitProcess(0xDEADC0DE)` anti-debug branch, so it does not produce a dump. (`out\*_vmpstatic.log`.)

### 8.3 State of the dumps (analysis artifacts only — not ready-to-run final EXEs)

- Restored and populated by loader: original `.text`, `.rdata`, `.data`, `.tls`, and `vmp0` (`.W@l`/`.L^R`). Tool appends `.heapdmp` (0x1a8 VS), `.idata` (reconstructed imports), and `.devirt` (metadata/export copy); export directory points to `.devirt` in the dump.
- `.rsrc` is byte-identical to the packed file (`equal_bytes=true`).
- `.pdata` in-place remains VMP-mutated (0 entries match); keep the relocated exception directory at RVA `0xb71ca80` / `0xcc43c60`.
- Header `AddressOfEntryPoint` remains the VMP EP; first execution in restored `vmp0` is VMP runtime, **not OEP**. The dump is suitable for static analysis of restored code/data, not for setting OEP to the dumped header value.
- `.data` dump raw size is trimmed to restored nonzero pages (Anti `0x39d600`, Ocean `0x436600`), while VirtualSize remains full.

### 8.4 Post-unpack user-code / virtualization scan (`out\*_unpacked_analysis.json`)

Scanned every original `.text` RUNTIME_FUNCTION entry from the relocated exception table against the restored dump with Capstone (x64, skipdata):

| Metric | AntiSSTool | Ocean |
|---|---:|---:|
| `.text` functions | 185,127 | 161,108 |
| Instructions decoded | 16,820,287 | 17,013,895 |
| Decode gaps/data bytes | 459 | 482 |
| Direct CALL/JMP into `vmp0` | **12** | **8** |
| Functions containing those branches | **2** | **2** |
| Branches into `vmp2` | 0 | 0 |
| Original exports pointing first to VMP | 0 of 53 | 0 of 53 |

The only two functions with VMP branches:

- **AntiSSTool:**
  - RVA `0x1000` (size `0x1e`, first `.text` `.pdata` entry): 2 calls into `.W@l` at `0x100e→RVA 0x975e275`, `0x1019→RVA 0x977a506`. Body in restored `.text` looks like a VMP stub cluster (`ret/ret/ret/ret/int3/.../call vmp0/ret 8/...`), strongly suggesting the original Go entry shim (`_rt0_amd64_windows`) was replaced by VMP-protected code. Next function RVA `0x1020` is normal native Go runtime code (GS/`TEB` access, 205 instructions).
  - RVA `0x4d37be0` (size `0x15a`, 346 bytes; starts immediately after the last original TLS callback at `0x4d37bc0`): 10 calls into `.W@l` at RVAs `0x4d37be0, 0x4d37c08, 0x4d37c2b, 0x4d37c43, 0x4d37c51, 0x4d37c84, 0x4d37c90, 0x4d37c9d, 0x4d37cdd, 0x4d37d33` → targets `0x9793738, 0x977858a, 0x977fd4a, 0x97d2cac, 0x96b3c6e, 0x97704b5, 0x979e8b6, 0x97ec826, 0x97df03c, 0x97d380e`. No direct `.text` call/jmp xref found. Body is heavily obfuscated.
- **Ocean:**
  - RVA `0x1000` (size `0x1e`): 3 calls into `.L^R` at `0x1005→RVA 0xa446d6a`, `0x100f→RVA 0xa39457f`, `0x1018→RVA 0xa44b3f4`.
  - RVA `0x49539b0` (size `0x15a`; starts immediately after last original TLS callback at `0x4953990`): 5 calls into `.L^R` at `0x4953a61, 0x4953a91, 0x4953a9f, 0x4953afc, 0x4953b01` → targets `0xa346b84, 0xa358bed, 0xa41b372, 0xa3f9387, 0xa3e9b94`.

All other **185,125** (Anti) / **161,106** (Ocean) functions have no direct VMP branch; all 53 exports are native. Only `TENGOELAVALDELTRAP` begins with a rel32 `jmp` (to `.text` RVA `0x4e38a70` Anti / `0x4aac0c0` Ocean, an `FF 25` import jump-table area), not VMP. The `.data` sections begin with the Go build-info marker `\xff Go buildinf:` (both) and `runtime.main` strings appear, so these are Go/cgo binaries; unlike the MSVC detect_scan target, the MSVC `mainCRTStartup` OEP pattern does not apply.

### 8.5 Recovery conclusion

- **Resources:** fully recoverable **statically** (plaintext `.rsrc`, 56 entries, identical payloads across both).
- **Protected x64 code:** **yes via safe offline emulation**, demonstrated: original `.text/.rdata/.data/.tls` and `vmp0` restored, imports reconstructed, 502/588 unique APIs recovered. Pure static parsing without emulation cannot recover the custom-VM-packed payload from `vmp2` (no plaintext stream table/embedded PE).
- **Caveats:** (1) `vmp-lazy-unpack` stops at the first `vmp0` runtime entry, not OEP; true OEP was not reached and must be found separately (a likely candidate is the VMP-overwritten first `.text` function at RVA `0x1000`, but this is not confirmed). (2) Two small `.text` regions per sample remain VMP-protected; the rest is native. (3) x64 TLS callback added by VMP was not executed by the emulator; for native-fidelity analysis it matters. (4) Dumps are analysis artifacts, not runnable cleaned PEs; do not use the dumped EP as OEP.

---

## 9. Artifacts and scripts (all under `ocean_reverse\VMP`)

| Path | Purpose |
|---|---|
| `REPORT.md` | this report |
| `probe_pe.py` | static PE parser: headers/sections/imports/exports/TLS/load-config/exceptions/resources/patterns → `out\*_static.json` |
| `rsrc_cert.py` | corrected resource-tree walker/extractor + certificate dump → `out\*_rsrc.json`, `out\*_rsrc\`, `out\Ocean_cert*.bin` |
| `disasm_layers.py` | static entry/chain/VM/TLS disassembly → `out\*_layer_disasm.txt` |
| `summarize_traces.py` | post-processes verbose emulator traces → `out\*_trace_summary.json`, copies events to `out\*_trace_events.jsonl` |
| `analyze_unpacked.py` | post-emulation static scan of dumps → `out\*_unpacked_analysis.json`, `out\*_recovered_imports_full.json` |
| `vmp-lazy-unpack-patched\` | local copy of vmp-lazy-unpack source; overlap fix at `source\imports\rebuild.rs:492`; built binary `artifacts\release\vmp-unpack.exe` |
| `catalog\` | local catalog copy with `api-ms-win-core-synch-l1-2-0.dll → kernelbase.dll` mapping |
| `out\AntiSSTool_static.json`, `out\Ocean_static.json` | complete static PE/exception/TLS/import/export/pattern dump |
| `out\AntiSSTool_rsrc.json`, `out\Ocean_rsrc.json` | all 56 resource entries with RVAs/file offsets/hashes |
| `out\AntiSSTool_layer_disasm.txt`, `out\Ocean_layer_disasm.txt` | exact static disassembly of EP/loader/VM/TLS stubs |
| `out\AntiSSTool_trace_summary.json`, `out\Ocean_trace_summary.json` (+ `*_trace_events.jsonl`) | verbose loader emulation events (syscalls, import stubs, TF/CPUID, stop event) |
| `out\AntiSSTool_vmplazy.exe` + `.imports.json` | emulated dump and reconstructed import map (analysis artifact only) |
| `out\Ocean_vmplazy.exe` + `.imports.json` | emulated dump after local overlap fix (analysis artifact only) |
| `out\AntiSSTool_vmplazy*.log`, `out\Ocean_vmplazy*.log` | run logs (unpatched failure, patched success, verbose) |
| `out\AntiSSTool_vmpstatic.log`, `out\Ocean_vmpstatic.log` | VMPStatic v2 classifier output |
| `out\vmp_lazy_build.log` | offline Cargo build log of patched local tool |
| `scratch\trace_1798106936295\events.jsonl` | original AntiSSTool verbose trace |
| `scratch\trace_1798106982229\events.jsonl` | original Ocean verbose trace |

No sample bytes were modified; no sample was executed natively; no network was used.
