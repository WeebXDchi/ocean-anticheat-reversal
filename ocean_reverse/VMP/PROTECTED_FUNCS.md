# Focused Analysis of the Two VMP-Protected Functions (AntiSSTool / Ocean)

**Scope:** offline static analysis + non-executing static emulation only, restricted to the two `.text` functions per sample that branch into `vmp0`:
- AntiSSTool: RVA `0x1000` (30-byte stub) and RVA `0x4d37be0` (346-byte function)
- Ocean: RVA `0x1000` (30-byte stub) and RVA `0x49539b0` (346-byte function)

No sample/dump was executed natively, no network was used, and no sample/dump file was modified. The VMProtect runtime, anti-debug, anti-VM, loader, and other virtualized code were deliberately not pursued further.

---

## 1. Bottom line (high-confidence identification)

| Function | AntiSSTool RVA | Ocean RVA | Original identity | Role |
|---|---:|---:|---|---|
| Virtualized entry wrapper | **`0x1000`** (30 bytes) | **`0x1000`** (30 bytes) | **mingw-w64 `WinMainCRTStartup`** (gui twin), almost certainly the original PE entry point (OEP) | Sets `__mingw_app_type = 1`, calls `__tmainCRTStartup` at RVA `0x1020`, returns; wrapped in a `__try/__except` whose filter is `_gnu_exception_handler` |
| Protected 346-byte function | **`0x4d37be0`** (size `0x15a`) | **`0x49539b0`** (size `0x15a`) | **mingw-w64 CRT `_gnu_exception_handler(EXCEPTION_POINTERS*)`** | C runtime SEH filter and unhandled-exception filter: converts Windows exceptions to C `signal()` semantics / GCC-magic unwinding, then chains to the previous unhandled-exception filter |

The native twin wrapper at RVA `0x13a0` in both samples is **mingw-w64 `mainCRTStartup`** (it stores `0` to `__mingw_app_type`), with the same 30-byte shape and the same SEH scope layout; its scope-table handler is `0x4d37be0` / `0x49539b0`, establishing the 346-byte function as `_gnu_exception_handler`.

Independent confirmation: `__tmainCRTStartup` at RVA `0x1020` contains, at RVA `0x1132`, `lea rcx, [rip+...]` loading exactly `0x4d37be0` (AntiSSTool) / `0x49539b0` (Ocean), immediately followed at `0x1139` by an indirect call through the IAT slot for **`kernel32.dll!SetUnhandledExceptionFilter`**. This is the line `__mingw_oldexcpt_handler = SetUnhandledExceptionFilter(_gnu_exception_handler);` in mingw-w64 `crtexe.c`.

---

## 2. Static structure, unwind records and references

All addresses below are RVAs unless explicitly shown as VAs. Dump files: `out\AntiSSTool_vmplazy.exe` (161,329,152 bytes) and `out\Ocean_vmplazy.exe` (183,086,592 bytes).

### 2.1 `.text` layout at the start of the image

| RVA | Size | Identity (from mingw-w64 `crtexe.c` pattern) | Notes |
|---|---:|---|---|
| `0x1000` | `0x1e` (30 bytes) | `WinMainCRTStartup` (VMP-virtualized) | `.pdata` entry 0; calls into `vmp0` |
| `0x1020` | `0x37b` (891 bytes) | `__tmainCRTStartup` (native) | `.pdata` entry 1; contains `lea rcx,_gnu_exception_handler; call SetUnhandledExceptionFilter` at `0x1132`/`0x1139`; calls `main` at RVA `0x91460` (thunk to `0x91480`) at `0x10f9` |
| `0x13a0` | `0x1e` (30 bytes) | `mainCRTStartup` (native twin) | `.pdata` entry 2; writes `0` to `__mingw_app_type`, calls `0x1020` |
| `0x13e0` | – | first Go `pclntab` function `DuX6WIO.P5jGdL29Ci` / `F2hJck6KprOQ.AsiuzKxr` | first Go function starts after the CRT entry code |

`__tmainCRTStartup` matches the mingw-w64 source shape: TEB stack-base lock via `lock cmpxchg` + `Sleep(1000)` retry loop (`0x1030`–`0x1089`), `_initterm_e`/`_initterm` calls, `__p__argc`/`__p__argv` lookups, `SetUnhandledExceptionFilter(_gnu_exception_handler)`, `main(argc, argv, envp)` at `0x10f9`, `exit`/`_cexit`.

### 2.2 RVA `0x1000` — virtualized `WinMainCRTStartup`

**`.pdata`/unwind (from the relocated exception table):**

- Both samples: `RUNTIME_FUNCTION` = `Begin=0x1000, End=0x101e, UnwindData=0x6e27f28` (AntiSSTool) / `0x79bdbe8` (Ocean), size 30 bytes.
- Unwind header (`... 09 04 01 00 04 42 00 00`): version 1, flags 1 (`UNW_FLAG_EHANDLER`), prolog 4, one unwind code (`04 42` = alloc small 8), handler `__C_specific_handler` (thunk RVA `0x4e387e0` AntiSSTool / `0x4aab300` Ocean).
- Scope table (1 entry):
  - AntiSSTool (unwind RVA `0x6e27f28`, scope handler value at RVA `0x6e27f40`): `Begin=0x1004, End=0x1017, Handler=0x97b588b (vmp0), JumpTarget=0x97b5879 (vmp0)`.
  - Ocean (unwind RVA `0x79bdbe8`, scope handler value at RVA `0x79bdc00`): `Begin=0x1004, End=0x1017, Handler=0xa441d42 (vmp0), JumpTarget=0xa441d3d (vmp0)`.

**Restored bytes in the dump:**

- AntiSSTool `0x1000..0x101e`: `c3 c3 c3 c3 cc 48 c1 ac 14 6a ff 03 84 77 e8 62 d2 75 09 c2 08 00 c3 cc`
  - linear Capstone: `ret; ret; ret; ret; int3;` then a junk-looking instruction at `0x1005`, `call 0x975e275` at `0x100e` (vmp0), `ret 8` at `0x1013`, `ret` at `0x1016`, `int3`.
  - calls into `vmp0`: `0x100e → 0x975e275`, `0x1019 → 0x977a506`.
- Ocean `0x1000..0x101e`: `c2 10 00 c3 cc e8 60 5d 44 0a 48 8d 64 24 28 e8 6b 35 39 0a c3 c3 c3 cc e8 d7 a3 44 0a c3 66 90`
  - `ret 0x10; ret; int3; call 0xa446d6a (vmp0); lea rsp,[rsp+0x28]; call 0xa39457f (vmp0); ret; ret; ret; int3; call 0xa44b3f4 (vmp0); ret; nop`.
  - The bytes after each `call` are VMP mutation junk; the block is VMP-virtualized/mutated, not the original CRT code.

**Why it is `WinMainCRTStartup`:**

- Its `.pdata` size (`0x1e`), 4-byte prologue `sub rsp,0x28`, try-scope layout (`Begin=+4`, `End=+0x17`) and handler `__C_specific_handler` exactly match the native twin at `0x13a0` (`mainCRTStartup`).
- mingw-w64 `crtexe.c` (`...\zig\zig-windows-x86_64-0.13.0\lib\libc\mingw\crt\crtexe.c`, lines 149–203) defines two such wrappers:
  - `WinMainCRTStartup`: `__mingw_app_type = 1; ret = __tmainCRTStartup();` plus `.seh_handlerdata .long 1; .rva .l_start, .l_end, _gnu_exception_handler, .l_end`
  - `mainCRTStartup`: identical but `__mingw_app_type = 0;`
- The native `0x13a0` in both samples loads a `.rdata` pointer (AntiSSTool RVA `0x4e3a020 → 0x14947f23c`; Ocean RVA `0x4aad020 → 0x14a10ff8c`) and stores `0` (`mov dword ptr [rax], 0`). `0x1020` at RVA `0x11cd` loads the same pointer and tests its value (`cmp dword ptr [rcx], 1`) before calling `_set_app_type` (`ecx = 2` if value≠0, else `1`), matching `pre_c_init`'s `if (__mingw_app_type) _set_app_type(_GUI_APP); else _set_app_type(_CONSOLE_APP);`. Therefore the global is `__mingw_app_type`, `0x13a0` is `mainCRTStartup`, and the other twin `0x1000` is `WinMainCRTStartup` (original store would be `1`).
- The PE subsystem is `IMAGE_SUBSYSTEM_WINDOWS_GUI` (2) and the build is a Go/cgo MinGW-w64 SEH executable. VMP virtualized `0x1000` (and relocated its SEH handler/jump target into `vmp0`), while it left `0x13a0` native. This makes `0x1000` the only VMP-protected startup wrapper and, with high probability, the original PE `AddressOfEntryPoint`. The original AddressOfEntryPoint value itself was overwritten in the packed header and is not separately preserved.

### 2.3 RVA `0x4d37be0` / `0x49539b0` — `_gnu_exception_handler`

**Function boundary / unwind:**

- AntiSSTool: `.pdata` entry `(0x4d37be0, 0x4d37d3a, unwind 0x704c1c4)`; size **`0x15a` (346 bytes)**.
- Ocean: `.pdata` entry `(0x49539b0, 0x4953b0a, unwind 0x7c0f094)`; size **`0x15a` (346 bytes)**.
- Both unwind infos are **byte-identical**: `01 07 04 00 07 32 03 30 02 70 01 60 01 04 01 00` (version 1, no EHANDLER flag, prolog 7, 4 unwind codes): original prologue was `push rsi; push rdi; push rbx; sub rsp,0x20`; no handler data of its own.
- Both samples also contain VMP boundary metadata in `vmp2` listing the function range:
  - AntiSSTool RVA `0xb9334fc`: dword `0x0704c1b8`, then `0xb933500: e0 7b d3 04` = begin `0x4d37be0`, `0xb933504: 3a 7d d3 04` = end `0x4d37d3a`; neighboring 12-byte records list `0x4d37b40..0x4d37ba9`, `0x4d37d40..0x4d37d82`, `0x4d37db0..0x4d380bd`.
  - Ocean RVA `0xce11320`: dword `0x07c0f088`, then `0xce11324: b0 39 95 04` = begin `0x49539b0`, `0xce11328: 0a 3b 95 04` = end `0x4953b0a`; neighboring records list `0x4953910..0x4953979`, `0x4953b10..0x4953b52`, `0x4953b80..0x4953e8d`.

**Direct references (complete):**

| Sample | Reference | Meaning |
|---|---|---|
| AntiSSTool | Scope table of `0x13a0`, unwind RVA `0x6e27f60`, entry at `0x6e27f70`: `Begin=0x13a4, End=0x13b7, Handler=0x4d37be0, JumpTarget=0x13b7` | `0x4d37be0` is the SEH filter function for `mainCRTStartup`'s try scope |
| Ocean | Scope table of `0x13a0`, unwind RVA `0x79bdc20`, entry at `0x79bdc30`: `Begin=0x13a4, End=0x13b7, Handler=0x49539b0, JumpTarget=0x13b7` | same |
| AntiSSTool | `0x1132: lea rcx, [rip+...] → 0x4d37be0`; `0x1139: call qword ptr [SetUnhandledExceptionFilter]` | `__tmainCRTStartup` registers the function as the unhandled-exception filter |
| AntiSSTool | VMP function-boundary table at RVA `0xb9334fc..0xb933508` | VMP treats it as a normal function with original range `0x4d37be0..0x4d37d3a` |
| Ocean | `0x1132: lea rcx, [rip+...] → 0x49539b0`; `0x1139: call qword ptr [SetUnhandledExceptionFilter]` | same |
| Ocean | VMP boundary table at RVA `0xce11320..0xce1132c` | range `0x49539b0..0x4953b0a` |

`SetUnhandledExceptionFilter` IAT slot: AntiSSTool RVA `0xb9a7e30`; Ocean RVA `0xce89860`.

`0x1020` also has an unrelated indirect call at `0x10d0` through a restored `.rdata` function-pointer slot (Anti `0x6e23180` → `0x4e37d40`; Ocean `0x79b8000` → `0x4aaa900`).

**Restored byte comparison:**

- The two 346-byte bodies share only **4 / 346 equal bytes (1.2%)**; the differencing is VMP's per-build mutation/virtualization. Identity is established structurally (identical size, identical unwind record, identical scope role, identical `SetUnhandledExceptionFilter` reference, same neighborhood in the CRT), not by equal bytes.
- AntiSSTool first bytes: `e8 53 bb a5 04 ...` → `call 0x149793738` (`vmp0` RVA `0x9793738`). Body contains further inline calls to `vmp0` at `0x4d37be0`, `0x4d37c08`, `0x4d37c2b`, `0x4d37c43`, `0x4d37c51`, `0x4d37c84`, `0x4d37c90`, `0x4d37c9d`, `0x4d37cdd`, `0x4d37d33` → targets `0x9793738`, `0x977858a`, `0x977fd4a`, `0x97d2cac`, `0x96b3c6e`, `0x97704b5`, `0x979e8b6`, `0x97ec826`, `0x97df03c`, `0x97d380e`.
- Ocean first bytes: `0f 81 7e c4 a1 05 ...` → `jno 0xa36fe34` (`vmp0` RVA `0xa36fe34`); body contains inline calls at `0x4953a61`, `0x4953a91`, `0x4953a9f`, `0x4953afc`, `0x4953b01` → `0xa346b84`, `0xa358bed`, `0xa41b372`, `0xa3f9387`, `0xa3e9b94`.

**Neighborhood (why this is CRT code, not application code):**

- AntiSSTool: `0x4d37bc0` is the last original TLS callback (a `reason==0||reason==3 → jmp 0x4dc3340` wrapper); `0x4d37d40` is another CRT helper (MS ABI wrapper with XMM args + global function pointer), `0x4d37db0` is a pseudo-relocator-style routine; `0x4dc3340` is a `__dyn_tls_init`-style TLS callback body.
- Ocean: same sequence shifted: `0x4953990` TLS callback wrapper, `0x4953b10` helper, `0x4953b80` pseudo-relocator-like routine, `0x4a088b0` callback body.

### 2.4 Exact expected behavior of `_gnu_exception_handler` (from mingw-w64 source match)

The source file `crt_handler.c` is available locally in the public-domain mingw-w64 CRT bundled with Zig 0.13.0:
`<local-files>\volt-crack-master\volt-crack-master\tools\zig\zig-windows-x86_64-0.13.0\lib\libc\mingw\crt\crt_handler.c`, function `_gnu_exception_handler` at lines 183–280. `crtexe.c` in the same directory shows the exact `__try/__except` `.seh_handlerdata` construction of the wrappers (lines 149–203).

Signature / inputs:
- `long CALLBACK _gnu_exception_handler(EXCEPTION_POINTERS *exception_data)` (RCX = `EXCEPTION_POINTERS*`; RDX ignored by the source).
- Reads `exception_data->ExceptionRecord` (`[RCX]`), then `ExceptionCode` (`[ER+0]`) and on the `__SEH__` path `ExceptionFlags` (`[ER+4]`).

Algorithm (source semantics):
1. **GCC-magic exception passthrough** (compiled when `__SEH__` is defined; this binary uses GCC SEH):
   - `GCC_MAGIC = ('G'<<16)|('C'<<8)|'C'|(1U<<29) = 0x20474343`.
   - If `(ExceptionCode & 0x20ffffff) == 0x20474343` and `(ExceptionFlags & EXCEPTION_NONCONTINUABLE) == 0`, return `EXCEPTION_CONTINUE_EXECUTION` (`-1`).
2. Otherwise `action = EXCEPTION_CONTINUE_SEARCH` (`0`), `reset_fpu = 0`, then switch on `ExceptionCode`:
   - `EXCEPTION_ACCESS_VIOLATION (0xC0000005)`: call `signal(SIGSEGV, SIG_DFL)`. If old handler was `SIG_IGN` → set `SIGSEGV` to `SIG_IGN`, action = `EXCEPTION_CONTINUE_EXECUTION` (`-1`). Else if old handler was not `SIG_DFL` → call old handler with `SIGSEGV`, action = `-1`. Else leave action = `0`.
   - `EXCEPTION_ILLEGAL_INSTRUCTION (0xC000001D)` / `EXCEPTION_PRIV_INSTRUCTION (0xC0000096)`: same logic with `SIGILL`.
   - FP exceptions (`0xC0000090` invalid op, `0xC000008E` div-by-zero, `0xC000008D` denormal, `0xC0000091` overflow, `0xC0000093` underflow, `0xC000008F` inexact) and `EXCEPTION_INT_DIVIDE_BY_ZERO (0xC0000094)`: set `reset_fpu=1` for FP cases; call `signal(SIGFPE, SIG_DFL)`; if `SIG_IGN` → re-install `SIG_IGN`, call `_fpreset()` if `reset_fpu`, action = `-1`; else if user handler → call it with `SIGFPE`, action = `-1`; else leave `0`.
   - `EXCEPTION_DATATYPE_MISALIGNMENT (0x80000002)`, `EXCEPTION_ARRAY_BOUNDS_EXCEEDED (0xC000008C)`, `EXCEPTION_FLT_STACK_CHECK (0xC0000092)`, `EXCEPTION_INT_OVERFLOW (0xC0000095)`, `EXCEPTION_INVALID_HANDLE (0xC0000008)` → action = `-1` (`EXCEPTION_CONTINUE_EXECUTION`).
   - Default: leave action `0`.
3. If `action == 0` and the global `__mingw_oldexcpt_handler` is non-NULL, `action = (*__mingw_oldexcpt_handler)(exception_data)`.
4. Return `action` (`long`), which is 0, -1, or the old filter's return value (1 would mean `EXCEPTION_EXECUTE_HANDLER`).

Observable side effects only occur on exception paths: reads exception record, adjusts CRT signal disposition (`signal()`), optionally invokes a user signal handler or old unhandled-exception filter, optionally resets FPU via `_fpreset()`. On the normal (non-exception) path the function is never called and has no side effects.

When used as the SEH filter of `mainCRTStartup`'s try block (`[0x13a4,0x13b7)`), returning `0` continues search, `-1` continues execution (retry), and `1` would vector to the scope `JumpTarget` (`0x13b7`). The handler body at `0x13b7` is just `nop; nop; add rsp,0x28; ret`.

**Caveat:** The Zig 0.13.0 bundled mingw-w64 source is not guaranteed to be the exact mingw-w64 revision used to build these samples; the identity is confirmed by the exact SEH scope-table structure and the `SetUnhandledExceptionFilter` xref. The switch/action logic above is the canonical mingw-w64 `_gnu_exception_handler` implementation and should be treated as source-level reconstruction, with the exact compiled constant set unverified because the function body is VMP-protected.

---

## 3. Focused deobfuscation / emulation attempts

### 3.1 Direct Unicorn harness on the protected functions (`emu_protected.py`)

A static in-process Unicorn (v1.0.3; Unicorn 2.x aborts with `0xC0000409` on this host when `Uc()` is constructed) harness loaded the dump memory image at `0x140000000`, mapped a synthetic stack, TEB/PEB, and fake `EXCEPTION_POINTERS`, and attempted to call the functions directly at their `.text` RVAs. No native code was executed; no OS API was invoked (IAT/`.idata` thunks were intercepted only if reached).

- **AntiSSTool `0x4d37be0`:** execution entered `vmp0` at `0x149793738` and ran 105 instructions, mostly inside `vmp0`, before a `ret` popped a non-canonical value `0xdd3f1a2fb1782afe` (invalid fetch). The value had been loaded from an apparent `vmp0`/`vmp2` table at RVA `0x9802d8e` via a computed address (`0x149802d8e`) and stored to the return slot by `xchg qword ptr [rsp+0x70], rcx`; in the dump this table qword is `0xdd3f1a2fff5a0159`, not a valid address. The dump was taken at the first `vmp0` entry before VMProtect runtime initialization; this value is evidently runtime-patched/encrypted state. Result: **inconclusive for semantics**, confirms the function cannot be run directly from the unpacked dump without VMP runtime initialization.
- **Ocean `0x49539b0`:** since OF=0 at entry, `jno 0xa36fe34` was taken; that `vmp0` block flows through a few stack-obfuscation ops and `call 0xa36fbc7` (`push [rsp+0x90]; popfq; lea rsp,[rsp+0xb0]; ret`), which popped 0 (our synthetic stack slot was zero) and stopped at RIP 0. Again, no valid call context/runtime stack frame existed. Result: **inconclusive**, same root cause.

Artifacts: `out\AntiSSTool_direct_emu.json`, `out\Ocean_direct_emu.json`, `out\emu_filter_trace_anti.json`; harnesses `emu_protected.py`, `emu_protected_diag.py`, `emu_protected_regtrace.py`.

### 3.2 Continuation of the static x86rc emulator past the first `vmp0` entry (`vmp-lazy-unpack-cont`)

Per the task suggestion, a local copy of the existing non-executing x86rc emulator (`vmp-lazy-unpack-cont`) was modified to:
- stop only when execution enters the original `.text` section (not on the first `vmp0` entry), and
- add models for common kernel32 CRT-startup APIs that the VMP runtime itself calls (GetCommandLineA, GetEnvironmentStringsW, GetStartupInfoA, GetStdHandle, GetFileType, IsValidCodePage, GetACP, GetCPInfo, GetCmdLine/Env, WideCharToMultiByte/MultiByteToWideChar, LCMapStringW/A, GetLocaleInfoA/W, HeapCreate/HeapSetInformation, EncodePointer/DecodePointer, stateful FLS/TLS slots, etc.), plus a diagnostic caller-return-address field on each import event.
This is the existing software emulator only; no sample/dump was run natively and no protection bypass was patched. The first `vmp0` entry itself was reached after the normal loader phase.

**AntiSSTool (`out\AntiSSTool_cont.log`, trace `scratch\trace_1798114297139`):**
- First `vmp0` entry at `0x1496c2208` (block ~1150) was not the target functions: it is the VMP runtime's own initialization code in `vmp0`.
- Observed runtime behavior before stopping (all from `vmp0` callers `0x1496cxxxx`/`0x149a9xxxx`/`0x149abxxxx`):
  - anti-debug/anti-VM syscalls and checks (the same `TitanHide`, `NtQueryInformationProcess` classes 7/30, `NtCreateDebugObject`, `NtQueryObject`, `NtClose(0xDEADC0DE)`, `NtSetInformationThread`, `ZwDelayExecution`, CPUID leaf `0x40000000`, etc.);
  - a statically linked MSVC/UCRT CRT startup belonging to the VMP runtime: `GetSystemTimeAsFileTime`, `GetCurrentProcessId`, `GetCurrentThreadId`, `GetTickCount`, `QueryPerformanceCounter`, `HeapCreate`, `HeapSetInformation`, `EncodePointer`, `InitializeCriticalSectionAndSpinCount` ×14, `FlsAlloc/SetValue/GetValue`, `GetCommandLineA`, `GetEnvironmentStringsW`, `WideCharToMultiByte`, `GetStartupInfoA`, `GetStdHandle`, `GetCPInfo`, `GetStringTypeW`, `MultiByteToWideChar`, `LCMapStringW`, `GetLocaleInfoA`, `GetModuleFileNameA`, etc. (SSE/CRT strings in `vmp0`: "Microsoft Visual C++ Runtime Library", "Runtime Error!", etc.);
  - later VMP runtime thread-enumeration setup: `CreateToolhelp32Snapshot` and `Thread32First` (both defaulted in the emulator because unhandled), `GetSystemInfo`, `VirtualAlloc`, more heap/critical-section operations.
- The run halted at `unsupported instruction Movdqu_xmm_xmmm128 at 0x1496C0FC8` (RVA `0x96c0fc8`, `vmp0`) — an x86rc-emu ISA coverage limit, not a target-function observation. Last recorded event: block 1458.
- **No execution reached native `.text`, `0x1000`, or `0x4d37be0`; no behavior of either target function was directly observed.**

**Ocean (`out\Ocean_cont.log`, trace `scratch\trace_1798114495494`):**
- First `vmp0` entry at `0x14a30e208` (block ~1235); same pattern of VMP runtime checks (3× TF/CPUID single-step probes, `NtQuerySystemInformation` class 76 firmware tables with provider signatures `FIRM`/`RSMB`, `NtProtectVirtualMemory`, etc.) then CRT startup (GetSystemTimeAsFileTime, HeapCreate, EncodePointer, FLS, ..., `GetCommandLineA`).
- At block 1820, immediately after `GetCommandLineA` returned (caller `0x14a30dfef`), execution entered `.text` at VA `0x1434e099c` (RVA `0x34e099c`) and the continuation variant stopped. That address is **inside the middle of an instruction** in function `0x34e0970..0x34e09ed` (`48 8b 05 7a 58 9a 09` at `0x34e0997`), not a valid function entry; the `.text` function has no Go symbol name and is not an export. This is treated as an emulator/API-model artifact (a VMP runtime self-check/computed branch diverging under the emulator), **not** as the real OEP and not attributable to the target functions.
- **No execution reached `0x1000` or `0x49539b0`; no target-function behavior was observed.**

The continuation experiment therefore confirms two things only: (a) the first `vmp0` entry is VMP runtime/CRT/anti-debug initialization, not either target function; (b) directly devirtualizing the protected routines through the existing emulator would require extending x86rc-emu's ISA support and emulating much more of the VMP runtime/CRT — which the task explicitly excludes. Per scope, this line was stopped here and the static/source identification was used for behavior.

### 3.3 What the failed/partial emulation does *not* change

- It does not contradict the static identification: the 346-byte function's original symbol is fixed by the `.pdata`/scope table and the `SetUnhandledExceptionFilter` xref, both present in the restored dump's original `.rdata`/`.text`, independent of VMP runtime state.
- The `vmp0` code of the 346-byte function could in principle contain additional VMP runtime side effects; however its original prologue/unwind (346 bytes, no local EHANDLER, only pushes + 0x20 allocation) matches a normal C function, and VMP virtualization preserves original semantics.

---

## 4. Practical impact on a 1:1 clean-room Ocean replication

| Function | Is it application logic? | Can it be omitted / stubbed / native-reimplemented? | Confidence |
|---|---|---|---|
| `0x1000` = `WinMainCRTStartup` (virtualized) | No — compiler CRT entry wrapper. It is the boot entry flow that sets `__mingw_app_type = 1` and calls `__tmainCRTStartup` (`0x1020`), which eventually calls `main` (`0x91460`) | **Do not omit from the startup flow, but reimplement natively** (no need to reproduce VMP virtualization). Use standard mingw-w64 GUI CRT startup (`WinMainCRTStartup`), or a clean native equivalent: set the app-type global to 1 and call the reimplemented `__tmainCRTStartup`/CRT init. Stubbing it to `ret` would skip CRT/`main` and break the program. | High that it is the `WinMainCRTStartup` twin and startup entry; medium-high that `0x1000` specifically was the original PE entry (original AddressOfEntryPoint overwritten by VMP; inferred from GUI subsystem, twin identity, and VMP targeting it) |
| `0x4d37be0` / `0x49539b0` = `_gnu_exception_handler` | No — mingw-w64 CRT exception/signal/SEH glue | **Safely omit or stub** (`return EXCEPTION_CONTINUE_SEARCH`/0) for normal application behavior; it is never called on the normal path and has no app-data side effects. It only runs when an exception occurs in `mainCRTStartup`'s try range or when an unhandled Windows exception reaches the registered filter. For faithful exception/signal behavior, native-reimplement with standard mingw-w64 `_gnu_exception_handler` (public-domain source) rather than VMP's virtualized copy. | High (identity and normal-path non-invocation); exact exception-path behavior is based on canonical mingw-w64 source, not runtime-observed |

Additional implications for a clean-room build:
- The "protected function" pair is **not** Ocean's anti-cheat/scanner logic; it is the MinGW-w64 CRT startup wrapper and its exception handler. All 53 exports and all other Go/cgo functions remain native. No application-level function was found in these two protected regions.
- If the clean-room reproduction is built with standard mingw-w64 GCC + Go cgo (GUI subsystem), both functions appear naturally and correctly without any VMProtect layer: `WinMainCRTStartup` → `__tmainCRTStartup` → `main` (`0x91460`), and `_gnu_exception_handler` registered via `SetUnhandledExceptionFilter` and used as the `.seh_handler` filter.
- If not using MinGW CRT, replicate only the behavior needed: entry calls into CRT/app startup (and normal process exit); no requirement to emulate the VMP VM bytes or the protected SEH machinery for a functional 1:1 app replication.

---

## 5. Isolated-VM black-box testing: blocked, not performed

The task permitted isolated-VM observation only if static/tracing attempts could not determine behavior and only with a fresh snapshot, fully disabled networking, no host sharing, and no anti-debug/anti-VM evasion/patching. It could not be performed here:

- Hyper-V cmdlets are present (`Get-VM`, `New-VM`, `Checkpoint-VM`, `Start-VM`), and `vmms`/`vmcompute` services are running, but `Get-VM` and `Get-VMSwitch` both fail with **"You do not have the required permission to complete this task... VirtualizationException"**.
- `whoami /groups` shows the session is a filtered (non-elevated) administrator token: `BUILTIN\Administrators` is present but "Group used for deny only", integrity level **Medium Mandatory Level**.
- No VirtualBox/VMware/QEMU/virsh installation or VM files were found; `wsl.exe` exists but is a Linux environment, not a Windows-PE guest with snapshot/network isolation for these samples.
- No fresh isolated Windows VM, snapshot, image or management access is available to this session, and no native execution fallback was attempted.

Therefore no VM observations exist for this report. If a snapshot-capable isolated Windows VM is later provided, a minimal observation plan for these two routines would be: snapshot → no network adapters → run under an in-guest monitor that records API calls/exception activity at the CRT entry/filter (e.g., ETW/API monitor or a debugger only if permitted); verify whether OEP is `0x1000`, capture any calls to `SetUnhandledExceptionFilter`/`_gnu_exception_handler` and the normal startup API sequence; then optionally raise a controlled SEH exception in the startup try range to see the filter's signal conversion. That was not executed.

---

## 6. Evidence classification and limitations

**Strong static evidence (verified directly in dumps):**
- `.pdata` entries, sizes (`0x1e`, `0x15a`), identical unwind records, exact scope-table values and RVAs.
- `0x1020` contains `lea rcx, _gnu_exception_handler` at `0x1132` and `call [SetUnhandledExceptionFilter]` at `0x1139` (both samples); IAT slot confirmed in `out\*_vmplazy.exe.imports.json`.
- `0x13a0` native code writes 0 to the global used by `0x1020`'s `_set_app_type` decision; `0x1000` is its 30-byte twin with a `__C_specific_handler` scope relocated to `vmp0`.
- `0x1000` and `0x4d37be0`/`0x49539b0` bodies call into `vmp0`; target addresses listed above.
- MinGW-w64 source (`crtexe.c`, `crt_handler.c`) contains the exact wrapper layout, `.seh_handlerdata` scope structure, and `_gnu_exception_handler` symbol/usage.

**Source-level reconstruction (from bundled mingw-w64 source, not executed):**
- Exact `_gnu_exception_handler` switch/action logic and constants.
- Exact `WinMainCRTStartup`/`__tmainCRTStartup` flow and `main` call.

**Uncertain / not observed:**
- The original PE `AddressOfEntryPoint` is overwritten by VMP; `0x1000` is inferred with high (not absolute) confidence from GUI subsystem + `WinMainCRTStartup` twin.
- The exact mingw-w64 revision/constant set used to compile these binaries is not proven (Zig 0.13.0 source is a reference).
- No runtime/emulated execution ever reached the protected functions; behavior of `0x1000`/`0x4d37be0`/`0x49539b0` is not dynamically observed. Direct Unicorn runs failed due to uninitialized VMP runtime state; x86rc continuation stopped in VMP runtime CRT/SSE coverage before reaching them.
- Ocean's x86rc continuation diverted to a mid-instruction `.text` address at block 1820; cause not fully diagnosed (likely emulator/API-model divergence) and not interpreted as OEP.
- Isolated-VM testing unavailable (privilege/VM tooling blocker).

---

## 7. New/updated artifacts (under `ocean_reverse\VMP`)

| Path | Purpose |
|---|---|
| `PROTECTED_FUNCS.md` | this report |
| `analyze_protected_funcs.py` | parses `.pdata`, unwind info, scope tables, and xrefs for targets → `out\protected_funcs_static.json` |
| `go_symtab.py` | parses obfuscated Go `pclntab` in dumps (used to confirm original Go code bounds and `main` thunk) → `out\*_go_names.json` |
| `emu_protected.py`, `emu_protected_diag.py`, `emu_protected_regtrace.py` | focused Unicorn harness and diagnostics (static, non-native emulation) |
| `out\AntiSSTool_direct_emu.json`, `out\Ocean_direct_emu.json` | direct Unicorn harness outputs (failed at VMP runtime-state dependency) |
| `out\AntiSSTool_direct_emu.json` etc., `out\emu_filter_trace_anti.json` | earlier trace artifacts |
| `vmp-lazy-unpack-cont\` | local continuation variant of x86rc emulator (`run.rs` stops only on `.text`; `blocks.rs` logs API callers / defaults unsupported APIs; `api\common.rs` adds CRT-startup API models) |
| `out\AntiSSTool_cont.log`, `out\Ocean_cont.log` | continuation run logs |
| `summarize_continuation.py` → `out\AntiSSTool_continuation_summary.json`, `out\Ocean_continuation_summary.json`, `out\*_continuation_events.jsonl` | structured summaries/copies of the continuation traces |
| Reference source (not copied) | `<local-files>\volt-crack-master\volt-crack-master\tools\zig\zig-windows-x86_64-0.13.0\lib\libc\mingw\crt\crtexe.c`, `crt_handler.c` |
