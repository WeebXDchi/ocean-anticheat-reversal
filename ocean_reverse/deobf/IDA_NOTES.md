# IDA session notes

Database opened: `ocean_reverse/VMP/out/Ocean_vmplazy.exe.i64` (unpacked analysis dump; static only, never executed).
Image base: `0x140000000`. Function count reported by IDA: `186,662`.

## Symbol annotation applied

`apply_go_symbols.py` was run through the IDA MCP `execute_python` tool against the
live IDB and the database was saved:

- renamed functions: **97,547**
- target-package functions commented with recovered roles: **42,603**
- RVAs not present as IDA functions: 3,576 (skipped)
- failed renames: 0

Examples now resolved inside IDA:
- `UAy9caHUbZ.(*H6ZOfn_V).OpenDetectionRule` @ `0xfeae20` → calls `OpenDetectionRuleLocked` @ `0x107d660`
- `tn2CYtuhG.(*CrcVn4iPC).ScanMem` @ `0x53ed40`
- `tn2CYtuhG.(*CrcVn4iPC).ScanFile` @ `0x53f140`
- `tn2CYtuhG.(*CrcVn4iPC).GetRules` @ `0x53dc60`
- `yU6_LG7y656.init` @ `0x163dbe0`
- `eYsm4lEQug3k.init` @ `0x11fb6a0`

These names/comments are now persisted in the IDB, so subsequent IDA navigation
and Hex-Rays decompilation show meaningful symbols instead of `sub_*`.

## Targeted decompilation checks (temporary outputs, not committed)

Hex-Rays decompiled successfully on the already-analyzed IDB:
- `OpenDetectionRule` — 433 bytes, small wrapper
- `OpenDetectionRuleLocked` — ~236 KB pseudocode (13.7 s)
- `UAy9caHUbZ.GRaaAz` — ~138 KB pseudocode (5.5 s)
- `JgTvca8i66A.LKBNKzeKfuh0` — ~224 KB pseudocode
- `yU6_LG7y656.init` and the YARA wrapper functions are available for fast
  targeted decompilation.

The large functions are Go SSA code with flattened/opaque control flow and
indirect dispatch, so the next step is to follow the recovered call graph
rather than trying to read one giant function top-to-bottom.

## Call-graph anchors found via IDA xrefs

- `OpenDetectionRuleLocked` is called from:
  - `OpenDetectionRule` (`0xfeae6e`)
  - `JgTvca8i66A.LKBNKzeKfuh0` (`0x1596ff9`)
- `OpenDetectionRule` is called from `UAy9caHUbZ.ryzo10GO`, `UAy9caHUbZ.Px6kWR`,
  `UAy9caHUbZ.GRaaAz` and internal helper sites.
- Classic YARA wrapper `tn2CYtuhG` (`(*CrcVn4iPC)`):
  - `GetRules` (`0x53dc60`) callers include `vJtYm8.LwK5j7sFh` (many call sites),
    `PEhVuBqkg8Zt._Lrww7`, `PEhVuBqkg8Zt.GfPkPdJEPPRE`
  - `ScanMem` (`0x53ed40`) callers include `PEhVuBqkg8Zt.yHjh31uA.func1`,
    `vJtYm8.vkUUtsy4.func1`, `bXfcSV.t5ZH0mezvZQ`
  - `ScanFile` (`0x53f140`) caller includes `vJtYm8.EX_1SR6IqVr.func2`
  - `RuleMatching` (`0x5439c0`) is invoked from the YARA wrapper family
- YARA-X package `eYsm4lEQug3k.init` @ `0x11fb6a0`; Lua host
  `yU6_LG7y656.init` @ `0x163dbe0`.

## Targeted reverse findings (session 2)

### Rule-open path
- `eYsm4lEQug3k.MqIeXYi` (`0x1203ea0`, 192 bytes) is a small compile helper:
  - calls `eYsm4lEQug3k.I30rWIF1czv` (source/string preparation)
  - `eYsm4lEQug3k.(*D_01fN).AddSource`
  - `eYsm4lEQug3k.(*D_01fN).Build`
- Its callers are rule-loading sites:
  - `PEhVuBqkg8Zt.GfPkPdJEPPRE` @ `0x1f95b15`
  - `vJtYm8.GhYukVuXIlw` @ `0x24a4b80`
  - `vJtYm8.jQ9neg_p` @ `0x24b0ee9`
  - `vJtYm8.CPxE9IctaB.func2.func1` @ `0x26276da`
  - `vJtYm8.nbbR3qXD9h.func3.func1` @ `0x265e9d2`
- `eYsm4lEQug3k` is the YARA-X Go binding: wrapper methods (`AddSource`, `NewNamespace`,
  `Scan`, `ScanFile`, `FastScan`, `SetModuleOutput`, `SlowestRules`, `MatchingRules`)
  call native library handles (`ScanFile`/`Scan` use `*EgumMzMWfXR`).

### Classic YARA wrapper (`tn2CYtuhG`)
- Uses CGo callbacks against libyara:
  - `_cgoexp_f3a84d164f30_compilerCallback`, `_includeCallback`, `_scanCallbackFunc`,
    `_memoryBlockFetch`, `_memoryBlockIteratorFirst/Next/Filesize`, `_freeCallback`
- `tn2CYtuhG.(*CrcVn4iPC).GetRules` walks a rule table and builds Go rule metadata;
  `tn2CYtuhG.(*OJOBdAyjFs).RuleMatching` collects identifier/namespace/tags/meta/string-match
  data into a 104-byte struct.
- External callers of classic `GetRules` are `vJtYm8.EkqGHw8bLhoi`,
  `vJtYm8.CPxE9IctaB.func3.func1`, `bXfcSV.U1HJ97zG.func1` (plus
  `PEhVuBqkg8Zt` variants), so both YARA classic and YARA-X are used in parallel
  by different scan functions.
- Callers of classic `ScanFile` include `vJtYm8.EX_1SR6IqVr.func2`;
  callers of `ScanMem` include `vJtYm8.vkUUtsy4.func1` and
  `PEhVuBqkg8Zt.yHjh31uA.func1`.

### Lua host (`yU6_LG7y656`)
- Built on golua/CGo with callbacks:
  `_cgoexp_d696b808bcd5_golua_callgofunction`, `_callgohook`, `_gchook`,
  `_callpanicfunction`, `_interface_index_callback`, `_interface_newindex_callback`.
- Exposes standard Lua 5.4 state methods (`OpenLibs`, `OpenBase/IO/Math/Package/String/Table/OS`,
  `OpenDebug`, `OpenCoroutine`, `DoString`, `DoFile`, `MustDoString`, `GetGlobal`, `SetGlobal`,
  `CallMeta`, `RawGeti`, `RawSeti`, `Insert`, `Remove`, `Replace`, `GC`, `Yield`, `Resume`, etc.).
- Cross-package xrefs show the Lua state API is used heavily from
  `sRw3H4rRVief` (memory/scan orchestration) and helper packages, consistent with
  scriptable detection checks. No plaintext Lua scripts are embedded in the dump's
  readable string regions.

### Rule-open/sealed layer (`UAy9caHUbZ`)
- `OpenDetectionRuleLocked` calls a large mix of `B7f4eT8ub` (net/http),
  `HZArv9EBMiI` (crypto/tls), `Ga167U` (encoding/padding helpers), `HDelrS` (net/url),
  `rOiRan8D2Mz` (bytes buffers), plus `Post`/`PostSealedBody` helpers.
- `UAy9caHUbZ.ryzo10GO`, `Px6kWR`, `GRaaAz` call `OpenDetectionRule` alongside
  `Post`, `PostSealedBody`, `Seal`, `SealAAD` and TLS/session helpers.
- **Conclusion (strong inference):** detection rules are sealed/decompressed through
  the HTTP/session layer (server-delivered or session-unsealed), not stored as plaintext
  YARA/Lua payloads in `.rdata`. Exact original rule text requires the server-side
  sealed payload/key; for the localhost replica the correct clean-room path is a local
  YARA-compatible engine + local Lua runtime with our own bundled rules/scripts.

### Lua memory/detection host API (session 3)

`sRw3H4rRVief` is the Lua-facing detection/memory scanner host (not just a page-table
parser). `sRw3H4rRVief.bjvEt5a5tE` (`0x180b760`) builds a Lua table with Go function
closures and string fields recovered from the annotated disassembly:

| Field | Evidence | Meaning |
|---|---|---|
| `close` | `0x4aaec63` len 5 | close current process/memory handle |
| `pid` | `0x4aad70b` len 3 | target PID |
| `reads` | `0x4aaf041` len 5 | bulk read operations |
| `modules` | `0x4ab22c7` len 7 | enumerate modules |
| `module` | `0x4ab05a5` len 6 | lookup/access a module |
| *(field 6)* | indirect decoder, len 0x11 | unresolved yet |
| *(field 7)* | indirect decoder, len 0x35b3? (runtime) | unresolved yet |
| `regions` | `0x4ab2273` len 7 | enumerate memory regions |
| `export` | `0x4ab05ab` len 6 | resolve exported symbol |
| `u8` / `u16` / `u32` / `i32` / `u64` | `0x4aad1e6`, `0x4aad720`, `0x4aad723`, `0x4aad726`, `0x4aad729` | typed memory reads |
| `cstr` | `0x4aae010` len 4 | read null-terminated string |
| `read` | `0x4aaf041` len 4 | memory read helper |
| *(field 17)* | indirect decoder, len 0x30 | unresolved yet |
| `sleep` | `0x766ecc8`? (resolved label at `0x4aa...`) len 5 | delay/yield helper |

- `sRw3H4rRVief.go09lU2Kg2k` (`0x17b9140`) builds another Lua table (likely one module/
  region/entry) with string fields at `0x144AAD6DE`+ etc. (e.g. `off...`, `op...`,
  `max...`) and numeric/string/boolean fields plus `RawSeti`.
- Standard Lua entry points are used from this host: `OpenLibs`, `CreateTable`,
  `PushGoFunction`, `PushGoClosure`, `PushGoStruct`, `SetField`, `RawSeti`, `DoString`,
  `MustDoString`, `DoFile`, `GetGlobal`, `SetGlobal`.

This gives us the concrete custom script API to reproduce locally for Lua detection
scripts (process memory reads, module/region/export enumeration, typed reads and flag
submission).

## Next targets

1. Implement the local YARA/YARA-X-compatible scanner subset and Lua 5.4 script host
   (local `rules/` and `scripts/` under the replica state directory; no network).
2. Use `sRw3H4rRVief` Lua table builders and the Lua closures (`bjvEt5a5tE.func1..func19`)
   to finish the custom Lua host API surface.
3. Use `kskYBzy_chvR`, `i4oJ5O`, `cQUcgNc`, `pSHGtrx`, `EVWteO` method tables to drive
   clean-room USN/MFT/EVTX/ESE/resource parser work.

Useful offline helpers when IDA is busy:
- `python ocean_reverse/deobf/annot_disasm.py --search <name>`
- `python ocean_reverse/deobf/annot_disasm.py --func <name> --out tmp.asm`

## Replica parity session 4 (2026-12-25)

No new IDA decompilation was required for the local parity pass; the annotated IDB
(`Ocean_vmplazy.exe.i64`) remains saved with Go symbols/role comments from session 3.

- Recovered rule/Lua surfaces implemented clean-room in `replica/`:
  - `UAy9caHUbZ.OpenDetectionRuleLocked` sealed/server-delivered rule path -> local
    YARA-compatible engine (`yara_engine.*`) with 14 built-ins + local `rules/*.yar|*.yara`
    (regex, hex, modifiers, `filesize`, typed reads, counts, `at`/`in`, set quantifiers,
    wildcard selectors). Original payloads remain unavailable offline.
  - `sRw3H4rRVief` Lua memory host -> Lua 5.4.7 sandbox (`lua_engine.*`, vendored
    `third_party/lua54`) with `scan.memory` handle (`pid`,`close`,`read`/`reads`,`cstr`,
    `u8/u16/u32/i32/u64`,`modules`,`module`,`regions`,`export`,`sleep`) and `scan.flag`/
    `activity`/`log`/file helpers. Export resolution now fixes the `ReadRemoteString`
    duplicate-prefix bug and follows PE forwarder exports (`DLL.Func`, up to depth 8).
  - `sRw3H4rRVief.go09lU2Kg2k` per-module/region table shape -> `modules()`/`regions()`
    entries (`name`,`path`,`base`,`size`; `base`,`size`,`state`,`protect`,`type`).
- Recovered YARA/Lua host internals also informed the local volume/registry parsers:
  USN/MFT (`disk_forensics.*`), regf Amcache/SYSTEM/SRUM (`registry_forensics.*`),
  EVTX/WMI (`system_forensics.*`), PE analyzer (`pe_analyzer.*`), memory scanner
  (`memory_scanner.*`), and expanded game/Java/X-Ray checks (`game_scanners.*`).
- Two/three indirect-decoder fields on the `sRw3H4rRVief.bjvEt5a5tE` table remain
  unresolved; the replica exposes the confirmed fields plus `module`/`regions` helpers.
- **Network / sealed-rule phase (final static pass, 2026-12-25):** targeted IDA
  decompilation/call-graph analysis was run on the network layer in the saved GUI DB:
  - `Seal` (`0xfea940`) is a thin wrapper for `SealAAD` (`0x103f6e0`); `PostAAD`
    (`0xfeacc0`) = `SealAAD` + `eVOiY1Q` (`0x106e900`); `Post` (`0x105a780`) calls
    `PostAAD`; `PostSealedBody` is at `0x1065580`; `Open` at `0xfea9a0`; `Proof` at
    `0xfea800` with `Proof.func1` at `0x111dbc0`.
  - `Proof.func1` calls HMAC (`UCO5qXAx.B1YaYdJd` -> `crypto_internal_fips140_hmac.New`,
    `UCO5qXAx.AveasN` = constant-time compare) and hex-encodes with
    `0123456789abcdef`. `Proof` obtains key material through
    `itHPFP.(*HnJbESvRD).Use` (`0xd338e0`), a custom guarded-secret library
    (`itHPFP.(*Pew5yIlC7)` has `SetTTL`/`Freeze`/`Melt`/`Shield`/`Unshield`/`VerifyCanary`/
    `Seal`/`Destroy`; `Open`/`Use`/`Reseal`/`IsAlive`/`Size`; canary/debug checks that
    `gopanic` if tampered with).
  - `SealAAD`/`SealBytes`/`Post`/`PostSealedBody`/`nP2nAtH8q` use `encoding/base64`
    (`Ga167U`), `encoding/json` (`xonfexfzAh`), `net/http` (`B7f4eT8ub`: `PostForm`,
    `Head`, `DefaultTransport`/client Do, `http.Response.Location`/`Cookies`),
    `net/url` (`HDelrS`), `crypto/tls` helpers (`HZArv9EBMiI`, e.g. cipher-suite lookup,
    TLS config cloning), HMAC New/Equal, and `itHPFP` guarded buffers. `eVOiY1Q` handles
    HTTP response cookies, redirects (`Location`), request metadata, and cookie/state
    updates (`cP32SFl`). The "sealed body" design is therefore an HMAC-authenticated,
    Base64/JSON HTTP form protocol with protected local keys, not an in-binary embedded
    rule container.
  - `Open` unmarshals a JSON envelope (`{int, string}`), Base64-decodes the string, and
    calls `tzm23HIyZv` (`0x10332e0`), which combines `http.PostForm`/`DefaultTransport`,
    URL parsing, TLS helpers, HMAC compare, guarded-key `Use/IsAlive`, and `cP32SFl`.
  - `OpenDetectionRuleLocked` (`0x107d660`, 61 KB / 10.5k instructions) calls `http.Head`
    (`B7f4eT8ub.O27QLoaZc`), `http` client/Do and TLS config helpers, Base64 decode,
    HMAC New/Equal, `json`/`time`, `itHPFP` guarded buffers (`NA0azC`, `Freeze`, `Use`,
    `IsAlive`), and `cP32SFl`. Callers: `OpenDetectionRule` (`0xfeae20`) and
    `JgTvca8i66A.LKBNKzeKfuh0` (`0x158ca40`, central rule/workflow helper called by ~30
    `vJtYm8`/`PEhVuBqkg8Zt`/`bXfcSV`/`V6WV1A` scanners); `OpenDetectionRule` callers:
    `ryzo10GO` (`0x101a8c0`), `Px6kWR` (`0x108c520`, called from YARA-X compile call
    sites such as `vJtYm8.nbbR3qXD9h.func3.func1` and `bXfcSV.U1HJ97zG.func2.func1`),
    `GRaaAz` (`0x10943e0`), `JgTvca8i66A.LKBNKzeKfuh0`, `JgTvca8i66A.VnH_C92`.
  - Server URLs/routes, key seed bytes and rule payloads are **not recoverable from
    plaintext `.rdata`/`.data`**: literal references in these functions are only 1-2
    character fragments (`'('`, `' '`, `'e'`, `'8e'`) because literals are obfuscated;
    `cP32SFl` (`0x109b3a0`, 21-entry runtime table `qword_14807DD20`) is computed through
    `yNW6zcO`/`piFbOasLZ04`/`tvgHAkLQ5` (XOR-masked globals, runtime-derived values,
    dynamic type/table initialization), and `itHPFP` keys are runtime-derived/guarded.
    No hardcoded rule/Lua source or API base URL exists; only the separately decoded
    theme endpoint `https://api.anticheat.ac/custom-gui/theme/%s` was ever plaintext.
  - **Conclusion:** exact server protocol/auth/sealed-rule content requires server-side
    keys/session and/or dynamic capture in an isolated offline VM after keys are
    initialized; it is not recoverable by static-only analysis. Per constraints, no
    sample execution, host network, or external server contact was attempted. The
    replica therefore remains localhost-only with local YARA/Lua rules/scripts, no auth
    or remote rule fetch. This is the documented parity boundary for the network phase.
- Replica verification snapshot (boot-session + false-positive hardening update):
  `build/Ocean.exe` 1,628,160 bytes, SHA-256
  `53EAFC21F99DDF0903239DC539EA84E0D1B418A618CD1CCA6EBDE995E3A35BBB`;
  RCDATA 101 = 87,923 bytes matching `web/index.html` SHA-256
  `e08a03580211c2bed526633765a496bfdeba65b0fc095d680fd28fb093cdddbe`.
  Host selftest: 8 findings / 734 activity rows (~1.04 s), Memory findings 0
  (RWX info only), benign Defender 5007 changes 0, pre-boot files/ShimCache/
  PowerShell history absent; isolated boot-scope test: 16 findings (old
  2005-dated artifacts absent, current-boot artifacts detected, no duplicate
  resource-pack findings); same-boot second run kept `Scans=2`; simulated reboot
  reset DB/screenshots to scan #1 and rewrote `boot-session.txt`; rules/scripts
  preserved. See `replica/README.md` and `STATUS.md` for details.
