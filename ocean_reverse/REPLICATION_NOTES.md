# Ocean / AntiSSTool replication constraints

- Any server-side component in our replication must be localhost-only.
- Bind mock services to 127.0.0.1 / ::1 only; never call external endpoints.
- No telemetry, authentication, licensing, update, or rule-fetch logic may reach the internet.
- Rules, configs, and responses should be stored locally and served by the localhost component.
- Recovered original endpoint `https://api.anticheat.ac/custom-gui/theme/%s` must not be contacted by the replica: bundle a local theme or serve the theme response from the localhost service only.
- Original embedded driver `Windows-Ice-Monitor` is for static analysis only; never execute it on the host and do not redistribute the original binary in the replica/repository without explicit approval.
- If protocol discovery is needed later, do it only in an isolated offline analysis environment; do not execute samples on the host or with external network access.
- Exact parity is limited to behavior and protocol details that can be recovered from static analysis or controlled offline observation.
- Isolated offline VM observation is approved for the two small VMP-protected functions only, when static/tracing analysis cannot determine their behavior:
  - never execute samples or dumps on the host;
  - VM must be freshly snapshotted with networking fully disabled and no host shares/clipboard;
  - no anti-debug/anti-VM/licensing/anti-cheat evasion or protection bypassing;
  - if protections block observation, record the limitation and stop.
- Replica UI must include a game-selection step before scanning:
  - Users can choose which game (or games) they want the detector to target;
  - The selected game(s) control which detection profiles, process/module rules, signatures, and scan modules run;
  - Support an explicit "All games" option plus single/multi-select as needed;
  - Selection is stored in the local config/database and reflected in scan results/metadata;
  - Game profiles are bundled locally or served only by the localhost service; never fetched from the internet.
  - The UI must make the active game selection obvious and allow changing it between scans without corrupting saved config.
- Replica must include a localhost-only website/dashboard that captures every bypass and cheat finding produced by the scanner:
  - Bind only to 127.0.0.1 / ::1; no external network exposure.
  - Receive/store reports from the replica scanner in a local SQLite database.
  - Record each finding with game target, detection name/category, severity, timestamp, process, file path, hash, evidence/details, and scan reference.
  - Provide list/search/filter views by game, detection type, severity, date, status, and scan; detail view for individual findings; export/delete controls.
  - Dashboard must work fully offline with local assets and no external CDN/telemetry.
  - Never upload findings or session data off-machine.

## Static network / sealed-rule findings (2026-12-25, final static pass)

Static-only IDA analysis of the `UAy9caHUbZ` network layer (details in
`deobf/IDA_NOTES.md`, "Replica parity session 4"):

- `Proof` / `Proof.func1` compute a hex HMAC proof using a key retrieved from the
  `itHPFP` guarded-secret library (`HnJbESvRD.Use` / `Pew5yIlC7` shielded buffers with
  TTL, freeze/melt, canary/debug checks).
- `Seal` -> `SealAAD`, `Post` -> `PostAAD` -> `SealAAD` + `eVOiY1Q`, `SealBytes`, and
  `PostSealedBody` implement an HMAC-authenticated, Base64/JSON HTTP form protocol over
  `net/http` (`PostForm`, `Head`, client Do, cookies, `Location`), `net/url`, and
  `crypto/tls` helpers. `Open` parses a `{int, base64-string}` JSON envelope and calls
  `tzm23HIyZv` (signed POST + HMAC compare + guarded key use).
- `OpenDetectionRuleLocked` performs `http.Head`/client requests with TLS, Base64, JSON,
  HMAC compare and guarded key material; it is reached through `OpenDetectionRule` from
  `ryzo10GO`, `Px6kWR`, `GRaaAz`, `JgTvca8i66A.LKBNKzeKfuh0`, `JgTvca8i66A.VnH_C92`, tying
  into the YARA-X compile call sites (`vJtYm8.nbbR3qXD9h.func3.func1`,
  `bXfcSV.U1HJ97zG.func2.func1`, etc.).
- URLs/routes, key seeds, and rule payloads are not present as plaintext in `.rdata`/
  `.data`; `cP32SFl`/`yNW6zcO`/`piFbOasLZ04`/`tvgHAkLQ5` compute runtime-derived table
  values and literal references in these functions are only 1-2 character fragments.
- Conclusion: exact original sealed YARA/Lua payloads, server endpoints, and keys are
  not recoverable by static-only analysis. Only isolated offline VM observation after
  key initialization (with a server-side session) could reveal more; per these
  constraints no sample was executed, no network was contacted, and no auth/remote-rule
  logic is implemented in the localhost-only replica.
- Boot-session scoping (2026-12-25): scans only inspect artifacts created/modified or logged during the current Windows boot; scan history/evidence/screenshots are cleared automatically on the next boot. All-time stores (PowerShell history, ShimCache, Amcache, SYSTEM/USBSTOR/Services registry, SRUM/ESE, Run keys) are skipped rather than surfacing pre-boot history. Rules/scripts/config/theme persist across boots.
