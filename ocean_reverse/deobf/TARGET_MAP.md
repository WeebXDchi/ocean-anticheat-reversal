# Ocean reversing — target map

Generated offline from recovered pclntab/app symbol TSVs; no binary execution.

- Recovered Go functions: **101,123**
- App-core symbols with roles: **52,337**

## Priority packages

| Package | Role | Functions |
|---|---|---:|
| `UAy9caHUbZ` | HTTP session / sealed request layer + rule-open functions | 2711 |
| `tn2CYtuhG` | YARA classic wrapper | 446 |
| `eYsm4lEQug3k` | YARA-X wrapper | 248 |
| `yU6_LG7y656` | Lua runtime host (golua) | 347 |
| `kskYBzy_chvR` | ESE/JET database parser | 769 |
| `i4oJ5O` | Registry hive parser | 383 |
| `cQUcgNc` | ShimCache parser | 62 |
| `pSHGtrx` | NTFS / MFT parser | 1124 |
| `EVWteO` | EVTX event-log parser | 472 |
| `sRw3H4rRVief` | Process-memory / page-table scanning engine | 6647 |
| `vJtYm8` | Scanner workflow / session / SQLite layer | 9207 |
| `S9E4iM4` | Anti-VM / anti-sandbox checks | 755 |
| `PEhVuBqkg8Zt` | Hardware / boot / TPM / BitLocker / Windows Update | 5193 |
| `QaD5eK5_da` | Minecraft / Java cheat scanner | 4190 |
| `gKUdZHIZpX` | Minecraft mod/cheat scanner | 3243 |
| `GhcZ9t` | Java/JVM process/class scanner | 2723 |
| `ky4aEt` | Java/JVM process/class scanner | 2067 |
| `sr0E9n3` | Java/JVM class scanner | 1283 |
| `ybs37etF` | Game process/path fingerprinting | 389 |
| `gFSdKuVX` | Theme/state helper | 339 |
| `JgTvca8i66A` | Scanner/session workflow | 810 |

## Key functions in priority packages

### `UAy9caHUbZ` — HTTP session / sealed request layer + rule-open functions

- total functions: **2711**, keyword hits: **24** (showing 24)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0xf92cc0` | `0xa0` | `UAy9caHUbZ.kHIRan0bJg0Y` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0xfdc0c0` | `0x240` | `UAy9caHUbZ.tEvTLm` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0xfdd2c0` | `0x1c0` | `UAy9caHUbZ.e5l9q_eSeyAJ` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0xfea800` | `0xe0` | `UAy9caHUbZ.(*H6ZOfn_V).Proof` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0xfea940` | `0x60` | `UAy9caHUbZ.(*H6ZOfn_V).Seal` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0xfea9a0` | `0x320` | `UAy9caHUbZ.(*H6ZOfn_V).Open` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0xfeae20` | `0x1e0` | `UAy9caHUbZ.(*H6ZOfn_V).OpenDetectionRule` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0x103f6e0` | `0x10120` | `UAy9caHUbZ.(*H6ZOfn_V).SealAAD` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0x104f800` | `0xaf80` | `UAy9caHUbZ.(*H6ZOfn_V).SealBytes` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0x1065580` | `0x9380` | `UAy9caHUbZ.(*H6ZOfn_V).PostSealedBody` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0x107d660` | `0xeec0` | `UAy9caHUbZ.(*H6ZOfn_V).OpenDetectionRuleLocked` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0x10ac560` | `0xa0` | `UAy9caHUbZ.l5FHCjAR` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0x10c3de0` | `0xa0` | `UAy9caHUbZ.adyevTh_` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0x10c7ec0` | `0xa0` | `UAy9caHUbZ.sAMftB` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0x1106f00` | `0x240` | `UAy9caHUbZ.iYxLetmoD10Z` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0x111dbc0` | `0x1c0` | `UAy9caHUbZ.(*H6ZOfn_V).Proof.func1` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0x111dd80` | `0x40` | `UAy9caHUbZ.(*H6ZOfn_V).Open.deferwrap2` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0x111ddc0` | `0x40` | `UAy9caHUbZ.(*H6ZOfn_V).Open.deferwrap1` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0x111de00` | `0x40` | `UAy9caHUbZ.(*H6ZOfn_V).OpenDetectionRule.deferwrap1` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0x11458e0` | `0x40` | `UAy9caHUbZ.(*H6ZOfn_V).SealAAD.deferwrap1` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0x1145960` | `0x6900` | `UAy9caHUbZ.(*H6ZOfn_V).OpenDetectionRuleLocked.func1.func1` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0x114c260` | `0x10760` | `UAy9caHUbZ.(*H6ZOfn_V).OpenDetectionRuleLocked.func2.func1` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0x115c9c0` | `0x40` | `UAy9caHUbZ.(*H6ZOfn_V).OpenDetectionRuleLocked.func2.func1.deferwrap2` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |
| `0x115ca00` | `0x40` | `UAy9caHUbZ.(*H6ZOfn_V).OpenDetectionRuleLocked.func2.func1.deferwrap1` | HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open) |

### `tn2CYtuhG` — YARA classic wrapper

- total functions: **446**, keyword hits: **31** (showing 31)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x526820` | `0x220` | `tn2CYtuhG.(*IAYqJ5I).GetRules` |  |
| `0x52c8c0` | `0x180` | `tn2CYtuhG.iluAWJV1C` |  |
| `0x53dc60` | `0x2a0` | `tn2CYtuhG.(*CrcVn4iPC).GetRules` |  |
| `0x53ed40` | `0x400` | `tn2CYtuhG.(*CrcVn4iPC).ScanMem` |  |
| `0x53f140` | `0x3e0` | `tn2CYtuhG.(*CrcVn4iPC).ScanFile` |  |
| `0x53f520` | `0x380` | `tn2CYtuhG.(*CrcVn4iPC).ScanFileDescriptor` |  |
| `0x53f8a0` | `0x380` | `tn2CYtuhG.(*CrcVn4iPC).ScanProc` |  |
| `0x53fc20` | `0x4a0` | `tn2CYtuhG.(*CrcVn4iPC).ScanMemBlocks` |  |
| `0x5439c0` | `0x280` | `tn2CYtuhG.(*OJOBdAyjFs).RuleMatching` |  |
| `0x545780` | `0x200` | `tn2CYtuhG.(*OCY9wg7cF6).ScanMem` |  |
| `0x545980` | `0x220` | `tn2CYtuhG.(*OCY9wg7cF6).ScanFile` |  |
| `0x545ba0` | `0x1a0` | `tn2CYtuhG.(*OCY9wg7cF6).ScanFileDescriptor` |  |
| `0x545d40` | `0x1a0` | `tn2CYtuhG.(*OCY9wg7cF6).ScanProc` |  |
| `0x545ee0` | `0x2e0` | `tn2CYtuhG.(*OCY9wg7cF6).ScanMemBlocks` |  |
| `0x5461c0` | `0x100` | `tn2CYtuhG.(*OCY9wg7cF6).GetLastErrorRule` |  |
| `0x5465a0` | `0x60` | `tn2CYtuhG.(*OCY9wg7cF6).ResetProfilingInfo` |  |
| `0x549de0` | `0x40` | `tn2CYtuhG.(*CrcVn4iPC).ScanMem.deferwrap1` |  |
| `0x549e20` | `0x40` | `tn2CYtuhG.(*CrcVn4iPC).ScanFile.deferwrap1` |  |
| `0x549e60` | `0x60` | `tn2CYtuhG.(*CrcVn4iPC).ScanFile.func1.func1` |  |
| `0x549ec0` | `0x40` | `tn2CYtuhG.(*CrcVn4iPC).ScanFileDescriptor.deferwrap1` |  |
| `0x549f00` | `0x40` | `tn2CYtuhG.(*CrcVn4iPC).ScanProc.deferwrap1` |  |
| `0x549f40` | `0x40` | `tn2CYtuhG.(*CrcVn4iPC).ScanMemBlocks.deferwrap3` |  |
| `0x549f80` | `0x40` | `tn2CYtuhG.(*CrcVn4iPC).ScanMemBlocks.deferwrap2` |  |
| `0x549fc0` | `0x60` | `tn2CYtuhG.(*CrcVn4iPC).ScanMemBlocks.func1.func1` |  |
| `0x54a020` | `0x40` | `tn2CYtuhG.(*CrcVn4iPC).ScanMemBlocks.deferwrap1` |  |
| `0x54a2a0` | `0x60` | `tn2CYtuhG.(*OCY9wg7cF6).ScanFile.func1.func1` |  |
| `0x54a300` | `0x40` | `tn2CYtuhG.(*OCY9wg7cF6).ScanMemBlocks.deferwrap2` |  |
| `0x54a340` | `0x60` | `tn2CYtuhG.(*OCY9wg7cF6).ScanMemBlocks.func1.func1` |  |
| `0x54a3a0` | `0x40` | `tn2CYtuhG.(*OCY9wg7cF6).ScanMemBlocks.deferwrap1` |  |
| `0x54ac60` | `0xc0` | `tn2CYtuhG.j5AQACZ0I.RuleMatching` |  |
| `0x54ad20` | `0x20` | `tn2CYtuhG.(*j5AQACZ0I).RuleMatching` |  |

### `eYsm4lEQug3k` — YARA-X wrapper

- total functions: **248**, keyword hits: **14** (showing 14)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x12041c0` | `0x100` | `eYsm4lEQug3k.(*GmKj7kXYz7).Scan` |  |
| `0x120a2c0` | `0x20` | `eYsm4lEQug3k.Z2uNZt_v.MatchingRules` |  |
| `0x120a6a0` | `0xa0` | `eYsm4lEQug3k.(*EgumMzMWfXR).FastScan` |  |
| `0x120b1c0` | `0x2a0` | `eYsm4lEQug3k.(*EgumMzMWfXR).SetModuleOutput` |  |
| `0x120b460` | `0x380` | `eYsm4lEQug3k.(*EgumMzMWfXR).Scan` |  |
| `0x120b7e0` | `0x3c0` | `eYsm4lEQug3k.(*EgumMzMWfXR).ScanFile` |  |
| `0x120bde0` | `0x280` | `eYsm4lEQug3k.(*EgumMzMWfXR).SlowestRules` |  |
| `0x120ede0` | `0x40` | `eYsm4lEQug3k.(*GmKj7kXYz7).Scan.deferwrap1` |  |
| `0x120f120` | `0x60` | `eYsm4lEQug3k.(*EgumMzMWfXR).SetModuleOutput.func1.func1` |  |
| `0x120f180` | `0x80` | `eYsm4lEQug3k.(*EgumMzMWfXR).Scan.func1` |  |
| `0x120f200` | `0x80` | `eYsm4lEQug3k.(*EgumMzMWfXR).ScanFile.func2` |  |
| `0x120f280` | `0x60` | `eYsm4lEQug3k.(*EgumMzMWfXR).ScanFile.func1.func1` |  |
| `0x120f2e0` | `0x40` | `eYsm4lEQug3k.(*EgumMzMWfXR).SlowestRules.deferwrap1` |  |
| `0x120f980` | `0x20` | `eYsm4lEQug3k.(*Z2uNZt_v).MatchingRules` |  |

### `yU6_LG7y656` — Lua runtime host (golua)

- total functions: **347**, keyword hits: **11** (showing 11)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x1641620` | `0x120` | `yU6_LG7y656.fraNLpiCrj` |  |
| `0x164aa00` | `0x80` | `yU6_LG7y656.(*VdBPWPWS09).OpenDebug` |  |
| `0x164aa80` | `0x80` | `yU6_LG7y656.(*VdBPWPWS09).OpenCoroutine` |  |
| `0x164d080` | `0xc0` | `yU6_LG7y656.(*VdBPWPWS09).OpenLibs` |  |
| `0x1651d00` | `0x80` | `yU6_LG7y656.(*VdBPWPWS09).OpenBase` |  |
| `0x1651d80` | `0x80` | `yU6_LG7y656.(*VdBPWPWS09).OpenIO` |  |
| `0x1651e00` | `0x80` | `yU6_LG7y656.(*VdBPWPWS09).OpenMath` |  |
| `0x1651e80` | `0x80` | `yU6_LG7y656.(*VdBPWPWS09).OpenPackage` |  |
| `0x1651f00` | `0x80` | `yU6_LG7y656.(*VdBPWPWS09).OpenString` |  |
| `0x1651f80` | `0x80` | `yU6_LG7y656.(*VdBPWPWS09).OpenTable` |  |
| `0x1652000` | `0x80` | `yU6_LG7y656.(*VdBPWPWS09).OpenOS` |  |

### `kskYBzy_chvR` — ESE/JET database parser

- total functions: **769**, keyword hits: **56** (showing 56)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x211efc0` | `0xa0` | `kskYBzy_chvR.dDrAnLQ` |  |
| `0x2126900` | `0x2a0` | `kskYBzy_chvR.(*MS4VpPu_EYY).GetPage` |  |
| `0x2126ba0` | `0x40` | `kskYBzy_chvR.(*MS4VpPu_EYY).IsSmallPage` |  |
| `0x2126c40` | `0x40` | `kskYBzy_chvR.(*MS4VpPu_EYY).IsExtendedPageRevision` |  |
| `0x212af80` | `0xe0` | `kskYBzy_chvR.(*IXnQbljFPs).ESENT_BRANCH_ENTRY` |  |
| `0x212b060` | `0xe0` | `kskYBzy_chvR.(*IXnQbljFPs).ESENT_BRANCH_HEADER` |  |
| `0x212b140` | `0xe0` | `kskYBzy_chvR.(*IXnQbljFPs).ESENT_CATALOG_DATA_DEFINITION_ENTRY` |  |
| `0x212b220` | `0xe0` | `kskYBzy_chvR.(*IXnQbljFPs).ESENT_DATA_DEFINITION_HEADER` |  |
| `0x212b300` | `0xe0` | `kskYBzy_chvR.(*IXnQbljFPs).ESENT_INDEX_ENTRY` |  |
| `0x212b3e0` | `0xe0` | `kskYBzy_chvR.(*IXnQbljFPs).ESENT_LEAF_ENTRY` |  |
| `0x212b4c0` | `0xe0` | `kskYBzy_chvR.(*IXnQbljFPs).ESENT_LEAF_HEADER` |  |
| `0x212b5a0` | `0xe0` | `kskYBzy_chvR.(*IXnQbljFPs).ESENT_ROOT_HEADER` |  |
| `0x212b680` | `0xe0` | `kskYBzy_chvR.(*IXnQbljFPs).ESENT_SPACE_TREE_ENTRY` |  |
| `0x212b760` | `0xe0` | `kskYBzy_chvR.(*IXnQbljFPs).ESENT_SPACE_TREE_HEADER` |  |
| `0x212ba00` | `0xe0` | `kskYBzy_chvR.(*IXnQbljFPs).JET_LOGTIME` |  |
| `0x212bae0` | `0xe0` | `kskYBzy_chvR.(*IXnQbljFPs).JET_SIGNATURE` |  |
| `0x212bf40` | `0xe0` | `kskYBzy_chvR.(*IXnQbljFPs).PageHeader_` |  |
| `0x212c7a0` | `0x60` | `kskYBzy_chvR.(*HDPvPCrVf).CodePage` |  |
| `0x212cca0` | `0x60` | `kskYBzy_chvR.(*ZTZafnL).FatherDataPageNumber` |  |
| `0x212d240` | `0x60` | `kskYBzy_chvR.(*Cn_zvFpL).FatherDataPageNumber` |  |
| `0x212d360` | `0x60` | `kskYBzy_chvR.(*Cn_zvFpL).InitialNumberOfPages` |  |
| `0x212d7e0` | `0x60` | `kskYBzy_chvR.(*IR38juea).FatherDataPageNumber` |  |
| `0x212df60` | `0x60` | `kskYBzy_chvR.(*Q6_klUX).LocalPageKeySize` |  |
| `0x212e180` | `0x60` | `kskYBzy_chvR.(*Na4kchxp_du).CommonPageKey` |  |
| `0x212f680` | `0x60` | `kskYBzy_chvR.(*SdMj1KJW_C0).RecordPageKey` |  |
| `0x212f8a0` | `0x60` | `kskYBzy_chvR.(*YJlRa7XMB).CommonPageKeySize` |  |
| `0x212f900` | `0x80` | `kskYBzy_chvR.(*YJlRa7XMB).LocalPageKeySize` |  |
| `0x212fc00` | `0x60` | `kskYBzy_chvR.(*Bw6nZO).CommonPageKey` |  |
| `0x212fe20` | `0x60` | `kskYBzy_chvR.(*CCmb_1RkKjr).InitialNumberOfPages` |  |
| `0x2130020` | `0x60` | `kskYBzy_chvR.(*CCmb_1RkKjr).SpaceTreePageNumber` |  |
| `0x2130500` | `0x60` | `kskYBzy_chvR.(*V_3FHWnxgH).PageKeySize` |  |
| `0x2130560` | `0x60` | `kskYBzy_chvR.(*V_3FHWnxgH).LastPageNumber` |  |
| `0x21305c0` | `0x60` | `kskYBzy_chvR.(*V_3FHWnxgH).NumberOfPages` |  |
| `0x2130ee0` | `0x60` | `kskYBzy_chvR.(*WbOrqERnilJZ).PageSize` |  |
| `0x2133800` | `0xe0` | `kskYBzy_chvR.(*J89AXCIld9).LastModified` |  |
| `0x21338e0` | `0x60` | `kskYBzy_chvR.(*J89AXCIld9).PreviousPageNumber` |  |
| `0x2133940` | `0x60` | `kskYBzy_chvR.(*J89AXCIld9).NextPageNumber` |  |
| `0x21339a0` | `0x60` | `kskYBzy_chvR.(*J89AXCIld9).FatherPage` |  |
| `0x2133ac0` | `0x60` | `kskYBzy_chvR.(*J89AXCIld9).AvailablePageTag` |  |
| `0x2135800` | `0xa0` | `kskYBzy_chvR.JarbR2geOM` |  |
| `0x213bec0` | `0x1c0` | `kskYBzy_chvR.zmODVJ` |  |
| `0x2156940` | `0xc0` | `kskYBzy_chvR.(*HrDM24nTF).ValueOffsetInPage` |  |
| `0x2157500` | `0x60` | `kskYBzy_chvR.(*KGIrpSDKE4n).IsBranch` |  |
| `0x2158b00` | `0xa0` | `kskYBzy_chvR.(*Q6_klUX).ChildPageNumber` |  |
| `0x215a480` | `0xa0` | `kskYBzy_chvR.st9ei_luAfmX` |  |
| `0x215e460` | `0xa0` | `kskYBzy_chvR.bUsneb` |  |
| `0x2160be0` | `0x80` | `kskYBzy_chvR.KGIrpSDKE4n.AvailablePageTag` |  |
| `0x2160c60` | `0x60` | `kskYBzy_chvR.(*KGIrpSDKE4n).AvailablePageTag` |  |
| `0x2160d40` | `0x80` | `kskYBzy_chvR.KGIrpSDKE4n.FatherPage` |  |
| `0x2160dc0` | `0x60` | `kskYBzy_chvR.(*KGIrpSDKE4n).FatherPage` |  |
| `0x2160ea0` | `0x120` | `kskYBzy_chvR.KGIrpSDKE4n.LastModified` |  |
| `0x2160fc0` | `0xe0` | `kskYBzy_chvR.(*KGIrpSDKE4n).LastModified` |  |
| `0x21610a0` | `0x80` | `kskYBzy_chvR.KGIrpSDKE4n.NextPageNumber` |  |
| `0x2161120` | `0x60` | `kskYBzy_chvR.(*KGIrpSDKE4n).NextPageNumber` |  |
| `0x2161180` | `0x80` | `kskYBzy_chvR.KGIrpSDKE4n.PreviousPageNumber` |  |
| `0x2161200` | `0x60` | `kskYBzy_chvR.(*KGIrpSDKE4n).PreviousPageNumber` |  |

### `i4oJ5O` — Registry hive parser

- total functions: **383**, keyword hits: **18** (showing 18)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x90ea80` | `0x100` | `i4oJ5O.(*NOoCVHhm).HiveBin` |  |
| `0x9144a0` | `0x360` | `i4oJ5O.FaPXv1ZgaMY.GetDirtyPages` |  |
| `0x916220` | `0x200` | `i4oJ5O.(*OdV_ZA).OpenKey` |  |
| `0x9166e0` | `0x200` | `i4oJ5O.jaRnzoYo` |  |
| `0x91bc00` | `0xe0` | `i4oJ5O.(*UuKqyd).HIVE_DIRTY_PAGE_REF` |  |
| `0x91bce0` | `0xe0` | `i4oJ5O.(*UuKqyd).HIVE_LOG_ENTRY` |  |
| `0x91c860` | `0x60` | `i4oJ5O.(*SPoua_lZ).PageOffset` |  |
| `0x91c8c0` | `0x60` | `i4oJ5O.(*SPoua_lZ).PageSize` |  |
| `0x91cae0` | `0x60` | `i4oJ5O.(*FaPXv1ZgaMY).HiveBinsDataSize` |  |
| `0x91cb40` | `0x60` | `i4oJ5O.(*FaPXv1ZgaMY).DirtyPagesCount` |  |
| `0x91cc60` | `0x240` | `i4oJ5O.(*FaPXv1ZgaMY).DirtyPageRefs` |  |
| `0x91d600` | `0x100` | `i4oJ5O.(*OZFatBwG).ChildHiveReference` |  |
| `0x91e9a0` | `0x80` | `i4oJ5O.(*NOoCVHhm).Reserved1` |  |
| `0x91ea20` | `0x80` | `i4oJ5O.(*NOoCVHhm).Reserved2` |  |
| `0x91efa0` | `0x60` | `i4oJ5O.(*NOoCVHhm).TimeStamp` |  |
| `0x91f1c0` | `0x60` | `i4oJ5O.(*QnMzTga).Reserved1` |  |
| `0x91f340` | `0x60` | `i4oJ5O.(*QnMzTga).TimeStamp` |  |
| `0x9233e0` | `0x60` | `i4oJ5O.(*FaPXv1ZgaMY).GetDirtyPages` |  |

### `cQUcgNc` — ShimCache parser

- total functions: **62**, keyword hits: **2** (showing 2)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x1d64820` | `0x1c0` | `cQUcgNc.(*HsZJRldUK).LastMod` |  |
| `0x1d66720` | `0x4a0` | `cQUcgNc.yAUgrtpmWY` |  |

### `pSHGtrx` — NTFS / MFT parser

- total functions: **1124**, keyword hits: **21** (showing 21)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x4363a0` | `0x2e0` | `pSHGtrx.(*LISztnOePa).Ranges` |  |
| `0x436ac0` | `0x160` | `pSHGtrx.(*GRz2mlg).Ranges` |  |
| `0x444a80` | `0x200` | `pSHGtrx.(*UGyvU2By9CbU).GetMFT` |  |
| `0x451080` | `0x2c0` | `pSHGtrx.(*RRVhmo_lzx0f).ScanSlack` |  |
| `0x458760` | `0x2c0` | `pSHGtrx.(*PwwbJOTmN).Open` |  |
| `0x462c60` | `0xe0` | `pSHGtrx.(*HF4U5bO).MFT_ENTRY` |  |
| `0x4639c0` | `0x80` | `pSHGtrx.(*HtvK0MCaHd).MftReference` |  |
| `0x4640c0` | `0x80` | `pSHGtrx.(*D5JNKL66Q).MftReference` |  |
| `0x464200` | `0x60` | `pSHGtrx.(*D5JNKL66Q).File_modified` |  |
| `0x464260` | `0x60` | `pSHGtrx.(*D5JNKL66Q).Mft_modified` |  |
| `0x4660c0` | `0x80` | `pSHGtrx.(*Qji2q1cJwZr).MftReference` |  |
| `0x4669c0` | `0x60` | `pSHGtrx.(*CPNYAzxConL).Collation_rule` |  |
| `0x467540` | `0x60` | `pSHGtrx.(*PwwbJOTmN).Mft_entry_size` |  |
| `0x4675a0` | `0x60` | `pSHGtrx.(*PwwbJOTmN).Mft_entry_allocated` |  |
| `0x46b840` | `0x60` | `pSHGtrx.(*QPihOR).LogFileSeqNum` |  |
| `0x46bf80` | `0x60` | `pSHGtrx.(*FVANZaD6aNzO).Mft_altered_time` |  |
| `0x46c8a0` | `0x60` | `pSHGtrx.(*FVANZaD6aNzO).Usn` |  |
| `0x46dec0` | `0x60` | `pSHGtrx.(*R3lB8h).StoreBlockRangeListOffset` |  |
| `0x46e040` | `0x60` | `pSHGtrx.(*R3lB8h).StorePreviousBitmapOffset` |  |
| `0x4aad60` | `0x60` | `pSHGtrx.FBlN2n.Ranges` |  |
| `0x4aadc0` | `0x20` | `pSHGtrx.(*FBlN2n).Ranges` |  |

### `EVWteO` — EVTX event-log parser

- total functions: **472**, keyword hits: **7** (showing 7)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x166f580` | `0x240` | `EVWteO.CdRGArFKwImM.GoEvtxMap` |  |
| `0x1684240` | `0x80` | `EVWteO.(*U7qJd4d).GoEvtxMap` |  |
| `0x1686460` | `0x800` | `EVWteO.(*Jd0RPj8v).ElementToGoEvtx` |  |
| `0x1686c60` | `0xac0` | `EVWteO.(*Jd0RPj8v).NodeToGoEvtx` |  |
| `0x1687720` | `0x120` | `EVWteO.(*Jd0RPj8v).GoEvtxMap` |  |
| `0x168aaa0` | `0xa0` | `EVWteO.d4xjsluaCN` |  |
| `0x1699840` | `0x80` | `EVWteO.(*CdRGArFKwImM).GoEvtxMap` |  |

### `sRw3H4rRVief` — Process-memory / page-table scanning engine

- total functions: **6647**, keyword hits: **19** (showing 19)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x17d6480` | `0xa0` | `sRw3H4rRVief.j_mUTpMWkW` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |
| `0x182b480` | `0xa0` | `sRw3H4rRVief.u9pt2RAnakj` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |
| `0x182e980` | `0x200` | `sRw3H4rRVief.vMRmlUA` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |
| `0x1830a40` | `0x2aa0` | `sRw3H4rRVief.oCcxGTPmKFJ` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |
| `0x1842080` | `0x800` | `sRw3H4rRVief.hanXykJAR` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |
| `0x19894c0` | `0x180` | `sRw3H4rRVief.lL_o0uyMFTq` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |
| `0x198f440` | `0x180` | `sRw3H4rRVief.e4k58lUal5` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |
| `0x19a83c0` | `0x620` | `sRw3H4rRVief.iMEvTG` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |
| `0x19e3900` | `0xa0` | `sRw3H4rRVief.pWhDJaREd` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |
| `0x1a29100` | `0xa0` | `sRw3H4rRVief.gluAbR9SM` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |
| `0x1a33f40` | `0x3a0` | `sRw3H4rRVief.y2baDMFtmCk` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |
| `0x1a46160` | `0x240` | `sRw3H4rRVief.zfbdbeSE` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |
| `0x1a86700` | `0xa0` | `sRw3H4rRVief.uSbFKX9J1C` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |
| `0x1a9ebc0` | `0x140` | `sRw3H4rRVief.jaRKbth1H` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |
| `0x1ab54a0` | `0x140` | `sRw3H4rRVief.dZPranQzR2d` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |
| `0x1abcc20` | `0x180` | `sRw3H4rRVief.ss71XbEvtCCs` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |
| `0x1ad76c0` | `0x260` | `sRw3H4rRVief.(*rSvca_CnNe11).CloseAll` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |
| `0x1ae0c40` | `0x300` | `sRw3H4rRVief.hanXykJAR.func1` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |
| `0x1b61740` | `0x40` | `sRw3H4rRVief.(*rSvca_CnNe11).CloseAll.deferwrap1` | process memory / page-table / region scanning engine (tokens LIVE_EXEC_PRIVATE/MAPPED/IMAGE, DECOMMITTED, UNMAPPED, pde- |

### `vJtYm8` — Scanner workflow / session / SQLite layer

- total functions: **9207**, keyword hits: **22** (showing 22)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x21a46e0` | `0x1e0` | `vJtYm8.jaM6NB0EseU` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x21dcde0` | `0x240` | `vJtYm8.z_Xz4VhHusn` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x21f5a80` | `0x8e0` | `vJtYm8.fZtPmjY` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x2209ce0` | `0x180` | `vJtYm8.dZTLuaPaL2l` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x2230e20` | `0xa0` | `vJtYm8.xUSN9L` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x22392e0` | `0x240` | `vJtYm8.(*faFIUMBN).w8VmODStibaW` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x22aa000` | `0x640` | `vJtYm8.wTPM2WsmJiA` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x22b7ca0` | `0x4c0` | `vJtYm8.j4NlUA` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x22c5ea0` | `0xa0` | `vJtYm8.bWLUa5bq73kS` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x22d46c0` | `0xa0` | `vJtYm8.zQ20SeAl` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x23140a0` | `0xa0` | `vJtYm8.juSNXovuH` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x2330600` | `0xa0` | `vJtYm8.xkViBCD` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x2331c20` | `0x600` | `vJtYm8.moDc8YlFbFt` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x2336fc0` | `0xa0` | `vJtYm8.bcDb5af1` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x237f4c0` | `0x160` | `vJtYm8.bEVTfI` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x23c4b80` | `0x340` | `vJtYm8.aGvKaGUsnU` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x23ca100` | `0xa0` | `vJtYm8.usn8KPG3Jm` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x247fc00` | `0xa0` | `vJtYm8.hOwHRUSNjAr` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x2496e60` | `0xc0` | `vJtYm8.zcCuEVTL` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x2538180` | `0x200` | `vJtYm8.zMxuSB` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x25a8d00` | `0x6c0` | `vJtYm8.iOajusNXKrOa` | large artifact/scanner orchestrator, DB/API client and scan workflows |
| `0x25abe00` | `0x220` | `vJtYm8.raNmuY` | large artifact/scanner orchestrator, DB/API client and scan workflows |

### `S9E4iM4` — Anti-VM / anti-sandbox checks

- total functions: **755**, keyword hits: **6** (showing 6)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x2753b60` | `0x200` | `S9E4iM4.(*G7Pw6hF7).CheckUSBDevices` | anti-VM / anti-sandbox / anti-analysis checks |
| `0x27541e0` | `0x100` | `S9E4iM4.(*G7Pw6hF7).CheckComodoSandbox` | anti-VM / anti-sandbox / anti-analysis checks |
| `0x2758840` | `0xa0` | `S9E4iM4.uOQ50Lua` | anti-VM / anti-sandbox / anti-analysis checks |
| `0x276c4c0` | `0xe0` | `S9E4iM4.uwQvarAN3` | anti-VM / anti-sandbox / anti-analysis checks |
| `0x2779dc0` | `0x40` | `S9E4iM4.(*G7Pw6hF7).CheckUSBDevices.deferwrap2` | anti-VM / anti-sandbox / anti-analysis checks |
| `0x2779e00` | `0x40` | `S9E4iM4.(*G7Pw6hF7).CheckUSBDevices.deferwrap1` | anti-VM / anti-sandbox / anti-analysis checks |

### `PEhVuBqkg8Zt` — Hardware / boot / TPM / BitLocker / Windows Update

- total functions: **5193**, keyword hits: **14** (showing 14)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x1ddb1a0` | `0xa0` | `PEhVuBqkg8Zt.eSE6DnZAZXS` | hardware/device/driver/OS fingerprint scanner |
| `0x1dee740` | `0x480` | `PEhVuBqkg8Zt.raNispDm` | hardware/device/driver/OS fingerprint scanner |
| `0x1e05380` | `0x160` | `PEhVuBqkg8Zt.mOdaW5` | hardware/device/driver/OS fingerprint scanner |
| `0x1e200a0` | `0x220` | `PEhVuBqkg8Zt.jvmuHFo9kpC8` | hardware/device/driver/OS fingerprint scanner |
| `0x1e40060` | `0x120` | `PEhVuBqkg8Zt.hOusbbrp_z` | hardware/device/driver/OS fingerprint scanner |
| `0x1e57f80` | `0xa0` | `PEhVuBqkg8Zt.lLUaBwVG` | hardware/device/driver/OS fingerprint scanner |
| `0x1e6eaa0` | `0x160` | `PEhVuBqkg8Zt.asGycTUSBbq` | hardware/device/driver/OS fingerprint scanner |
| `0x1e77960` | `0xa0` | `PEhVuBqkg8Zt._swLUA6` | hardware/device/driver/OS fingerprint scanner |
| `0x1e7a360` | `0xa0` | `PEhVuBqkg8Zt.bf4lBCDwHm` | hardware/device/driver/OS fingerprint scanner |
| `0x1e7e8c0` | `0x920` | `PEhVuBqkg8Zt.c3S3RsZY5jAr` | hardware/device/driver/OS fingerprint scanner |
| `0x1ef3a60` | `0x380` | `PEhVuBqkg8Zt.lRXafgTXJar` | hardware/device/driver/OS fingerprint scanner |
| `0x1efe9a0` | `0x420` | `PEhVuBqkg8Zt.mraNpqlanJwD` | hardware/device/driver/OS fingerprint scanner |
| `0x1f702c0` | `0x220` | `PEhVuBqkg8Zt.cMOD5Aea3rI` | hardware/device/driver/OS fingerprint scanner |
| `0x1f7dee0` | `0x80` | `PEhVuBqkg8Zt.bxnqTN3RuSBI` | hardware/device/driver/OS fingerprint scanner |

### `QaD5eK5_da` — Minecraft / Java cheat scanner

- total functions: **4190**, keyword hits: **17** (showing 17)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x308dfc0` | `0xa0` | `QaD5eK5_da.raNJJanee` | Minecraft/Java cheat/mod scanner |
| `0x30a8f40` | `0x500` | `QaD5eK5_da.mOdZmlTJ7Z` | Minecraft/Java cheat/mod scanner |
| `0x30d31a0` | `0xa0` | `QaD5eK5_da.gsx6qhusN` | Minecraft/Java cheat/mod scanner |
| `0x30d8a20` | `0x180` | `QaD5eK5_da.vuSBb5aR` | Minecraft/Java cheat/mod scanner |
| `0x30f2860` | `0xa0` | `QaD5eK5_da.jEte9XdgL_` | Minecraft/Java cheat/mod scanner |
| `0x310ae60` | `0x160` | `QaD5eK5_da.t5ejUSB` | Minecraft/Java cheat/mod scanner |
| `0x310edc0` | `0xa0` | `QaD5eK5_da.jetj3y7` | Minecraft/Java cheat/mod scanner |
| `0x311c900` | `0xa0` | `QaD5eK5_da.jETs3a` | Minecraft/Java cheat/mod scanner |
| `0x3125e20` | `0x120` | `QaD5eK5_da.iArAnbE` | Minecraft/Java cheat/mod scanner |
| `0x312bcc0` | `0x2e0` | `QaD5eK5_da.jETyrot8vjDi` | Minecraft/Java cheat/mod scanner |
| `0x31466a0` | `0x160` | `QaD5eK5_da.izse3tykBcdL` | Minecraft/Java cheat/mod scanner |
| `0x3147380` | `0x220` | `QaD5eK5_da.bCDr8Plw` | Minecraft/Java cheat/mod scanner |
| `0x31ae0e0` | `0xa0` | `QaD5eK5_da.pJTPMSj` | Minecraft/Java cheat/mod scanner |
| `0x31bdda0` | `0xa0` | `QaD5eK5_da.hTUsb6jRj5` | Minecraft/Java cheat/mod scanner |
| `0x31fa160` | `0xa0` | `QaD5eK5_da.fRcRTPM8` | Minecraft/Java cheat/mod scanner |
| `0x321f220` | `0xa0` | `QaD5eK5_da.raNh6TSEg` | Minecraft/Java cheat/mod scanner |
| `0x3244300` | `0xe0` | `QaD5eK5_da.jETyrot8vjDi.func1` | Minecraft/Java cheat/mod scanner |

### `gKUdZHIZpX` — Minecraft mod/cheat scanner

- total functions: **3243**, keyword hits: **11** (showing 11)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x2d2dda0` | `0x220` | `gKUdZHIZpX.cDTOshiM` | Minecraft mod/cheat scanner |
| `0x2d31a20` | `0x4e0` | `gKUdZHIZpX.(*L2CNpc10vTH_).ScanMemory` | Minecraft mod/cheat scanner |
| `0x2d3c120` | `0xa0` | `gKUdZHIZpX.zsUSnr` | Minecraft mod/cheat scanner |
| `0x2d7d560` | `0xa0` | `gKUdZHIZpX.nIR_JRanSaV` | Minecraft mod/cheat scanner |
| `0x2d888e0` | `0xa0` | `gKUdZHIZpX.rFeoOtgRANom` | Minecraft mod/cheat scanner |
| `0x2da0840` | `0x560` | `gKUdZHIZpX.iQ5iToXrAyFR` | Minecraft mod/cheat scanner |
| `0x2dc0ae0` | `0x3c0` | `gKUdZHIZpX.eqK9jaRBK7I` | Minecraft mod/cheat scanner |
| `0x2e1ce60` | `0xa0` | `gKUdZHIZpX.aluaax` | Minecraft mod/cheat scanner |
| `0x2e224e0` | `0xa0` | `gKUdZHIZpX.qujETn` | Minecraft mod/cheat scanner |
| `0x2e4c660` | `0x1a0` | `gKUdZHIZpX.pzOqHCEJEt` | Minecraft mod/cheat scanner |
| `0x2e53720` | `0xa0` | `gKUdZHIZpX.zAuSb98Ng` | Minecraft mod/cheat scanner |

### `GhcZ9t` — Java/JVM process/class scanner

- total functions: **2723**, keyword hits: **11** (showing 11)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x2f4e000` | `0x240` | `GhcZ9t.voJVmd3r9` | Java/JVM process/class scanner |
| `0x2f70040` | `0xa0` | `GhcZ9t.moD_xZxxL` | Java/JVM process/class scanner |
| `0x2f71d60` | `0xa0` | `GhcZ9t.gBJMsABmftMQ` | Java/JVM process/class scanner |
| `0x2f80360` | `0xa0` | `GhcZ9t.eanwas8lGJAr` | Java/JVM process/class scanner |
| `0x2f94cc0` | `0xa0` | `GhcZ9t.jaVAgk` | Java/JVM process/class scanner |
| `0x2faccc0` | `0x160` | `GhcZ9t.jBlbFQzmFt0` | Java/JVM process/class scanner |
| `0x2fb6a00` | `0x220` | `GhcZ9t.ucJarJ` | Java/JVM process/class scanner |
| `0x2fd4840` | `0xa0` | `GhcZ9t.efHXZluAbQd` | Java/JVM process/class scanner |
| `0x2ff1f20` | `0x380` | `GhcZ9t.evTTYg6M` | Java/JVM process/class scanner |
| `0x2ff5e80` | `0x200` | `GhcZ9t.ywrJet5YMV` | Java/JVM process/class scanner |
| `0x2ff96e0` | `0xe0` | `GhcZ9t.s1ETPMrhOwu` | Java/JVM process/class scanner |

### `ky4aEt` — Java/JVM process/class scanner

- total functions: **2067**, keyword hits: **20** (showing 20)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x29de780` | `0xa0` | `ky4aEt.evtYaVjN` | Java/JVM process/class scanner |
| `0x29f61a0` | `0xa0` | `ky4aEt.dDUSNHav` | Java/JVM process/class scanner |
| `0x2a12840` | `0xa0` | `ky4aEt.bcdHa7uUh` | Java/JVM process/class scanner |
| `0x2a73e80` | `0xc0` | `ky4aEt.pRB3ClluAG` | Java/JVM process/class scanner |
| `0x2a914a0` | `0x180` | `ky4aEt.lalUAk` | Java/JVM process/class scanner |
| `0x2a93540` | `0xa0` | `ky4aEt.evTh2BV73I96` | Java/JVM process/class scanner |
| `0x2ab0b60` | `0x200` | `ky4aEt.lalUAk.func1` | Java/JVM process/class scanner |
| `0x2ab0d60` | `0x260` | `ky4aEt.lalUAk.func2` | Java/JVM process/class scanner |
| `0x2ab0fc0` | `0x200` | `ky4aEt.lalUAk.func3` | Java/JVM process/class scanner |
| `0x2ab11c0` | `0x200` | `ky4aEt.lalUAk.func4` | Java/JVM process/class scanner |
| `0x2ab13c0` | `0x200` | `ky4aEt.lalUAk.func5` | Java/JVM process/class scanner |
| `0x2ab15c0` | `0x220` | `ky4aEt.lalUAk.func6` | Java/JVM process/class scanner |
| `0x2ab17e0` | `0xe0` | `ky4aEt.lalUAk.func7` | Java/JVM process/class scanner |
| `0x2ab18c0` | `0x220` | `ky4aEt.lalUAk.func8` | Java/JVM process/class scanner |
| `0x2ab1ae0` | `0x320` | `ky4aEt.lalUAk.func9` | Java/JVM process/class scanner |
| `0x2ab1e00` | `0x200` | `ky4aEt.lalUAk.func10` | Java/JVM process/class scanner |
| `0x2ab2000` | `0x200` | `ky4aEt.lalUAk.func11` | Java/JVM process/class scanner |
| `0x2ab2200` | `0x200` | `ky4aEt.lalUAk.func12` | Java/JVM process/class scanner |
| `0x2ab2400` | `0x200` | `ky4aEt.lalUAk.func13` | Java/JVM process/class scanner |
| `0x2ab2600` | `0x160` | `ky4aEt.lalUAk.func14` | Java/JVM process/class scanner |

### `sr0E9n3` — Java/JVM class scanner

- total functions: **1283**, keyword hits: **5** (showing 5)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x16d24a0` | `0x200` | `sr0E9n3.jeVTViNE6` | Java/JVM class scanner (related to ky4aEt/GhcZ9t) |
| `0x16d2960` | `0x1c0` | `sr0E9n3.h0GraNyKI9O` | Java/JVM class scanner (related to ky4aEt/GhcZ9t) |
| `0x170fe00` | `0x2a0` | `sr0E9n3.jaRijD` | Java/JVM class scanner (related to ky4aEt/GhcZ9t) |
| `0x1720080` | `0xa0` | `sr0E9n3.v5SmwLndSmod` | Java/JVM class scanner (related to ky4aEt/GhcZ9t) |
| `0x1743200` | `0xa0` | `sr0E9n3.aESeX3W4ErX8` | Java/JVM class scanner (related to ky4aEt/GhcZ9t) |

### `ybs37etF` — Game process/path fingerprinting

- total functions: **389**, keyword hits: **1** (showing 1)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x3edaa0` | `0x860` | `ybs37etF.e9LUa77q` | game process/path fingerprinting (FiveM/RedM/DayZ/SCUM/Roblox/Rust/etc.) |

### `gFSdKuVX` — Theme/state helper

- total functions: **339**, keyword hits: **3** (showing 3)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x1622f40` | `0xa0` | `gFSdKuVX.gevTsy04` | application setup, state storage path, theme fetch, GUI/loop helpers |
| `0x1624160` | `0x160` | `gFSdKuVX.i7luapr` | application setup, state storage path, theme fetch, GUI/loop helpers |
| `0x162b7e0` | `0xa0` | `gFSdKuVX.oqyLuaJh` | application setup, state storage path, theme fetch, GUI/loop helpers |

### `JgTvca8i66A` — Scanner/session workflow

- total functions: **810**, keyword hits: **1** (showing 1)

| RVA | Approx size | Function | Role |
|---|---:|---|---|
| `0x1581040` | `0xa0` | `JgTvca8i66A.mFtmYaY` | HTTP handlers/client glue and route-related logic |

## Global keyword hits

### `Yara|YARA|yara` — 0 hit(s)


### `Lua|lua` — 17 hit(s)

- `0x584f60` `G5lt7J0.luaoLfUu4Z` (size ~0x140) — 
- `0x12d4a40` `zYreqqACzF.dEyluaTBG2G` (size ~0x220) — GUI/rendering/overlay state (Dear ImGui/D3D11 UI)
- `0x1624160` `gFSdKuVX.i7luapr` (size ~0x160) — application setup, state storage path, theme fetch, GUI/loop helpers
- `0x162b7e0` `gFSdKuVX.oqyLuaJh` (size ~0xa0) — application setup, state storage path, theme fetch, GUI/loop helpers
- `0x1657080` `_cgoexp_d696b808bcd5_golua_callgofunction` (size ~0x60) — 
- `0x16570e0` `_cgoexp_d696b808bcd5_golua_callgohook` (size ~0x40) — 
- `0x1657120` `_cgoexp_d696b808bcd5_golua_interface_newindex_callback` (size ~0x60) — 
- `0x1657180` `_cgoexp_d696b808bcd5_golua_interface_index_callback` (size ~0x60) — 
- `0x16571e0` `_cgoexp_d696b808bcd5_golua_gchook` (size ~0x60) — 
- `0x1657240` `_cgoexp_d696b808bcd5_golua_callpanicfunction` (size ~0x60) — 
- `0x16572a0` `_cgoexp_d696b808bcd5_golua_idtointerface` (size ~0x80) — 
- `0x1657320` `_cgoexp_d696b808bcd5_golua_cfunctiontointerface` (size ~0x60) — 
- `0x1657380` `_cgoexp_d696b808bcd5_golua_callallocf` (size ~0x80) — 
- `0x168aaa0` `EVWteO.d4xjsluaCN` (size ~0xa0) — 
- `0x2209ce0` `vJtYm8.dZTLuaPaL2l` (size ~0x180) — large artifact/scanner orchestrator, DB/API client and scan workflows
- `0x2758840` `S9E4iM4.uOQ50Lua` (size ~0xa0) — anti-VM / anti-sandbox / anti-analysis checks
- `0x2e1ce60` `gKUdZHIZpX.aluaax` (size ~0xa0) — Minecraft mod/cheat scanner

### `OpenDetectionRule|SealAAD|SealBytes|OpenDetectionRuleLocked|Sealed` — 11 hit(s)

- `0xfeae20` `UAy9caHUbZ.(*H6ZOfn_V).OpenDetectionRule` (size ~0x1e0) — HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open)
- `0x103f6e0` `UAy9caHUbZ.(*H6ZOfn_V).SealAAD` (size ~0x10120) — HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open)
- `0x104f800` `UAy9caHUbZ.(*H6ZOfn_V).SealBytes` (size ~0xaf80) — HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open)
- `0x1065580` `UAy9caHUbZ.(*H6ZOfn_V).PostSealedBody` (size ~0x9380) — HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open)
- `0x107d660` `UAy9caHUbZ.(*H6ZOfn_V).OpenDetectionRuleLocked` (size ~0xeec0) — HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open)
- `0x111de00` `UAy9caHUbZ.(*H6ZOfn_V).OpenDetectionRule.deferwrap1` (size ~0x40) — HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open)
- `0x11458e0` `UAy9caHUbZ.(*H6ZOfn_V).SealAAD.deferwrap1` (size ~0x40) — HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open)
- `0x1145960` `UAy9caHUbZ.(*H6ZOfn_V).OpenDetectionRuleLocked.func1.func1` (size ~0x6900) — HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open)
- `0x114c260` `UAy9caHUbZ.(*H6ZOfn_V).OpenDetectionRuleLocked.func2.func1` (size ~0x10760) — HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open)
- `0x115c9c0` `UAy9caHUbZ.(*H6ZOfn_V).OpenDetectionRuleLocked.func2.func1.deferwrap2` (size ~0x40) — HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open)
- `0x115ca00` `UAy9caHUbZ.(*H6ZOfn_V).OpenDetectionRuleLocked.func2.func1.deferwrap1` (size ~0x40) — HTTP protocol/session/rule-state layer (cookies, sealed POST, YARA detection-rule open)

### `GetRules|RuleMatching|MatchingRules|SlowestRules` — 9 hit(s)

- `0x526820` `tn2CYtuhG.(*IAYqJ5I).GetRules` (size ~0x220) — 
- `0x53dc60` `tn2CYtuhG.(*CrcVn4iPC).GetRules` (size ~0x2a0) — 
- `0x5439c0` `tn2CYtuhG.(*OJOBdAyjFs).RuleMatching` (size ~0x280) — 
- `0x54ac60` `tn2CYtuhG.j5AQACZ0I.RuleMatching` (size ~0xc0) — 
- `0x54ad20` `tn2CYtuhG.(*j5AQACZ0I).RuleMatching` (size ~0x20) — 
- `0x120a2c0` `eYsm4lEQug3k.Z2uNZt_v.MatchingRules` (size ~0x20) — 
- `0x120bde0` `eYsm4lEQug3k.(*EgumMzMWfXR).SlowestRules` (size ~0x280) — 
- `0x120f2e0` `eYsm4lEQug3k.(*EgumMzMWfXR).SlowestRules.deferwrap1` (size ~0x40) — 
- `0x120f980` `eYsm4lEQug3k.(*Z2uNZt_v).MatchingRules` (size ~0x20) — 

### `GetMFT|MFT_ENTRY|Usn|USN|MftReference` — 12 hit(s)

- `0x444a80` `pSHGtrx.(*UGyvU2By9CbU).GetMFT` (size ~0x200) — 
- `0x462c60` `pSHGtrx.(*HF4U5bO).MFT_ENTRY` (size ~0xe0) — 
- `0x4639c0` `pSHGtrx.(*HtvK0MCaHd).MftReference` (size ~0x80) — 
- `0x4640c0` `pSHGtrx.(*D5JNKL66Q).MftReference` (size ~0x80) — 
- `0x4660c0` `pSHGtrx.(*Qji2q1cJwZr).MftReference` (size ~0x80) — 
- `0x46c8a0` `pSHGtrx.(*FVANZaD6aNzO).Usn` (size ~0x60) — 
- `0x1d44a40` `tujHKtfn.eUUSNayTAZlo` (size ~0xa0) — 
- `0x215e460` `kskYBzy_chvR.bUsneb` (size ~0xa0) — 
- `0x2230e20` `vJtYm8.xUSN9L` (size ~0xa0) — large artifact/scanner orchestrator, DB/API client and scan workflows
- `0x23c4b80` `vJtYm8.aGvKaGUsnU` (size ~0x340) — large artifact/scanner orchestrator, DB/API client and scan workflows
- `0x247fc00` `vJtYm8.hOwHRUSNjAr` (size ~0xa0) — large artifact/scanner orchestrator, DB/API client and scan workflows
- `0x29f61a0` `ky4aEt.dDUSNHav` (size ~0xa0) — Java/JVM process/class scanner

### `EVTX|Evtx|EventID|EventRecordID|XmlFind|XmlText` — 10 hit(s)

- `0x166f580` `EVWteO.CdRGArFKwImM.GoEvtxMap` (size ~0x240) — 
- `0x167b800` `EVWteO.(*EMgMUORRk).EventID` (size ~0x80) — 
- `0x167b8e0` `EVWteO.(*EMgMUORRk).EventRecordID` (size ~0x60) — 
- `0x167bee0` `EVWteO.(*EMgMUORRk).IsEventID` (size ~0x60) — 
- `0x1684240` `EVWteO.(*U7qJd4d).GoEvtxMap` (size ~0x80) — 
- `0x1686460` `EVWteO.(*Jd0RPj8v).ElementToGoEvtx` (size ~0x800) — 
- `0x1686c60` `EVWteO.(*Jd0RPj8v).NodeToGoEvtx` (size ~0xac0) — 
- `0x1687720` `EVWteO.(*Jd0RPj8v).GoEvtxMap` (size ~0x120) — 
- `0x1699840` `EVWteO.(*CdRGArFKwImM).GoEvtxMap` (size ~0x80) — 
- `0x1e5a080` `PEhVuBqkg8Zt.(*Dkg4rl).GetEventID` (size ~0x20) — hardware/device/driver/OS fingerprint scanner

### `HiveBin|HIVE_LOG_ENTRY|ChildHiveReference` — 4 hit(s)

- `0x90ea80` `i4oJ5O.(*NOoCVHhm).HiveBin` (size ~0x100) — 
- `0x91bce0` `i4oJ5O.(*UuKqyd).HIVE_LOG_ENTRY` (size ~0xe0) — 
- `0x91cae0` `i4oJ5O.(*FaPXv1ZgaMY).HiveBinsDataSize` (size ~0x60) — 
- `0x91d600` `i4oJ5O.(*OZFatBwG).ChildHiveReference` (size ~0x100) — 

### `ShimCache|Win10CreatorsEntry|AppCompat` — 1 hit(s)

- `0x1d60880` `cQUcgNc.(*B_pEOh0ET).Win10CreatorsEntry` (size ~0xe0) — 

### `MemoryRead|ReadProcessMemory|WriteProcessMemory|VirtualQuery|UNMAPPED|LIVE_EXEC|DECOMMITTED|page|Page` — 45 hit(s)

- `0x3b1a20` `wT5Owez4.(*Fj179YQC).PageFaults` (size ~0x20) — 
- `0x3b6140` `wT5Owez4.(*Fj179YQC).PageFaultsWithContext` (size ~0x20) — 
- `0x9144a0` `i4oJ5O.FaPXv1ZgaMY.GetDirtyPages` (size ~0x360) — 
- `0x91c860` `i4oJ5O.(*SPoua_lZ).PageOffset` (size ~0x60) — 
- `0x91c8c0` `i4oJ5O.(*SPoua_lZ).PageSize` (size ~0x60) — 
- `0x91cb40` `i4oJ5O.(*FaPXv1ZgaMY).DirtyPagesCount` (size ~0x60) — 
- `0x91cc60` `i4oJ5O.(*FaPXv1ZgaMY).DirtyPageRefs` (size ~0x240) — 
- `0x9233e0` `i4oJ5O.(*FaPXv1ZgaMY).GetDirtyPages` (size ~0x60) — 
- `0x1d09300` `tujHKtfn.(*U_ETdiwFhjG).PageCount` (size ~0x80) — 
- `0x2126900` `kskYBzy_chvR.(*MS4VpPu_EYY).GetPage` (size ~0x2a0) — 
- `0x2126ba0` `kskYBzy_chvR.(*MS4VpPu_EYY).IsSmallPage` (size ~0x40) — 
- `0x2126c40` `kskYBzy_chvR.(*MS4VpPu_EYY).IsExtendedPageRevision` (size ~0x40) — 
- `0x212bf40` `kskYBzy_chvR.(*IXnQbljFPs).PageHeader_` (size ~0xe0) — 
- `0x212c7a0` `kskYBzy_chvR.(*HDPvPCrVf).CodePage` (size ~0x60) — 
- `0x212cca0` `kskYBzy_chvR.(*ZTZafnL).FatherDataPageNumber` (size ~0x60) — 
- `0x212d240` `kskYBzy_chvR.(*Cn_zvFpL).FatherDataPageNumber` (size ~0x60) — 
- `0x212d360` `kskYBzy_chvR.(*Cn_zvFpL).InitialNumberOfPages` (size ~0x60) — 
- `0x212d7e0` `kskYBzy_chvR.(*IR38juea).FatherDataPageNumber` (size ~0x60) — 
- `0x212df60` `kskYBzy_chvR.(*Q6_klUX).LocalPageKeySize` (size ~0x60) — 
- `0x212e180` `kskYBzy_chvR.(*Na4kchxp_du).CommonPageKey` (size ~0x60) — 
- `0x212f680` `kskYBzy_chvR.(*SdMj1KJW_C0).RecordPageKey` (size ~0x60) — 
- `0x212f8a0` `kskYBzy_chvR.(*YJlRa7XMB).CommonPageKeySize` (size ~0x60) — 
- `0x212f900` `kskYBzy_chvR.(*YJlRa7XMB).LocalPageKeySize` (size ~0x80) — 
- `0x212fc00` `kskYBzy_chvR.(*Bw6nZO).CommonPageKey` (size ~0x60) — 
- `0x212fe20` `kskYBzy_chvR.(*CCmb_1RkKjr).InitialNumberOfPages` (size ~0x60) — 
- `0x2130020` `kskYBzy_chvR.(*CCmb_1RkKjr).SpaceTreePageNumber` (size ~0x60) — 
- `0x2130500` `kskYBzy_chvR.(*V_3FHWnxgH).PageKeySize` (size ~0x60) — 
- `0x2130560` `kskYBzy_chvR.(*V_3FHWnxgH).LastPageNumber` (size ~0x60) — 
- `0x21305c0` `kskYBzy_chvR.(*V_3FHWnxgH).NumberOfPages` (size ~0x60) — 
- `0x2130ee0` `kskYBzy_chvR.(*WbOrqERnilJZ).PageSize` (size ~0x60) — 
- `0x21338e0` `kskYBzy_chvR.(*J89AXCIld9).PreviousPageNumber` (size ~0x60) — 
- `0x2133940` `kskYBzy_chvR.(*J89AXCIld9).NextPageNumber` (size ~0x60) — 
- `0x21339a0` `kskYBzy_chvR.(*J89AXCIld9).FatherPage` (size ~0x60) — 
- `0x2133ac0` `kskYBzy_chvR.(*J89AXCIld9).AvailablePageTag` (size ~0x60) — 
- `0x2156940` `kskYBzy_chvR.(*HrDM24nTF).ValueOffsetInPage` (size ~0xc0) — 
- `0x2158b00` `kskYBzy_chvR.(*Q6_klUX).ChildPageNumber` (size ~0xa0) — 
- `0x2160be0` `kskYBzy_chvR.KGIrpSDKE4n.AvailablePageTag` (size ~0x80) — 
- `0x2160c60` `kskYBzy_chvR.(*KGIrpSDKE4n).AvailablePageTag` (size ~0x60) — 
- `0x2160d40` `kskYBzy_chvR.KGIrpSDKE4n.FatherPage` (size ~0x80) — 
- `0x2160dc0` `kskYBzy_chvR.(*KGIrpSDKE4n).FatherPage` (size ~0x60) — 
- `0x21610a0` `kskYBzy_chvR.KGIrpSDKE4n.NextPageNumber` (size ~0x80) — 
- `0x2161120` `kskYBzy_chvR.(*KGIrpSDKE4n).NextPageNumber` (size ~0x60) — 
- `0x2161180` `kskYBzy_chvR.KGIrpSDKE4n.PreviousPageNumber` (size ~0x80) — 
- `0x2161200` `kskYBzy_chvR.(*KGIrpSDKE4n).PreviousPageNumber` (size ~0x60) — 
- `0x2746b00` `jMm2R3Zvf.(*QkfjLbZFWD).WriteProcessMemory` (size ~0x160) — Windows process/memory/debugger/display helper

### `BitLocker|tpm_|TPM|UEFI|uefi|SecureBoot|secure_boot|available_updates` — 5 hit(s)

- `0xf5bd20` `uJdojX.e6ElKPTPM9` (size ~0x480) — 
- `0x22aa000` `vJtYm8.wTPM2WsmJiA` (size ~0x640) — large artifact/scanner orchestrator, DB/API client and scan workflows
- `0x2ff96e0` `GhcZ9t.s1ETPMrhOwu` (size ~0xe0) — Java/JVM process/class scanner
- `0x31ae0e0` `QaD5eK5_da.pJTPMSj` (size ~0xa0) — Minecraft/Java cheat/mod scanner
- `0x31fa160` `QaD5eK5_da.fRcRTPM8` (size ~0xa0) — Minecraft/Java cheat/mod scanner

### `Screenshot|screenshot|CaptureScreen|BitBlt` — 0 hit(s)


## Decoded-string anchors

See `Unpacked/Ocean/encrypted_strings_decoded.tsv` for decoder RVAs/call sites and `string_literals_v3.tsv` for all literal events. Use `annot_disasm.py --search <name>` to jump to a function, then `--func` or `--rva` for annotated disassembly.
