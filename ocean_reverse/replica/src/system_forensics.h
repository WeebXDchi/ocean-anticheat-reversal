#pragma once
#include "scanner.h"

// Clean-room local Windows forensic scans (read-only, bounded).
// RunEvtxScan reads recent events from standard Windows event channels via the
// Windows Event Log API (wevtapi) and emits "Event Logs" activity plus findings
// only for suspicious content.
ScanEvidence RunEvtxScan(const std::vector<std::wstring>& selectedGames);

// RunWmiHardwareScan reads local hardware/security inventory via WMI
// (root\CIMV2, MicrosoftTpm and MicrosoftVolumeEncryption namespaces) and the
// Windows Update policy registry keys. Serial numbers are never collected.
ScanEvidence RunWmiHardwareScan(const std::vector<std::wstring>& selectedGames);
