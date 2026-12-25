#pragma once
#include "scanner.h"

// Offline, read-only registry hive (regf) and SRUM/ESE string forensics.
// Reads local files only (FILE_SHARE_READ|WRITE|DELETE), never executes or
// modifies anything, and bounds-checks every offset, size and allocation.
ScanEvidence RunRegistryForensics(const std::vector<std::wstring>& selectedGames);
