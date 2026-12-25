#pragma once
#include "scanner.h"
#include <string>
#include <vector>

// User-mode process memory / page-table style scan (no kernel driver).
ScanEvidence RunMemoryScan(const std::vector<std::wstring>& selectedGames);

// Extended anti-VM / anti-analysis environment checks.
ScanEvidence RunAntiVmExtra(const std::vector<std::wstring>& selectedGames);
