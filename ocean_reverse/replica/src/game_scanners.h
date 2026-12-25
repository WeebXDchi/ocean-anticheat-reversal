#pragma once
#include "scanner.h"
#include <string>
#include <vector>

// Expanded local game, Java and resource-pack scanners.
// Runs only for the requested game profiles (case-insensitive). An empty
// selection, or a selection containing "All Games" / "All", enables every
// profile. Never touches the network and never executes discovered files.
ScanEvidence RunGameScanners(const std::vector<std::wstring>& selectedGames);
