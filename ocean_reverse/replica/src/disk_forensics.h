#pragma once
#include "scanner.h"
#include <string>
#include <vector>

// Clean-room, read-only local disk forensics for the system volume (C:).
// Enumerates the NTFS USN Journal via FSCTL_ENUM_USN_DATA and parses raw
// $MFT file records via FSCTL_GET_NTFS_VOLUME_DATA + sequential volume reads.
// No network access, no file/process execution and no writes to disk.
// All findings/activity use the "All Games" scope because disk artifacts are
// not tied to a single game.
ScanEvidence RunDiskForensics(const std::vector<std::wstring>& selectedGames);
