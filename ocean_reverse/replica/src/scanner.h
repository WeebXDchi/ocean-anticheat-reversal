#pragma once
#include "util.h"
#include <string>
#include <vector>
#include <functional>
#include <atomic>

struct Finding {
    long long id = 0;
    long long scanId = 0;
    std::wstring game;
    std::wstring category;
    std::wstring name;
    std::wstring severity;
    std::wstring path;
    std::wstring process;
    std::wstring sha256;
    std::wstring details;
    std::wstring timestamp;
};

struct ActivityItem {
    long long id = 0;
    long long scanId = 0;
    std::wstring category;
    std::wstring name;
    std::wstring path;
    std::wstring detail;
    std::wstring severity;
    std::wstring timestamp;
};

struct ScanEvidence {
    std::vector<Finding> findings;
    std::vector<ActivityItem> activity;
};

const std::vector<std::wstring>& AllGameNames();
bool IsKnownGame(const std::wstring& name);
std::vector<std::wstring> ParseGameSelection(const std::string& param);
ScanEvidence RunOceanScan(const std::vector<std::wstring>& selectedGames,
                          const std::function<void(int, const std::wstring&)>& status);
