#pragma once
#include "scanner.h"
#include <mutex>
#include <string>
#include <vector>
#include <utility>

struct DbStats {
    int scans = 0;
    long long latestScanId = 0;
    int findings = 0;       // findings in the latest scan (0 when no scans yet)
    int high = 0;           // High/Critical findings in the latest scan
    int totalFindings = 0;  // findings across every stored scan
    int activity = 0;       // evidence/activity rows in the latest scan
    int totalActivity = 0;  // evidence/activity rows across every stored scan
    std::vector<std::pair<std::wstring, int>> byCategory;  // latest scan
    std::vector<std::pair<std::wstring, int>> byGame;      // latest scan
};

struct ScanSummary {
    long long id = 0;
    std::wstring started, finished, games;
    int findingCount = 0;
    int activityCount = 0;
};

class Db {
public:
    Db();
    ~Db();
    bool Open(const std::wstring& path);
    void Close();
    bool IsOpen() const { return db_ != nullptr; }

    bool AddScan(const std::wstring& started, const std::wstring& finished,
                 const std::wstring& games, const std::vector<Finding>& findings,
                 const std::vector<ActivityItem>& activity, long long& outScanId);
    bool GetFindings(std::vector<Finding>& out, int limit = 1000, bool recent_first = true);
    bool GetFindingsForScan(long long scanId, std::vector<Finding>& out, int limit = 2000,
                            bool recent_first = true);
    bool GetActivityForScan(long long scanId, std::vector<ActivityItem>& out, int limit = 5000);
    bool GetLatestScanId(long long& outScanId);
    bool GetScans(std::vector<ScanSummary>& out, int limit = 50);
    bool GetRecent(int limit, std::vector<Finding>& out);
    bool GetStats(DbStats& out);

private:
    bool GetFindingsFiltered(std::vector<Finding>& out, bool filterByScan, long long scanId,
                             int limit, bool recent_first);
    struct Impl;
    Impl* impl_ = nullptr;
    void* db_ = nullptr;
    mutable std::mutex mutex_;
    bool ExecLocked(const std::string& sql);
    bool BindTextLocked(void* stmt, int idx, const std::wstring& value);
    bool BindTextUtf8Locked(void* stmt, int idx, const std::string& value);
    long long PathIdLocked(const std::wstring& path);
};
