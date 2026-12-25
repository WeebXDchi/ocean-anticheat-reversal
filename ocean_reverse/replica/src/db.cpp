#include "db.h"
#include <windows.h>
#include <algorithm>

namespace {

using sqlite3 = void;
using sqlite3_stmt = void;
using sqlite3_destructor_type = void(*)(void*);

constexpr int SQLITE_OK_ = 0;
constexpr int SQLITE_ROW_ = 100;
constexpr int SQLITE_DONE_ = 101;

struct SqlFns {
    HMODULE mod = nullptr;
    int (__cdecl* open_)(const char*, sqlite3**) = nullptr;
    int (__cdecl* close_)(sqlite3*) = nullptr;
    int (__cdecl* exec_)(sqlite3*, const char*, int(__cdecl*)(void*, int, char**, char**), void*, char**) = nullptr;
    int (__cdecl* prepare_)(sqlite3*, const char*, int, sqlite3_stmt**, const char**) = nullptr;
    int (__cdecl* step_)(sqlite3_stmt*) = nullptr;
    int (__cdecl* finalize_)(sqlite3_stmt*) = nullptr;
    int (__cdecl* bind_text_)(sqlite3_stmt*, int, const char*, int, sqlite3_destructor_type) = nullptr;
    int (__cdecl* bind_int64_)(sqlite3_stmt*, int, long long) = nullptr;
    const unsigned char* (__cdecl* column_text_)(sqlite3_stmt*, int) = nullptr;
    long long (__cdecl* column_int64_)(sqlite3_stmt*, int) = nullptr;
    const char* (__cdecl* errmsg_)(sqlite3*) = nullptr;
    void (__cdecl* free_)(void*) = nullptr;
    long long (__cdecl* last_insert_rowid_)(sqlite3*) = nullptr;

    bool Load() {
        if (mod) return true;
        mod = LoadLibraryW(L"winsqlite3.dll");
        if (!mod) return false;
        open_ = (decltype(open_))GetProcAddress(mod, "sqlite3_open");
        close_ = (decltype(close_))GetProcAddress(mod, "sqlite3_close");
        exec_ = (decltype(exec_))GetProcAddress(mod, "sqlite3_exec");
        prepare_ = (decltype(prepare_))GetProcAddress(mod, "sqlite3_prepare_v2");
        step_ = (decltype(step_))GetProcAddress(mod, "sqlite3_step");
        finalize_ = (decltype(finalize_))GetProcAddress(mod, "sqlite3_finalize");
        bind_text_ = (decltype(bind_text_))GetProcAddress(mod, "sqlite3_bind_text");
        bind_int64_ = (decltype(bind_int64_))GetProcAddress(mod, "sqlite3_bind_int64");
        column_text_ = (decltype(column_text_))GetProcAddress(mod, "sqlite3_column_text");
        column_int64_ = (decltype(column_int64_))GetProcAddress(mod, "sqlite3_column_int64");
        errmsg_ = (decltype(errmsg_))GetProcAddress(mod, "sqlite3_errmsg");
        free_ = (decltype(free_))GetProcAddress(mod, "sqlite3_free");
        last_insert_rowid_ = (decltype(last_insert_rowid_))GetProcAddress(mod, "sqlite3_last_insert_rowid");
        return open_ && close_ && exec_ && prepare_ && step_ && finalize_ && bind_text_ &&
               bind_int64_ && column_text_ && column_int64_ && errmsg_ && free_ && last_insert_rowid_;
    }
};

sqlite3_destructor_type Transient() {
    return reinterpret_cast<sqlite3_destructor_type>(-1);
}

std::wstring ColWide(SqlFns& f, sqlite3_stmt* stmt, int idx) {
    const unsigned char* p = f.column_text_(stmt, idx);
    if (!p) return L"";
    return util::Widen(reinterpret_cast<const char*>(p));
}

} // namespace

struct Db::Impl {
    SqlFns f;
};

Db::Db() : impl_(new Impl()) {}
Db::~Db() { Close(); delete impl_; }

bool Db::Open(const std::wstring& path) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_) return true;
    if (!impl_ || !impl_->f.Load()) return false;
    sqlite3* db = nullptr;
    std::string p = util::Utf8(path);
    if (impl_->f.open_(p.c_str(), &db) != SQLITE_OK_ || !db) {
        if (db && impl_->f.close_) impl_->f.close_(db);
        return false;
    }
    db_ = db;
    if (!ExecLocked("PRAGMA temp_store=MEMORY; PRAGMA cache_size=-65536; PRAGMA mmap_size=268435456; PRAGMA synchronous=OFF;")) {
        Close();
        return false;
    }
    const char* schema =
        "CREATE TABLE IF NOT EXISTS Path(Id INTEGER PRIMARY KEY AUTOINCREMENT, Name TEXT UNIQUE);"
        "CREATE TABLE IF NOT EXISTS Scans(Id INTEGER PRIMARY KEY AUTOINCREMENT, Started TEXT, Finished TEXT, Games TEXT, FindingCount INTEGER);"
        "CREATE TABLE IF NOT EXISTS ScanResult(Id INTEGER PRIMARY KEY AUTOINCREMENT, Virus TEXT, Time TEXT, PathId INTEGER,"
        " Game TEXT, Category TEXT, Severity TEXT, Process TEXT, SHA256 TEXT, Details TEXT, ScanId INTEGER);"
        "CREATE TABLE IF NOT EXISTS Activity(Id INTEGER PRIMARY KEY AUTOINCREMENT, ScanId INTEGER, Time TEXT, Category TEXT,"
        " Name TEXT, Path TEXT, Detail TEXT, Severity TEXT);"
        "CREATE INDEX IF NOT EXISTS idx_scanresult_scan ON ScanResult(ScanId);"
        "CREATE INDEX IF NOT EXISTS idx_scanresult_game ON ScanResult(Game);"
        "CREATE INDEX IF NOT EXISTS idx_activity_scan ON Activity(ScanId);"
        "CREATE INDEX IF NOT EXISTS idx_activity_category ON Activity(Category);";
    if (!ExecLocked(schema)) {
        Close();
        return false;
    }
    return true;
}

void Db::Close() {
    std::lock_guard<std::mutex> lk(mutex_);
    if (db_ && impl_ && impl_->f.close_) impl_->f.close_(db_);
    db_ = nullptr;
}

bool Db::ExecLocked(const std::string& sql) {
    if (!impl_ || !impl_->f.exec_ || !db_) return false;
    return impl_->f.exec_(db_, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK_;
}

bool Db::BindTextUtf8Locked(void* stmt, int idx, const std::string& value) {
    return impl_->f.bind_text_((sqlite3_stmt*)stmt, idx, value.c_str(), (int)value.size(), Transient()) == SQLITE_OK_;
}

bool Db::BindTextLocked(void* stmt, int idx, const std::wstring& value) {
    return BindTextUtf8Locked(stmt, idx, util::Utf8(value));
}

long long Db::PathIdLocked(const std::wstring& path) {
    std::string p = util::Utf8(path);
    sqlite3_stmt* ins = nullptr;
    if (impl_->f.prepare_(db_, "INSERT OR IGNORE INTO Path(Name) VALUES(?)", -1, &ins, nullptr) == SQLITE_OK_ && ins) {
        BindTextUtf8Locked(ins, 1, p);
        impl_->f.step_(ins);
        impl_->f.finalize_(ins);
    }
    sqlite3_stmt* sel = nullptr;
    long long id = 0;
    if (impl_->f.prepare_(db_, "SELECT Id FROM Path WHERE Name=?", -1, &sel, nullptr) == SQLITE_OK_ && sel) {
        BindTextUtf8Locked(sel, 1, p);
        if (impl_->f.step_(sel) == SQLITE_ROW_) id = impl_->f.column_int64_(sel, 0);
        impl_->f.finalize_(sel);
    }
    return id;
}

bool Db::AddScan(const std::wstring& started, const std::wstring& finished,
                 const std::wstring& games, const std::vector<Finding>& findings,
                 const std::vector<ActivityItem>& activity, long long& outScanId) {
    std::lock_guard<std::mutex> lk(mutex_);
    if (!db_) return false;
    if (!ExecLocked("BEGIN IMMEDIATE;")) return false;
    sqlite3_stmt* s = nullptr;
    bool ok = false;
    if (impl_->f.prepare_(db_,
            "INSERT INTO Scans(Started,Finished,Games,FindingCount) VALUES(?,?,?,?)",
            -1, &s, nullptr) == SQLITE_OK_ && s) {
        BindTextLocked(s, 1, started);
        BindTextLocked(s, 2, finished);
        BindTextLocked(s, 3, games);
        impl_->f.bind_int64_(s, 4, (long long)findings.size());
        ok = (impl_->f.step_(s) == SQLITE_DONE_);
        impl_->f.finalize_(s);
    }
    if (!ok) {
        ExecLocked("ROLLBACK;");
        return false;
    }
    outScanId = (long long)impl_->f.last_insert_rowid_(db_);
    sqlite3_stmt* ins = nullptr;
    if (impl_->f.prepare_(db_,
            "INSERT INTO ScanResult(Virus,Time,PathId,Game,Category,Severity,Process,SHA256,Details,ScanId)"
            " VALUES(?,?,?,?,?,?,?,?,?,?)", -1, &ins, nullptr) != SQLITE_OK_ || !ins) {
        ExecLocked("ROLLBACK;");
        return false;
    }
    for (const auto& f : findings) {
        long long pid = PathIdLocked(f.path);
        impl_->f.finalize_(ins);
        ins = nullptr;
        if (impl_->f.prepare_(db_,
                "INSERT INTO ScanResult(Virus,Time,PathId,Game,Category,Severity,Process,SHA256,Details,ScanId)"
                " VALUES(?,?,?,?,?,?,?,?,?,?)", -1, &ins, nullptr) != SQLITE_OK_ || !ins) {
            ExecLocked("ROLLBACK;");
            return false;
        }
        std::wstring title = f.name;
        BindTextLocked(ins, 1, title);
        BindTextLocked(ins, 2, f.timestamp);
        impl_->f.bind_int64_(ins, 3, pid);
        BindTextLocked(ins, 4, f.game);
        BindTextLocked(ins, 5, f.category);
        BindTextLocked(ins, 6, f.severity);
        BindTextLocked(ins, 7, f.process);
        BindTextLocked(ins, 8, f.sha256);
        BindTextLocked(ins, 9, f.details);
        impl_->f.bind_int64_(ins, 10, outScanId);
        if (impl_->f.step_(ins) != SQLITE_DONE_) {
            impl_->f.finalize_(ins);
            ExecLocked("ROLLBACK;");
            return false;
        }
    }
    if (ins) impl_->f.finalize_(ins);
    ins = nullptr;
    if (impl_->f.prepare_(db_,
            "INSERT INTO Activity(ScanId,Time,Category,Name,Path,Detail,Severity) VALUES(?,?,?,?,?,?,?)",
            -1, &ins, nullptr) != SQLITE_OK_ || !ins) {
        ExecLocked("ROLLBACK;");
        return false;
    }
    for (const auto& a : activity) {
        impl_->f.finalize_(ins);
        ins = nullptr;
        if (impl_->f.prepare_(db_,
                "INSERT INTO Activity(ScanId,Time,Category,Name,Path,Detail,Severity) VALUES(?,?,?,?,?,?,?)",
                -1, &ins, nullptr) != SQLITE_OK_ || !ins) {
            ExecLocked("ROLLBACK;");
            return false;
        }
        impl_->f.bind_int64_(ins, 1, outScanId);
        BindTextLocked(ins, 2, a.timestamp.empty() ? finished : a.timestamp);
        BindTextLocked(ins, 3, a.category);
        BindTextLocked(ins, 4, a.name);
        BindTextLocked(ins, 5, a.path);
        BindTextLocked(ins, 6, a.detail);
        BindTextLocked(ins, 7, a.severity.empty() ? L"Info" : a.severity);
        if (impl_->f.step_(ins) != SQLITE_DONE_) {
            impl_->f.finalize_(ins);
            ExecLocked("ROLLBACK;");
            return false;
        }
    }
    if (ins) impl_->f.finalize_(ins);
    return ExecLocked("COMMIT;");
}

bool Db::GetFindingsFiltered(std::vector<Finding>& out, bool filterByScan, long long scanId,
                             int limit, bool recent_first) {
    std::lock_guard<std::mutex> lk(mutex_);
    out.clear();
    if (!db_) return false;
    std::string sql = "SELECT r.Id,r.ScanId,r.Virus,r.Time,p.Name,r.Game,r.Category,r.Severity,r.Process,r.SHA256,r.Details"
                      " FROM ScanResult r LEFT JOIN Path p ON p.Id=r.PathId";
    if (filterByScan) sql += " WHERE r.ScanId=?";
    sql += " ORDER BY r.Id ";
    sql += recent_first ? "DESC LIMIT ?" : "ASC LIMIT ?";
    sqlite3_stmt* st = nullptr;
    if (impl_->f.prepare_(db_, sql.c_str(), -1, &st, nullptr) != SQLITE_OK_ || !st) return false;
    int idx = 1;
    if (filterByScan) impl_->f.bind_int64_(st, idx++, scanId);
    impl_->f.bind_int64_(st, idx, limit);
    while (impl_->f.step_(st) == SQLITE_ROW_) {
        Finding f;
        f.id = impl_->f.column_int64_(st, 0);
        f.scanId = impl_->f.column_int64_(st, 1);
        f.name = ColWide(impl_->f, st, 2);
        f.timestamp = ColWide(impl_->f, st, 3);
        f.path = ColWide(impl_->f, st, 4);
        f.game = ColWide(impl_->f, st, 5);
        f.category = ColWide(impl_->f, st, 6);
        f.severity = ColWide(impl_->f, st, 7);
        f.process = ColWide(impl_->f, st, 8);
        f.sha256 = ColWide(impl_->f, st, 9);
        f.details = ColWide(impl_->f, st, 10);
        out.push_back(std::move(f));
    }
    impl_->f.finalize_(st);
    return true;
}

bool Db::GetFindings(std::vector<Finding>& out, int limit, bool recent_first) {
    return GetFindingsFiltered(out, false, 0, limit, recent_first);
}

bool Db::GetFindingsForScan(long long scanId, std::vector<Finding>& out, int limit, bool recent_first) {
    if (scanId <= 0) { out.clear(); return true; }
    return GetFindingsFiltered(out, true, scanId, limit, recent_first);
}

bool Db::GetActivityForScan(long long scanId, std::vector<ActivityItem>& out, int limit) {
    std::lock_guard<std::mutex> lk(mutex_);
    out.clear();
    if (!db_ || scanId <= 0) return db_ != nullptr;
    sqlite3_stmt* st = nullptr;
    if (impl_->f.prepare_(db_,
            "SELECT Id,ScanId,Time,Category,Name,Path,Detail,Severity FROM Activity"
            " WHERE ScanId=? ORDER BY Id ASC LIMIT ?", -1, &st, nullptr) != SQLITE_OK_ || !st) return false;
    impl_->f.bind_int64_(st, 1, scanId);
    impl_->f.bind_int64_(st, 2, limit);
    while (impl_->f.step_(st) == SQLITE_ROW_) {
        ActivityItem a;
        a.id = impl_->f.column_int64_(st, 0);
        a.scanId = impl_->f.column_int64_(st, 1);
        a.timestamp = ColWide(impl_->f, st, 2);
        a.category = ColWide(impl_->f, st, 3);
        a.name = ColWide(impl_->f, st, 4);
        a.path = ColWide(impl_->f, st, 5);
        a.detail = ColWide(impl_->f, st, 6);
        a.severity = ColWide(impl_->f, st, 7);
        out.push_back(std::move(a));
    }
    impl_->f.finalize_(st);
    return true;
}

bool Db::GetLatestScanId(long long& outScanId) {
    std::lock_guard<std::mutex> lk(mutex_);
    outScanId = 0;
    if (!db_) return false;
    sqlite3_stmt* st = nullptr;
    if (impl_->f.prepare_(db_, "SELECT COALESCE(MAX(Id),0) FROM Scans", -1, &st, nullptr) != SQLITE_OK_ || !st)
        return false;
    if (impl_->f.step_(st) == SQLITE_ROW_) outScanId = impl_->f.column_int64_(st, 0);
    impl_->f.finalize_(st);
    return true;
}

bool Db::GetScans(std::vector<ScanSummary>& out, int limit) {
    std::lock_guard<std::mutex> lk(mutex_);
    out.clear();
    if (!db_) return false;
    sqlite3_stmt* st = nullptr;
    if (impl_->f.prepare_(db_,
            "SELECT Id,Started,Finished,Games,FindingCount,"
            "(SELECT COUNT(*) FROM Activity a WHERE a.ScanId=Scans.Id) FROM Scans ORDER BY Id DESC LIMIT ?",
            -1, &st, nullptr) != SQLITE_OK_ || !st) return false;
    impl_->f.bind_int64_(st, 1, limit);
    while (impl_->f.step_(st) == SQLITE_ROW_) {
        ScanSummary s;
        s.id = impl_->f.column_int64_(st, 0);
        s.started = ColWide(impl_->f, st, 1);
        s.finished = ColWide(impl_->f, st, 2);
        s.games = ColWide(impl_->f, st, 3);
        s.findingCount = (int)impl_->f.column_int64_(st, 4);
        s.activityCount = (int)impl_->f.column_int64_(st, 5);
        out.push_back(std::move(s));
    }
    impl_->f.finalize_(st);
    return true;
}

bool Db::GetRecent(int limit, std::vector<Finding>& out) {
    return GetFindings(out, limit, true);
}

bool Db::GetStats(DbStats& out) {
    std::lock_guard<std::mutex> lk(mutex_);
    out = DbStats{};
    if (!db_) return false;
    auto scalar = [&](const std::string& sql) -> int {
        sqlite3_stmt* st = nullptr;
        int v = 0;
        if (impl_->f.prepare_(db_, sql.c_str(), -1, &st, nullptr) == SQLITE_OK_ && st) {
            if (impl_->f.step_(st) == SQLITE_ROW_) v = (int)impl_->f.column_int64_(st, 0);
            impl_->f.finalize_(st);
        }
        return v;
    };
    auto group = [&](const std::string& sql, std::vector<std::pair<std::wstring, int>>& dst) {
        sqlite3_stmt* st = nullptr;
        if (impl_->f.prepare_(db_, sql.c_str(), -1, &st, nullptr) == SQLITE_OK_ && st) {
            while (impl_->f.step_(st) == SQLITE_ROW_) {
                dst.push_back({ColWide(impl_->f, st, 0), (int)impl_->f.column_int64_(st, 1)});
            }
            impl_->f.finalize_(st);
        }
    };
    out.scans = scalar("SELECT COUNT(*) FROM Scans;");
    out.totalFindings = scalar("SELECT COUNT(*) FROM ScanResult;");
    out.totalActivity = scalar("SELECT COUNT(*) FROM Activity;");
    {
        sqlite3_stmt* st = nullptr;
        if (impl_->f.prepare_(db_, "SELECT COALESCE(MAX(Id),0) FROM Scans", -1, &st, nullptr) == SQLITE_OK_ && st) {
            if (impl_->f.step_(st) == SQLITE_ROW_) out.latestScanId = impl_->f.column_int64_(st, 0);
            impl_->f.finalize_(st);
        }
    }
    if (out.latestScanId > 0) {
        const std::string where = " WHERE ScanId=" + std::to_string(out.latestScanId);
        out.findings = scalar("SELECT COUNT(*) FROM ScanResult" + where + ";");
        out.high = scalar("SELECT COUNT(*) FROM ScanResult" + where +
                          " AND Severity IN ('Critical','High');");
        out.activity = scalar("SELECT COUNT(*) FROM Activity" + where + ";");
        group("SELECT Category, COUNT(*) FROM ScanResult" + where +
              " GROUP BY Category ORDER BY COUNT(*) DESC;", out.byCategory);
        group("SELECT Game, COUNT(*) FROM ScanResult" + where +
              " GROUP BY Game ORDER BY COUNT(*) DESC;", out.byGame);
    }
    return true;
}
