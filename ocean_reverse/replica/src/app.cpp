#include "app.h"
#include "util.h"
#include <algorithm>
#include <thread>

namespace {

Db gDb;
Theme gTheme;
std::string gThemeJson;
std::mutex gThemeMutex;
bool gConsent = false;
std::set<std::wstring> gSelected;
std::mutex gConfigMutex;
std::mutex gScanMutex;
std::atomic<bool> gScanning{false};
std::atomic<int> gProgress{0};
std::atomic<unsigned long long> gScanStartTick{0};
std::mutex gStatusMutex;
std::wstring gStatusText = L"Ready";
std::wstring gServerUrl;
HWND gHwnd = nullptr;
int gLastCount = 0;
long long gLastScanId = 0;

const char* kDefaultThemeJson =
    "{\n"
    "  \"themeTitle\": \"Ocean\",\n"
    "  \"background\": \"#1F2A44\",\n"
    "  \"BackgroundColor\": \"#1F2A44\",\n"
    "  \"ClearColor\": \"#1F2A44\",\n"
    "  \"MainColor\": \"#3B82F6\",\n"
    "  \"MainLogoColor\": \"#3B82F6\",\n"
    "  \"MainTextColor\": \"#E6F0FF\",\n"
    "  \"ProgressColor\": \"#60A5FA\",\n"
    "  \"FinishedColor\": \"#3B82F6\",\n"
    "  \"StatusText\": \"#93C5FD\",\n"
    "  \"statusText\": \"#9CC3FF\",\n"
    "  \"CopyrightColor\": \"#99bbee\",\n"
    "  \"FooterText\": \"POWERED BY ANTICHEAT.AC\",\n"
    "  \"LoadingTextColor\": \"#93C5FD\",\n"
    "  \"NotificationColor\": \"#3B82F6\",\n"
    "  \"RayColor\": \"#60A5FA\",\n"
    "  \"font\": \"Segoe UI\",\n"
    "  \"displaytext\": \"true\"\n"
    "}\n";

std::string FindJsonString(const std::string& j, const std::string& key, const std::string& def = "") {
    std::string pat = "\"" + key + "\"";
    size_t p = j.find(pat);
    if (p == std::string::npos) return def;
    p = j.find(':', p + pat.size());
    if (p == std::string::npos) return def;
    ++p;
    while (p < j.size() && (j[p] == ' ' || j[p] == '\t' || j[p] == '\r' || j[p] == '\n')) ++p;
    if (p >= j.size()) return def;
    if (j[p] == '"') {
        ++p;
        std::string out;
        while (p < j.size() && j[p] != '"') {
            if (j[p] == '\\' && p + 1 < j.size()) {
                char c = j[p + 1];
                if (c == 'n') out.push_back('\n');
                else if (c == 't') out.push_back('\t');
                else if (c == 'r') out.push_back('\r');
                else out.push_back(c);
                p += 2;
            } else {
                out.push_back(j[p++]);
            }
        }
        return out;
    }
    size_t e = p;
    while (e < j.size() && j[e] != ',' && j[e] != '}' && j[e] != '\n' && j[e] != '\r') ++e;
    return util::TrimAscii(j.substr(p, e - p));
}

std::string ConfigPath() { return util::Utf8(util::StateDir() + L"\\replica-config.json"); }
std::wstring ThemePath() { return util::StateDir() + L"\\scanner-theme.json"; }

void LoadTheme() {
    std::string raw;
    if (!util::ReadFileUtf8(ThemePath(), raw) || raw.empty()) {
        raw = kDefaultThemeJson;
        util::WriteFileUtf8(ThemePath(), raw);
    } else {
        // Ensure required defaults exist in older/minimal theme files.
        if (FindJsonString(raw, "background").empty()) {
            raw = kDefaultThemeJson;
            util::WriteFileUtf8(ThemePath(), raw);
        }
    }
    Theme t;
    t.bg = util::ParseColor(FindJsonString(raw, "background", "#1F2A44"), t.bg);
    if (FindJsonString(raw, "BackgroundColor").size() == 7) t.bg = util::ParseColor(FindJsonString(raw, "BackgroundColor"), t.bg);
    auto blend = [](COLORREF a, COLORREF b, int num, int den) -> COLORREF {
        auto ch = [&](int x, int y) { return (BYTE)((x * num + y * (den - num)) / den); };
        return RGB(ch(GetRValue(a), GetRValue(b)), ch(GetGValue(a), GetGValue(b)), ch(GetBValue(a), GetBValue(b)));
    };
    t.panel = blend(t.bg, RGB(255, 255, 255), 6, 100);
    t.panel2 = blend(t.bg, RGB(0, 0, 0), 80, 100);
    t.accent = util::ParseColor(FindJsonString(raw, "MainLogoColor", FindJsonString(raw, "MainColor", "#3B82F6").c_str()), t.accent);
    t.accent2 = util::ParseColor(FindJsonString(raw, "ProgressColor", "#60A5FA"), t.accent2);
    t.text = util::ParseColor(FindJsonString(raw, "MainTextColor", "#E6F0FF"), t.text);
    t.muted = util::ParseColor(FindJsonString(raw, "CopyrightColor", "#99bbee"), t.muted);
    t.soft = util::ParseColor(FindJsonString(raw, "StatusText", "#93C5FD"), t.soft);
    t.border = blend(t.accent, t.bg, 30, 100);
    std::string f = FindJsonString(raw, "font", "Segoe UI");
    if (!f.empty() && f != "default") t.font = util::Widen(f);
    t.displaytext = FindJsonString(raw, "displaytext", "true") != "false";
    {
        std::lock_guard<std::mutex> lk(gThemeMutex);
        gTheme = t;
        gThemeJson = raw;
    }
}

void LoadConfig() {
    std::string raw;
    if (!util::ReadFileUtf8(util::Widen(ConfigPath()), raw) || raw.empty()) {
        gConsent = false;
        gSelected.clear();
        for (auto& g : AllGameNames()) gSelected.insert(g);
        return;
    }
    gConsent = FindJsonString(raw, "consent", "false") == "true";
    gSelected.clear();
    size_t a = raw.find("\"selectedGames\"");
    if (a != std::string::npos) a = raw.find('[', a);
    if (a != std::string::npos) {
        size_t b = raw.find(']', a);
        std::string arr = raw.substr(a + 1, b == std::string::npos ? std::string::npos : b - a - 1);
        size_t p = 0;
        while ((p = arr.find('"', p)) != std::string::npos) {
            size_t e = arr.find('"', p + 1);
            if (e == std::string::npos) break;
            std::wstring g = util::Widen(arr.substr(p + 1, e - p - 1));
            for (auto& known : AllGameNames()) {
                if (util::IEquals(known, g)) { gSelected.insert(known); break; }
            }
            p = e + 1;
        }
    }
    if (gSelected.empty()) for (auto& g : AllGameNames()) gSelected.insert(g);
}

void SaveConfig() {
    std::string out = "{\n  \"consent\": ";
    out += gConsent ? "true" : "false";
    out += ",\n  \"selectedGames\": [";
    bool first = true;
    for (auto& g : AllGameNames()) {
        if (!gSelected.count(g)) continue;
        if (!first) out += ", ";
        out += "\"" + util::JsonEscapeUtf8(g) + "\"";
        first = false;
    }
    out += "]\n}\n";
    util::WriteFileUtf8(util::Widen(ConfigPath()), out);
}

void RunScanJob(std::vector<std::wstring> games) {
    std::vector<std::wstring> ordered;
    for (auto& g : AllGameNames()) if (std::find_if(games.begin(), games.end(),
            [&](const std::wstring& x) { return util::IEquals(x, g); }) != games.end()) ordered.push_back(g);
    if (ordered.empty()) ordered = games;
    std::wstring started = util::NowLocal();
    auto cb = [](int prog, const std::wstring& msg) { AppSetStatus(prog, msg); };
    ScanEvidence evidence = RunOceanScan(ordered, cb);
    std::wstring finished = util::NowLocal();
    std::wstring gamesList;
    for (size_t i = 0; i < ordered.size(); ++i) {
        if (i) gamesList += L", ";
        gamesList += ordered[i];
    }
    long long scanId = 0;
    bool stored = gDb.AddScan(started, finished, gamesList, evidence.findings, evidence.activity, scanId);
    gLastCount = (int)evidence.findings.size();
    gLastScanId = scanId;
    std::wstring msg = stored
        ? (L"Scan complete — " + std::to_wstring(evidence.findings.size()) + L" finding(s)")
        : (L"Scan complete — findings could not be stored");
    AppSetStatus(100, msg);
    gScanning.store(false);
    HWND hwnd = gHwnd;
    if (hwnd) PostMessageW(hwnd, APP_WM_SCAN_DONE, (WPARAM)gLastCount, 0);
}

} // namespace

void AppInitialize() {
    util::EnsureDir(util::StateDir());
    // Boot-session rule: all scan history/evidence is cleared automatically after a restart.
    util::ResetSessionIfNewBoot(util::StateDir());
    LoadTheme();
    LoadConfig();
    std::wstring dbPath = util::StateDir() + L"\\ocean.db";
    gDb.Open(dbPath);
    AppSetStatus(0, L"Ready");
}

void AppShutdown() {
    gDb.Close();
}

Theme AppTheme() {
    std::lock_guard<std::mutex> lk(gThemeMutex);
    return gTheme;
}

std::string AppThemeJsonUtf8() {
    std::lock_guard<std::mutex> lk(gThemeMutex);
    return gThemeJson;
}

bool AppConsent() {
    std::lock_guard<std::mutex> lk(gConfigMutex);
    return gConsent;
}

void AppSetConsent(bool v) {
    {
        std::lock_guard<std::mutex> lk(gConfigMutex);
        gConsent = v;
    }
    SaveConfig();
}

std::vector<std::wstring> AppSelectedGames() {
    std::lock_guard<std::mutex> lk(gConfigMutex);
    std::vector<std::wstring> out;
    for (auto& g : AllGameNames()) if (gSelected.count(g)) out.push_back(g);
    return out;
}

void AppSetSelectedGames(const std::vector<std::wstring>& games) {
    {
        std::lock_guard<std::mutex> lk(gConfigMutex);
        gSelected.clear();
        for (auto& g : AllGameNames()) {
            for (auto& x : games) if (util::IEquals(x, g)) { gSelected.insert(g); break; }
        }
    }
    SaveConfig();
}

bool AppStartScanAsync(const std::vector<std::wstring>& games) {
    if (gScanning.exchange(true)) return false;
    gScanStartTick.store(GetTickCount64());
    AppSetStatus(2, L"Starting scan...");
    std::thread([games]() { RunScanJob(games); }).detach();
    return true;
}

bool AppRunScanSync(const std::vector<std::wstring>& games, int& outCount, long long& outScanId) {
    if (gScanning.exchange(true)) return false;
    gScanStartTick.store(GetTickCount64());
    AppSetStatus(2, L"Starting scan...");
    RunScanJob(games);
    outCount = gLastCount;
    outScanId = gLastScanId;
    return true;
}

bool AppIsScanning() { return gScanning.load(); }

int AppProgress() { return gProgress.load(); }

int AppScanElapsedSeconds() {
    if (!gScanning.load()) return 0;
    unsigned long long st = gScanStartTick.load();
    if (!st) return 0;
    return (int)((GetTickCount64() - st) / 1000ULL);
}

std::wstring AppStatusText() {
    std::lock_guard<std::mutex> lk(gStatusMutex);
    return gStatusText;
}

void AppSetStatus(int progress, const std::wstring& text) {
    gProgress.store(progress);
    std::lock_guard<std::mutex> lk(gStatusMutex);
    gStatusText = text;
}

Db& AppDb() { return gDb; }

std::wstring AppServerUrl() {
    std::lock_guard<std::mutex> lk(gConfigMutex);
    return gServerUrl;
}

void AppSetServerUrl(const std::wstring& url) {
    std::lock_guard<std::mutex> lk(gConfigMutex);
    gServerUrl = url;
}

HWND AppMainHwnd() { return gHwnd; }

void AppSetMainHwnd(HWND hwnd) { gHwnd = hwnd; }
