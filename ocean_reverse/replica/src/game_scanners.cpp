#include "game_scanners.h"
#include <tlhelp32.h>
#include <wincodec.h>
#include <objbase.h>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <cwchar>
#include <cwctype>
#include <functional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#pragma comment(lib, "windowscodecs.lib")
#pragma comment(lib, "ole32.lib")

namespace {

// ---------------------------------------------------------------------------
// Shared constants / small helpers
// ---------------------------------------------------------------------------

constexpr size_t kGameFindingCap = 120;   // expanded game-profile findings
constexpr size_t kJarFindingCap = 60;     // JAR detections
constexpr size_t kClassFindingCap = 40;   // loose .class detections
constexpr size_t kXrayFindingCap = 40;    // resource-pack detections
constexpr size_t kTotalFindingCap = 320;  // hard collector safety cap
constexpr size_t kTotalActivityCap = 4000;
constexpr int kMaxPeFiles = 150;
constexpr int kMaxLooseClasses = 100;
constexpr int kMaxJars = 160;
constexpr size_t kJarMaxBytes = 64ULL * 1024ULL * 1024ULL;
constexpr int kMaxConnectionLines = 60;
constexpr size_t kMaxLogTailBytes = 512u * 1024u;
constexpr int kMaxJavaConnections = 60;

std::wstring TruncateText(const std::wstring& s, size_t maxLen) {
    if (s.size() <= maxLen) return s;
    if (maxLen <= 3) return s.substr(0, maxLen);
    return s.substr(0, maxLen - 3) + L"...";
}

std::wstring SanitizeLine(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size());
    for (wchar_t ch : s) {
        if (ch == L'\t') out.push_back(L' ');
        else if (ch < 0x20 || ch == 0x7F) out.push_back(L' ');
        else out.push_back(ch);
    }
    return util::Trim(out);
}

// util::Widen returns an empty string for malformed UTF-8; fall back to a
// byte-wise Latin-1 mapping so ASCII tokens are still visible.
std::wstring WidenLoose(const std::string& s) {
    if (s.empty()) return L"";
    std::wstring w = util::Widen(s);
    if (!w.empty()) return w;
    std::wstring out;
    out.reserve(s.size());
    for (unsigned char ch : s) out.push_back((wchar_t)ch);
    return out;
}

std::wstring JoinWide(const std::vector<std::wstring>& items, size_t maxItems) {
    std::wstring out;
    for (size_t i = 0; i < items.size() && i < maxItems; ++i) {
        if (i) out += L", ";
        out += items[i];
    }
    return out;
}

bool FindDataTouchedThisBoot(const WIN32_FIND_DATAW& fd) {
    return util::IsFileTimeSinceBoot(fd.ftLastWriteTime) || util::IsFileTimeSinceBoot(fd.ftCreationTime);
}

struct Collector {
    std::vector<Finding> findings;
    std::vector<ActivityItem> activity;
    std::set<std::wstring> seenFindings;
    std::set<std::wstring> seenActivity;
    size_t maxFindings = kTotalFindingCap;
    size_t maxActivity = kTotalActivityCap;

    bool AddFinding(const std::wstring& game, const std::wstring& category, const std::wstring& name,
                    const std::wstring& severity, const std::wstring& path, const std::wstring& details,
                    const std::wstring& sha = L"") {
        if (findings.size() >= maxFindings) return false;
        std::wstring key = util::Lower(game + L"|" + category + L"|" + name + L"|" + path);
        if (!seenFindings.insert(key).second) return false;
        Finding f;
        f.game = game;
        f.category = category;
        f.name = name;
        f.severity = severity;
        f.path = path;
        f.details = details;
        f.sha256 = sha;
        f.timestamp = util::NowLocal();
        findings.push_back(std::move(f));
        return true;
    }

    bool AddActivity(const std::wstring& category, const std::wstring& name, const std::wstring& path,
                     const std::wstring& detail, const std::wstring& severity = L"Info") {
        if (activity.size() >= maxActivity) return false;
        std::wstring key = util::Lower(category + L"|" + name + L"|" + path + L"|" + detail);
        if (!seenActivity.insert(key).second) return false;
        ActivityItem a;
        a.category = category;
        a.name = name;
        a.path = path;
        a.detail = detail;
        a.severity = severity.empty() ? L"Info" : severity;
        a.timestamp = util::NowLocal();
        activity.push_back(std::move(a));
        return true;
    }
};

// ---------------------------------------------------------------------------
// Process snapshot and filesystem helpers
// ---------------------------------------------------------------------------

struct ProcInfo {
    DWORD pid = 0;
    std::wstring name;
    std::wstring path;
};

std::vector<ProcInfo> SnapshotProcesses() {
    std::vector<ProcInfo> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            ProcInfo p;
            p.pid = pe.th32ProcessID;
            p.name = pe.szExeFile;
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, p.pid);
            if (h) {
                wchar_t buf[1024]{};
                DWORD n = 1024;
                if (QueryFullProcessImageNameW(h, 0, buf, &n)) p.path.assign(buf, n);
                CloseHandle(h);
            }
            out.push_back(std::move(p));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return out;
}

std::wstring NormalizeLongPath(std::wstring p) {
    if (p.rfind(L"\\\\?\\UNC\\", 0) == 0) return L"\\\\" + p.substr(8);
    if (p.rfind(L"\\\\?\\", 0) == 0) return p.substr(4);
    return p;
}

std::wstring DirOfPath(const std::wstring& p) {
    return NormalizeLongPath(util::DirName(p));
}

// Recursively walk files under root. cb returns false to stop the walk.
void WalkFiles(const std::wstring& root, int maxDepth, size_t maxFiles,
               const std::function<bool(const std::wstring&, const WIN32_FIND_DATAW&)>& cb) {
    if (root.empty() || !util::DirExists(root)) return;
    struct Frame {
        std::wstring dir;
        int depth = 0;
    };
    std::vector<Frame> stack;
    stack.push_back(Frame{ root, 0 });
    size_t files = 0;
    while (!stack.empty()) {
        Frame cur = std::move(stack.back());
        stack.pop_back();
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((cur.dir + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        bool stop = false;
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
            std::wstring full = cur.dir + L"\\" + fd.cFileName;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (cur.depth < maxDepth) stack.push_back(Frame{ full, cur.depth + 1 });
            } else {
                if (++files > maxFiles) { stop = true; break; }
                if (!cb(full, fd)) { stop = true; break; }
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
        if (stop) return;
    }
}

bool ReadWholeFileBounded(const std::wstring& path, std::vector<BYTE>& out, unsigned long long maxBytes) {
    out.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || (unsigned long long)sz.QuadPart > maxBytes) {
        CloseHandle(h);
        return false;
    }
    out.resize((size_t)sz.QuadPart);
    size_t off = 0;
    bool ok = true;
    while (off < out.size()) {
        DWORD rd = 0;
        DWORD chunk = (DWORD)std::min<size_t>(out.size() - off, 1024u * 1024u);
        if (!ReadFile(h, out.data() + off, chunk, &rd, nullptr) || rd == 0) { ok = false; break; }
        off += rd;
    }
    CloseHandle(h);
    if (!ok) out.clear();
    return ok;
}

// Read up to maxBytes from the start of a file.
bool ReadFileHead(const std::wstring& path, size_t maxBytes, std::string& out) {
    out.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0) { CloseHandle(h); return false; }
    unsigned long long total = (unsigned long long)sz.QuadPart;
    size_t take = (size_t)std::min<unsigned long long>(total, (unsigned long long)maxBytes);
    out.resize(take);
    size_t got = 0;
    while (got < take) {
        DWORD rd = 0;
        DWORD chunk = (DWORD)std::min<size_t>(take - got, 1024u * 1024u);
        if (!ReadFile(h, out.data() + got, chunk, &rd, nullptr) || rd == 0) break;
        got += rd;
    }
    CloseHandle(h);
    out.resize(got);
    return got > 0;
}

// Read up to maxBytes from the end of a file. truncated is set when the
// returned bytes start in the middle of the original file.
bool ReadFileTail(const std::wstring& path, size_t maxBytes, std::string& out, bool& truncated) {
    out.clear();
    truncated = false;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0) { CloseHandle(h); return false; }
    unsigned long long total = (unsigned long long)sz.QuadPart;
    unsigned long long take = total > (unsigned long long)maxBytes ? (unsigned long long)maxBytes : total;
    truncated = total > take;
    LARGE_INTEGER off{};
    off.QuadPart = (LONGLONG)(total - take);
    if (!SetFilePointerEx(h, off, nullptr, FILE_BEGIN)) { CloseHandle(h); return false; }
    out.resize((size_t)take);
    size_t got = 0;
    while (got < out.size()) {
        DWORD rd = 0;
        DWORD chunk = (DWORD)std::min<size_t>(out.size() - got, 1024u * 1024u);
        if (!ReadFile(h, out.data() + got, chunk, &rd, nullptr) || rd == 0) break;
        got += rd;
    }
    CloseHandle(h);
    out.resize(got);
    return got > 0;
}

std::wstring RegString(HKEY root, const wchar_t* sub, const wchar_t* name) {
    wchar_t buf[1024]{};
    DWORD type = 0, cb = sizeof(buf);
    if (RegGetValueW(root, sub, name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, &type, buf, &cb) == ERROR_SUCCESS) {
        buf[1023] = 0;
        return buf;
    }
    return L"";
}

// ---------------------------------------------------------------------------
// Filename token matching (expanded game profiles)
// ---------------------------------------------------------------------------

const std::vector<std::wstring>& FilenameTokens() {
    static const std::vector<std::wstring> tokens = {
        L"xray", L"x-ray", L"freecam", L"free_cam", L"noclip", L"no_clip", L"aimbot", L"aim_bot",
        L"killaura", L"kill_aura", L"wallhack", L"wall_hack", L"autoclicker", L"auto_clicker",
        L"triggerbot", L"silentaim", L"silent_aim", L"bypass", L"inject", L"cheat", L"hacked",
        L"executor", L"exploit", L"spoofer", L"modmenu", L"mod_menu", L"wurst", L"meteor", L"aristois",
        L"seppuku", L"salhack", L"krypton", L"asteria", L"bleachhack", L"rusherhack", L"rusher", L"jigsaw",
        L"liquidbounce", L"novoline", L"gamesense", L"fatality", L"neverlose", L"aimware", L"nixware",
        L"legendware", L"impactclient", L"impact client", L"future client", L"vape", L"horion", L"fullbright",
        L"nofall", L"flyhack", L"speedhack"
    };
    return tokens;
}

bool IsHighSignalToken(const std::wstring& hit) {
    std::wstring h = util::Lower(hit);
    static const wchar_t* const weak[] = {
        L"hacked", L"rusher", L"bypass", L"inject", L"exploit", L"spoofer", L"triggerbot", L"autoclicker",
        L"auto_clicker", L"executor"
    };
    for (auto w : weak) if (h == w) return false;
    return true;
}

bool IsTrustedSecurityName(const std::wstring& text) {
    std::wstring low = util::Lower(text);
    static const wchar_t* const allow[] = {
        L"anticheat", L"anti-cheat", L"easyanticheat", L"battleye", L"beservice", L"vgk", L"vgc.exe",
        L"vanguard", L"faceit", L"esea", L"gameguard", L"nprotect", L"xigncode", L"equ8", L"punkbuster",
        L"denuvo", L"riotclient"
    };
    for (auto a : allow) if (low.find(a) != std::wstring::npos) return true;
    return false;
}

// ---------------------------------------------------------------------------
// Game profiles and roots
// ---------------------------------------------------------------------------

struct GameProfileDef {
    std::wstring name;
    std::vector<std::wstring> aliases;
};

const std::vector<GameProfileDef>& Profiles() {
    static const std::vector<GameProfileDef> defs = {
        { L"FiveM", {} },
        { L"RedM", {} },
        { L"DayZ", {} },
        { L"SCUM", {} },
        { L"Roblox", {} },
        { L"Rust", {} },
        { L"Hytale", {} },
        { L"Minecraft", { L"Minecraft Java" } },
        { L"AltV", { L"Alt:V", L"Alt V" } },
        { L"RageMP", { L"Rage MP", L"Rage:MP" } },
        { L"SanAndreas", { L"San Andreas", L"GTA San Andreas", L"SA-MP", L"SAMP", L"MTA" } },
        { L"Bedrock", { L"Minecraft Bedrock", L"Bedrock Edition" } },
        { L"Cod", { L"Call of Duty", L"CallOfDuty", L"COD" } },
        { L"FreeFire", { L"Free Fire", L"Garena Free Fire" } }
    };
    return defs;
}

bool GameWanted(const std::vector<std::wstring>& selected, const GameProfileDef& def) {
    if (selected.empty()) return true;
    for (const auto& sel : selected) {
        if (sel.empty()) continue;
        if (util::IEquals(sel, L"All Games") || util::IEquals(sel, L"All")) return true;
        if (util::IEquals(sel, def.name)) return true;
        for (const auto& a : def.aliases) if (util::IEquals(sel, a)) return true;
    }
    return false;
}

struct RootSpec {
    std::wstring path;
    int depth = 2;
    size_t maxFiles = 2000;
};

struct ProfileScan {
    std::wstring name;
    std::vector<RootSpec> roots;
};

std::vector<std::wstring> RunningGameDirs(const std::vector<ProcInfo>& procs,
                                          const std::vector<std::wstring>& exeNames) {
    std::vector<std::wstring> out;
    std::set<std::wstring> seen;
    for (const auto& p : procs) {
        if (p.path.empty()) continue;
        std::wstring rawName = p.name.empty() ? util::BaseName(p.path) : p.name;
        std::wstring bn = util::Lower(util::BaseName(rawName));
        bool match = false;
        for (const auto& e : exeNames) {
            if (bn == e) { match = true; break; }
        }
        if (!match) continue;
        std::wstring dir = DirOfPath(p.path);
        if (dir.empty()) continue;
        if (seen.insert(util::Lower(dir)).second) out.push_back(dir);
    }
    return out;
}

std::vector<RootSpec> GatherRoots(const std::wstring& game, const std::vector<ProcInfo>& procs,
                                  const std::wstring& up, const std::wstring& appdata,
                                  const std::wstring& local, const std::wstring& docs) {
    (void)up;
    std::vector<RootSpec> roots;
    std::set<std::wstring> seen;
    auto add = [&](const std::wstring& p, int depth, size_t maxFiles) {
        if (p.size() < 4) return;
        bool absolute = (iswalpha(p[0]) && p[1] == L':' && p[2] == L'\\') || p.rfind(L"\\\\", 0) == 0;
        if (!absolute) return;
        std::wstring key = util::Lower(p);
        if (!seen.insert(key).second) return;
        if (!util::DirExists(p)) return;
        roots.push_back(RootSpec{ p, depth, maxFiles });
    };
    auto addRunning = [&](const std::vector<std::wstring>& exes) {
        for (const auto& d : RunningGameDirs(procs, exes)) add(d, 1, 600);
    };

    if (game == L"FiveM") {
        add(local + L"\\FiveM", 3, 4000);
        add(appdata + L"\\CitizenFX", 3, 2500);
        add(docs + L"\\FiveM", 2, 800);
        addRunning({ L"fivem.exe", L"fivem_roslauncher.exe", L"fivem_chromebrowser.exe", L"fivem_authbrowser.exe" });
    } else if (game == L"RedM") {
        add(local + L"\\RedM", 3, 4000);
        add(appdata + L"\\RedM", 3, 2000);
        add(appdata + L"\\CitizenFX", 3, 2500);
        add(docs + L"\\RedM", 2, 800);
        addRunning({ L"redm.exe", L"redm_launcher.exe" });
    } else if (game == L"DayZ") {
        add(local + L"\\DayZ", 3, 2500);
        add(appdata + L"\\DayZ", 3, 2000);
        add(docs + L"\\DayZ", 2, 800);
        addRunning({ L"dayz_x64.exe", L"dayz_be.exe", L"dayzserver_x64.exe" });
    } else if (game == L"SCUM") {
        add(local + L"\\SCUM", 3, 2500);
        add(appdata + L"\\SCUM", 3, 2000);
        add(docs + L"\\SCUM", 2, 800);
        addRunning({ L"scum.exe", L"scumserver.exe" });
    } else if (game == L"Roblox") {
        add(local + L"\\Roblox", 3, 4000);
        add(appdata + L"\\Roblox", 3, 1500);
        add(docs + L"\\Roblox", 2, 800);
        addRunning({ L"robloxplayerbeta.exe", L"robloxplayerlauncher.exe", L"robloxstudiobeta.exe" });
    } else if (game == L"Rust") {
        add(local + L"\\Rust", 3, 2500);
        add(appdata + L"\\Rust", 3, 1500);
        add(docs + L"\\Rust", 2, 600);
        addRunning({ L"rustclient.exe", L"rust.exe", L"rustdedicated.exe" });
    } else if (game == L"Hytale") {
        add(local + L"\\Hytale", 3, 2500);
        add(appdata + L"\\Hytale", 3, 2000);
        add(docs + L"\\Hytale", 2, 600);
        addRunning({ L"hytaleclient.exe", L"hytale.exe", L"hytalelauncher.exe" });
    } else if (game == L"Minecraft") {
        std::wstring mc = appdata + L"\\.minecraft";
        add(mc + L"\\mods", 1, 1200);
        add(mc + L"\\config", 2, 1200);
        add(mc + L"\\versions", 3, 1500);
        add(mc + L"\\resourcepacks", 2, 1000);
        add(mc + L"\\shaderpacks", 2, 600);
    } else if (game == L"AltV") {
        add(local + L"\\altv", 3, 2500);
        add(appdata + L"\\altv", 3, 2000);
        addRunning({ L"altv.exe", L"altv-launcher.exe", L"altv_launcher.exe" });
    } else if (game == L"RageMP") {
        add(appdata + L"\\RageMP", 3, 2500);
        add(local + L"\\RageMP", 3, 2500);
        addRunning({ L"ragemp_v.exe", L"ragemp.exe", L"ragemp_launcher.exe" });
    } else if (game == L"SanAndreas") {
        add(docs + L"\\GTA San Andreas User Files", 3, 1500);
        add(appdata + L"\\MTA", 3, 2000);
        add(local + L"\\MTA", 3, 1500);
        addRunning({ L"samp.exe", L"gta_sa.exe", L"gta-sa.exe" });
    } else if (game == L"Bedrock") {
        std::wstring pkgs = local + L"\\Packages";
        if (pkgs.size() >= 4 && util::DirExists(pkgs)) {
            WIN32_FIND_DATAW fd{};
            HANDLE h = FindFirstFileW((pkgs + L"\\*").c_str(), &fd);
            if (h != INVALID_HANDLE_VALUE) {
                do {
                    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                    if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
                    std::wstring nm = fd.cFileName;
                    if (util::Lower(nm).rfind(L"microsoft.minecraftuwp_", 0) == 0) {
                        add(pkgs + L"\\" + nm + L"\\LocalState", 3, 1200);
                    }
                } while (FindNextFileW(h, &fd));
                FindClose(h);
            }
        }
        add(appdata + L"\\Minecraft Bedrock", 3, 1500);
        addRunning({ L"minecraft.windows.exe" });
    } else if (game == L"Cod") {
        add(local + L"\\Call of Duty", 2, 1200);
        add(local + L"\\CallOfDuty", 2, 1200);
        add(local + L"\\COD", 2, 1200);
        add(appdata + L"\\Call of Duty", 2, 1200);
        add(appdata + L"\\CallOfDuty", 2, 1200);
        add(appdata + L"\\COD", 2, 1200);
        add(docs + L"\\Call of Duty", 2, 800);
        add(docs + L"\\CallOfDuty", 2, 800);
        add(docs + L"\\COD", 2, 800);
    } else if (game == L"FreeFire") {
        add(local + L"\\Free Fire", 2, 1200);
        add(local + L"\\FreeFire", 2, 1200);
        add(appdata + L"\\Free Fire", 2, 1200);
        add(appdata + L"\\FreeFire", 2, 1200);
        add(docs + L"\\Free Fire", 2, 800);
        add(docs + L"\\FreeFire", 2, 800);
    }
    return roots;
}

struct GameScanStats {
    size_t roots = 0;
    size_t files = 0;
    size_t suspicious = 0;
};

void ScanGameProfile(Collector& c, const std::wstring& game, const std::vector<RootSpec>& roots,
                     GameScanStats& stats, size_t cap) {
    static const wchar_t* const skipExt[] = { L".log", L".etl", L".dmp", L".tmp", L".cache" };
    for (const auto& root : roots) {
        if (stats.suspicious >= cap) break;
        ++stats.roots;
        WalkFiles(root.path, root.depth, root.maxFiles, [&](const std::wstring& file, const WIN32_FIND_DATAW& fd) {
            if (stats.suspicious >= cap) return false;
            if (!FindDataTouchedThisBoot(fd)) return true; // boot-session files only
            {
                // Resource packs are handled by the dedicated X-Ray analyzer (name/meta/WIC
                // alpha) so the same pack is not reported twice under Game + X-Ray.
                const std::wstring lowPath = util::Lower(file);
                if (lowPath.find(L"\\.minecraft\\resourcepacks\\") != std::wstring::npos) return true;
            }
            ++stats.files;
            std::wstring bn = util::BaseName(file);
            if (IsTrustedSecurityName(bn)) return true;
            std::wstring ext = util::ExtLower(file);
            for (auto sx : skipExt) if (ext == sx) return true;
            std::wstring low = util::Lower(bn);
            for (const auto& tok : FilenameTokens()) {
                if (low.find(tok) == std::wstring::npos) continue;
                if (c.findings.size() >= c.maxFindings) return false;
                std::wstring sev = IsHighSignalToken(tok) ? L"High" : L"Medium";
                std::wstring details = L"Filename matched token '" + tok + L"' under " + game + L" profile";
                if (c.AddFinding(game, L"Game", L"Suspicious Game File: " + bn, sev, file, details,
                                 util::Widen(util::Sha256File(file)))) {
                    ++stats.suspicious;
                    c.AddActivity(L"Game", bn, file, details, sev);
                }
                return true;
            }
            return true;
        });
    }
}

// ---------------------------------------------------------------------------
// PE compilation timestamps
// ---------------------------------------------------------------------------

bool ReadPeTimestamp(const std::wstring& path, DWORD& ts) {
    ts = 0;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 64) { CloseHandle(h); return false; }
    unsigned long long fileSize = (unsigned long long)sz.QuadPart;
    auto readAt = [&](unsigned long long off, void* buf, DWORD n) -> bool {
        if (off > fileSize || (unsigned long long)n > fileSize - off) return false;
        LARGE_INTEGER li{};
        li.QuadPart = (LONGLONG)off;
        if (!SetFilePointerEx(h, li, nullptr, FILE_BEGIN)) return false;
        DWORD rd = 0;
        return ReadFile(h, buf, n, &rd, nullptr) && rd == n;
    };
    BYTE dos[64]{};
    bool ok = false;
    if (readAt(0, dos, 64) && dos[0] == 'M' && dos[1] == 'Z') {
        DWORD lfanew = (DWORD)dos[0x3C] | ((DWORD)dos[0x3D] << 8) |
                       ((DWORD)dos[0x3E] << 16) | ((DWORD)dos[0x3F] << 24);
        if (lfanew >= 4 && lfanew < 16u * 1024u * 1024u &&
            (unsigned long long)lfanew + 24ULL <= fileSize) {
            BYTE coff[24]{};
            if (readAt(lfanew, coff, 24) && coff[0] == 'P' && coff[1] == 'E' && coff[2] == 0 && coff[3] == 0) {
                ts = (DWORD)coff[8] | ((DWORD)coff[9] << 8) |
                     ((DWORD)coff[10] << 16) | ((DWORD)coff[11] << 24);
                ok = ts != 0;
            }
        }
    }
    CloseHandle(h);
    return ok;
}

std::wstring FormatPeTime(DWORD ts) {
    if (ts == 0) return L"";
    // Keep only plausible 1980-01-01 .. 2100-01-01 timestamps (UTC).
    if (ts < 315532800u || ts > 4102444800u) return L"";
    time_t t = (time_t)ts;
    struct tm tmv {};
    if (gmtime_s(&tmv, &t) != 0) return L"";
    if (tmv.tm_year < 80 || tmv.tm_year > 200) return L"";
    wchar_t buf[64]{};
    swprintf(buf, 64, L"%04d-%02d-%02d %02d:%02d:%02d UTC",
             tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
             tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    return buf;
}

void ScanPeCompilationDates(Collector& c, const std::vector<ProfileScan>& chosen) {
    int inspected = 0;
    int emitted = 0;
    std::set<std::wstring> seenFiles;
    for (const auto& ps : chosen) {
        if (inspected >= kMaxPeFiles) break;
        for (const auto& root : ps.roots) {
            if (inspected >= kMaxPeFiles) break;
            int depth = std::min(root.depth, 2);
            WalkFiles(root.path, depth, 4000, [&](const std::wstring& file, const WIN32_FIND_DATAW& fd) {
                if (inspected >= kMaxPeFiles) return false;
                if (!FindDataTouchedThisBoot(fd)) return true; // boot-session files only
                std::wstring ext = util::ExtLower(file);
                if (ext != L".exe" && ext != L".dll") return true;
                if (!seenFiles.insert(util::Lower(file)).second) return true;
                ++inspected;
                DWORD ts = 0;
                if (!ReadPeTimestamp(file, ts)) return true;
                std::wstring when = FormatPeTime(ts);
                if (when.empty()) return true;
                if (c.AddActivity(L"Compilation Dates", util::BaseName(file), file,
                                  L"PE compile time: " + when, L"Info")) {
                    ++emitted;
                }
                return true;
            });
        }
    }
    c.AddActivity(L"System", L"Compilation Dates", L"",
                  L"PE files inspected (modified this boot): " + std::to_wstring(inspected) + L"; compile timestamps recorded: " +
                      std::to_wstring(emitted),
                  L"Info");
}

// ---------------------------------------------------------------------------
// ZIP central-directory reader, bounded raw DEFLATE decoder (RFC 1951)
// ---------------------------------------------------------------------------

WORD ZipU16(const std::vector<BYTE>& b, size_t o) {
    return (WORD)(b[o] | ((WORD)b[o + 1] << 8));
}

DWORD ZipU32(const std::vector<BYTE>& b, size_t o) {
    return (DWORD)b[o] | ((DWORD)b[o + 1] << 8) | ((DWORD)b[o + 2] << 16) | ((DWORD)b[o + 3] << 24);
}

struct ZipEntryInfo {
    std::wstring name;
    WORD method = 0;
    DWORD compSize = 0;
    DWORD uncompSize = 0;
    DWORD localOffset = 0;
};

bool ParseZipCentralDirectory(const std::vector<BYTE>& data, std::vector<ZipEntryInfo>& entries, size_t maxEntries) {
    entries.clear();
    if (data.size() < 22) return false;
    size_t minOff = data.size() > 65557 ? data.size() - 65557 : 0;
    size_t eocd = std::string::npos;
    for (size_t i = data.size() - 22 + 1; i > minOff;) {
        --i;
        if (data[i] == 0x50 && data[i + 1] == 0x4B && data[i + 2] == 0x05 && data[i + 3] == 0x06) {
            eocd = i;
            break;
        }
    }
    if (eocd == std::string::npos) return false;
    WORD count = ZipU16(data, eocd + 10);
    DWORD cdOff = ZipU32(data, eocd + 16);
    if (cdOff == 0xFFFFFFFFu || cdOff >= data.size()) return false;
    size_t pos = (size_t)cdOff;
    for (WORD i = 0; i < count && entries.size() < maxEntries; ++i) {
        if (pos + 46 > data.size()) break;
        if (!(data[pos] == 0x50 && data[pos + 1] == 0x4B && data[pos + 2] == 0x01 && data[pos + 3] == 0x02)) break;
        WORD method = ZipU16(data, pos + 10);
        DWORD compSize = ZipU32(data, pos + 20);
        DWORD uncompSize = ZipU32(data, pos + 24);
        WORD nameLen = ZipU16(data, pos + 28);
        WORD extraLen = ZipU16(data, pos + 30);
        WORD commentLen = ZipU16(data, pos + 32);
        DWORD localOff = ZipU32(data, pos + 42);
        size_t nameOff = pos + 46;
        if (nameOff + nameLen > data.size()) break;
        if (nameLen <= 4096) {
            std::string nm(reinterpret_cast<const char*>(data.data() + nameOff), nameLen);
            ZipEntryInfo e;
            e.name = WidenLoose(nm);
            e.method = method;
            e.compSize = compSize;
            e.uncompSize = uncompSize;
            e.localOffset = localOff;
            entries.push_back(std::move(e));
        }
        size_t next = nameOff + (size_t)nameLen + (size_t)extraLen + (size_t)commentLen;
        if (next <= pos || next > data.size()) break;
        pos = next;
    }
    return !entries.empty();
}

struct BitReader {
    const BYTE* p = nullptr;
    size_t n = 0;
    size_t bytePos = 0;
    unsigned bitBuf = 0;
    int bitCnt = 0;

    BitReader(const BYTE* data, size_t len) : p(data), n(len) {}

    bool Bits(int need, unsigned& out) {
        if (need < 0 || need > 16) return false;
        while (bitCnt < need) {
            if (bytePos >= n) return false;
            bitBuf |= (unsigned)p[bytePos++] << bitCnt;
            bitCnt += 8;
        }
        if (need == 0) {
            out = 0;
            return true;
        }
        out = bitBuf & ((1u << need) - 1u);
        bitBuf >>= need;
        bitCnt -= need;
        return true;
    }

    // Discard the remaining bits of the current byte. Only valid when the
    // last operation was Bits(), which leaves bitCnt in [0, 7].
    void AlignByte() {
        bitBuf = 0;
        bitCnt = 0;
    }
};

struct HuffTable {
    int count[16]{};
    int symbol[288]{};
    int maxSym = 0;
};

bool BuildHuff(const int* lengths, int n, HuffTable& t) {
    t = HuffTable{};
    if (n <= 0 || n > 288) return false;
    int nonzero = 0;
    for (int i = 0; i < n; ++i) {
        int l = lengths[i];
        if (l < 0 || l > 15) return false;
        if (l > 0) {
            t.count[l]++;
            ++nonzero;
            if (i > t.maxSym) t.maxSym = i;
        }
    }
    if (nonzero == 0) return true;
    int left = 1;
    for (int len = 1; len <= 15; ++len) {
        left <<= 1;
        left -= t.count[len];
        if (left < 0) return false;
    }
    int offs[16]{};
    for (int len = 1; len < 15; ++len) offs[len + 1] = offs[len] + t.count[len];
    for (int sym = 0; sym <= t.maxSym; ++sym) {
        int l = lengths[sym];
        if (l != 0) t.symbol[offs[l]++] = sym;
    }
    return true;
}

bool DecodeSymbol(BitReader& br, const HuffTable& t, int& sym) {
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= 15; ++len) {
        unsigned b = 0;
        if (!br.Bits(1, b)) return false;
        code |= (int)b;
        int count = t.count[len];
        if (code >= first && code - first < count) {
            int si = index + (code - first);
            if (si < 0 || si >= 288) return false;
            sym = t.symbol[si];
            return true;
        }
        index += count;
        first = (first + count) << 1;
        code <<= 1;
    }
    return false;
}

bool ReadDynamicTables(BitReader& br, HuffTable& lit, HuffTable& dist) {
    unsigned hlit = 0, hdist = 0, hclen = 0;
    if (!br.Bits(5, hlit) || !br.Bits(5, hdist) || !br.Bits(4, hclen)) return false;
    int nlit = (int)hlit + 257;
    int ndist = (int)hdist + 1;
    int nclen = (int)hclen + 4;
    if (nlit > 288 || ndist > 32) return false;
    static const int order[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };
    int clLens[19]{};
    for (int i = 0; i < nclen; ++i) {
        unsigned v = 0;
        if (!br.Bits(3, v)) return false;
        clLens[order[i]] = (int)v;
    }
    HuffTable cl;
    if (!BuildHuff(clLens, 19, cl)) return false;
    std::vector<int> lens((size_t)(nlit + ndist), 0);
    int idx = 0;
    int total = nlit + ndist;
    while (idx < total) {
        int sym = 0;
        if (!DecodeSymbol(br, cl, sym)) return false;
        if (sym < 16) {
            lens[(size_t)idx++] = sym;
        } else if (sym == 16) {
            if (idx == 0) return false;
            unsigned rep = 0;
            if (!br.Bits(2, rep)) return false;
            rep += 3;
            if (idx + (int)rep > total) return false;
            int prev = lens[(size_t)(idx - 1)];
            for (unsigned k = 0; k < rep; ++k) lens[(size_t)idx++] = prev;
        } else if (sym == 17) {
            unsigned rep = 0;
            if (!br.Bits(3, rep)) return false;
            rep += 3;
            if (idx + (int)rep > total) return false;
            idx += (int)rep;
        } else if (sym == 18) {
            unsigned rep = 0;
            if (!br.Bits(7, rep)) return false;
            rep += 11;
            if (idx + (int)rep > total) return false;
            idx += (int)rep;
        } else {
            return false;
        }
    }
    if (lens[256] == 0) return false;
    if (!BuildHuff(lens.data(), nlit, lit)) return false;
    if (!BuildHuff(lens.data() + nlit, ndist, dist)) return false;
    return true;
}

bool InflateRaw(const BYTE* src, size_t srcLen, size_t maxOut, std::vector<BYTE>& out) {
    static const unsigned lenBase[29] = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258
    };
    static const unsigned lenExtraBits[29] = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
    };
    static const unsigned distBase[30] = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
    };
    static const unsigned distExtraBits[30] = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    };

    out.clear();
    BitReader br(src, srcLen);
    bool finalBlock = false;
    int blocks = 0;
    while (!finalBlock) {
        if (++blocks > 10000) return false;
        unsigned bfinal = 0, btype = 0;
        if (!br.Bits(1, bfinal) || !br.Bits(2, btype)) return false;
        finalBlock = bfinal != 0;
        if (btype == 0) {
            br.AlignByte();
            if (br.bytePos + 4 > br.n) return false;
            unsigned len = (unsigned)src[br.bytePos] | ((unsigned)src[br.bytePos + 1] << 8);
            unsigned nlen = (unsigned)src[br.bytePos + 2] | ((unsigned)src[br.bytePos + 3] << 8);
            br.bytePos += 4;
            if ((len ^ 0xFFFFu) != nlen) return false;
            if (br.bytePos + (size_t)len > br.n) return false;
            if (out.size() + (size_t)len > maxOut) return false;
            out.insert(out.end(), src + br.bytePos, src + br.bytePos + len);
            br.bytePos += len;
        } else if (btype == 1 || btype == 2) {
            HuffTable lit, dist;
            if (btype == 1) {
                int ll[288];
                int dl[32];
                for (int i = 0; i <= 143; ++i) ll[i] = 8;
                for (int i = 144; i <= 255; ++i) ll[i] = 9;
                for (int i = 256; i <= 279; ++i) ll[i] = 7;
                for (int i = 280; i <= 287; ++i) ll[i] = 8;
                for (int i = 0; i < 32; ++i) dl[i] = 5;
                if (!BuildHuff(ll, 288, lit) || !BuildHuff(dl, 32, dist)) return false;
            } else {
                if (!ReadDynamicTables(br, lit, dist)) return false;
            }
            int guard = 0;
            for (;;) {
                if (++guard > 4000000) return false;
                int sym = 0;
                if (!DecodeSymbol(br, lit, sym)) return false;
                if (sym < 256) {
                    if (out.size() >= maxOut) return false;
                    out.push_back((BYTE)sym);
                } else if (sym == 256) {
                    break;
                } else {
                    if (sym > 285) return false;
                    int li = sym - 257;
                    unsigned lextra = 0;
                    if (!br.Bits((int)lenExtraBits[li], lextra)) return false;
                    size_t length = (size_t)lenBase[li] + (size_t)lextra;
                    int dsym = 0;
                    if (!DecodeSymbol(br, dist, dsym)) return false;
                    if (dsym < 0 || dsym > 29) return false;
                    unsigned dextra = 0;
                    if (!br.Bits((int)distExtraBits[dsym], dextra)) return false;
                    size_t distance = (size_t)distBase[dsym] + (size_t)dextra;
                    if (distance == 0 || distance > out.size()) return false;
                    if (length > maxOut - out.size()) return false;
                    for (size_t k = 0; k < length; ++k) {
                        out.push_back(out[out.size() - distance]);
                    }
                }
            }
        } else {
            return false;
        }
    }
    return true;
}

bool ExtractZipEntry(const std::vector<BYTE>& data, const ZipEntryInfo& e, size_t maxOut, std::vector<BYTE>& out) {
    out.clear();
    if (e.localOffset == 0xFFFFFFFFu || (size_t)e.localOffset >= data.size()) return false;
    size_t lo = (size_t)e.localOffset;
    if (lo + 30 > data.size()) return false;
    if (!(data[lo] == 0x50 && data[lo + 1] == 0x4B && data[lo + 2] == 0x03 && data[lo + 3] == 0x04)) return false;
    WORD nameLen = ZipU16(data, lo + 26);
    WORD extraLen = ZipU16(data, lo + 28);
    size_t dataOff = lo + 30 + (size_t)nameLen + (size_t)extraLen;
    if (dataOff > data.size()) return false;
    size_t compSize = (size_t)e.compSize;
    if (compSize > data.size() - dataOff) return false;
    if (e.method == 0) {
        size_t n = std::min<size_t>(compSize, maxOut);
        out.assign(data.begin() + (ptrdiff_t)dataOff, data.begin() + (ptrdiff_t)(dataOff + n));
        return true;
    }
    if (e.method == 8) {
        return InflateRaw(data.data() + dataOff, compSize, maxOut, out);
    }
    return false;
}

// ---------------------------------------------------------------------------
// Deeper Minecraft / Java scanning
// ---------------------------------------------------------------------------

const std::vector<std::wstring>& JarTokens() {
    static const std::vector<std::wstring> tokens = {
        L"net/wurstclient", L"wurstclient", L"wurst/",
        L"meteor/client", L"meteor-client",
        L"liquidbounce", L"ccbluex/liquidbounce", L"ccbluex/",
        L"com/impactclient", L"impactclient",
        L"me/aristois", L"aristois",
        L"org/rusherhack", L"rusherhack",
        L"me/seppuku", L"seppuku",
        L"com/salhack", L"salhack",
        L"me/krypton", L"org/bleachhack", L"bleachhack",
        L"net/jigsaw", L"org/jigsaw", L"me/jigsaw", L"com/jigsaw", L"jigsaw/",
        L"cc/novoline", L"novoline",
        L"com/gamesense", L"gamesense",
        L"me/horion", L"horion",
        L"xray", L"x-ray", L"freecam", L"noclip", L"killaura", L"kill_aura", L"aimbot", L"wallhack",
        L"modmenu", L"cheat/", L"autoclicker", L"triggerbot", L"fullbright", L"silentaim"
    };
    return tokens;
}

const std::vector<std::string>& ClassPoolTokens() {
    static const std::vector<std::string> tokens = {
        "net/wurstclient", "wurstclient", "wurst/",
        "meteor/client", "meteor-client",
        "liquidbounce", "ccbluex",
        "com/impactclient", "impactclient",
        "me/aristois", "aristois",
        "org/rusherhack", "rusherhack",
        "me/seppuku", "seppuku",
        "com/salhack", "salhack",
        "me/krypton", "org/bleachhack", "bleachhack",
        "net/jigsaw", "org/jigsaw", "me/jigsaw", "com/jigsaw", "jigsaw/",
        "cc/novoline", "novoline",
        "com/gamesense", "gamesense",
        "me/horion", "horion",
        "xray", "x-ray", "freecam", "noclip", "killaura", "kill_aura", "aimbot", "wallhack",
        "modmenu", "cheat/", "autoclicker", "triggerbot", "fullbright", "silentaim"
    };
    return tokens;
}

struct JavaStats {
    int jarsSeen = 0;
    int jarsChecked = 0;
    int jarsFlagged = 0;
    int classesSeen = 0;
    int classesChecked = 0;
    int classesFlagged = 0;
};

void InspectJar(Collector& c, const std::wstring& file, JavaStats& js, size_t cap) {
    if (js.jarsSeen >= kMaxJars || js.jarsFlagged >= (int)cap) return;
    ++js.jarsSeen;
    std::vector<BYTE> data;
    if (!ReadWholeFileBounded(file, data, kJarMaxBytes)) return;
    std::vector<ZipEntryInfo> entries;
    if (!ParseZipCentralDirectory(data, entries, 20000)) return;
    ++js.jarsChecked;
    std::set<std::wstring> found;
    std::vector<std::wstring> ordered;
    std::wstring example;
    for (const auto& e : entries) {
        std::wstring low = util::Lower(e.name);
        if (low.empty()) continue;
        for (const auto& tok : JarTokens()) {
            if (low.find(tok) == std::wstring::npos) continue;
            if (found.insert(tok).second) {
                ordered.push_back(tok);
                if (example.empty()) example = TruncateText(e.name, 100);
            }
        }
        if (ordered.size() >= 8) break;
    }
    if (ordered.empty()) return;
    ++js.jarsFlagged;
    if (c.findings.size() >= c.maxFindings) return;
    std::wstring list = JoinWide(ordered, 8);
    std::wstring details = L"JAR entries matched: " + list;
    if (!example.empty()) details += L" (example: " + example + L")";
    std::wstring bn = util::BaseName(file);
    if (c.AddFinding(L"Minecraft", L"Java Analysis", L"Suspicious Java Artifact: " + bn, L"High", file, details,
                     util::Widen(util::Sha256File(file)))) {
        c.AddActivity(L"JARs", bn, file, L"JAR entries matched: " + list, L"High");
    }
}

void ScanMinecraftJars(Collector& c, const std::wstring& mcRoot, JavaStats& js, size_t cap) {
    auto visitRoot = [&](const std::wstring& root, int depth, size_t maxFiles) {
        if (js.jarsSeen >= kMaxJars || js.jarsFlagged >= (int)cap) return;
        if (!util::DirExists(root)) return;
        WalkFiles(root, depth, maxFiles, [&](const std::wstring& file, const WIN32_FIND_DATAW& fd) {
            if (js.jarsSeen >= kMaxJars || js.jarsFlagged >= (int)cap) return false;
            if (!FindDataTouchedThisBoot(fd)) return true; // boot-session files only
            if (!util::IEquals(util::ExtLower(file), L".jar")) return true;
            InspectJar(c, file, js, cap);
            return true;
        });
    };

    visitRoot(mcRoot + L"\\mods", 1, 2500);

    std::wstring versions = mcRoot + L"\\versions";
    if (js.jarsSeen < kMaxJars && js.jarsFlagged < (int)cap && util::DirExists(versions)) {
        std::vector<std::wstring> vdirs;
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((versions + L"\\*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
                vdirs.push_back(versions + L"\\" + fd.cFileName);
                if (vdirs.size() >= 80) break;
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        for (const auto& vd : vdirs) {
            if (js.jarsSeen >= kMaxJars || js.jarsFlagged >= (int)cap) break;
            visitRoot(vd, 0, 80);
        }
    }
}

std::wstring PrintableAscii(const char* p, size_t n, size_t maxLen) {
    std::wstring out;
    size_t lim = std::min(n, maxLen);
    for (size_t i = 0; i < lim; ++i) {
        unsigned char ch = (unsigned char)p[i];
        if (ch >= 0x20 && ch < 0x7F) out.push_back((wchar_t)ch);
        else out.push_back(L' ');
    }
    return util::Trim(out);
}

// Parse the constant pool of a .class file (already verified CAFEBABE) and
// match ASCII-lowercased UTF8 entries (tag 1) against cheat package tokens.
bool MatchClassConstantPool(const std::vector<BYTE>& data, std::vector<std::wstring>& matched, std::wstring& example) {
    matched.clear();
    example.clear();
    if (data.size() < 12) return false;
    if (!(data[0] == 0xCA && data[1] == 0xFE && data[2] == 0xBA && data[3] == 0xBE)) return false;
    WORD cpCount = (WORD)(((WORD)data[8] << 8) | (WORD)data[9]);
    size_t pos = 10;
    std::set<std::string> found;
    std::string low;
    for (size_t i = 1; i < (size_t)cpCount; ++i) {
        if (pos >= data.size()) break;
        BYTE tag = data[pos++];
        switch (tag) {
        case 1: {
            if (pos + 2 > data.size()) return !found.empty();
            WORD len = (WORD)(((WORD)data[pos] << 8) | (WORD)data[pos + 1]);
            pos += 2;
            if (pos + (size_t)len > data.size()) return !found.empty();
            size_t scanLen = std::min<size_t>((size_t)len, 4096);
            low.clear();
            low.reserve(scanLen);
            for (size_t k = 0; k < scanLen; ++k) {
                unsigned char ch = data[pos + k];
                if (ch >= 'A' && ch <= 'Z') ch = (unsigned char)(ch - 'A' + 'a');
                low.push_back((char)ch);
            }
            for (const auto& t : ClassPoolTokens()) {
                if (low.find(t) == std::string::npos) continue;
                if (found.insert(t).second) {
                    matched.push_back(util::Widen(t));
                    if (example.empty()) {
                        example = PrintableAscii(reinterpret_cast<const char*>(data.data() + pos),
                                                 std::min<size_t>((size_t)len, 100), 100);
                    }
                }
            }
            pos += (size_t)len;
            break;
        }
        case 3:
        case 4:
            pos += 4;
            break;
        case 5:
        case 6:
            pos += 8;
            ++i;
            break;
        case 7:
        case 8:
        case 16:
        case 19:
        case 20:
            pos += 2;
            break;
        case 9:
        case 10:
        case 11:
        case 12:
        case 17:
        case 18:
            pos += 4;
            break;
        case 15:
            pos += 3;
            break;
        default:
            return !found.empty();
        }
        if (pos > data.size()) return !found.empty();
    }
    return !found.empty();
}

void ScanLooseJavaClasses(Collector& c, const std::wstring& mcRoot, JavaStats& js, size_t cap) {
    if (!util::DirExists(mcRoot)) return;
    WalkFiles(mcRoot, 4, 4000, [&](const std::wstring& file, const WIN32_FIND_DATAW& fd) {
        if (js.classesSeen >= kMaxLooseClasses || js.classesFlagged >= (int)cap) return false;
        if (!FindDataTouchedThisBoot(fd)) return true; // boot-session files only
        if (!util::IEquals(util::ExtLower(file), L".class")) return true;
        ++js.classesSeen;
        if (fd.nFileSizeHigh != 0 || fd.nFileSizeLow == 0 || fd.nFileSizeLow > 16u * 1024u * 1024u) return true;
        std::vector<BYTE> data;
        if (!ReadWholeFileBounded(file, data, 16ULL * 1024u * 1024u)) return true;
        ++js.classesChecked;
        std::vector<std::wstring> matched;
        std::wstring example;
        if (!MatchClassConstantPool(data, matched, example)) return true;
        ++js.classesFlagged;
        if (c.findings.size() >= c.maxFindings) return false;
        std::wstring bn = util::BaseName(file);
        std::wstring details = L"Constant pool matched tokens: " + JoinWide(matched, 8);
        if (!example.empty()) details += L" (example: '" + example + L"')";
        if (c.AddFinding(L"Minecraft", L"Java Analysis", L"Suspicious Java Class: " + bn, L"High", file, details,
                         util::Widen(util::Sha256File(file)))) {
            c.AddActivity(L"Java Analysis", bn, file, details, L"High");
        }
        return true;
    });
}

void ScanJavaConnectionLog(Collector& c, const std::wstring& appdata) {
    std::wstring path = appdata + L"\\.minecraft\\logs\\latest.log";
    if (path.size() < 4 || !util::FileExists(path)) return;
    if (!util::IsSinceBootPath(path)) return; // log not written during this boot
    std::string raw;
    bool truncated = false;
    if (!ReadFileTail(path, kMaxLogTailBytes, raw, truncated) || raw.empty()) return;
    static const wchar_t* const keys[] = {
        L"connecting to", L"connected to", L"disconnected", L"server address", L"serveraddress",
        L"server ip", L"lost connection", L"connection reset"
    };
    int captured = 0;
    bool firstLine = true;
    size_t pos = 0;
    while (pos < raw.size() && captured < kMaxConnectionLines) {
        size_t end = raw.find('\n', pos);
        if (end == std::string::npos) end = raw.size();
        std::string lineBytes = raw.substr(pos, end - pos);
        pos = (end < raw.size()) ? end + 1 : raw.size();
        if (firstLine) {
            firstLine = false;
            if (truncated) continue; // drop the partial first line of a tail read
        }
        while (!lineBytes.empty() && (lineBytes.back() == '\r' || lineBytes.back() == '\0')) lineBytes.pop_back();
        if (lineBytes.size() >= 3 && (unsigned char)lineBytes[0] == 0xEF &&
            (unsigned char)lineBytes[1] == 0xBB && (unsigned char)lineBytes[2] == 0xBF) {
            lineBytes.erase(0, 3);
        }
        if (lineBytes.empty()) continue;
        std::wstring line = SanitizeLine(WidenLoose(lineBytes));
        if (line.empty()) continue;
        std::wstring low = util::Lower(line);
        bool hit = false;
        for (auto k : keys) {
            if (low.find(k) != std::wstring::npos) { hit = true; break; }
        }
        if (!hit) continue;
        ++captured;
        c.AddActivity(L"Java Connections", L"Connection", path, TruncateText(line, 260), L"Info");
    }
    c.AddActivity(L"System", L"Java Connection Log", path,
                  L"Parsed last " + std::to_wstring(raw.size()) + L" byte(s) of latest.log; captured " +
                      std::to_wstring(captured) + L" connection line(s)" +
                      (captured >= kMaxConnectionLines ? L" (cap reached)" : L""),
                  L"Info");
}

// ---------------------------------------------------------------------------
// Local-only account display names (never passwords, tokens, e-mails)
// ---------------------------------------------------------------------------

void SkipJsonWs(const std::string& s, size_t& pos) {
    while (pos < s.size()) {
        char c = s[pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') ++pos;
        else break;
    }
}

bool ParseJsonStringAt(const std::string& s, size_t& pos, std::wstring& out) {
    out.clear();
    if (pos >= s.size() || s[pos] != '"') return false;
    ++pos;
    std::string utf8;
    auto flush = [&]() {
        if (!utf8.empty()) {
            out += WidenLoose(utf8);
            utf8.clear();
        }
    };
    while (pos < s.size()) {
        unsigned char ch = (unsigned char)s[pos++];
        if (ch == '"') {
            flush();
            return true;
        }
        if (ch == '\\') {
            if (pos >= s.size()) return false;
            char e = s[pos++];
            switch (e) {
            case '"': flush(); out.push_back(L'"'); break;
            case '\\': flush(); out.push_back(L'\\'); break;
            case '/': flush(); out.push_back(L'/'); break;
            case 'b': case 'f': case 'n': case 'r': case 't': flush(); out.push_back(L' '); break;
            case 'u': {
                if (pos + 4 > s.size()) return false;
                unsigned code = 0;
                for (int k = 0; k < 4; ++k) {
                    char h = s[pos + (size_t)k];
                    unsigned v = 0;
                    if (h >= '0' && h <= '9') v = (unsigned)(h - '0');
                    else if (h >= 'a' && h <= 'f') v = (unsigned)(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') v = (unsigned)(h - 'A' + 10);
                    else return false;
                    code = (code << 4) | v;
                }
                pos += 4;
                flush();
                if (code >= 0x20 && code != 0x7F) out.push_back((wchar_t)code);
                break;
            }
            default:
                flush();
                if ((unsigned char)e >= 0x20) out.push_back((wchar_t)(unsigned char)e);
                break;
            }
        } else if (ch < 0x20) {
            flush();
            out.push_back(L' ');
        } else {
            utf8.push_back((char)ch);
        }
        if (out.size() > 200) return false;
    }
    return false;
}

std::vector<std::wstring> JsonDisplayNames(const std::string& raw, size_t cap) {
    std::vector<std::wstring> out;
    std::set<std::wstring> seen;
    static const std::string key = "\"displayName\"";
    size_t search = 0;
    size_t iterations = 0;
    while (out.size() < cap && iterations++ < 4000) {
        size_t k = raw.find(key, search);
        if (k == std::string::npos) break;
        search = k + key.size();
        size_t p = k + key.size();
        SkipJsonWs(raw, p);
        if (p >= raw.size() || raw[p] != ':') continue;
        ++p;
        SkipJsonWs(raw, p);
        std::wstring val;
        if (!ParseJsonStringAt(raw, p, val)) continue;
        val = SanitizeLine(val);
        if (val.empty()) continue;
        if (val.size() > 64) val = TruncateText(val, 64);
        if (!seen.insert(util::Lower(val)).second) continue;
        out.push_back(val);
    }
    return out;
}

std::vector<std::wstring> VdfPersonaNames(const std::string& raw, size_t cap) {
    std::vector<std::wstring> out;
    std::set<std::wstring> seen;
    std::wstring w = WidenLoose(raw);
    std::wstring low = util::Lower(w);
    static const std::wstring key = L"\"personaname\"";
    size_t search = 0;
    size_t iterations = 0;
    while (out.size() < cap && iterations++ < 4000) {
        size_t k = low.find(key, search);
        if (k == std::wstring::npos) break;
        search = k + key.size();
        size_t p = k + key.size();
        while (p < w.size() && (w[p] == L' ' || w[p] == L'\t' || w[p] == L'\r' || w[p] == L'\n')) ++p;
        if (p >= w.size() || w[p] != L'"') continue;
        ++p;
        std::wstring name;
        bool closed = false;
        while (p < w.size() && name.size() < 128) {
            wchar_t ch = w[p++];
            if (ch == L'\\' && p < w.size()) {
                wchar_t nx = w[p++];
                if (nx == L'"' || nx == L'\\') name.push_back(nx);
                else { name.push_back(ch); name.push_back(nx); }
                continue;
            }
            if (ch == L'"') { closed = true; break; }
            if (ch >= 0x20 && ch != 0x7F) name.push_back(ch);
        }
        if (!closed) continue;
        name = SanitizeLine(name);
        if (name.empty()) continue;
        if (name.size() > 64) name = TruncateText(name, 64);
        if (!seen.insert(util::Lower(name)).second) continue;
        out.push_back(name);
    }
    return out;
}

int ScanMinecraftProfiles(Collector& c, const std::wstring& appdata) {
    std::wstring path = appdata + L"\\.minecraft\\launcher_profiles.json";
    if (path.size() < 4 || !util::FileExists(path)) return 0;
    if (!util::IsSinceBootPath(path)) return 0; // account file not modified this boot
    std::string raw;
    if (!ReadFileHead(path, 512u * 1024u, raw) || raw.empty()) return 0;
    auto names = JsonDisplayNames(raw, 20);
    for (const auto& n : names) {
        c.AddActivity(L"Accounts", L"Minecraft Profile", path, n, L"Info");
    }
    return (int)names.size();
}

std::wstring FindSteamLoginUsersFile() {
    std::vector<std::wstring> candidates;
    auto addDir = [&](std::wstring dir) {
        if (dir.empty()) return;
        for (auto& ch : dir) if (ch == L'/') ch = L'\\';
        while (!dir.empty() && dir.back() == L'\\') dir.pop_back();
        if (dir.size() < 3) return;
        candidates.push_back(dir + L"\\config\\loginusers.vdf");
    };
    addDir(RegString(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"SteamPath"));
    std::wstring exe = RegString(HKEY_CURRENT_USER, L"Software\\Valve\\Steam", L"SteamExe");
    if (!exe.empty()) {
        for (auto& ch : exe) if (ch == L'/') ch = L'\\';
        addDir(util::DirName(exe));
    }
    std::wstring install = RegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Valve\\Steam", L"InstallPath");
    if (install.empty()) install = RegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Valve\\Steam", L"InstallPath");
    addDir(install);
    candidates.push_back(L"C:\\Program Files (x86)\\Steam\\config\\loginusers.vdf");
    candidates.push_back(L"C:\\Program Files\\Steam\\config\\loginusers.vdf");
    for (const auto& p : candidates) {
        if (util::FileExists(p)) return p;
    }
    return L"";
}

int ScanSteamProfiles(Collector& c) {
    std::wstring vdf = FindSteamLoginUsersFile();
    if (vdf.empty()) return 0;
    if (!util::IsSinceBootPath(vdf)) return 0; // account file not modified this boot
    std::string raw;
    if (!ReadFileHead(vdf, 256u * 1024u, raw) || raw.empty()) return 0;
    auto names = VdfPersonaNames(raw, 20);
    for (const auto& n : names) {
        c.AddActivity(L"Accounts", L"Steam Profile", vdf, n, L"Info");
    }
    return (int)names.size();
}

// ---------------------------------------------------------------------------
// X-Ray resource pack analysis
// ---------------------------------------------------------------------------

const std::vector<std::wstring>& OreTextures() {
    static const std::vector<std::wstring> ores = {
        L"diamond_ore.png", L"deepslate_diamond_ore.png", L"ancient_debris_side.png", L"nether_gold_ore.png",
        L"emerald_ore.png", L"coal_ore.png", L"iron_ore.png", L"gold_ore.png", L"redstone_ore.png",
        L"lapis_ore.png", L"copper_ore.png"
    };
    return ores;
}

bool OreMatches(const std::wstring& lowerBase) {
    for (const auto& o : OreTextures()) {
        if (lowerBase == o) return true;
    }
    return false;
}

// Pixel-level X-Ray evidence: genuine X-Ray packs make ore textures
// transparent/semi-transparent so only the ore pixels remain visible.
// Normal full resource packs contain all ore textures as opaque art, so ore
// count alone is not used as a detection signal.
struct PngAlphaStats {
    bool ok = false;
    size_t pixels = 0;
    size_t translucent = 0;   // alpha < 250
    size_t transparent = 0;   // alpha < 128
    double meanAlpha = 255.0;
};

PngAlphaStats AnalyzePngAlpha(IWICImagingFactory* wic, const BYTE* data, size_t size) {
    PngAlphaStats st;
    if (!wic || !data || size < 8) return st;
    IWICStream* stream = nullptr;
    if (FAILED(wic->CreateStream(&stream)) || !stream) return st;
    HRESULT hr = stream->InitializeFromMemory(const_cast<BYTE*>(data), (DWORD)size);
    IWICBitmapDecoder* dec = nullptr;
    if (SUCCEEDED(hr)) hr = wic->CreateDecoderFromStream(stream, nullptr, WICDecodeMetadataCacheOnDemand, &dec);
    IWICBitmapFrameDecode* frame = nullptr;
    if (SUCCEEDED(hr) && dec) hr = dec->GetFrame(0, &frame);
    IWICFormatConverter* conv = nullptr;
    if (SUCCEEDED(hr) && frame) {
        hr = wic->CreateFormatConverter(&conv);
        if (SUCCEEDED(hr) && conv) {
            hr = conv->Initialize(frame, GUID_WICPixelFormat32bppRGBA, WICBitmapDitherTypeNone,
                                  nullptr, 0.0, WICBitmapPaletteTypeCustom);
        }
    }
    UINT w = 0, h = 0;
    if (SUCCEEDED(hr) && conv) hr = conv->GetSize(&w, &h);
    if (SUCCEEDED(hr) && conv && w > 0 && h > 0 && w <= 4096 && h <= 4096 &&
        (unsigned long long)w * h <= 4ULL * 1024ULL * 1024ULL) {
        std::vector<BYTE> px((size_t)w * (size_t)h * 4u);
        hr = conv->CopyPixels(nullptr, w * 4u, (UINT)px.size(), px.data());
        if (SUCCEEDED(hr)) {
            st.ok = true;
            st.pixels = (size_t)w * (size_t)h;
            unsigned long long sumA = 0;
            for (size_t i = 0; i < st.pixels; ++i) {
                BYTE a = px[i * 4 + 3];
                sumA += a;
                if (a < 250) {
                    ++st.translucent;
                    if (a < 128) ++st.transparent;
                }
            }
            st.meanAlpha = st.pixels ? (double)sumA / (double)st.pixels : 255.0;
        }
    }
    if (conv) conv->Release();
    if (frame) frame->Release();
    if (dec) dec->Release();
    if (stream) stream->Release();
    return st;
}

struct ComScope {
    bool uninit = false;
    ComScope() {
        HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
        if (SUCCEEDED(hr)) uninit = true;
    }
    ~ComScope() { if (uninit) CoUninitialize(); }
};

std::wstring FormatPct(size_t part, size_t total) {
    if (!total) return L"0%";
    int pct = (int)((part * 100 + total / 2) / total);
    return std::to_wstring(pct) + L"%";
}

void ScanResourcePacks(Collector& c, const std::wstring& appdata, size_t maxFindings) {
    static const wchar_t* const packNameTokens[] = {
        L"xray", L"x-ray", L"freecam", L"noclip", L"fullbright", L"see-through", L"seethrough",
        L"ore-highlight", L"ore_highlight", L"ore highlight", L"orehighlight"
    };
    static const wchar_t* const metaHints[] = {
        L"xray", L"x-ray", L"fullbright", L"full_bright", L"see-through", L"seethrough",
        L"ore-highlight", L"ore highlight", L"noclip", L"freecam"
    };

    std::wstring dir = appdata + L"\\.minecraft\\resourcepacks";
    if (dir.size() < 4 || !util::DirExists(dir)) return;

    struct PackItem {
        std::wstring path;
        std::wstring name;
        bool isZip = false;
        bool isDir = false;
    };
    std::vector<PackItem> packs;
    {
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
                bool isDir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                std::wstring nm = fd.cFileName;
                bool isZip = !isDir && util::IEquals(util::ExtLower(nm), L".zip");
                if (!isDir && !isZip) continue;
                if (isZip && !FindDataTouchedThisBoot(fd)) continue; // boot-session packs only
                if (packs.size() >= 80) break;
                PackItem pi;
                pi.path = dir + L"\\" + nm;
                pi.name = nm;
                pi.isZip = isZip;
                pi.isDir = isDir;
                packs.push_back(std::move(pi));
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }

    ComScope com;
    IWICImagingFactory* wic = nullptr;
    if (FAILED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
                                IID_PPV_ARGS(&wic)))) {
        wic = nullptr;
    }

    int flagged = 0;
    int inspectedBoot = 0;
    std::vector<std::wstring> ores;
    std::vector<std::wstring> translucentOres;
    auto dirTouchedSinceBoot = [&](const std::wstring& root) {
        bool touched = false;
        WalkFiles(root, 5, 800, [&](const std::wstring&, const WIN32_FIND_DATAW& fd) {
            if (FindDataTouchedThisBoot(fd)) { touched = true; return false; }
            return true;
        });
        return touched;
    };
    auto analyzeOre = [&](const std::wstring& base, const BYTE* png, size_t pngSize) {
        if (!wic || !png || !pngSize || translucentOres.size() >= 12) return;
        PngAlphaStats ps = AnalyzePngAlpha(wic, png, pngSize);
        if (ps.ok && ps.pixels > 0 && ps.translucent * 10 >= ps.pixels) {
            std::wstring entry = base + L" (" + FormatPct(ps.translucent, ps.pixels) + L" transparent";
            if (ps.transparent * 10 >= ps.pixels) entry += L", " + FormatPct(ps.transparent, ps.pixels) + L" fully clear";
            entry += L")";
            translucentOres.push_back(std::move(entry));
        }
    };
    for (const auto& pk : packs) {
        if (flagged >= (int)maxFindings || c.findings.size() >= c.maxFindings) break;
        const bool bootTouched = pk.isDir ? dirTouchedSinceBoot(pk.path) : util::IsSinceBootPath(pk.path);
        if (!bootTouched) continue; // resource pack unchanged since boot
        ++inspectedBoot;
        ores.clear();
        translucentOres.clear();
        std::wstring nameLow = util::Lower(pk.name);
        std::wstring nameToken;
        for (auto t : packNameTokens) {
            if (nameLow.find(t) != std::wstring::npos) { nameToken = t; break; }
        }

        std::wstring metaText;
        if (pk.isDir) {
            WalkFiles(pk.path, 5, 800, [&](const std::wstring& file, const WIN32_FIND_DATAW&) {
                std::wstring base = util::Lower(util::BaseName(file));
                if (!OreMatches(base)) return true;
                if (std::find(ores.begin(), ores.end(), base) == ores.end()) {
                    ores.push_back(base);
                    if (wic && translucentOres.size() < 12) {
                        std::vector<BYTE> png;
                        if (ReadWholeFileBounded(file, png, 1024ULL * 1024ULL)) {
                            analyzeOre(base, png.data(), png.size());
                        }
                    }
                }
                return ores.size() < OreTextures().size();
            });
            std::vector<BYTE> metaBytes;
            if (ReadWholeFileBounded(pk.path + L"\\pack.mcmeta", metaBytes, 64ULL * 1024ULL)) {
                std::string ms(metaBytes.begin(), metaBytes.end());
                metaText = WidenLoose(ms);
            }
        } else {
            std::vector<BYTE> data;
            std::vector<ZipEntryInfo> entries;
            if (ReadWholeFileBounded(pk.path, data, kJarMaxBytes) &&
                ParseZipCentralDirectory(data, entries, 20000)) {
                std::vector<BYTE> metaBytes;
                size_t metaTotal = 0;
                for (const auto& e : entries) {
                    if (e.name.empty()) continue;
                    if (e.name.back() == L'/' || e.name.back() == L'\\') continue;
                    std::wstring base = util::Lower(util::BaseName(e.name));
                    if (base.empty()) continue;
                    if (OreMatches(base) && std::find(ores.begin(), ores.end(), base) == ores.end()) {
                        ores.push_back(base);
                        if (wic && translucentOres.size() < 12) {
                            std::vector<BYTE> png;
                            if (ExtractZipEntry(data, e, 1024u * 1024u, png)) {
                                analyzeOre(base, png.data(), png.size());
                            }
                        }
                    }
                    if (base == L"pack.mcmeta" && metaTotal < 64u * 1024u) {
                        std::vector<BYTE> part;
                        if (ExtractZipEntry(data, e, 64u * 1024u, part)) {
                            size_t room = 64u * 1024u - metaTotal;
                            size_t take = std::min<size_t>(part.size(), room);
                            metaBytes.insert(metaBytes.end(), part.begin(), part.begin() + (ptrdiff_t)take);
                            metaBytes.push_back('\n');
                            metaTotal += take + 1;
                        }
                    }
                }
                if (!metaBytes.empty()) {
                    std::string ms(metaBytes.begin(), metaBytes.end());
                    metaText = WidenLoose(ms);
                }
            }
        }

        std::wstring metaLow = util::Lower(metaText);
        std::wstring metaToken;
        if (!metaLow.empty()) {
            for (auto h : metaHints) {
                if (metaLow.find(h) != std::wstring::npos) { metaToken = h; break; }
            }
        }

        bool flag = false;
        std::wstring severity;
        std::wstring findingName;
        std::wstring details;
        std::wstring oreList = JoinWide(ores, OreTextures().size());
        std::wstring translucentList = JoinWide(translucentOres, 12);
        if (!nameToken.empty()) {
            flag = true;
            severity = L"High";
            findingName = L"Suspicious Resource Pack: " + pk.name;
            details = L"Resource pack name matched token '" + nameToken + L"'";
            if (!ores.empty()) {
                details += L"; ore textures present (" + std::to_wstring(ores.size()) + L"): " + oreList;
            }
            if (!translucentOres.empty()) {
                details += L"; transparent ore textures: " + translucentList;
            }
            if (!metaToken.empty()) details += L"; pack.mcmeta matched '" + metaToken + L"'";
        } else if (!translucentOres.empty()) {
            flag = true;
            severity = L"High";
            findingName = L"Possible X-Ray Resource Pack: " + pk.name;
            details = L"Transparent ore textures (" + std::to_wstring(translucentOres.size()) + L" of " +
                      std::to_wstring(ores.size()) + L"): " + translucentList;
            if (!metaToken.empty()) details += L"; pack.mcmeta matched '" + metaToken + L"'";
        } else if (!ores.empty() && !metaToken.empty()) {
            flag = true;
            severity = L"Medium";
            findingName = L"Possible X-Ray Resource Pack: " + pk.name;
            details = L"pack.mcmeta matched '" + metaToken + L"' with ore texture(s): " + oreList;
        }
        if (!flag) continue;
        std::wstring sha = pk.isZip ? util::Widen(util::Sha256File(pk.path)) : L"";
        if (c.AddFinding(L"Minecraft", L"X-Ray", findingName, severity, pk.path, details, sha)) {
            ++flagged;
            c.AddActivity(L"X-Ray", pk.name, pk.path, details, severity);
        }
    }
    if (wic) wic->Release();
    c.AddActivity(L"System", L"X-Ray Analysis", dir,
                  L"Inspected " + std::to_wstring(inspectedBoot) + L" resource pack(s) modified this boot; flagged " +
                      std::to_wstring(flagged),
                  L"Info");
}

} // namespace

// ---------------------------------------------------------------------------
// Public entry point
// ---------------------------------------------------------------------------

ScanEvidence RunGameScanners(const std::vector<std::wstring>& selectedGames) {
    Collector c;
    const std::wstring up = util::GetEnv(L"USERPROFILE");
    const std::wstring appdata = util::GetEnv(L"APPDATA");
    const std::wstring local = util::GetEnv(L"LOCALAPPDATA");
    const std::wstring docs = up.empty() ? L"" : (up + L"\\Documents");

    bool allSelected = selectedGames.empty();
    for (const auto& s : selectedGames) {
        if (util::IEquals(s, L"All Games") || util::IEquals(s, L"All")) allSelected = true;
    }

    const std::vector<ProcInfo> procs = SnapshotProcesses();

    std::vector<ProfileScan> chosen;
    for (const auto& def : Profiles()) {
        if (!GameWanted(selectedGames, def)) continue;
        ProfileScan ps;
        ps.name = def.name;
        ps.roots = GatherRoots(def.name, procs, up, appdata, local, docs);
        chosen.push_back(std::move(ps));
    }

    // A) Expanded game-profile filename scan (Findings + Activity: "Game").
    GameScanStats gs;
    for (const auto& ps : chosen) {
        if (gs.suspicious >= kGameFindingCap) break;
        ScanGameProfile(c, ps.name, ps.roots, gs, kGameFindingCap);
    }
    c.AddActivity(L"System", L"Game Scanner", L"",
                  L"Profiles selected: " + std::to_wstring(chosen.size()) + L"; roots scanned: " +
                      std::to_wstring(gs.roots) + L"; files checked (modified this boot): " +
                      std::to_wstring(gs.files) + L"; suspicious files: " + std::to_wstring(gs.suspicious),
                  L"Info");

    bool mcSelected = false;
    for (const auto& ps : chosen) {
        if (ps.name == L"Minecraft") mcSelected = true;
    }

    // B) Deeper Minecraft / Java analysis.
    if (mcSelected) {
        const std::wstring mcRoot = appdata + L"\\.minecraft";
        JavaStats js;
        ScanMinecraftJars(c, mcRoot, js, kJarFindingCap);
        ScanLooseJavaClasses(c, mcRoot, js, kClassFindingCap);
        c.AddActivity(L"System", L"Java Analysis", mcRoot,
                      L"JARs considered: " + std::to_wstring(js.jarsSeen) + L"; inspected: " +
                          std::to_wstring(js.jarsChecked) + L"; flagged: " + std::to_wstring(js.jarsFlagged) +
                          L"; loose class files inspected: " + std::to_wstring(js.classesChecked) + L"; flagged: " +
                          std::to_wstring(js.classesFlagged),
                      L"Info");
        ScanJavaConnectionLog(c, appdata);
        // C) X-Ray resource pack analysis.
        ScanResourcePacks(c, appdata, kXrayFindingCap);
    }

    // PE compile timestamps across selected game roots and running game dirs.
    ScanPeCompilationDates(c, chosen);

    // Local accounts (display names only; no tokens, e-mails, or secrets).
    int mcProfiles = 0, steamProfiles = 0;
    if (mcSelected) mcProfiles = ScanMinecraftProfiles(c, appdata);
    if (mcSelected || allSelected) steamProfiles = ScanSteamProfiles(c);
    c.AddActivity(L"System", L"Local Accounts", L"",
                  L"Minecraft profile(s): " + std::to_wstring(mcProfiles) + L"; Steam profile(s): " +
                      std::to_wstring(steamProfiles),
                  L"Info");

    return ScanEvidence{ std::move(c.findings), std::move(c.activity) };
}
