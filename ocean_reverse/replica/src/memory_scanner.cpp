#include "memory_scanner.h"

#include <tlhelp32.h>
#include <psapi.h>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <set>
#include <string>
#include <utility>
#include <vector>

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")

namespace {

// ---------------------------------------------------------------------------
// Shared collector (same shape / dedupe semantics as the main scanner).
// ---------------------------------------------------------------------------

struct Collector {
    std::vector<Finding> items;
    std::vector<ActivityItem> activity;
    std::set<std::wstring> seen;
    std::set<std::wstring> seenActivity;
    size_t findingLimit = 240;
    size_t activityLimit = 900;

    bool Add(const std::wstring& game, const std::wstring& category, const std::wstring& name,
             const std::wstring& severity, const std::wstring& path, const std::wstring& process,
             const std::wstring& details) {
        if (items.size() >= findingLimit) return false;
        std::wstring key = util::Lower(game + L"|" + category + L"|" + name + L"|" + path + L"|" + process);
        if (!seen.insert(key).second) return false;
        Finding f;
        f.game = game;
        f.category = category;
        f.name = name;
        f.severity = severity;
        f.path = path;
        f.process = process;
        f.details = details;
        f.timestamp = util::NowLocal();
        items.push_back(std::move(f));
        return true;
    }

    void AddActivity(const std::wstring& category, const std::wstring& name, const std::wstring& path,
                     const std::wstring& detail, const std::wstring& severity = L"Info") {
        if (activity.size() >= activityLimit) return;
        std::wstring key = util::Lower(category + L"|" + name + L"|" + path + L"|" + detail);
        if (!seenActivity.insert(key).second) return;
        ActivityItem a;
        a.category = category;
        a.name = name;
        a.path = path;
        a.detail = detail;
        a.severity = severity.empty() ? L"Info" : severity;
        a.timestamp = util::NowLocal();
        activity.push_back(std::move(a));
    }
};

std::wstring HexAddr(uintptr_t value) {
    wchar_t buf[32]{};
    swprintf_s(buf, L"0x%llX", static_cast<unsigned long long>(value));
    return buf;
}

std::wstring ProcAddressPath(DWORD pid, const std::wstring& procName, uintptr_t address) {
    return L"pid:" + std::to_wstring(pid) + L" " + procName + L" @ " + HexAddr(address);
}

std::wstring Win32ErrorText(DWORD error) {
    wchar_t buf[512]{};
    DWORD n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                             nullptr, error, 0, buf, static_cast<DWORD>(sizeof(buf) / sizeof(buf[0])), nullptr);
    std::wstring text;
    if (n > 0) text.assign(buf, n);
    text = util::Trim(text);
    if (text.empty()) text = L"Win32 error " + std::to_wstring(error);
    return text;
}

std::wstring QueryProcessImagePath(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return L"";
    wchar_t buf[1024]{};
    DWORD n = static_cast<DWORD>(sizeof(buf) / sizeof(buf[0]));
    std::wstring out;
    if (QueryFullProcessImageNameW(h, 0, buf, &n)) out.assign(buf, n);
    CloseHandle(h);
    return out;
}

// ---------------------------------------------------------------------------
// RunMemoryScan
// ---------------------------------------------------------------------------

constexpr size_t kMaxTargets = 8;
constexpr size_t kMaxRegionsPerProcess = 8192;
constexpr size_t kMaxFindingsPerType = 6;
constexpr size_t kMaxStringFindingsPerProcess = 8;
constexpr size_t kMaxThreadFindingsPerProcess = 4;
constexpr size_t kMaxThreadsPerProcess = 2048;
constexpr size_t kMaxModules = 4096;
constexpr size_t kMaxSkippedLogs = 8;
constexpr unsigned long long kMaxExecBytesPerProcess = 8ULL * 1024ULL * 1024ULL;
constexpr unsigned long long kMaxExecBytesPerRegion = 2ULL * 1024ULL * 1024ULL;
constexpr unsigned long long kMaxRwBytesPerProcess = 2ULL * 1024ULL * 1024ULL;
constexpr size_t kReadChunkBytes = 512 * 1024;
constexpr ULONGLONG kMemoryScanBudgetMs = 2500;
constexpr ULONG kThreadQuerySetWin32StartAddress = 9;

struct GameDef {
    const wchar_t* name;
    std::vector<const wchar_t*> procNames;      // lowercase exact process basenames
    std::vector<const wchar_t*> procPrefixes;   // lowercase basename prefixes
};

const std::vector<GameDef>& MemoryGameDefs() {
    static const std::vector<GameDef> defs = {
        { L"FiveM",
          { L"fivem.exe", L"fivem_roslauncher.exe", L"fivem_chromebrowser.exe", L"fivem_authbrowser.exe" }, {} },
        { L"RedM", { L"redm.exe", L"redm_launcher.exe" }, {} },
        { L"DayZ", { L"dayz_x64.exe", L"dayz_be.exe", L"dayzserver_x64.exe", L"dayz.exe" }, {} },
        { L"SCUM", { L"scum.exe", L"scumserver.exe" }, {} },
        { L"Roblox",
          { L"robloxplayerbeta.exe", L"robloxplayerlauncher.exe", L"robloxstudiobeta.exe",
            L"robloxplayer.exe", L"robloxstudio.exe" }, {} },
        { L"Rust", { L"rustclient.exe", L"rust.exe", L"rustdedicated.exe" }, {} },
        { L"Hytale", { L"hytaleclient.exe", L"hytale.exe", L"hytalelauncher.exe" }, {} },
        { L"Minecraft", { L"java.exe", L"javaw.exe", L"minecraft.exe", L"minecraftlauncher.exe" }, {} },
        { L"Bedrock", { L"minecraft.windows.exe" }, {} },
        { L"AltV", {}, { L"altv" } },
        { L"RageMP", {}, { L"ragemp" } },
        { L"SanAndreas", { L"samp.exe", L"gta_sa.exe", L"gta_sa_steam.exe", L"gta-sa.exe" }, {} },
        { L"Cod",
          { L"cod.exe", L"codhq.exe", L"cod22-cod.exe", L"modernwarfare.exe", L"modernwarfare2.exe",
            L"modernwarfare3.exe", L"mw2.exe", L"mw3.exe", L"warzone.exe", L"blackops.exe",
            L"blackops2.exe", L"blackops3.exe", L"blackops4.exe", L"blackopscoldwar.exe",
            L"blackops6.exe" }, {} },
        { L"FreeFire", { L"freefire.exe", L"freefiremax.exe" }, {} },
    };
    return defs;
}

bool SelectionMeansAllGames(const std::vector<std::wstring>& selected) {
    if (selected.empty()) return true;
    for (const auto& s : selected) {
        if (util::IEquals(s, L"All Games") || util::IEquals(s, L"All")) return true;
    }
    const auto& base = AllGameNames();
    if (!base.empty()) {
        bool coversAll = true;
        for (const auto& g : base) {
            bool found = false;
            for (const auto& s : selected) {
                if (util::IEquals(s, g)) { found = true; break; }
            }
            if (!found) { coversAll = false; break; }
        }
        if (coversAll) return true;
    }
    return false;
}

bool GameSelected(const std::vector<std::wstring>& selected, const std::wstring& game, bool all) {
    if (all) return true;
    for (const auto& s : selected) {
        if (util::IEquals(s, game)) return true;
        // Bedrock is the Windows Store client of Minecraft, so a Minecraft-only
        // selection covers it as well.
        if (util::IEquals(game, L"Bedrock") && util::IEquals(s, L"Minecraft")) return true;
    }
    return false;
}

const GameDef* MatchGameProcess(const std::wstring& procName, const std::vector<std::wstring>& selected,
                                bool all) {
    const std::wstring bn = util::Lower(util::BaseName(procName));
    for (const auto& def : MemoryGameDefs()) {
        if (!GameSelected(selected, def.name, all)) continue;
        for (const wchar_t* name : def.procNames) {
            if (bn == name) return &def;
        }
        for (const wchar_t* prefix : def.procPrefixes) {
            if (bn.rfind(prefix, 0) == 0) return &def;
        }
    }
    return nullptr;
}

struct TargetProcess {
    DWORD pid = 0;
    std::wstring name;
    std::wstring game;
};

void CollectTargets(const std::vector<std::wstring>& selected, bool all,
                    std::vector<TargetProcess>& targets, size_t& skippedTotal,
                    std::vector<TargetProcess>& skippedFirst) {
    targets.clear();
    skippedTotal = 0;
    skippedFirst.clear();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    const DWORD selfPid = GetCurrentProcessId();
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            const DWORD pid = pe.th32ProcessID;
            if (pid == 0 || pid == 4 || pid == selfPid) continue;
            std::wstring name = pe.szExeFile;
            const GameDef* def = MatchGameProcess(name, selected, all);
            if (!def) continue;
            TargetProcess tp;
            tp.pid = pid;
            tp.name = std::move(name);
            tp.game = def->name;
            if (targets.size() >= kMaxTargets) {
                ++skippedTotal;
                if (skippedFirst.size() < kMaxSkippedLogs) skippedFirst.push_back(tp);
                continue;
            }
            targets.push_back(std::move(tp));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
}

struct ModuleRange {
    uintptr_t base = 0;
    uintptr_t end = 0;
};

size_t EnumerateModuleRanges(HANDLE process, std::vector<ModuleRange>& ranges) {
    ranges.clear();
    HMODULE modules[kMaxModules]{};
    DWORD needed = 0;
    const BOOL ok = EnumProcessModulesEx(process, modules, static_cast<DWORD>(sizeof(modules)), &needed,
                                         LIST_MODULES_ALL);
    if (!ok || needed == 0) return 0;
    const size_t total = static_cast<size_t>(needed) / sizeof(HMODULE);
    const size_t count = total < kMaxModules ? total : kMaxModules;
    ranges.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        if (!modules[i]) continue;
        MODULEINFO info{};
        if (!K32GetModuleInformation(process, modules[i], &info, sizeof(info))) continue;
        if (info.SizeOfImage == 0) continue;
        const uintptr_t base = reinterpret_cast<uintptr_t>(info.lpBaseOfDll);
        const uintptr_t end = base + static_cast<uintptr_t>(info.SizeOfImage);
        if (end > base) ranges.push_back({ base, end });
    }
    std::sort(ranges.begin(), ranges.end(), [](const ModuleRange& a, const ModuleRange& b) {
        return a.base < b.base;
    });
    return total;
}

bool AddressInRanges(const std::vector<ModuleRange>& ranges, uintptr_t address) {
    size_t lo = 0;
    size_t hi = ranges.size();
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        if (ranges[mid].base <= address) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return false;
    const ModuleRange& r = ranges[lo - 1];
    return address >= r.base && address < r.end;
}

DWORD BaseProtect(DWORD protect) {
    return protect & 0xFFu;
}

bool IsExecutableProtect(DWORD protect) {
    const DWORD p = BaseProtect(protect);
    return p == PAGE_EXECUTE || p == PAGE_EXECUTE_READ || p == PAGE_EXECUTE_READWRITE ||
           p == PAGE_EXECUTE_WRITECOPY;
}

bool IsWritableReadableProtect(DWORD protect) {
    const DWORD p = BaseProtect(protect);
    return p == PAGE_READWRITE || p == PAGE_WRITECOPY;
}

const wchar_t* ProtectText(DWORD protect) {
    switch (BaseProtect(protect)) {
    case PAGE_NOACCESS: return L"PAGE_NOACCESS";
    case PAGE_READONLY: return L"PAGE_READONLY";
    case PAGE_READWRITE: return L"PAGE_READWRITE";
    case PAGE_WRITECOPY: return L"PAGE_WRITECOPY";
    case PAGE_EXECUTE: return L"PAGE_EXECUTE";
    case PAGE_EXECUTE_READ: return L"PAGE_EXECUTE_READ";
    case PAGE_EXECUTE_READWRITE: return L"PAGE_EXECUTE_READWRITE";
    case PAGE_EXECUTE_WRITECOPY: return L"PAGE_EXECUTE_WRITECOPY";
    default: return L"PAGE_UNKNOWN";
    }
}

// Bounds-checked MZ/PE sniff inside a private executable region.
bool LooksLikeMappedPe(HANDLE process, uintptr_t base, SIZE_T regionSize) {
    if (regionSize < 0x1000) return false;
    BYTE header[64]{};
    SIZE_T got = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base), header, sizeof(header), &got)) {
        if (got < sizeof(header)) return false;
    }
    if (got < sizeof(header) || header[0] != 'M' || header[1] != 'Z') return false;
    LONG peOffset = 0;
    std::memcpy(&peOffset, header + 0x3C, sizeof(peOffset));
    if (peOffset < 0x40) return false;
    const uintptr_t offset = static_cast<uintptr_t>(peOffset);
    if (offset > regionSize || regionSize - offset < 4) return false;
    BYTE signature[4]{};
    SIZE_T sigGot = 0;
    if (!ReadProcessMemory(process, reinterpret_cast<LPCVOID>(base + offset), signature, sizeof(signature),
                           &sigGot)) {
        if (sigGot < sizeof(signature)) return false;
    }
    if (sigGot < sizeof(signature)) return false;
    return signature[0] == 'P' && signature[1] == 'E' && signature[2] == 0 && signature[3] == 0;
}

struct MemoryToken {
    const wchar_t* display;
    const char* lower;
    const wchar_t* severity;
};

const std::vector<MemoryToken>& MemoryTokens() {
    static const std::vector<MemoryToken> tokens = {
        // Cheat client brands.
        { L"Wurst", "wurst", L"High" },
        { L"LiquidBounce", "liquidbounce", L"High" },
        { L"ImpactClient", "impactclient", L"High" },
        { L"Aristois", "aristois", L"High" },
        { L"RusherHack", "rusherhack", L"High" },
        { L"Seppuku", "seppuku", L"High" },
        { L"SalHack", "salhack", L"High" },
        { L"BleachHack", "bleachhack", L"High" },
        { L"FutureClient", "futureclient", L"High" },
        { L"Novoline", "novoline", L"High" },
        { L"Horion", "horion", L"High" },
        { L"CheatEngine", "cheatengine", L"High" },
        { L"Cheat Engine", "cheat engine", L"High" },
        { L"x64dbg", "x64dbg", L"High" },
        { L"x32dbg", "x32dbg", L"High" },
        { L"ExtremeDumper", "extremedumper", L"High" },
        { L"MegaDumper", "megadumper", L"High" },
        { L"EAC Bypass", "eac bypass", L"High" },
        { L"BattlEye Bypass", "battleye bypass", L"High" },
        { L"Meteor", "meteor", L"Medium" },
        { L"XRay", "xray", L"Medium" },
        { L"AutoClicker", "autoclicker", L"Medium" },
        { L"Aimbot", "aimbot", L"Medium" },
        { L"Wallhack", "wallhack", L"Medium" },
        { L"KillAura", "killaura", L"Medium" },
        { L"TriggerBot", "triggerbot", L"Medium" },
        { L"FlyHack", "flyhack", L"Medium" },
        { L"SpeedHack", "speedhack", L"Medium" },
        { L"NoFall", "nofall", L"Medium" },
        { L"Freecam", "freecam", L"Medium" },
        { L"Noclip", "noclip", L"Medium" },
        // Injection / manual-mapping markers.
        { L"NtUnmapViewOfSection", "ntunmapviewofsection", L"High" },
        { L"reflective", "reflective", L"High" },
        { L"ManualMap", "manualmap", L"High" },
        { L"manual mapping", "manual mapping", L"High" },
        { L"Inject", "inject", L"Medium" },
        { L"VirtualAllocEx", "virtualallocex", L"Medium" },
        { L"WriteProcessMemory", "writeprocessmemory", L"Medium" },
        { L"CreateRemoteThread", "createremotethread", L"Medium" },
        { L"QueueUserAPC", "queueuserapc", L"Medium" },
        { L"SetWindowsHookEx", "setwindowshookex", L"Medium" },
        { L"NtCreateThreadEx", "ntcreatethreadex", L"Medium" },
        { L"RtlCreateUserThread", "rtlcreateuserthread", L"Medium" },
    };
    return tokens;
}

struct AcNode {
    int next[256];
    int link = 0;
    int out = -1;
    AcNode() {
        for (int i = 0; i < 256; ++i) next[i] = -1;
    }
};

// Aho-Corasick matcher over lowercase ASCII tokens; feeds both narrow and
// UTF-16LE byte streams so the whole region is visited once per encoding.
class TokenMatcher {
public:
    TokenMatcher() {
        nodes_.emplace_back();
        const auto& tokens = MemoryTokens();
        for (size_t t = 0; t < tokens.size(); ++t) {
            int cur = 0;
            const unsigned char* p = reinterpret_cast<const unsigned char*>(tokens[t].lower);
            for (; *p; ++p) {
                const unsigned char c = *p;
                if (nodes_[cur].next[c] == -1) {
                    nodes_[cur].next[c] = static_cast<int>(nodes_.size());
                    nodes_.emplace_back();
                }
                cur = nodes_[cur].next[c];
            }
            if (nodes_[cur].out < 0) nodes_[cur].out = static_cast<int>(t);
        }
        std::vector<int> queue;
        queue.reserve(nodes_.size());
        for (int c = 0; c < 256; ++c) {
            const int child = nodes_[0].next[c];
            if (child == -1) {
                nodes_[0].next[c] = 0;
            } else {
                nodes_[child].link = 0;
                queue.push_back(child);
            }
        }
        for (size_t qi = 0; qi < queue.size(); ++qi) {
            const int v = queue[qi];
            for (int c = 0; c < 256; ++c) {
                const int child = nodes_[v].next[c];
                if (child == -1) {
                    nodes_[v].next[c] = nodes_[nodes_[v].link].next[c];
                } else {
                    nodes_[child].link = nodes_[nodes_[v].link].next[c];
                    if (nodes_[child].out < 0) nodes_[child].out = nodes_[nodes_[child].link].out;
                    queue.push_back(child);
                }
            }
        }
    }

    template <typename Fn>
    void ScanAscii(const BYTE* data, size_t length, Fn&& onMatch) const {
        int state = 0;
        for (size_t i = 0; i < length; ++i) {
            unsigned char c = data[i];
            if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
            state = nodes_[state].next[c];
            const int out = nodes_[state].out;
            if (out >= 0) {
                const size_t tokenLen = std::strlen(MemoryTokens()[static_cast<size_t>(out)].lower);
                if (i + 1 >= tokenLen) onMatch(out, i + 1 - tokenLen);
            }
        }
    }

    template <typename Fn>
    void ScanWide(const BYTE* data, size_t length, Fn&& onMatch) const {
        int state = 0;
        const size_t units = length / 2;
        for (size_t i = 0; i < units; ++i) {
            const unsigned char lo = data[i * 2];
            const unsigned char hi = data[i * 2 + 1];
            if (hi == 0 && lo >= 0x20 && lo <= 0x7E) {
                unsigned char c = lo;
                if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c - 'A' + 'a');
                state = nodes_[state].next[c];
                const int out = nodes_[state].out;
                if (out >= 0) {
                    const size_t tokenLen = std::strlen(MemoryTokens()[static_cast<size_t>(out)].lower);
                    if (i + 1 >= tokenLen) onMatch(out, (i + 1 - tokenLen) * 2);
                }
            } else {
                state = 0;
            }
        }
    }

private:
    std::vector<AcNode> nodes_;
};

std::wstring ContextSnippet(const BYTE* data, size_t length, size_t matchOffset, size_t matchLength) {
    const size_t start = matchOffset > 32 ? matchOffset - 32 : 0;
    size_t end = matchOffset + matchLength + 48;
    if (end > length) end = length;
    std::wstring out;
    out.reserve(96);
    for (size_t i = start; i < end && out.size() < 96; ++i) {
        const unsigned char c = data[i];
        if (c >= 0x20 && c <= 0x7E) out.push_back(static_cast<wchar_t>(c));
    }
    return out;
}

using NtQueryInformationThreadFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

struct ProcessScanResult {
    bool opened = false;
    bool budgetHit = false;
    size_t modules = 0;
    size_t regions = 0;
    size_t privateExec = 0;
    size_t rwx = 0;
    size_t suspicious = 0;
};

struct AddressRange {
    uintptr_t base = 0;
    uintptr_t end = 0;
};

void ScanSingleProcess(Collector& c, const TargetProcess& target, const TokenMatcher& matcher,
                       NtQueryInformationThreadFn ntQuery, ULONGLONG deadline, ProcessScanResult& res) {
    res = ProcessScanResult{};
    HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, target.pid);
    if (!process) {
        const DWORD err = GetLastError();
        c.AddActivity(L"Memory", L"Memory Scan: " + target.name,
                      std::to_wstring(target.pid) + L" modules=0",
                      L"status=OpenProcess failed; error=" + std::to_wstring(err) + L" (" +
                          Win32ErrorText(err) + L")",
                      L"Medium");
        return;
    }
    res.opened = true;

    std::vector<ModuleRange> modules;
    res.modules = EnumerateModuleRanges(process, modules);

    size_t peFindings = 0;
    size_t rwxShown = 0;
    size_t threadFindings = 0;
    size_t stringFindings = 0;
    std::set<int> seenTokens;
    std::vector<AddressRange> privateExecRanges;
    unsigned long long execBudget = kMaxExecBytesPerProcess;
    unsigned long long rwBudget = kMaxRwBytesPerProcess;
    std::vector<BYTE> buffer(kReadChunkBytes);

    auto handleMatch = [&](int tokenIndex, size_t matchOffset, size_t matchLength, bool wide,
                           const BYTE* data, size_t dataLength, bool execRegion, DWORD protect,
                           uintptr_t regionBase, SIZE_T regionSize, uintptr_t chunkBase) {
        if (stringFindings >= kMaxStringFindingsPerProcess) return;
        const auto& tokens = MemoryTokens();
        if (tokenIndex < 0 || static_cast<size_t>(tokenIndex) >= tokens.size()) return;
        if (!seenTokens.insert(tokenIndex).second) return;
        const MemoryToken& token = tokens[static_cast<size_t>(tokenIndex)];
        const uintptr_t matchAddress = chunkBase + matchOffset;
        const std::wstring path = ProcAddressPath(target.pid, target.name, matchAddress);
        const std::wstring snippet = ContextSnippet(data, dataLength, matchOffset, matchLength);
        const std::wstring tokenText = token.display;
        const std::wstring encoding = wide ? L"UTF-16LE" : L"ASCII";
        const std::wstring kind = execRegion ? L"private executable" : L"private writable";
        const std::wstring details = L"token=\"" + tokenText + L"\" matched as " + encoding +
            L" string in " + kind + L" memory; region=" + HexAddr(regionBase) + L" size=" +
            HexAddr(static_cast<uintptr_t>(regionSize)) + L" protect=" + ProtectText(protect) +
            L"; context=\"" + snippet + L"\"";
        if (c.Add(target.game, L"Memory", L"Suspicious String In Process Memory", token.severity, path,
                  target.name, details)) {
            ++stringFindings;
            ++res.suspicious;
            c.AddActivity(L"Memory", L"Suspicious String: " + tokenText, path,
                          L"token=\"" + tokenText + L"\" (" + encoding + L") in " + kind + L" region " +
                              HexAddr(regionBase) + L" protect=" + ProtectText(protect) + L"; context=\"" +
                              snippet + L"\"",
                          token.severity);
        }
    };

    auto scanBuffer = [&](const BYTE* data, size_t dataLength, uintptr_t chunkBase, bool execRegion,
                          DWORD protect, uintptr_t regionBase, SIZE_T regionSize) {
        matcher.ScanAscii(data, dataLength, [&](int tokenIndex, size_t matchOffset) {
            const size_t tokenLen = std::strlen(MemoryTokens()[static_cast<size_t>(tokenIndex)].lower);
            handleMatch(tokenIndex, matchOffset, tokenLen, false, data, dataLength, execRegion, protect,
                        regionBase, regionSize, chunkBase);
        });
        if (stringFindings < kMaxStringFindingsPerProcess) {
            matcher.ScanWide(data, dataLength, [&](int tokenIndex, size_t matchOffset) {
                const size_t tokenLen = std::strlen(MemoryTokens()[static_cast<size_t>(tokenIndex)].lower) * 2;
                handleMatch(tokenIndex, matchOffset, tokenLen, true, data, dataLength, execRegion, protect,
                            regionBase, regionSize, chunkBase);
            });
        }
    };

    auto scanRegionBytes = [&](uintptr_t regionBase, SIZE_T regionSize, DWORD protect, bool execRegion) {
        unsigned long long& budget = execRegion ? execBudget : rwBudget;
        if (budget == 0) return;
        unsigned long long regionLimit = budget;
        if (execRegion && regionLimit > kMaxExecBytesPerRegion) regionLimit = kMaxExecBytesPerRegion;
        unsigned long long scanned = 0;
        while (scanned < regionLimit && scanned < static_cast<unsigned long long>(regionSize)) {
            if (stringFindings >= kMaxStringFindingsPerProcess) return;
            if (GetTickCount64() >= deadline) {
                res.budgetHit = true;
                return;
            }
            unsigned long long remainingRegion = static_cast<unsigned long long>(regionSize) - scanned;
            unsigned long long want = regionLimit - scanned;
            if (want > remainingRegion) want = remainingRegion;
            if (want > static_cast<unsigned long long>(kReadChunkBytes)) {
                want = static_cast<unsigned long long>(kReadChunkBytes);
            }
            if (want == 0) break;
            const uintptr_t offset = static_cast<uintptr_t>(scanned);
            SIZE_T got = 0;
            const BOOL ok = ReadProcessMemory(process, reinterpret_cast<LPCVOID>(regionBase + offset),
                                              buffer.data(), static_cast<SIZE_T>(want), &got);
            if (got > buffer.size()) got = buffer.size();
            if (got > 0) {
                scanBuffer(buffer.data(), static_cast<size_t>(got), regionBase + offset, execRegion, protect,
                           regionBase, regionSize);
                const unsigned long long consumed = static_cast<unsigned long long>(got);
                budget -= (consumed < budget) ? consumed : budget;
                scanned += consumed;
            }
            if (!ok || got == 0 || got < static_cast<SIZE_T>(want)) break;
        }
    };

    uintptr_t address = 0x10000;
    size_t regionCount = 0;
    while (regionCount < kMaxRegionsPerProcess && !res.budgetHit) {
        if ((regionCount & 0x3F) == 0 && GetTickCount64() >= deadline) {
            res.budgetHit = true;
            break;
        }
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == 0) break;
        const uintptr_t regionBase = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        const SIZE_T regionSize = mbi.RegionSize;
        if (regionSize == 0) break;
        const uintptr_t regionEnd = regionBase + static_cast<uintptr_t>(regionSize);
        if (regionEnd <= regionBase) break;
        ++regionCount;
        ++res.regions;

        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && (mbi.Protect & PAGE_GUARD) == 0 &&
            BaseProtect(mbi.Protect) != PAGE_NOACCESS) {
            const DWORD protect = BaseProtect(mbi.Protect);
            if (IsExecutableProtect(mbi.Protect)) {
                if (regionSize >= 0x1000) {
                    ++res.privateExec;
                    privateExecRanges.push_back({ regionBase, regionEnd });
                    const bool isRwx = (protect == PAGE_EXECUTE_READWRITE);
                    if (isRwx) ++res.rwx;
                    const bool isPe = LooksLikeMappedPe(process, regionBase, regionSize);
                    if (isPe) {
                        if (peFindings < kMaxFindingsPerType) {
                            const std::wstring path = ProcAddressPath(target.pid, target.name, regionBase);
                            const std::wstring details = L"address=" + HexAddr(regionBase) + L" size=" +
                                HexAddr(static_cast<uintptr_t>(regionSize)) + L" (" +
                                std::to_wstring(static_cast<unsigned long long>(regionSize)) +
                                L" bytes) protect=" + ProtectText(protect) +
                                L"; MZ/PE header in a private executable region not backed by a loaded module";
                            if (c.Add(target.game, L"Memory", L"Manually Mapped PE Detected", L"High", path,
                                      target.name, details)) {
                                ++peFindings;
                                ++res.suspicious;
                                c.AddActivity(L"Memory", L"Manually Mapped PE: " + target.name, path, details,
                                              L"High");
                            }
                        }
                    } else if (isRwx) {
                        // RWX-only regions are common in JIT/runtime memory (JVM, V8/WebView2,
                        // .NET, game engines). Do not report a standalone finding: emit an
                        // informational activity row only. Real detections still come from
                        // manually mapped PEs, suspicious strings inside the region, and
                        // thread start addresses outside loaded modules.
                        if (rwxShown < kMaxFindingsPerType) {
                            ++rwxShown;
                            const std::wstring path = ProcAddressPath(target.pid, target.name, regionBase);
                            const std::wstring details = L"address=" + HexAddr(regionBase) + L" size=" +
                                HexAddr(static_cast<uintptr_t>(regionSize)) + L" (" +
                                std::to_wstring(static_cast<unsigned long long>(regionSize)) +
                                L" bytes) protect=" + ProtectText(protect) +
                                L"; RWX private region recorded as informational only (JIT/runtime code commonly uses RWX; not a finding by itself)";
                            c.AddActivity(L"Memory", L"RWX Private Region (info): " + target.name, path, details,
                                          L"Info");
                        }
                    }
                }
                scanRegionBytes(regionBase, regionSize, protect, true);
            } else if (IsWritableReadableProtect(mbi.Protect)) {
                scanRegionBytes(regionBase, regionSize, protect, false);
            }
        }
        if (!res.budgetHit) {
            if (regionEnd <= address) break;
            address = regionEnd;
        }
    }

    if (!res.budgetHit && res.modules > 0 && res.modules <= kMaxModules && !modules.empty()) {
        HANDLE threadSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (threadSnap != INVALID_HANDLE_VALUE) {
            THREADENTRY32 te{};
            te.dwSize = sizeof(te);
            size_t threadsChecked = 0;
            if (Thread32First(threadSnap, &te)) {
                do {
                    if (te.th32OwnerProcessID != target.pid) continue;
                    if (threadsChecked >= kMaxThreadsPerProcess) break;
                    if ((threadsChecked & 0x3F) == 0 && GetTickCount64() >= deadline) {
                        res.budgetHit = true;
                        break;
                    }
                    ++threadsChecked;
                    if (threadFindings >= kMaxThreadFindingsPerProcess || !ntQuery) continue;
                    HANDLE thread = OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID);
                    if (!thread) {
                        thread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, te.th32ThreadID);
                    }
                    if (!thread) continue;
                    ULONG_PTR startAddress = 0;
                    ULONG returned = 0;
                    const LONG status = ntQuery(thread, kThreadQuerySetWin32StartAddress, &startAddress,
                                                static_cast<ULONG>(sizeof(startAddress)), &returned);
                    CloseHandle(thread);
                    if (status < 0 || startAddress == 0) continue;
                    const uintptr_t start = static_cast<uintptr_t>(startAddress);
                    if (AddressInRanges(modules, start)) continue;
                    bool inPrivateExec = false;
                    for (const auto& range : privateExecRanges) {
                        if (start >= range.base && start < range.end) {
                            inPrivateExec = true;
                            break;
                        }
                    }
                    const std::wstring severity = inPrivateExec ? L"High" : L"Medium";
                    const std::wstring path = ProcAddressPath(target.pid, target.name, start);
                    const std::wstring details = L"thread tid=" + std::to_wstring(te.th32ThreadID) +
                        L" start address=" + HexAddr(start) + L" lies outside all " +
                        std::to_wstring(modules.size()) + L" loaded module range(s)" +
                        (inPrivateExec ? L"; start address points into private executable memory" : L"");
                    if (c.Add(target.game, L"Memory", L"Thread Start Address Outside Modules", severity, path,
                              target.name, details)) {
                        ++threadFindings;
                        ++res.suspicious;
                        c.AddActivity(L"Memory", L"Thread Start Outside Modules: " + target.name,
                                      L"pid:" + std::to_wstring(target.pid) + L" tid:" +
                                          std::to_wstring(te.th32ThreadID),
                                      details, severity);
                    }
                } while (Thread32Next(threadSnap, &te));
            }
            CloseHandle(threadSnap);
        }
    }

    const std::wstring detail = L"regions=" + std::to_wstring(res.regions) +
        L" private_exec=" + std::to_wstring(res.privateExec) +
        L" rwx=" + std::to_wstring(res.rwx) +
        L" suspicious=" + std::to_wstring(res.suspicious);
    c.AddActivity(L"Memory", L"Memory Scan: " + target.name,
                  std::to_wstring(target.pid) + L" modules=" + std::to_wstring(res.modules), detail,
                  res.suspicious > 0 ? L"High" : L"Info");
    CloseHandle(process);
}

} // namespace

// ---------------------------------------------------------------------------
// RunAntiVmExtra
// ---------------------------------------------------------------------------

ScanEvidence RunAntiVmExtra(const std::vector<std::wstring>& selectedGames) {
    (void)selectedGames;
    Collector c;
    c.findingLimit = 250;
    c.activityLimit = 700;
    const std::wstring game = L"All Games";
    int checksRun = 0;
    size_t pipesSeen = 0;
    size_t pciDevicesSeen = 0;
    size_t processesSeen = 0;

    auto addFinding = [&](const std::wstring& name, const std::wstring& path, const std::wstring& details,
                          const std::wstring& process = L"") {
        c.Add(game, L"Anti-VM", name, L"Low", path, process, details);
        c.AddActivity(L"Anti-VM", name, path, details, L"Low");
    };

    // 1. Named pipes.
    ++checksRun;
    {
        static const wchar_t* kPipeTokens[] = {
            L"vmware", L"vbox", L"virtualbox", L"cuckoo", L"sandbox", L"sandboxie",
            L"qemu", L"any.run", L"vmtools", L"prl_"
        };
        WIN32_FIND_DATAW fd{};
        HANDLE find = FindFirstFileW(L"\\\\.\\pipe\\*", &fd);
        if (find != INVALID_HANDLE_VALUE) {
            do {
                ++pipesSeen;
                const std::wstring pipeName = fd.cFileName;
                const std::wstring lowerName = util::Lower(pipeName);
                for (const wchar_t* token : kPipeTokens) {
                    if (lowerName.find(token) != std::wstring::npos) {
                        addFinding(L"Analysis Environment Named Pipe: " + pipeName,
                                   L"\\\\.\\pipe\\" + pipeName,
                                   L"Named pipe name contains analysis environment token '" +
                                       std::wstring(token) + L"'");
                        break;
                    }
                }
                if (pipesSeen >= 2000) break;
            } while (FindNextFileW(find, &fd));
            FindClose(find);
        }
    }

    // 2. Blacklisted analysis usernames.
    ++checksRun;
    {
        const std::wstring user = util::Trim(util::GetEnv(L"USERNAME"));
        if (!user.empty()) {
            const std::wstring lowerUser = util::Lower(user);
            static const wchar_t* kBadUsers[] = {
                L"johnson", L"miller", L"george", L"maltest", L"sandbox",
                L"malware", L"virus", L"bruno", L"any.run"
            };
            std::wstring hit;
            for (const wchar_t* bad : kBadUsers) {
                const std::wstring badW = bad;
                if (lowerUser == badW) {
                    hit = badW;
                    break;
                }
                if (badW == L"any.run") {
                    if (lowerUser.find(badW) != std::wstring::npos) {
                        hit = badW;
                        break;
                    }
                    continue;
                }
                size_t start = 0;
                while (start <= lowerUser.size()) {
                    const size_t sep = lowerUser.find_first_of(L"_- .\\/@", start);
                    const size_t len = (sep == std::wstring::npos) ? (lowerUser.size() - start) : (sep - start);
                    if (len > 0 && lowerUser.compare(start, len, badW) == 0) {
                        hit = badW;
                        break;
                    }
                    if (sep == std::wstring::npos) break;
                    start = sep + 1;
                }
                if (!hit.empty()) break;
            }
            if (!hit.empty()) {
                addFinding(L"Blacklisted Analysis Username", L"env:USERNAME",
                           L"USERNAME '" + user + L"' matches analysis environment username '" + hit + L"'");
            }
        }
    }

    // 3. Display configuration.
    ++checksRun;
    {
        DEVMODEW dm{};
        dm.dmSize = sizeof(dm);
        if (EnumDisplaySettingsW(nullptr, ENUM_CURRENT_SETTINGS, &dm)) {
            const DWORD width = dm.dmPelsWidth;
            const DWORD height = dm.dmPelsHeight;
            const DWORD hz = dm.dmDisplayFrequency;
            const std::wstring mode = std::to_wstring(width) + L"x" + std::to_wstring(height) + L" @ " +
                                      std::to_wstring(hz) + L"Hz";
            const bool unusual = (width < 1024) || (height < 768) || (hz > 1 && hz < 30);
            if (unusual) {
                addFinding(L"Unusual Display Configuration (VM/Sandbox Indicator)", L"display", mode);
            }
            c.AddActivity(L"System", L"Display Check", L"display",
                          L"Current display mode: " + mode +
                              (unusual ? L" (below 1024x768 or unusual refresh rate)" : L" (normal)"),
                          L"Info");
        } else {
            c.AddActivity(L"System", L"Display Check", L"display",
                          L"EnumDisplaySettingsW(ENUM_CURRENT_SETTINGS) failed; display mode unavailable",
                          L"Info");
        }
    }

    // 4. PCI registry enumeration for hypervisor / emulator vendors.
    ++checksRun;
    {
        struct PciVendor {
            const wchar_t* token;
            const wchar_t* label;
        };
        static const PciVendor kVendors[] = {
            { L"VEN_80EE", L"VirtualBox" },
            { L"VEN_15AD", L"VMware" },
            { L"VEN_1AF4", L"VirtIO/QEMU" },
            { L"VEN_1414", L"Hyper-V" },
            { L"VEN_1234", L"QEMU/Bochs" },
        };
        const wchar_t* kPciKey = L"SYSTEM\\CurrentControlSet\\Enum\\PCI";
        HKEY pci = nullptr;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kPciKey, 0, KEY_READ, &pci) == ERROR_SUCCESS) {
            std::set<std::wstring> reportedVendors;
            for (DWORD index = 0; index < 2000; ++index) {
                wchar_t name[256]{};
                DWORD nameLen = static_cast<DWORD>(sizeof(name) / sizeof(name[0]));
                const LONG rc = RegEnumKeyExW(pci, index, name, &nameLen, nullptr, nullptr, nullptr, nullptr);
                if (rc == ERROR_NO_MORE_ITEMS) break;
                if (rc != ERROR_SUCCESS) continue;
                ++pciDevicesSeen;
                const std::wstring subkey(name, nameLen);
                const std::wstring lowerSubkey = util::Lower(subkey);
                for (const auto& vendor : kVendors) {
                    const std::wstring token = vendor.token;
                    if (lowerSubkey.find(util::Lower(token)) == std::wstring::npos) continue;
                    if (!reportedVendors.insert(token).second) break;
                    addFinding(L"Virtualization PCI Device Detected",
                               L"HKLM\\" + std::wstring(kPciKey) + L"\\" + subkey,
                               token + L" (" + vendor.label + L")");
                    break;
                }
            }
            RegCloseKey(pci);
        }
    }

    // 5. Sandbox / cloud / malware-analysis processes.
    ++checksRun;
    {
        static const wchar_t* kWatchNames[] = {
            L"AmazonSSMAgent.exe", L"Ec2Config.exe", L"GCEWindowsAgent.exe",
            L"google_osconfig_agent.exe", L"WindowsAzureGuestAgent.exe", L"WaAppAgent.exe",
            L"Cuckoo.exe", L"SandboxieDcomLaunch.exe", L"cmdagent.exe", L"cis.exe"
        };
        std::vector<std::pair<std::wstring, std::wstring>> watch;   // lowercase -> display
        watch.reserve(sizeof(kWatchNames) / sizeof(kWatchNames[0]));
        for (const wchar_t* n : kWatchNames) watch.push_back({ util::Lower(n), n });
        std::set<std::wstring> seenNames;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe{};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(snap, &pe)) {
                do {
                    ++processesSeen;
                    const std::wstring baseName = util::BaseName(pe.szExeFile);
                    const std::wstring lowerName = util::Lower(baseName);
                    for (const auto& entry : watch) {
                        if (lowerName != entry.first) continue;
                        if (!seenNames.insert(entry.first).second) break;
                        const std::wstring imagePath = QueryProcessImagePath(pe.th32ProcessID);
                        const std::wstring path = imagePath.empty()
                            ? (L"pid:" + std::to_wstring(pe.th32ProcessID)) : imagePath;
                        const std::wstring details = L"Process '" + baseName + L"' (PID " +
                            std::to_wstring(pe.th32ProcessID) +
                            L") is associated with cloud, sandbox or malware-analysis environments";
                        addFinding(L"Sandbox/Cloud Environment Process: " + entry.second, path, details,
                                   baseName);
                        break;
                    }
                } while (Process32NextW(snap, &pe));
            }
            CloseHandle(snap);
        }
    }

    // 6. Sandbox / cloud registry keys (explicit, narrow list).
    ++checksRun;
    {
        static const wchar_t* kKeys[] = {
            L"SOFTWARE\\Classes\\VBox",
            L"SOFTWARE\\Classes\\VirtualBox",
            L"SOFTWARE\\Classes\\VirtualBox.VirtualBox",
            L"SOFTWARE\\Classes\\Oracle\\VirtualBox",
            L"SOFTWARE\\Oracle\\VirtualBox",
            L"SOFTWARE\\Oracle\\VirtualBox Guest Additions",
            L"SOFTWARE\\Cuckoo",
            L"SOFTWARE\\ComodoGroup",
            L"SOFTWARE\\Qihoo",
        };
        for (const wchar_t* subkey : kKeys) {
            HKEY key = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey, 0, KEY_READ, &key) != ERROR_SUCCESS) continue;
            RegCloseKey(key);
            const std::wstring full = L"HKLM\\" + std::wstring(subkey);
            addFinding(L"Sandbox/Cloud Environment Registry Key: " + full, full,
                       L"Registry key associated with virtual machines, sandboxes or analysis environments is present");
        }
    }

    // 7. Sandbox / analysis filesystem paths (exact paths only).
    ++checksRun;
    {
        static const wchar_t* kPaths[] = {
            L"C:\\cuckoo",
            L"C:\\Program Files\\Sandboxie",
            L"C:\\Program Files\\COMODO\\COMODO Internet Security",
        };
        for (const wchar_t* path : kPaths) {
            if (!util::DirExists(path) && !util::FileExists(path)) continue;
            addFinding(L"Sandbox/Cloud Environment Path: " + std::wstring(path), path,
                       L"Filesystem path associated with sandbox or malware-analysis environments exists");
        }
    }

    size_t lowCount = 0;
    for (const auto& f : c.items) {
        if (f.severity == L"Low") ++lowCount;
    }
    const std::wstring summary = L"checks=" + std::to_wstring(checksRun) +
        L" findings=" + std::to_wstring(c.items.size()) +
        L" low=" + std::to_wstring(lowCount) +
        L" pipes_enumerated=" + std::to_wstring(pipesSeen) +
        L" pci_devices=" + std::to_wstring(pciDevicesSeen) +
        L" processes=" + std::to_wstring(processesSeen);
    c.AddActivity(L"System", L"Anti-VM Extra", L"", summary, c.items.empty() ? L"Info" : L"Low");
    return ScanEvidence{ std::move(c.items), std::move(c.activity) };
}

ScanEvidence RunMemoryScan(const std::vector<std::wstring>& selectedGames) {
    Collector c;
    c.findingLimit = 240;
    c.activityLimit = 900;
    const ULONGLONG startTick = GetTickCount64();
    const ULONGLONG deadline = startTick + kMemoryScanBudgetMs;
    const bool allGames = SelectionMeansAllGames(selectedGames);

    std::vector<TargetProcess> targets;
    size_t skippedTotal = 0;
    std::vector<TargetProcess> skippedFirst;
    CollectTargets(selectedGames, allGames, targets, skippedTotal, skippedFirst);

    for (const auto& skipped : skippedFirst) {
        c.AddActivity(L"Memory", L"Memory Scan Skipped: " + skipped.name,
                      std::to_wstring(skipped.pid),
                      L"status=target process cap (" + std::to_wstring(kMaxTargets) + L") reached",
                      L"Info");
    }

    NtQueryInformationThreadFn ntQuery = nullptr;
    {
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        if (ntdll) {
            FARPROC raw = GetProcAddress(ntdll, "NtQueryInformationThread");
            static_assert(sizeof(NtQueryInformationThreadFn) == sizeof(FARPROC),
                          "unexpected function pointer size");
            std::memcpy(&ntQuery, &raw, sizeof(ntQuery));
        }
    }

    const TokenMatcher matcher;
    size_t scannedProcesses = 0;
    size_t openFailed = 0;
    size_t skippedBudget = 0;
    size_t totalRegions = 0;
    std::wstring scannedList;
    std::wstring matchedList;

    for (const auto& target : targets) {
        if (GetTickCount64() >= deadline) {
            ++skippedBudget;
            c.AddActivity(L"Memory", L"Memory Scan Skipped: " + target.name,
                          std::to_wstring(target.pid), L"status=time budget exhausted before scan", L"Info");
            continue;
        }
        if (!matchedList.empty()) matchedList += L", ";
        if (matchedList.size() < 180) matchedList += target.name + L"(" + target.game + L")";

        ProcessScanResult res;
        ScanSingleProcess(c, target, matcher, ntQuery, deadline, res);
        if (!res.opened) {
            ++openFailed;
            continue;
        }
        ++scannedProcesses;
        totalRegions += res.regions;
        if (!scannedList.empty()) scannedList += L", ";
        if (scannedList.size() < 180) scannedList += std::to_wstring(target.pid) + L":" + target.name;
    }

    size_t highCount = 0;
    size_t mediumCount = 0;
    for (const auto& f : c.items) {
        if (f.severity == L"High") ++highCount;
        else if (f.severity == L"Medium") ++mediumCount;
    }
    std::wstring detail = L"targets=" + std::to_wstring(targets.size()) +
        L" scanned=" + std::to_wstring(scannedProcesses) +
        L" open_failed=" + std::to_wstring(openFailed) +
        L" skipped_cap=" + std::to_wstring(skippedTotal) +
        L" skipped_budget=" + std::to_wstring(skippedBudget) +
        L" regions=" + std::to_wstring(totalRegions) +
        L" findings=" + std::to_wstring(c.items.size()) +
        L" high=" + std::to_wstring(highCount) +
        L" medium=" + std::to_wstring(mediumCount) +
        L" elapsed_ms=" + std::to_wstring(startTick <= GetTickCount64() ? GetTickCount64() - startTick : 0);
    if (scannedList.empty()) {
        detail += L"; no target game processes were scanned";
    } else {
        detail += L"; processes=" + scannedList;
    }
    if (!matchedList.empty()) detail += L"; matched=" + matchedList;
    c.AddActivity(L"System", L"Memory Scanner", L"user-mode VirtualQueryEx/ReadProcessMemory", detail,
                  c.items.empty() ? L"Info" : L"High");
    return ScanEvidence{ std::move(c.items), std::move(c.activity) };
}
