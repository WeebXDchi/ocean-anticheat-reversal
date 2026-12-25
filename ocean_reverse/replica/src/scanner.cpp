#include "scanner.h"
#include "yara_engine.h"
#include "lua_engine.h"
#include "screenshot.h"
#include "memory_scanner.h"
#include "disk_forensics.h"
#include "registry_forensics.h"
#include "pe_analyzer.h"
#include "game_scanners.h"
#include "system_forensics.h"
#include <tlhelp32.h>
#include <psapi.h>
#include <winternl.h>
#include <intrin.h>
#include <algorithm>
#include <cstdio>
#include <cwctype>
#include <set>
#include <map>

#pragma comment(lib, "psapi.lib")

namespace {

struct ProcInfo {
    DWORD pid = 0;
    std::wstring name;
    std::wstring path;
};

struct GameDef {
    std::wstring name;
    std::vector<std::wstring> procs;
    std::vector<std::wstring> path_tokens;
};

const std::vector<GameDef>& GameDefs() {
    static const std::vector<GameDef> defs = {
        { L"FiveM", { L"fivem.exe", L"fivem_roslauncher.exe", L"fivem_chromebrowser.exe", L"fivem_authbrowser.exe" },
          { L"\\fivem\\", L"\\fivem.app\\", L"\\citizenfx\\", L"\\fiveM.app\\" } },
        { L"RedM", { L"redm.exe", L"redm_launcher.exe" },
          { L"\\redm\\", L"\\redm.app\\", L"\\citizenfx\\" } },
        { L"AltV", { L"altv.exe", L"altv-launcher.exe" },
          { L"\\altv\\", L"\\altv.app\\" } },
        { L"RageMP", { L"ragemp_v.exe", L"ragemp-launcher.exe" },
          { L"\\ragemp\\", L"\\ragemp.app\\" } },
        { L"SanAndreas", { L"samp.exe", L"gta_sa.exe", L"gta_sa_compact.exe", L"mta.exe" },
          { L"\\gta san andreas\\", L"\\multitheftauto\\", L"\\rockstar games\\gta san andreas\\" } },
        { L"DayZ", { L"dayz_x64.exe", L"dayz_be.exe", L"dayzserver_x64.exe" },
          { L"\\dayz\\", L"dayz_x64.exe", L"dayzserver" } },
        { L"SCUM", { L"scum.exe", L"scumserver.exe" },
          { L"\\scum\\", L"scum\\binaries" } },
        { L"Roblox", { L"robloxplayerbeta.exe", L"robloxplayerlauncher.exe", L"robloxstudiobeta.exe" },
          { L"\\roblox\\", L"robloxplayer" } },
        { L"Rust", { L"rustclient.exe", L"rust.exe", L"rustdedicated.exe" },
          { L"\\rust\\", L"rustclient.exe" } },
        { L"Hytale", { L"hytaleclient.exe", L"hytale.exe", L"hytalelauncher.exe" },
          { L"\\hytale\\", L"hytaleclient" } },
        { L"Minecraft", { L"javaw.exe", L"java.exe", L"minecraft.exe", L"minecraftlauncher.exe" },
          { L"\\.minecraft\\", L"\\minecraft\\", L"minecraftlauncher" } },
        { L"Bedrock", { L"minecraft.windows.exe" },
          { L"\\minecraftuwp\\", L"\\minecraft bedrock\\", L"\\minecraftpe\\" } },
        { L"Cod", { L"cod.exe", L"codhq.exe", L"modernwarfare.exe", L"blackops.exe" },
          { L"\\call of duty\\", L"\\call of duty hq\\" } },
        { L"FreeFire", { L"freefire.exe", L"freefiremax.exe" },
          { L"\\free fire\\", L"\\garena\\", L"\\freefire\\" } },
    };
    return defs;
}

const GameDef* FindGameDef(const std::wstring& name) {
    for (const auto& g : GameDefs()) if (util::IEquals(g.name, name)) return &g;
    return nullptr;
}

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

std::wstring RegString(HKEY root, const wchar_t* sub, const wchar_t* name) {
    wchar_t buf[1024]{};
    DWORD type = 0, cb = sizeof(buf);
    if (RegGetValueW(root, sub, name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, &type, buf, &cb) == ERROR_SUCCESS) {
        buf[std::size(buf) - 1] = 0;
        return buf;
    }
    return L"";
}

bool RegDword(HKEY root, const wchar_t* sub, const wchar_t* name, DWORD& out) {
    DWORD type = 0, val = 0, cb = sizeof(val);
    if (RegGetValueW(root, sub, name, RRF_RT_REG_DWORD, &type, &val, &cb) == ERROR_SUCCESS) {
        out = val;
        return true;
    }
    return false;
}

bool ContainsAny(const std::wstring& text, const std::vector<std::wstring>& needles, std::wstring* hit = nullptr) {
    std::wstring low = util::Lower(text);
    for (const auto& n : needles) {
        if (low.find(util::Lower(n)) != std::wstring::npos) {
            if (hit) *hit = n;
            return true;
        }
    }
    return false;
}

struct Collector {
    std::vector<Finding> items;
    std::vector<ActivityItem> activity;
    std::set<std::wstring> seen;
    std::set<std::wstring> seenActivity;
    size_t limit = 400;
    size_t activityLimit = 3000;

    void Add(const std::wstring& game, const std::wstring& category, const std::wstring& name,
             const std::wstring& severity, const std::wstring& path, const std::wstring& process,
             const std::wstring& details, const std::wstring& sha = L"") {
        if (items.size() >= limit) return;
        std::wstring key = util::Lower(game + L"|" + category + L"|" + name + L"|" + path + L"|" + process);
        if (!seen.insert(key).second) return;
        Finding f;
        f.game = game;
        f.category = category;
        f.name = name;
        f.severity = severity;
        f.path = path;
        f.process = process;
        f.sha256 = sha;
        f.details = details;
        f.timestamp = util::NowLocal();
        items.push_back(std::move(f));
    }

    void AddActivity(const std::wstring& category, const std::wstring& name, const std::wstring& path,
                     const std::wstring& detail, const std::wstring& severity = L"Info",
                     const std::wstring& timestamp = L"") {
        if (activity.size() >= activityLimit) return;
        std::wstring key = util::Lower(category + L"|" + name + L"|" + path + L"|" + detail);
        if (!seenActivity.insert(key).second) return;
        ActivityItem a;
        a.category = category;
        a.name = name;
        a.path = path;
        a.detail = detail;
        a.severity = severity.empty() ? L"Info" : severity;
        a.timestamp = timestamp.empty() ? util::NowLocal() : timestamp;
        activity.push_back(std::move(a));
    }

    void Merge(ScanEvidence&& ev) {
        for (auto& f : ev.findings) {
            Add(f.game, f.category, f.name, f.severity, f.path, f.process, f.details, f.sha256);
        }
        for (auto& a : ev.activity) {
            AddActivity(a.category, a.name, a.path, a.detail, a.severity, a.timestamp);
        }
    }
};

std::wstring SeverityForTool(const std::wstring& name) {
    std::wstring l = util::Lower(name);
    static const wchar_t* high[] = { L"cheatengine", L"cheat engine", L"x64dbg", L"x32dbg", L"ollydbg", L"windbg",
        L"ida.exe", L"ida64", L"processhacker", L"process hacker", L"systeminformer", L"wpe pro", L"dnspy", L"dotpeek",
        L"ilspy", L"scylla", L"megadumper", L"extremedumper", L"pe-bear", L"lordpe", L"pestudio", L"fiddler",
        L"dumpcap", L"mitmproxy", L"httptoolkit", L"http toolkit", L"wireshark" };
    for (auto k : high) if (l.find(k) != std::wstring::npos) return L"High";
    return L"Medium";
}

bool IsSuspiciousNameToken(const std::wstring& basename, std::wstring& hit, bool strict) {
    std::vector<std::wstring> tokens = {
        L"xray", L"x-ray", L"freecam", L"free_cam", L"noclip", L"no_clip", L"aimbot", L"aim_bot",
        L"killaura", L"kill_aura", L"wallhack", L"wall_hack", L"autoclicker", L"auto_click", L"auto_clicker",
        L"triggerbot", L"silentaim", L"silent_aim", L"reach", L"bypass", L"inject", L"cheat", L"hacked",
        L"executor", L"exploit", L"spoofer", L"modmenu", L"mod_menu", L"wurst", L"meteor", L"aristois",
        L"seppuku", L"salhack", L"krypton", L"asteria", L"bleachhack", L"rusherhack", L"rusher", L"jigsaw",
        L"sora", L"roccat", L"gameoverlay", L"nofall", L"flyhack", L"speedhack", L"esp_", L"_esp",
        L"liquidbounce", L"novoline", L"gamesense", L"fatality", L"neverlose", L"aimware", L"nixware",
        L"legendware", L"impactclient", L"impact client", L"future client", L"vape", L"horion", L"fullbright"
    };
    if (strict) {
        tokens.push_back(L"hack"); tokens.push_back(L"cheat"); tokens.push_back(L"bypass");
    }
    return ContainsAny(basename, tokens, &hit);
}

bool IsTrustedSecurityProduct(const std::wstring& text) {
    std::wstring low = util::Lower(text);
    static const wchar_t* allow[] = {
        L"eaanticheat", L"easyanticheat", L"battleye", L"beservice", L"vgk.sys", L"vgc.exe",
        L"vanguard", L"riotclient", L"faceit", L"esea", L"gameguard", L"nprotect", L"xigncode",
        L"equ8", L"punkbuster", L"anticheat", L"anti-cheat", L"denuvo"
    };
    for (auto a : allow) if (low.find(a) != std::wstring::npos) return true;
    return false;
}

bool IsHighSignalToken(const std::wstring& hit) {
    static const wchar_t* high[] = {
        L"xray", L"x-ray", L"freecam", L"noclip", L"aimbot", L"killaura", L"wallhack", L"autoclicker",
        L"triggerbot", L"silentaim", L"inject", L"cheat", L"hack", L"bypass", L"executor", L"exploit",
        L"spoofer", L"modmenu", L"wurst", L"meteor", L"aristois", L"seppuku", L"salhack", L"krypton",
        L"asteria", L"bleachhack", L"rusherhack", L"rusher", L"jigsaw", L"liquidbounce", L"novoline",
        L"gamesense", L"fatality", L"neverlose", L"aimware", L"nixware", L"legendware", L"vape",
        L"horion", L"impactclient", L"impact client", L"future client", L"nofall", L"flyhack",
        L"speedhack", L"esp_", L"_esp"
    };
    std::wstring low = util::Lower(hit);
    for (auto t : high) if (low.find(t) != std::wstring::npos) return true;
    return false;
}

std::wstring TruncateText(std::wstring s, size_t maxLen) {
    if (s.size() > maxLen) {
        s.resize(maxLen);
        s += L"...";
    }
    return s;
}

bool RegKeyExists(HKEY root, const wchar_t* sub) {
    HKEY h = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ, &h) != ERROR_SUCCESS) return false;
    RegCloseKey(h);
    return true;
}

bool ReadRegistryBinary(HKEY root, const wchar_t* sub, const wchar_t* name, std::vector<BYTE>& out) {
    out.clear();
    HKEY h = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ, &h) != ERROR_SUCCESS) return false;
    DWORD type = 0, size = 0;
    LONG rc = RegQueryValueExW(h, name, nullptr, &type, nullptr, &size);
    if (rc != ERROR_SUCCESS || (type != REG_BINARY && type != REG_NONE) || size < 16 || size > 32u * 1024u * 1024u) {
        RegCloseKey(h);
        return false;
    }
    out.resize(size);
    rc = RegQueryValueExW(h, name, nullptr, &type, out.data(), &size);
    RegCloseKey(h);
    if (rc != ERROR_SUCCESS) { out.clear(); return false; }
    out.resize(size);
    return true;
}

bool FindDataSinceBoot(const WIN32_FIND_DATAW& fd) {
    return util::IsFileTimeSinceBoot(fd.ftLastWriteTime) || util::IsFileTimeSinceBoot(fd.ftCreationTime);
}

void ScanDirectoryRecursive(const std::wstring& root, int maxDepth, size_t maxFiles,
                            const std::function<void(const std::wstring&)>& cb) {
    if (!util::DirExists(root)) return;
    struct Frame { std::wstring dir; int depth; };
    std::vector<Frame> stack{{root, 0}};
    size_t files = 0;
    while (!stack.empty() && files < maxFiles) {
        Frame cur = std::move(stack.back());
        stack.pop_back();
        std::wstring pattern = cur.dir + L"\\*";
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
            std::wstring full = cur.dir + L"\\" + fd.cFileName;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (cur.depth < maxDepth) stack.push_back({full, cur.depth + 1});
            } else {
                ++files;
                cb(full);
                if (files >= maxFiles) break;
            }
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
}

bool IsSelected(const std::vector<std::wstring>& selected, const std::wstring& game) {
    for (const auto& g : selected) if (util::IEquals(g, game)) return true;
    return false;
}

bool ProcessMatchesGame(const ProcInfo& p, const GameDef& g) {
    std::wstring bn = util::Lower(util::BaseName(p.name));
    for (const auto& n : g.procs) if (bn == util::Lower(n)) return true;
    if (!p.path.empty()) {
        std::wstring lp = util::Lower(p.path);
        for (const auto& t : g.path_tokens) if (lp.find(util::Lower(t)) != std::wstring::npos) return true;
    }
    return false;
}

void ScanAntiVm(Collector& c) {
    int regs[4]{};
    __cpuid(regs, 1);
    bool hypervisor = (regs[2] & (1 << 31)) != 0;
    std::wstring vendor;
    if (hypervisor) {
        int v[4]{};
        __cpuid(v, 0x40000000);
        char vb[13]{};
        memcpy(vb, &v[1], 4);
        memcpy(vb + 4, &v[2], 4);
        memcpy(vb + 8, &v[3], 4);
        vendor = util::Widen(vb);
        std::wstring friendly = vendor;
        std::wstring lv = util::Lower(vendor);
        if (lv.find(L"vmware") != std::wstring::npos) friendly = L"VMware";
        else if (lv.find(L"vbox") != std::wstring::npos) friendly = L"VirtualBox";
        else if (lv.find(L"kvm") != std::wstring::npos) friendly = L"KVM/QEMU";
        else if (lv.find(L"microsoft") != std::wstring::npos) friendly = L"Microsoft Hyper-V";
        else if (lv.find(L"xen") != std::wstring::npos) friendly = L"Xen";
        else if (lv.find(L"parallel") != std::wstring::npos) friendly = L"Parallels";
        else if (lv.find(L"bhyve") != std::wstring::npos) friendly = L"bhyve";
        c.Add(L"All Games", L"Anti-VM", L"Virtual Machine Detected: " + friendly, L"Low", L"", L"",
              L"CPUID hypervisor present; vendor signature: " + vendor);
    }
    const wchar_t* biosKey = L"HARDWARE\\DESCRIPTION\\System\\BIOS";
    std::wstring bios = RegString(HKEY_LOCAL_MACHINE, biosKey, L"SystemManufacturer") + L" " +
                        RegString(HKEY_LOCAL_MACHINE, biosKey, L"SystemProductName") + L" " +
                        RegString(HKEY_LOCAL_MACHINE, biosKey, L"BIOSVendor") + L" " +
                        RegString(HKEY_LOCAL_MACHINE, biosKey, L"BIOSVersion");
    static const wchar_t* vmTokens[] = { L"vmware", L"virtualbox", L"vbox", L"qemu", L"kvm", L"xen", L"parallels",
                                         L"bochs", L"virtual machine", L"hyper-v", L"innotek" };
    for (auto t : vmTokens) {
        if (util::IContains(bios, t)) {
            c.Add(L"All Games", L"Anti-VM", L"SMBIOS Virtualization Marker: " + std::wstring(t), L"Low",
                  L"HKLM\\" + std::wstring(biosKey), L"", L"Firmware strings: " + bios);
            break;
        }
    }
    auto procs = SnapshotProcesses();
    static const wchar_t* vmProcs[] = { L"vmsrvc.exe", L"vmusrvc.exe", L"vboxtray.exe", L"vboxservice.exe",
        L"vmtoolsd.exe", L"vmwaretray.exe", L"vmwareuser.exe", L"vmacthlp.exe", L"qemu-ga.exe", L"prl_tools.exe",
        L"prl_cc.exe", L"xenservice.exe" };
    static const wchar_t* sandboxProcs[] = { L"sbiectrl.exe", L"sbiesvc.exe", L"sandboxie.exe",
        L"sandboxiedcomlaunch.exe", L"sbiexec.exe", L"wine.exe", L"wineserver.exe",
        L"qemu-system-x86_64.exe", L"qemu-system-i386.exe" };
    for (const auto& p : procs) {
        std::wstring bn = util::Lower(util::BaseName(p.name));
        for (auto t : vmProcs) {
            if (bn == t) {
                c.Add(L"All Games", L"Anti-VM", L"Virtualization Process Found: " + std::wstring(t), L"Low",
                      p.path, p.name, L"Running virtualization/guest process");
                break;
            }
        }
        for (auto t : sandboxProcs) {
            if (bn == t) {
                c.Add(L"All Games", L"Anti-VM", L"Sandbox / Emulation Process Found: " + std::wstring(t), L"Low",
                      p.path, p.name, L"Running sandbox/emulation host process");
                break;
            }
        }
    }
    if (RegKeyExists(HKEY_CURRENT_USER, L"Software\\Wine")) {
        c.Add(L"All Games", L"Anti-VM", L"Wine Compatibility Layer Detected", L"Low",
              L"HKCU\\Software\\Wine", L"", L"Wine registry key is present");
    }
    if (RegKeyExists(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Sandboxie")) {
        c.Add(L"All Games", L"Anti-VM", L"Sandboxie Installation Detected", L"Low",
              L"HKLM\\SOFTWARE\\Sandboxie", L"", L"Sandboxie registry key is present");
    }
    static const wchar_t* vmFiles[] = {
        L"C:\\Windows\\System32\\drivers\\vmmouse.sys", L"C:\\Windows\\System32\\drivers\\vmhgfs.sys",
        L"C:\\Windows\\System32\\drivers\\vm3dmp.sys", L"C:\\Windows\\System32\\drivers\\VBoxGuest.sys",
        L"C:\\Windows\\System32\\drivers\\VBoxMouse.sys", L"C:\\Windows\\System32\\drivers\\VBoxSF.sys",
        L"C:\\Windows\\System32\\drivers\\qemu-ga.sys", L"C:\\Windows\\System32\\drivers\\prl_fs.sys",
        L"C:\\Windows\\System32\\drivers\\xenvbd.sys", L"C:\\Windows\\System32\\drivers\\vmci.sys",
        L"C:\\Windows\\System32\\drivers\\vsock.sys", L"C:\\Windows\\System32\\drivers\\vmrawdsk.sys",
        L"C:\\Windows\\System32\\drivers\\vmmemctl.sys" };
    for (auto f : vmFiles) {
        if (util::FileExists(f)) {
            c.Add(L"All Games", L"Anti-VM", L"Virtualization Driver Found: " + util::BaseName(f), L"Low",
                  f, L"", L"Virtualization guest driver present", util::Widen(util::Sha256File(f)));
        }
    }
}

void ScanAntiDebug(Collector& c) {
    if (IsDebuggerPresent()) {
        c.Add(L"All Games", L"Anti-Debug", L"Debugger Detected: IsDebuggerPresent", L"High", L"", L"",
              L"Windows reported an attached debugger");
    }
    BOOL remote = FALSE;
    if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote) {
        c.Add(L"All Games", L"Anti-Debug", L"Debugger Detected: Remote Debugger", L"High", L"", L"",
              L"CheckRemoteDebuggerPresent returned TRUE");
    }
}

void ScanSecurityPosture(Collector& c) {
    DWORD v = 0;
    const wchar_t* sbKey = L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State";
    if (RegDword(HKEY_LOCAL_MACHINE, sbKey, L"UEFISecureBootEnabled", v) && v == 0) {
        c.Add(L"All Games", L"Security", L"Secure Boot Disabled", L"Medium",
              L"HKLM\\" + std::wstring(sbKey), L"", L"UEFISecureBootEnabled=0");
    }
    const wchar_t* hvciKey = L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity";
    if (RegDword(HKEY_LOCAL_MACHINE, hvciKey, L"Enabled", v) && v == 0) {
        c.Add(L"All Games", L"Security", L"Core Isolation (HVCI) Disabled", L"Medium",
              L"HKLM\\" + std::wstring(hvciKey), L"", L"HypervisorEnforcedCodeIntegrity Enabled=0");
    }
    std::wstring startOpts = RegString(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control", L"SystemStartOptions");
    if (util::IContains(startOpts, L"TESTSIGNING") || util::IContains(startOpts, L"DISABLE_INTEGRITY_CHECKS")) {
        c.Add(L"All Games", L"Bypass", L"Driver Signature Enforcement Disabled", L"High",
              L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\SystemStartOptions", L"", L"SystemStartOptions: " + startOpts);
    }
}

void ScanPowerShellHistory(Collector& c) {
    std::wstring path = util::GetEnv(L"APPDATA") +
                        L"\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt";
    if (!util::FileExists(path)) return;
    std::string raw;
    if (!util::ReadFileUtf8(path, raw) || raw.empty()) return;
    if (raw.size() > 4u * 1024u * 1024u) raw.resize(4u * 1024u * 1024u);
    if (raw.size() >= 3 && (unsigned char)raw[0] == 0xEF && (unsigned char)raw[1] == 0xBB &&
        (unsigned char)raw[2] == 0xBF) raw.erase(0, 3);
    std::wstring text = util::Widen(raw);
    struct Rule { const wchar_t* key; const wchar_t* label; const wchar_t* sev; };
    static const Rule rules[] = {
        { L"mimikatz", L"Credential Dumping Tool (Mimikatz)", L"High" },
        { L"amsiinitfailed", L"AMSI Bypass", L"High" },
        { L"amsi bypass", L"AMSI Bypass", L"High" },
        { L"amsiutils", L"AMSI Bypass", L"High" },
        { L"downloadstring", L"Remote Script Download", L"High" },
        { L"downloadfile", L"Remote File Download", L"High" },
        { L"net.webclient", L"WebClient Download", L"High" },
        { L"frombase64string", L"Base64-Encoded Payload", L"High" },
        { L"-encodedcommand", L"Encoded PowerShell Command", L"High" },
        { L" -enc ", L"Encoded PowerShell Command", L"High" },
        { L"writeprocessmemory", L"Process Memory Write API", L"High" },
        { L"createremotethread", L"Remote Thread Creation API", L"High" },
        { L"virtualallocex", L"Remote Memory Allocation API", L"High" },
        { L"comsvcs.dll", L"LSASS Dump (comsvcs.dll)", L"High" },
        { L"procdump", L"LSASS Dump (ProcDump)", L"High" },
        { L"lsass", L"LSASS Access", L"High" },
        { L"disableantivirus", L"Defender Tampering", L"High" },
        { L"set-mppreference -disable", L"Defender Tampering", L"High" },
        { L"add-mppreference -exclusion", L"Defender Exclusion Added", L"Medium" },
        { L"wevtutil cl", L"Event Log Clearing", L"High" },
        { L"vssadmin delete shadows", L"Shadow Copy Deletion", L"High" },
        { L"bcdedit /set testsigning", L"Test Signing Enabled", L"High" },
        { L"invoke-expression", L"Invoke-Expression Execution", L"Medium" },
        { L" iex ", L"Invoke-Expression Alias (iex)", L"Medium" },
        { L"certutil -urlcache", L"Certutil Download", L"Medium" },
        { L"start-bitstransfer", L"BITS Download", L"Medium" },
        { L"bitsadmin /transfer", L"BITS Download", L"Medium" },
        { L" -w hidden ", L"Hidden PowerShell Window", L"Medium" },
        { L"-windowstyle hidden", L"Hidden PowerShell Window", L"Medium" },
        { L"-executionpolicy bypass", L"Execution Policy Bypass", L"Medium" },
        { L"virtualalloc", L"Dynamic Memory Allocation API", L"Medium" }
    };
    size_t pos = 0, lineNo = 0;
    int emitted = 0;
    while (pos < text.size() && emitted < 30) {
        size_t end = text.find_first_of(L"\r\n", pos);
        if (end == std::wstring::npos) end = text.size();
        std::wstring line = util::Trim(text.substr(pos, end - pos));
        if (end < text.size()) {
            if (text[end] == L'\r' && end + 1 < text.size() && text[end + 1] == L'\n') pos = end + 2;
            else pos = end + 1;
        } else {
            pos = text.size();
        }
        ++lineNo;
        if (line.empty()) continue;
        std::wstring low = util::Lower(line);
        std::wstring padded = L" " + low + L" ";
        for (const auto& r : rules) {
            if (padded.find(r.key) == std::wstring::npos) continue;
            c.Add(L"All Games", L"PowerShell", L"Suspicious PowerShell History: " + std::wstring(r.label),
                  r.sev, path, L"powershell.exe",
                  L"History line " + std::to_wstring(lineNo) + L" matched '" + std::wstring(r.key) +
                      L"': " + TruncateText(line, 240), L"");
            c.AddActivity(L"PowerShell", std::wstring(r.label), path,
                          L"Line " + std::to_wstring(lineNo) + L": " + TruncateText(line, 260), r.sev);
            ++emitted;
            break;
        }
    }
}

void ScanPrefetch(Collector& c) {
    std::wstring dir = util::GetEnv(L"SystemRoot") + L"\\Prefetch";
    if (!util::DirExists(dir)) return;
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((dir + L"\\*.pf").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    std::set<std::wstring> seen;
    int emitted = 0;
    int sinceBoot = 0;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        if (!FindDataSinceBoot(fd)) continue; // Prefetch entries from before this boot are ignored
        std::wstring fname = fd.cFileName;
        std::wstring lowName = util::Lower(fname);
        if (lowName.size() <= 3 || lowName.substr(lowName.size() - 3) != L".pf") continue;
        ++sinceBoot;
        std::wstring exe = fname.substr(0, fname.size() - 3);
        size_t dash = exe.rfind(L'-');
        if (dash != std::wstring::npos && dash + 1 < exe.size()) {
            std::wstring suffix = exe.substr(dash + 1);
            if (suffix.size() >= 6 && suffix.size() <= 10) {
                bool hex = true;
                for (wchar_t ch : suffix) if (!iswxdigit(ch)) { hex = false; break; }
                if (hex) exe = exe.substr(0, dash);
            }
        }
        std::wstring hit;
        bool suspicious = IsSuspiciousNameToken(exe, hit, false);
        std::wstring full = dir + L"\\" + fname;
        if (!suspicious) {
            c.AddActivity(L"Prefetch", exe, full, L"Prefetch execution trace", L"Info");
            continue;
        }
        std::wstring key = util::Lower(exe);
        if (!seen.insert(key).second) continue;
        std::wstring sev = IsHighSignalToken(hit) ? L"High" : L"Medium";
        c.Add(L"All Games", L"Execution Trace", L"Suspicious Prefetch Trace: " + exe, sev, full, L"",
              L"Prefetch execution trace matched keyword '" + hit + L"'", L"");
        c.AddActivity(L"Prefetch", exe, full, L"Matched keyword '" + hit + L"'", sev);
        if (++emitted >= 30) break;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    c.AddActivity(L"System", L"Prefetch Scan", dir,
                  L"Prefetch entries since boot: " + std::to_wstring(sinceBoot) + L" (boot-session scope)",
                  L"Info");
}

void ScanShimCache(Collector& c) {
    std::vector<BYTE> data;
    if (!ReadRegistryBinary(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\AppCompatCache",
            L"AppCompatCache", data)) return;
    std::set<std::wstring> seen;
    int emitted = 0;
    std::wstring current;
    auto flush = [&]() {
        std::wstring path = current;
        current.clear();
        if (path.size() < 8) return;
        std::wstring low = util::Lower(path);
        if (low.find(L":\\") == std::wstring::npos && low.rfind(L"\\\\", 0) != 0) return;
        std::wstring base = util::BaseName(path);
        std::wstring ext = util::Lower(util::ExtLower(base));
        static const wchar_t* exts[] = { L".exe", L".dll", L".sys", L".bat", L".cmd", L".ps1",
            L".vbs", L".js", L".jar", L".scr", L".com", L".msi" };
        bool knownExt = false;
        for (auto e : exts) if (ext == e) { knownExt = true; break; }
        if (!knownExt) return;
        std::wstring hit;
        bool suspicious = IsSuspiciousNameToken(base, hit, false);
        if (!suspicious) {
            static const wchar_t* dirTokens[] = { L"\\cheat", L"\\inject", L"\\hack", L"\\exploit", L"\\cheatengine" };
            for (auto d : dirTokens) {
                if (low.find(d) != std::wstring::npos) { hit = d + 1; suspicious = true; break; }
            }
        }
        std::wstring key = util::Lower(path);
        if (!seen.insert(key).second) return;
        std::wstring sev = suspicious ? (IsHighSignalToken(hit) ? L"High" : L"Medium") : L"Info";
        c.AddActivity(L"ShimCache", base, path,
                      suspicious ? (L"AppCompatCache execution entry matched '" + hit + L"'")
                                 : L"AppCompatCache execution entry", sev);
        if (!suspicious || emitted >= 30) return;
        c.Add(L"All Games", L"ShimCache", L"Suspicious ShimCache Entry: " + base,
              sev, path, L"",
              L"AppCompatCache execution entry matched '" + hit + L"'", L"");
        ++emitted;
    };
    for (size_t i = 0; i + 1 < data.size(); i += 2) {
        wchar_t ch = (wchar_t)(data[i] | ((wchar_t)data[i + 1] << 8));
        if (ch >= 0x20 && ch < 0x7f) {
            current.push_back(ch);
        } else {
            flush();
        }
    }
    flush();
}

void ScanRunKeys(Collector& c) {
    struct RunKey { HKEY hive; const wchar_t* sub; const wchar_t* pathLabel; };
    static const RunKey keys[] = {
        { HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" },
        { HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", L"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" },
        { HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Run", L"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run" },
        { HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", L"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" },
        { HKEY_LOCAL_MACHINE, L"Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", L"HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run" },
        { HKEY_LOCAL_MACHINE, L"Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce", L"HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce" }
    };
    static const wchar_t* valueTokens[] = {
        L"inject", L"autoclicker", L"aimbot", L"wallhack", L"xray", L"x-ray", L"wurst", L"meteor",
        L"liquidbounce", L"modmenu", L"mimikatz", L"downloadstring", L"frombase64string",
        L"writeprocessmemory", L"createremotethread", L"amsi"
    };
    for (const auto& k : keys) {
        HKEY h = nullptr;
        if (RegOpenKeyExW(k.hive, k.sub, 0, KEY_READ, &h) != ERROR_SUCCESS) continue;
        for (DWORD idx = 0; idx < 512; ++idx) {
            wchar_t name[512]{};
            DWORD nameLen = (DWORD)(sizeof(name) / sizeof(name[0]) - 1);
            DWORD type = 0;
            BYTE data[4096]{};
            DWORD dataLen = sizeof(data) - sizeof(wchar_t);
            LONG rc = RegEnumValueW(h, idx, name, &nameLen, nullptr, &type, data, &dataLen);
            if (rc == ERROR_NO_MORE_ITEMS) break;
            if (rc != ERROR_SUCCESS) continue;
            if (type != REG_SZ && type != REG_EXPAND_SZ) continue;
            std::wstring val(reinterpret_cast<const wchar_t*>(data), dataLen / sizeof(wchar_t));
            while (!val.empty() && val.back() == L'\0') val.pop_back();
            if (val.empty()) continue;
            std::wstring lowVal = util::Lower(val);
            std::wstring lowName = util::Lower(name);
            bool suspicious = false;
            std::wstring why;
            for (auto t : valueTokens) {
                if (lowVal.find(t) != std::wstring::npos || lowName.find(t) != std::wstring::npos) {
                    suspicious = true;
                    why = t;
                    break;
                }
            }
            bool userWritable = lowVal.find(L"\\temp\\") != std::wstring::npos ||
                                lowVal.find(L"\\downloads\\") != std::wstring::npos ||
                                lowVal.find(L"\\users\\public\\") != std::wstring::npos ||
                                lowVal.find(L"\\appdata\\local\\temp\\") != std::wstring::npos;
            if (userWritable) {
                suspicious = true;
                if (why.empty()) why = L"user-writable path";
            }
            std::wstring sev = suspicious ? L"High" : L"Info";
            c.AddActivity(L"Startup", std::wstring(name), k.pathLabel, val, sev);
            if (!suspicious) continue;
            c.Add(L"All Games", L"Persistence", L"Suspicious Startup Entry: " + std::wstring(name), L"High",
                  k.pathLabel, L"", L"Run value = " + TruncateText(val, 260) + L" (matched " + why + L")", L"");
        }
        RegCloseKey(h);
    }
}

void ScanProcesses(Collector& c, const std::vector<std::wstring>& selected, const std::vector<ProcInfo>& procs) {
    struct ToolKw { const wchar_t* token; const wchar_t* label; };
    static const ToolKw tools[] = {
        { L"cheatengine", L"Cheat Engine" }, { L"processhacker", L"Process Hacker" },
        { L"systeminformer", L"System Informer" }, { L"x64dbg", L"x64dbg" }, { L"x32dbg", L"x32dbg" },
        { L"ollydbg", L"OllyDbg" }, { L"windbg", L"WinDbg" }, { L"ida64", L"IDA" }, { L"ida.exe", L"IDA" },
        { L"fiddler", L"Fiddler" }, { L"dumpcap", L"dumpcap" }, { L"wireshark", L"Wireshark" },
        { L"mitmproxy", L"mitmproxy" }, { L"httptoolkit", L"HTTP Toolkit" }, { L"http toolkit", L"HTTP Toolkit" },
        { L"wpe pro", L"WPE PRO" }, { L"dotpeek", L"dotPeek" }, { L"ilspy", L"ILSpy" }, { L"dnspy", L"dnSpy" },
        { L"scylla", L"Scylla" }, { L"megadumper", L"MegaDumper" }, { L"extremedumper", L"ExtremeDumper" },
        { L"pe-bear", L"PE-bear" }, { L"lordpe", L"LordPE" }, { L"pestudio", L"PEStudio" },
        { L"procmon", L"Procmon" }, { L"regmon", L"Regmon" }, { L"filemon", L"Filemon" }
    };
    for (const auto& p : procs) {
        if (p.pid == GetCurrentProcessId()) continue;
        std::wstring low = util::Lower(util::BaseName(p.name));
        for (const auto& t : tools) {
            if (low.find(t.token) != std::wstring::npos) {
                c.Add(L"All Games", L"Tool", L"Suspicious Tool Running: " + std::wstring(t.label),
                      SeverityForTool(low), p.path, p.name, L"Process name matches tool signature '" + std::wstring(t.token) + L"'");
                break;
            }
        }
    }
    for (const auto& g : GameDefs()) {
        if (!IsSelected(selected, g.name)) continue;
        for (const auto& p : procs) {
            if (!ProcessMatchesGame(p, g)) continue;
            std::wstring lp = util::Lower(p.path);
            bool badLoc = lp.find(L"\\temp\\") != std::wstring::npos || lp.find(L"\\downloads\\") != std::wstring::npos ||
                          lp.find(L"\\desktop\\") != std::wstring::npos || lp.find(L"\\users\\public\\") != std::wstring::npos ||
                          lp.find(L"\\appdata\\local\\temp\\") != std::wstring::npos;
            if (badLoc) {
                c.Add(g.name, L"Bypass", L"Game Process Running From Suspicious Location", L"High", p.path, p.name,
                      L"Game process matched target " + g.name + L" but image resides in a user-writable location");
            }
            HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, p.pid);
            if (!h) continue;
            HMODULE mods[512]{};
            DWORD needed = 0;
            if (K32EnumProcessModules(h, mods, sizeof(mods), &needed)) {
                DWORD count = needed / sizeof(HMODULE);
                if (count > 512) count = 512;
                std::set<std::wstring> seenMods;
                for (DWORD i = 0; i < count; ++i) {
                    wchar_t mpath[1024]{};
                    if (K32GetModuleFileNameExW(h, mods[i], mpath, 1024) == 0) continue;
                    std::wstring mp = mpath;
                    std::wstring key = util::Lower(mp);
                    if (!seenMods.insert(key).second) continue;
                    std::wstring bn = util::BaseName(mp);
                    if (IsTrustedSecurityProduct(bn)) continue;
                    std::wstring token;
                    bool suspiciousToken = IsSuspiciousNameToken(bn, token, true);
                    std::wstring lmp = util::Lower(mp);
                    bool suspiciousDir = (lmp.find(L"\\temp\\") != std::wstring::npos ||
                                          lmp.find(L"\\downloads\\") != std::wstring::npos ||
                                          lmp.find(L"\\users\\public\\") != std::wstring::npos) &&
                                         (util::Lower(util::ExtLower(mp)) == L".dll" || util::Lower(util::ExtLower(mp)) == L".exe");
                    c.AddActivity(L"Modules", bn, mp,
                                  L"Loaded in " + p.name + L" (PID " + std::to_wstring(p.pid) + L")",
                                  (suspiciousToken || suspiciousDir) ? L"Suspicious" : L"Info");
                    if (suspiciousToken || suspiciousDir) {
                        std::wstring det = L"Suspicious Module Loaded In " + g.name;
                        std::wstring details = suspiciousToken
                            ? L"Loaded module matched token '" + token + L"': " + mp
                            : L"Loaded module from suspicious user-writable location: " + mp;
                        c.Add(g.name, L"Injection", det, L"High", mp, p.name, details);
                    }
                }
            }
            CloseHandle(h);
        }
    }
}

void ScanGameFiles(Collector& c, const std::vector<std::wstring>& selected, const std::vector<ProcInfo>& procs) {
    const std::wstring up = util::GetEnv(L"USERPROFILE");
    const std::wstring appdata = util::GetEnv(L"APPDATA");
    const std::wstring local = util::GetEnv(L"LOCALAPPDATA");

    auto scanRoot = [&](const std::wstring& game, const std::wstring& root, int depth, size_t maxFiles,
                        const std::wstring& category) {
        ScanDirectoryRecursive(root, depth, maxFiles, [&](const std::wstring& file) {
            if (!util::IsSinceBootPath(file)) return;
            std::wstring bn = util::BaseName(file);
            if (IsTrustedSecurityProduct(bn)) return;
            std::wstring ext = util::Lower(util::ExtLower(file));
            if (ext == L".log" || ext == L".etl" || ext == L".dmp" || ext == L".tmp" || ext == L".cache") return;
            std::wstring hit;
            if (!IsSuspiciousNameToken(bn, hit, false)) return;
            c.Add(game, category, L"Suspicious Game File: " + bn, L"High", file, L"",
                  L"Filename matched suspicious token '" + hit + L"' under " + root, util::Widen(util::Sha256File(file)));
        });
    };

    if (IsSelected(selected, L"Minecraft")) {
        scanRoot(L"Minecraft", appdata + L"\\.minecraft\\mods", 2, 4000, L"Mod/Cheat");
        scanRoot(L"Minecraft", appdata + L"\\.minecraft\\config", 2, 4000, L"Mod/Cheat");
        scanRoot(L"Minecraft", appdata + L"\\.minecraft\\versions", 4, 4000, L"Mod/Cheat");
        scanRoot(L"Minecraft", appdata + L"\\.minecraft\\resourcepacks", 2, 2000, L"X-Ray/Cheat Pack");
        scanRoot(L"Minecraft", appdata + L"\\.minecraft\\shaderpacks", 2, 2000, L"X-Ray/Cheat Pack");
    }
    if (IsSelected(selected, L"FiveM")) {
        scanRoot(L"FiveM", local + L"\\FiveM", 3, 6000, L"Cheat");
        scanRoot(L"FiveM", appdata + L"\\CitizenFX", 3, 4000, L"Cheat");
    }
    if (IsSelected(selected, L"RedM")) {
        scanRoot(L"RedM", local + L"\\RedM", 3, 6000, L"Cheat");
        scanRoot(L"RedM", appdata + L"\\CitizenFX", 3, 4000, L"Cheat");
    }
    if (IsSelected(selected, L"Roblox")) {
        scanRoot(L"Roblox", local + L"\\Roblox", 3, 5000, L"Cheat");
    }
    for (const auto& g : GameDefs()) {
        if (!IsSelected(selected, g.name)) continue;
        if (g.name == L"Minecraft" || g.name == L"FiveM" || g.name == L"RedM" || g.name == L"Roblox") continue;
        scanRoot(g.name, local + L"\\" + g.name, 3, 4000, L"Cheat");
        scanRoot(g.name, appdata + L"\\" + g.name, 3, 4000, L"Cheat");
    }
    // Directories of running target game processes.
    for (const auto& g : GameDefs()) {
        if (!IsSelected(selected, g.name)) continue;
        std::set<std::wstring> dirs;
        for (const auto& p : procs) {
            if (ProcessMatchesGame(p, g) && !p.path.empty()) {
                std::wstring d = util::Lower(util::DirName(p.path));
                if (!d.empty() && dirs.insert(d).second) {
                    scanRoot(g.name, util::DirName(p.path), 1, 800, L"Cheat");
                }
            }
        }
    }
    // Generic temp / downloads artifact sweep.
    auto genericRoot = [&](const std::wstring& root) {
        ScanDirectoryRecursive(root, 1, 2000, [&](const std::wstring& file) {
            if (!util::IsSinceBootPath(file)) return;
            std::wstring bn = util::BaseName(file);
            if (IsTrustedSecurityProduct(bn)) return;
            std::wstring ext = util::Lower(util::ExtLower(file));
            static const wchar_t* flaggedExt[] = { L".exe", L".dll", L".bat", L".cmd", L".ps1", L".vbs",
                L".js", L".jar", L".zip", L".rar", L".7z", L".lua", L".txt", L".json", L".cfg", L".sys" };
            bool ok = false;
            for (auto e : flaggedExt) if (ext == e) { ok = true; break; }
            if (!ok) return;
            std::wstring hit;
            if (!IsSuspiciousNameToken(bn, hit, false)) return;
            c.Add(L"All Games", L"Cheat Artifact", L"Suspicious Artifact File: " + bn, L"Medium", file, L"",
                  L"Filename matched suspicious token '" + hit + L"'", util::Widen(util::Sha256File(file)));
        });
    };
    genericRoot(util::GetEnv(L"TEMP"));
    genericRoot(up + L"\\Downloads");
}

std::wstring TextFromBytes(const std::string& raw) {
    if (raw.size() >= 2 && (unsigned char)raw[0] == 0xFF && (unsigned char)raw[1] == 0xFE) {
        size_t chars = (raw.size() - 2) / 2;
        std::wstring out(chars, L'\0');
        if (chars) memcpy(out.data(), raw.data() + 2, chars * 2);
        return out;
    }
    if (raw.size() >= 3 && (unsigned char)raw[0] == 0xEF && (unsigned char)raw[1] == 0xBB &&
        (unsigned char)raw[2] == 0xBF) {
        return util::Widen(raw.substr(3));
    }
    return util::Widen(raw);
}

bool ReadWholeFile(const std::wstring& path, std::vector<BYTE>& out, size_t maxBytes) {
    out.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (LONGLONG)maxBytes) {
        CloseHandle(h);
        return false;
    }
    out.resize((size_t)sz.QuadPart);
    size_t off = 0;
    bool ok = true;
    while (off < out.size()) {
        DWORD rd = 0;
        DWORD chunk = (DWORD)std::min<size_t>(out.size() - off, 1024 * 1024);
        if (!ReadFile(h, out.data() + off, chunk, &rd, nullptr) || rd == 0) { ok = false; break; }
        off += rd;
    }
    CloseHandle(h);
    if (!ok) out.clear();
    return ok;
}

WORD ZipU16(const std::vector<BYTE>& b, size_t o) {
    return (WORD)(b[o] | ((WORD)b[o + 1] << 8));
}

DWORD ZipU32(const std::vector<BYTE>& b, size_t o) {
    return (DWORD)b[o] | ((DWORD)b[o + 1] << 8) | ((DWORD)b[o + 2] << 16) | ((DWORD)b[o + 3] << 24);
}

bool InspectJarEntries(const std::wstring& path, std::vector<std::wstring>& tokens, std::wstring& example) {
    tokens.clear();
    example.clear();
    std::vector<BYTE> data;
    if (!ReadWholeFile(path, data, 128u * 1024u * 1024u)) return false;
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
    WORD entries = ZipU16(data, eocd + 10);
    DWORD cdOff = ZipU32(data, eocd + 16);
    if (cdOff == 0 || cdOff >= data.size()) return false;
    static const wchar_t* jarTokens[] = {
        L"wurst", L"meteor/client", L"meteor-client", L"liquidbounce", L"impactclient", L"com/impactclient",
        L"aristois", L"rusherhack", L"seppuku", L"salhack", L"krypton", L"asteria", L"bleachhack",
        L"jigsaw", L"novoline", L"gamesense", L"horion", L"xray", L"freecam", L"noclip", L"killaura",
        L"killa aura", L"aimbot", L"wallhack", L"modmenu", L"cheat/"
    };
    std::set<std::wstring> found;
    size_t pos = cdOff;
    for (WORD i = 0; i < entries && pos + 46 <= data.size(); ++i) {
        if (!(data[pos] == 0x50 && data[pos + 1] == 0x4B && data[pos + 2] == 0x01 && data[pos + 3] == 0x02)) break;
        WORD nameLen = ZipU16(data, pos + 28);
        WORD extraLen = ZipU16(data, pos + 30);
        WORD commentLen = ZipU16(data, pos + 32);
        size_t nameOff = pos + 46;
        if (nameOff + nameLen > data.size()) break;
        std::string nm(reinterpret_cast<const char*>(data.data() + nameOff), nameLen);
        std::wstring wnm = util::Lower(util::Widen(nm));
        for (auto t : jarTokens) {
            if (wnm.find(t) == std::wstring::npos) continue;
            if (found.insert(t).second) {
                tokens.push_back(t);
                if (example.empty()) example = util::Widen(nm);
            }
        }
        size_t next = nameOff + nameLen + extraLen + commentLen;
        if (next <= pos) break;
        pos = next;
    }
    return !tokens.empty();
}

void ScanMinecraftJars(Collector& c, const std::vector<std::wstring>& selected) {
    if (!IsSelected(selected, L"Minecraft")) return;
    std::wstring dir = util::GetEnv(L"APPDATA") + L"\\.minecraft\\mods";
    if (!util::DirExists(dir)) return;
    int checked = 0, flagged = 0;
    ScanDirectoryRecursive(dir, 1, 1200, [&](const std::wstring& file) {
        if (util::Lower(util::ExtLower(file)) != L".jar") return;
        if (!util::IsSinceBootPath(file)) return;
        ++checked;
        std::vector<std::wstring> tokens;
        std::wstring example;
        if (!InspectJarEntries(file, tokens, example)) return;
        ++flagged;
        std::wstring tokenList;
        for (size_t i = 0; i < tokens.size() && i < 5; ++i) {
            if (i) tokenList += L", ";
            tokenList += tokens[i];
        }
        std::wstring bn = util::BaseName(file);
        c.Add(L"Minecraft", L"JAR Detection", L"Suspicious Minecraft JAR: " + bn, L"High", file, L"",
              L"JAR entries matched: " + tokenList + L" (example: " + example + L")",
              util::Widen(util::Sha256File(file)));
        c.AddActivity(L"JARs", bn, file,
                      L"Matched JAR class paths: " + tokenList + L" · " + example, L"High");
    });
    c.AddActivity(L"System", L"Minecraft JAR Scan", dir,
                  L"Inspected " + std::to_wstring(checked) + L" JAR(s); suspicious " +
                      std::to_wstring(flagged), L"Info");
}

void ScanScheduledTasks(Collector& c) {
    std::wstring dir = util::GetEnv(L"SystemRoot") + L"\\System32\\Tasks";
    if (!util::DirExists(dir)) return;
    int checked = 0, suspicious = 0;
    static const wchar_t* strongTokens[] = {
        L"inject", L"autoclicker", L"aimbot", L"wallhack", L"xray", L"x-ray", L"wurst", L"meteor",
        L"liquidbounce", L"modmenu", L"mimikatz", L"downloadstring", L"frombase64string",
        L"writeprocessmemory", L"createremotethread", L"amsi", L"-encodedcommand", L" -enc "
    };
    ScanDirectoryRecursive(dir, 5, 2000, [&](const std::wstring& file) {
        if (!util::IsSinceBootPath(file)) return; // only tasks modified during this boot
        ++checked;
        std::string raw;
        if (!util::ReadFileUtf8(file, raw) || raw.empty()) return;
        if (raw.size() > 512 * 1024) raw.resize(512 * 1024);
        std::wstring low = util::Lower(TextFromBytes(raw));
        std::wstring hit;
        bool strong = false;
        for (auto t : strongTokens) {
            if (low.find(t) != std::wstring::npos) { hit = t; strong = true; break; }
        }
        bool tempPath = (low.find(L"\\temp\\") != std::wstring::npos ||
                         low.find(L"\\downloads\\") != std::wstring::npos ||
                         low.find(L"\\users\\public\\") != std::wstring::npos) &&
                        (low.find(L".exe") != std::wstring::npos || low.find(L".ps1") != std::wstring::npos ||
                         low.find(L".bat") != std::wstring::npos || low.find(L".vbs") != std::wstring::npos ||
                         low.find(L".cmd") != std::wstring::npos);
        if (!strong && !tempPath) return;
        if (hit.empty()) hit = L"user-writable path";
        std::wstring rel = file.size() > dir.size() ? file.substr(dir.size()) : file;
        while (!rel.empty() && (rel[0] == L'\\' || rel[0] == L'/')) rel.erase(0, 1);
        std::wstring sev = strong ? L"High" : L"Medium";
        std::wstring details = L"Scheduled task XML matched '" + hit + L"'";
        c.Add(L"All Games", L"Scheduled Task", L"Suspicious Scheduled Task: " + rel, sev, file, L"",
              details, util::Widen(util::Sha256File(file)));
        c.AddActivity(L"Scheduled Tasks", rel, file, details, sev);
        if (suspicious < 30) ++suspicious;
    });
    c.AddActivity(L"System", L"Scheduled Task Scan", dir,
                  L"Checked " + std::to_wstring(checked) + L" task file(s) modified this boot; suspicious " +
                      std::to_wstring(suspicious), L"Info");
}

void ScanServices(Collector& c) {
    const wchar_t* base = L"SYSTEM\\CurrentControlSet\\Services";
    HKEY h = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, base, 0, KEY_READ, &h) != ERROR_SUCCESS) return;
    int services = 0, suspicious = 0;
    for (DWORD idx = 0; idx < 4096; ++idx) {
        wchar_t name[512]{};
        DWORD nameLen = 511;
        LONG rc = RegEnumKeyExW(h, idx, name, &nameLen, nullptr, nullptr, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;
        ++services;
        std::wstring sub = std::wstring(base) + L"\\" + name;
        std::wstring img = RegString(HKEY_LOCAL_MACHINE, sub.c_str(), L"ImagePath");
        if (img.empty()) continue;
        std::wstring imgTrim = util::Trim(img);
        if (!imgTrim.empty() && imgTrim.front() == L'"') {
            size_t q = imgTrim.find(L'"', 1);
            imgTrim = (q == std::wstring::npos) ? imgTrim.substr(1) : imgTrim.substr(1, q - 1);
        }
        std::wstring low = util::Lower(imgTrim);
        std::wstring bn = util::BaseName(imgTrim);
        if (IsTrustedSecurityProduct(name) || IsTrustedSecurityProduct(bn)) continue;
        std::wstring hit;
        bool tokenHit = IsSuspiciousNameToken(bn, hit, false) && IsHighSignalToken(hit);
        std::wstring ext = util::Lower(util::ExtLower(bn));
        bool badPath = (low.find(L"\\temp\\") != std::wstring::npos ||
                        low.find(L"\\downloads\\") != std::wstring::npos ||
                        low.find(L"\\users\\public\\") != std::wstring::npos ||
                        low.find(L"\\appdata\\local\\temp\\") != std::wstring::npos) &&
                       (ext == L".exe" || ext == L".sys" || ext == L".dll" || ext == L".bat" || ext == L".cmd");
        if (!tokenHit && !badPath) continue;
        std::wstring why = tokenHit ? (L"token '" + hit + L"'") : L"user-writable path";
        std::wstring sev = L"High";
        std::wstring details = L"Service ImagePath matched " + why + L": " + TruncateText(img, 240);
        c.Add(L"All Games", L"Services", L"Suspicious Service: " + std::wstring(name), sev, imgTrim, L"",
              details, L"");
        c.AddActivity(L"Services", std::wstring(name), imgTrim, details, sev);
        ++suspicious;
        if (suspicious >= 30) break;
    }
    RegCloseKey(h);
    c.AddActivity(L"System", L"Service Enumeration", std::wstring(L"HKLM\\") + base,
                  L"Enumerated " + std::to_wstring(services) + L" service(s); suspicious " +
                      std::to_wstring(suspicious), L"Info");
}

void ScanUsbHistory(Collector& c) {
    const wchar_t* base = L"SYSTEM\\CurrentControlSet\\Enum\\USBSTOR";
    HKEY h = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, base, 0, KEY_READ, &h) != ERROR_SUCCESS) return;
    int devices = 0;
    for (DWORD idx = 0; idx < 256; ++idx) {
        wchar_t name[512]{};
        DWORD nameLen = 511;
        LONG rc = RegEnumKeyExW(h, idx, name, &nameLen, nullptr, nullptr, nullptr, nullptr);
        if (rc == ERROR_NO_MORE_ITEMS) break;
        if (rc != ERROR_SUCCESS) continue;
        ++devices;
        std::wstring pretty = name;
        for (auto& ch : pretty) if (ch == L'&' || ch == L'_') ch = L' ';
        c.AddActivity(L"USB", pretty, std::wstring(L"HKLM\\") + base + L"\\" + name,
                      L"USB mass-storage device recorded in USBSTOR history", L"Info");
        if (devices >= 120) break;
    }
    RegCloseKey(h);
}

void ScanRecordingSoftware(Collector& c, const std::vector<ProcInfo>& procs) {
    struct RecApp { const wchar_t* token; const wchar_t* label; };
    static const RecApp apps[] = {
        { L"obs64.exe", L"OBS Studio" }, { L"obs32.exe", L"OBS Studio" },
        { L"streamlabs", L"Streamlabs Desktop" }, { L"bandicam.exe", L"Bandicam" },
        { L"bdcam.exe", L"Bandicam" }, { L"action.exe", L"Action!" },
        { L"sharex.exe", L"ShareX" }, { L"snippingtool.exe", L"Snipping Tool" },
        { L"screenclippinghost.exe", L"Snipping Tool" }, { L"gamebar.exe", L"Xbox Game Bar" },
        { L"xboxgamebar.exe", L"Xbox Game Bar" }, { L"medal.exe", L"Medal" },
        { L"outplayed", L"Overwolf Outplayed" }, { L"obs-websocket", L"OBS" }
    };
    for (const auto& p : procs) {
        std::wstring bn = util::Lower(util::BaseName(p.name));
        for (const auto& a : apps) {
            if (bn.find(a.token) != std::wstring::npos) {
                c.AddActivity(L"Recording", std::wstring(L"Recording Software: ") + a.label, p.path, p.name,
                              L"Info");
                break;
            }
        }
    }
}

void ScanSystemInfo(Collector& c) {
    const wchar_t* nt = L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
    std::wstring product = RegString(HKEY_LOCAL_MACHINE, nt, L"ProductName");
    std::wstring display = RegString(HKEY_LOCAL_MACHINE, nt, L"DisplayVersion");
    std::wstring build = RegString(HKEY_LOCAL_MACHINE, nt, L"CurrentBuildNumber");
    if (!product.empty()) {
        c.AddActivity(L"System", L"Operating System", product,
                      (display.empty() ? L"" : (display + L" · ")) + L"Build " + (build.empty() ? L"?" : build),
                      L"Info");
    }
    std::wstring cpu = util::Trim(RegString(HKEY_LOCAL_MACHINE,
        L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", L"ProcessorNameString"));
    if (!cpu.empty()) c.AddActivity(L"System", L"CPU", L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", cpu, L"Info");
    std::wstring biosVendor = RegString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSVendor");
    std::wstring biosVersion = RegString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BIOSVersion");
    std::wstring bios = util::Trim(biosVendor + L" " + biosVersion);
    if (!bios.empty()) c.AddActivity(L"System", L"BIOS", L"HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS", bios, L"Info");
    std::wstring board = util::Trim(RegString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BaseBoardManufacturer") + L" " +
                                    RegString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\BIOS", L"BaseBoardProduct"));
    if (!board.empty()) c.AddActivity(L"System", L"Baseboard", L"HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS", board, L"Info");
    ULONGLONG secs = GetTickCount64() / 1000ULL;
    std::wstring up = std::to_wstring(secs / 86400ULL) + L"d " + std::to_wstring((secs % 86400ULL) / 3600ULL) +
                      L"h " + std::to_wstring((secs % 3600ULL) / 60ULL) + L"m";
    c.AddActivity(L"System", L"System Uptime", L"", up, L"Info");
    DWORD fw = 0;
    if (RegDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control", L"PEFirmwareType", fw)) {
        c.AddActivity(L"System", L"Firmware Type", L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\PEFirmwareType",
                      fw == 2 ? L"UEFI" : (fw == 1 ? L"BIOS" : std::to_wstring(fw)), L"Info");
    }
    DWORD sb = 0;
    if (RegDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
                 L"UEFISecureBootEnabled", sb)) {
        c.AddActivity(L"System", L"Secure Boot", L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
                      sb ? L"Enabled" : L"Disabled", sb ? L"Info" : L"Medium");
    }
    DWORD hvci = 0;
    if (RegDword(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
            L"Enabled", hvci)) {
        c.AddActivity(L"System", L"HVCI / Core Isolation",
                      L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
                      hvci ? L"Enabled" : L"Disabled", hvci ? L"Info" : L"Medium");
    }
    std::wstring startOpts = RegString(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control", L"SystemStartOptions");
    if (!startOpts.empty()) {
        c.AddActivity(L"System", L"System Start Options", L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\SystemStartOptions",
                      TruncateText(startOpts, 240), L"Info");
    }
    c.AddActivity(L"System", L"TPM Service",
                  L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\TPM",
                  RegKeyExists(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\TPM") ? L"Present" : L"Not present",
                  L"Info");
    bool pendingReboot = RegKeyExists(HKEY_LOCAL_MACHINE,
                             L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired") ||
                         RegKeyExists(HKEY_LOCAL_MACHINE,
                             L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending");
    c.AddActivity(L"System", L"Windows Update", L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate",
                  pendingReboot ? L"Pending reboot" : L"No pending reboot detected", L"Info");
    DWORD dis = 0;
    if (RegDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows Defender",
                 L"DisableAntiSpyware", dis) && dis != 0) {
        c.AddActivity(L"System", L"Windows Defender", L"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender",
                      L"Disabled by policy", L"High");
    }
}

void ScanSecurityPostureExtra(Collector& c) {
    DWORD d = 0;
    if (RegDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows Defender",
                 L"DisableAntiSpyware", d) && d != 0) {
        c.Add(L"All Games", L"Security", L"Windows Defender Disabled By Policy", L"High",
              L"HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender", L"",
              L"DisableAntiSpyware=" + std::to_wstring(d));
    }
    if (RegDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection",
                 L"DisableRealtimeMonitoring", d) && d != 0) {
        c.Add(L"All Games", L"Security", L"Windows Defender Real-Time Protection Disabled", L"High",
              L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection", L"",
              L"DisableRealtimeMonitoring=" + std::to_wstring(d));
    }
    if (RegDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection",
                 L"DisableBehaviorMonitoring", d) && d != 0) {
        c.Add(L"All Games", L"Security", L"Windows Defender Behavior Monitoring Disabled", L"Medium",
              L"HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Real-Time Protection", L"",
              L"DisableBehaviorMonitoring=" + std::to_wstring(d));
    }
    if (RegDword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
                 L"EnableVirtualizationBasedSecurity", d) && d == 0) {
        c.Add(L"All Games", L"Security", L"Virtualization-Based Security Disabled", L"Low",
              L"HKLM\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard", L"",
              L"EnableVirtualizationBasedSecurity=0");
    }
}

void ScanAmcache(Collector& c) {
    std::wstring hive = util::GetEnv(L"SystemRoot") + L"\\AppCompat\\Programs\\Amcache.hve";
    std::vector<BYTE> data;
    if (!ReadWholeFile(hive, data, 96u * 1024u * 1024u)) return;
    std::set<std::wstring> seen;
    std::wstring current;
    int suspicious = 0;
    auto flush = [&]() {
        std::wstring path = current;
        current.clear();
        if (path.size() < 8) return;
        std::wstring low = util::Lower(path);
        if (low.find(L":\\") == std::wstring::npos && low.rfind(L"\\\\", 0) != 0) return;
        std::wstring base = util::BaseName(path);
        std::wstring ext = util::Lower(util::ExtLower(base));
        static const wchar_t* exts[] = { L".exe", L".dll", L".sys", L".bat", L".cmd", L".ps1",
            L".vbs", L".js", L".jar", L".scr", L".com", L".msi", L".tmp" };
        bool knownExt = false;
        for (auto e : exts) if (ext == e) { knownExt = true; break; }
        if (!knownExt) return;
        if (IsTrustedSecurityProduct(base)) return;
        std::wstring hit;
        bool tokenHit = IsSuspiciousNameToken(base, hit, false) && IsHighSignalToken(hit);
        if (!tokenHit) {
            static const wchar_t* dirTokens[] = { L"\\cheat", L"\\inject", L"\\hack", L"\\exploit", L"\\cheatengine" };
            for (auto d : dirTokens) {
                if (low.find(d) != std::wstring::npos) { hit = d + 1; tokenHit = true; break; }
            }
        }
        if (!tokenHit) return;
        std::wstring key = util::Lower(path);
        if (!seen.insert(key).second) return;
        std::wstring sev = IsHighSignalToken(hit) ? L"High" : L"Medium";
        c.Add(L"All Games", L"Amcache", L"Suspicious Amcache Entry: " + base, sev, path, L"",
              L"Amcache.hve string matched '" + hit + L"'", L"");
        c.AddActivity(L"Amcache", base, path, L"Amcache hive entry matched '" + hit + L"'", sev);
        ++suspicious;
    };
    for (size_t i = 0; i + 1 < data.size(); i += 2) {
        wchar_t ch = (wchar_t)(data[i] | ((wchar_t)data[i + 1] << 8));
        if (ch >= 0x20 && ch < 0x7f) current.push_back(ch);
        else flush();
    }
    flush();
    c.AddActivity(L"System", L"Amcache Scan", hive,
                  L"Found " + std::to_wstring(suspicious) + L" suspicious path entr" +
                      (suspicious == 1 ? L"y" : L"ies"), L"Info");
}

void ScanAntivirusProducts(Collector& c) {
    struct Root { HKEY hive; const wchar_t* sub; };
    static const Root roots[] = {
        { HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Security Center\\Provider\\Av" },
        { HKEY_LOCAL_MACHINE, L"SOFTWARE\\WOW6432Node\\Microsoft\\Security Center\\Provider\\Av" }
    };
    int found = 0;
    for (const auto& r : roots) {
        HKEY h = nullptr;
        if (RegOpenKeyExW(r.hive, r.sub, 0, KEY_READ, &h) != ERROR_SUCCESS) continue;
        for (DWORD idx = 0; idx < 64; ++idx) {
            wchar_t name[256]{};
            DWORD nameLen = 255;
            LONG rc = RegEnumKeyExW(h, idx, name, &nameLen, nullptr, nullptr, nullptr, nullptr);
            if (rc == ERROR_NO_MORE_ITEMS) break;
            if (rc != ERROR_SUCCESS) continue;
            std::wstring sub = std::wstring(r.sub) + L"\\" + name;
            std::wstring display = RegString(HKEY_LOCAL_MACHINE, sub.c_str(), L"DisplayName");
            if (display.empty()) continue;
            std::wstring state = RegString(HKEY_LOCAL_MACHINE, sub.c_str(), L"State");
            c.AddActivity(L"System", L"Antivirus Product", std::wstring(L"HKLM\\") + sub,
                          display + (state.empty() ? L"" : (L" · state " + state)), L"Info");
            ++found;
        }
        RegCloseKey(h);
    }
    if (RegKeyExists(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\WinDefend")) {
        c.AddActivity(L"System", L"Antivirus Service",
                      L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\WinDefend",
                      L"Microsoft Defender service present", L"Info");
        ++found;
    }
    if (found == 0) {
        c.AddActivity(L"System", L"Antivirus Products", L"HKLM\\SOFTWARE\\Microsoft\\Security Center\\Provider\\Av",
                      L"No registered antivirus products reported", L"Info");
    }
}

void ScanDisplayInfo(Collector& c) {
    DEVMODEW dm{};
    dm.dmSize = sizeof(dm);
    if (EnumDisplaySettingsW(nullptr, ENUM_CURRENT_SETTINGS, &dm)) {
        std::wstring desc = std::to_wstring(dm.dmPelsWidth) + L"x" + std::to_wstring(dm.dmPelsHeight);
        if (dm.dmDisplayFrequency > 1) desc += L" @ " + std::to_wstring(dm.dmDisplayFrequency) + L" Hz";
        c.AddActivity(L"System", L"Display", L"Win32::EnumDisplaySettings", desc, L"Info");
    }
}

void ScanYaraRules(Collector& c, const std::vector<std::wstring>& selected) {
    YaraEngine engine;
    engine.LoadBuiltinRules();
    std::wstring ruleDir = util::StateDir() + L"\\rules";
    engine.LoadRuleDir(ruleDir);
    size_t ruleCount = engine.RuleCount();
    if (ruleCount == 0) return;
    int filesScanned = 0, matches = 0;
    std::set<std::wstring> scanned;
    auto scanFile = [&](const std::wstring& file) {
        if (filesScanned >= 700) return;
        std::wstring lowPath = util::Lower(file);
        if (!scanned.insert(lowPath).second) return;
        ++filesScanned;
        auto found = engine.ScanFile(file);
        for (const auto& m : found) {
            std::wstring game = m.game.empty() ? L"All Games" : m.game;
            if (!util::IEquals(game, L"All Games") && !IsSelected(selected, game)) continue;
            if (m.rule == L"XRay_Artifact" && lowPath.find(L"\\.minecraft\\") == std::wstring::npos) continue;
            std::wstring sev = m.severity.empty() ? L"Medium" : m.severity;
            std::wstring cat = m.category.empty() ? L"YARA" : m.category;
            std::wstring details = m.description.empty() ? L"YARA rule matched" : m.description;
            if (!m.matchedString.empty()) details += L" · matched " + m.matchedString;
            c.Add(game, cat, L"YARA Rule: " + m.rule, sev, file, L"", details,
                  util::Widen(util::Sha256File(file)));
            c.AddActivity(L"YARA", L"YARA Rule: " + m.rule, file, details, sev);
            ++matches;
        }
    };
    auto scanDir = [&](const std::wstring& root, int depth, size_t maxFiles,
                       const std::set<std::wstring>& exts, unsigned long long maxBytes) {
        if (root.empty() || !util::DirExists(root)) return;
        ScanDirectoryRecursive(root, depth, maxFiles, [&](const std::wstring& file) {
            if (filesScanned >= 700) return;
            std::wstring ext = util::Lower(util::ExtLower(file));
            if (!exts.empty() && exts.find(ext) == exts.end()) return;
            if (IsTrustedSecurityProduct(util::BaseName(file))) return;
            WIN32_FILE_ATTRIBUTE_DATA fad{};
            if (!GetFileAttributesExW(file.c_str(), GetFileExInfoStandard, &fad)) return;
            if (!util::IsFileTimeSinceBoot(fad.ftLastWriteTime) && !util::IsFileTimeSinceBoot(fad.ftCreationTime)) return;
            ULARGE_INTEGER sz; sz.LowPart = fad.nFileSizeLow; sz.HighPart = fad.nFileSizeHigh;
            if (sz.QuadPart == 0 || sz.QuadPart > maxBytes) return;
            scanFile(file);
        });
    };
    std::wstring appdata = util::GetEnv(L"APPDATA");
    std::wstring local = util::GetEnv(L"LOCALAPPDATA");
    std::wstring up = util::GetEnv(L"USERPROFILE");
    const std::set<std::wstring> gameExts = { L".jar", L".zip", L".exe", L".dll", L".lua", L".js", L".json", L".cfg", L".txt", L".ps1", L".bat", L".cmd", L".vbs" };
    const unsigned long long kGameMax = 8ULL * 1024 * 1024;
    if (IsSelected(selected, L"Minecraft")) {
        scanDir(appdata + L"\\.minecraft\\mods", 1, 250, gameExts, kGameMax);
        scanDir(appdata + L"\\.minecraft\\config", 2, 120, gameExts, 1024ULL * 1024);
        scanDir(appdata + L"\\.minecraft\\resourcepacks", 1, 80, { L".zip", L".jar", L".json" }, kGameMax);
    }
    if (IsSelected(selected, L"FiveM")) scanDir(local + L"\\FiveM\\FiveM.app\\plugins", 2, 100, gameExts, kGameMax);
    if (IsSelected(selected, L"RedM")) scanDir(local + L"\\RedM\\RedM.app\\plugins", 2, 100, gameExts, kGameMax);
    const std::set<std::wstring> tempExts = { L".exe", L".dll", L".jar", L".ps1", L".bat", L".cmd", L".vbs", L".js", L".lua", L".txt" };
    scanDir(util::GetEnv(L"TEMP"), 1, 40, tempExts, 2ULL * 1024 * 1024);
    scanDir(up + L"\\Downloads", 1, 40, tempExts, 4ULL * 1024 * 1024);
    c.AddActivity(L"System", L"YARA Rule Engine", ruleDir,
                  L"Loaded " + std::to_wstring(ruleCount) + L" rule(s); scanned " +
                      std::to_wstring(filesScanned) + L" file(s); matches " + std::to_wstring(matches), L"Info");
}

void ScanLuaDetectionScripts(Collector& c) {
    std::wstring dir = util::StateDir() + L"\\scripts";
    if (!util::DirExists(dir)) return;
    int scripts = 0, flags = 0;
    auto onFlag = [&](const LuaFlag& f) {
        std::wstring path = f.path, process = f.process, sha = f.sha256;
        if (!path.empty() && sha.empty()) sha = util::Widen(util::Sha256File(path));
        c.Add(f.game.empty() ? L"All Games" : f.game,
              f.category.empty() ? L"Lua" : f.category,
              f.name, f.severity.empty() ? L"Medium" : f.severity,
              path, process, f.details, sha);
    };
    auto onActivity = [&](const LuaActivity& a) {
        c.AddActivity(a.category.empty() ? L"Lua" : a.category, a.name, L"",
                      a.detail, a.severity.empty() ? L"Info" : a.severity);
    };
    RunLuaScripts(dir, onFlag, onActivity, &scripts, &flags);
    if (scripts > 0) {
        c.AddActivity(L"System", L"Lua Detection Engine", dir,
                      L"Executed " + std::to_wstring(scripts) + L" script(s); flags " +
                          std::to_wstring(flags), flags > 0 ? L"High" : L"Info");
    }
}

} // namespace

const std::vector<std::wstring>& AllGameNames() {
    static const std::vector<std::wstring> names = {
        L"FiveM", L"RedM", L"AltV", L"RageMP", L"SanAndreas", L"DayZ", L"SCUM",
        L"Roblox", L"Rust", L"Hytale", L"Minecraft", L"Bedrock", L"Cod", L"FreeFire"
    };
    return names;
}

bool IsKnownGame(const std::wstring& name) {
    for (const auto& g : AllGameNames()) if (util::IEquals(g, name)) return true;
    return false;
}

std::vector<std::wstring> ParseGameSelection(const std::string& param) {
    std::vector<std::wstring> out;
    std::string p = util::TrimAscii(param);
    if (p.empty() || util::IEquals(util::Widen(p), L"all") || util::IEquals(util::Widen(p), L"all games")) {
        return AllGameNames();
    }
    std::string cur;
    for (size_t i = 0; i <= p.size(); ++i) {
        char ch = (i < p.size()) ? p[i] : ',';
        if (ch == ',' || ch == ';') {
            std::string tok = util::TrimAscii(util::UrlDecode(cur));
            cur.clear();
            if (!tok.empty()) {
                std::wstring w = util::Widen(tok);
                for (const auto& g : AllGameNames()) {
                    if (util::IEquals(g, w)) {
                        bool dup = false;
                        for (auto& x : out) if (util::IEquals(x, g)) dup = true;
                        if (!dup) out.push_back(g);
                        break;
                    }
                }
            }
        } else {
            cur.push_back(ch);
        }
    }
    if (out.empty()) return {};
    return out;
}

ScanEvidence RunOceanScan(const std::vector<std::wstring>& selectedGames,
                          const std::function<void(int, const std::wstring&)>& status) {
    Collector c;
    auto st = [&](int pct, const std::wstring& msg) { if (status) status(pct, msg); };
    std::vector<std::wstring> selected = selectedGames;
    if (selected.empty()) selected = AllGameNames();

    // Boot-session policy: every scan only inspects live state/files/events created or
    // modified since this Windows boot, and all stored history is cleared on reboot.
    c.AddActivity(L"System", L"Boot Session Scope", L"",
                  L"Boot started " + util::BootTimeLocalString() +
                      L"; only artifacts from this boot session are scanned. Scan history is cleared automatically on restart.",
                  L"Info");

    st(4, L"Enumerating processes...");
    auto procs = SnapshotProcesses();
    for (const auto& p : procs) {
        c.AddActivity(L"Processes", p.name, p.path, L"PID " + std::to_wstring(p.pid), L"Info");
    }
    ScanRecordingSoftware(c, procs);

    st(12, L"Scanning processes and loaded modules...");
    ScanProcesses(c, selected, procs);

    st(28, L"Scanning game directories and artifacts...");
    ScanGameFiles(c, selected, procs);
    ScanMinecraftJars(c, selected);

    st(32, L"Scanning expanded game profiles and Java artifacts...");
    c.Merge(RunGameScanners(selected));

    st(36, L"Running local YARA rule engine...");
    ScanYaraRules(c, selected);

    st(38, L"Analyzing PE files and signatures...");
    c.Merge(RunPeAnalysis(selected));

    st(40, L"Scanning target process memory...");
    c.Merge(RunMemoryScan(selected));

    st(42, L"Scanning USN journal and NTFS MFT...");
    c.Merge(RunDiskForensics(selected));

    st(48, L"Inspecting current-boot execution traces...");
    ScanPrefetch(c);
    c.AddActivity(L"System", L"Historical Traces Skipped", L"",
                  L"PowerShell console history and ShimCache are all-time stores (no per-entry boot scope) and were skipped in boot-session mode.",
                  L"Info");

    st(54, L"Reading Windows event logs from this boot...");
    c.Merge(RunEvtxScan(selected));

    st(58, L"Checking startup persistence and scheduled tasks...");
    ScanScheduledTasks(c);
    c.AddActivity(L"System", L"Startup Persistence Skipped", L"",
                  L"Run/RunOnce registry values are all-time and were skipped in boot-session mode; scheduled task XML files are limited to files modified this boot.",
                  L"Info");

    st(64, L"Checking live security inventory...");
    ScanAntivirusProducts(c);
    ScanDisplayInfo(c);
    c.AddActivity(L"System", L"Historical Stores Skipped", L"",
                  L"Amcache, SYSTEM hive (services/USBSTOR), USBSTOR registry history, service registry enumeration and SRUM/ESE are all-time stores and were skipped in boot-session mode.",
                  L"Info");

    st(70, L"Collecting live system security state...");
    // Service registry / USBSTOR history are historical stores and are intentionally skipped.

    st(74, L"Collecting system information...");
    ScanSystemInfo(c);

    st(76, L"Querying WMI hardware and security inventory...");
    c.Merge(RunWmiHardwareScan(selected));

    st(77, L"Capturing local evidence screenshot...");
    {
        std::wstring shotPath, shotDetail;
        if (CaptureLocalScreenshot(shotPath, shotDetail)) {
            c.AddActivity(L"Evidence", L"Screenshot Captured", shotPath, shotDetail, L"Info");
        }
    }

    st(80, L"Checking virtualization / analysis environment...");
    ScanAntiVm(c);
    c.Merge(RunAntiVmExtra(selected));

    st(88, L"Checking debugger indicators...");
    ScanAntiDebug(c);

    st(94, L"Checking security posture...");
    ScanSecurityPosture(c);
    ScanSecurityPostureExtra(c);

    st(97, L"Running local Lua detection scripts...");
    ScanLuaDetectionScripts(c);

    st(100, L"Scan complete");
    return ScanEvidence{ std::move(c.items), std::move(c.activity) };
}
