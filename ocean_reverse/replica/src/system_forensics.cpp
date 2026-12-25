#include "system_forensics.h"
#include "util.h"
#include <windows.h>
#include <winevt.h>
#include <wbemidl.h>
#include <comdef.h>
#include <oleauto.h>
#include <algorithm>
#include <cwctype>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#pragma comment(lib, "wevtapi.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

namespace {

std::wstring ToLower(std::wstring s) {
    for (auto& c : s) c = (wchar_t)towlower(c);
    return s;
}

bool ContainsAny(const std::wstring& text, const std::vector<std::wstring>& needles, std::wstring& hit) {
    std::wstring low = ToLower(text);
    for (const auto& n : needles) {
        if (!n.empty() && low.find(ToLower(n)) != std::wstring::npos) { hit = n; return true; }
    }
    return false;
}

std::wstring XmlDecode(std::wstring s) {
    struct Ent { const wchar_t* from; const wchar_t* to; };
    static const Ent ents[] = {
        { L"&amp;", L"&" }, { L"&lt;", L"<" }, { L"&gt;", L">" }, { L"&quot;", L"\"" }, { L"&apos;", L"'" }
    };
    for (const auto& e : ents) {
        size_t pos = 0;
        while ((pos = s.find(e.from, pos)) != std::wstring::npos) {
            s.replace(pos, wcslen(e.from), e.to);
            pos += wcslen(e.to);
        }
    }
    return s;
}

std::wstring TagText(const std::wstring& xml, const std::wstring& tag) {
    std::wstring open = L"<" + tag;
    std::wstring close = L"</" + tag + L">";
    size_t p = xml.find(open);
    if (p == std::wstring::npos) return L"";
    size_t gt = xml.find(L'>', p);
    if (gt == std::wstring::npos) return L"";
    if (gt > p && xml[gt - 1] == L'/') return L"";
    size_t e = xml.find(close, gt + 1);
    if (e == std::wstring::npos) return L"";
    return XmlDecode(xml.substr(gt + 1, e - gt - 1));
}

std::wstring TagAttr(const std::wstring& xml, const std::wstring& tag, const std::wstring& attr) {
    std::wstring open = L"<" + tag;
    size_t p = 0;
    while ((p = xml.find(open, p)) != std::wstring::npos) {
        size_t gt = xml.find(L'>', p);
        if (gt == std::wstring::npos) return L"";
        std::wstring head = xml.substr(p, gt - p + 1);
        size_t nl = head.find(open);
        if (nl != std::wstring::npos) {
            size_t after = nl + open.size();
            if (after < head.size() && iswalnum(head[after])) { p = gt + 1; continue; }
        }
        size_t a = head.find(attr);
        if (a != std::wstring::npos) {
            size_t eq = head.find(L'=', a + attr.size());
            if (eq == std::wstring::npos) return L"";
            size_t q = eq + 1;
            while (q < head.size() && iswspace(head[q])) ++q;
            if (q >= head.size() || (head[q] != L'\'' && head[q] != L'"')) return L"";
            wchar_t quote = head[q++];
            size_t end = head.find(quote, q);
            if (end == std::wstring::npos) return L"";
            return XmlDecode(head.substr(q, end - q));
        }
        p = gt + 1;
    }
    return L"";
}

std::vector<std::wstring> DataValues(const std::wstring& xml) {
    std::vector<std::wstring> vals;
    size_t pos = 0;
    while ((pos = xml.find(L"<Data", pos)) != std::wstring::npos) {
        size_t gt = xml.find(L'>', pos);
        if (gt == std::wstring::npos) break;
        if (gt > pos && xml[gt - 1] == L'/') { pos = gt + 1; continue; }
        size_t end = xml.find(L"</Data>", gt + 1);
        if (end == std::wstring::npos) break;
        std::wstring v = util::Trim(XmlDecode(xml.substr(gt + 1, end - gt - 1)));
        if (!v.empty()) vals.push_back(v);
        pos = end + 7;
    }
    return vals;
}

std::wstring Trunc(std::wstring s, size_t n = 320) {
    for (auto& c : s) if (c == L'\r' || c == L'\n' || c == L'\t') c = L' ';
    if (s.size() > n) { s.resize(n); s += L"..."; }
    return s;
}

std::wstring NormalizeTime(const std::wstring& s) {
    if (s.size() < 19) return util::NowLocal();
    std::wstring t = s.substr(0, 19);
    for (auto& c : t) if (c == L'T') c = L' ';
    return t;
}

std::wstring EventLabel(unsigned id) {
    switch (id) {
    case 104: return L"System log cleared";
    case 1102: return L"Security audit log cleared";
    case 7040: return L"Service start type changed";
    case 7045: return L"Service installed";
    case 4688: return L"Process created";
    case 4103: return L"PowerShell module logging";
    case 4104: return L"PowerShell script block";
    case 1116: return L"Defender malware detected";
    case 1117: return L"Defender action taken";
    case 5007: return L"Defender configuration changed";
    case 1: return L"Sysmon process create";
    case 3: return L"Sysmon network connection";
    case 7: return L"Sysmon image load";
    case 8: return L"Sysmon remote thread";
    case 10: return L"Sysmon process access";
    case 11: return L"Sysmon file create";
    case 22: return L"Sysmon DNS query";
    default: return L"Event";
    }
}

bool InterestingEventId(const std::wstring& channel, unsigned id) {
    std::wstring lc = ToLower(channel);
    if (lc.find(L"sysmon") != std::wstring::npos)
        return id == 1 || id == 3 || id == 7 || id == 8 || id == 10 || id == 11 || id == 22;
    if (lc.find(L"powershell") != std::wstring::npos) return id == 4103 || id == 4104;
    if (lc.find(L"defender") != std::wstring::npos) return id == 1116 || id == 1117 || id == 5007;
    if (lc == L"system") return id == 104 || id == 7040 || id == 7045;
    if (lc == L"security") return id == 1102 || id == 4688;
    return false;
}

void ScanChannel(const std::wstring& channel, ScanEvidence& ev, int& eventsRead, int& findingsCount, bool& denied,
                 int& preBootStops) {
    std::wstring query = L"*";
    EVT_HANDLE hq = EvtQuery(nullptr, channel.c_str(), query.c_str(),
                             EvtQueryChannelPath | EvtQueryReverseDirection);
    if (!hq) {
        DWORD err = GetLastError();
        if (err == ERROR_ACCESS_DENIED || err == ERROR_PRIVILEGE_NOT_HELD) denied = true;
        return;
    }
    std::vector<std::wstring> suspTokens = {
        L"mimikatz", L"sekurlsa", L"lsadump", L"lsass", L"amsiinitfailed", L"amsi bypass",
        L"disableantivirus", L"set-mppreference -disable", L"wevtutil cl", L"vssadmin delete shadows",
        L"frombase64string", L"downloadstring", L"downloadfile", L"writeprocessmemory",
        L"createremotethread", L"virtualallocex", L"-encodedcommand", L" -enc ", L"-windowstyle hidden",
        L"reflective", L"inject", L"autoclicker", L"aimbot", L"wallhack", L"wurst", L"meteor",
        L"liquidbounce", L"modmenu", L"bypass", L"exploit", L"spoofer", L"\\users\\public\\"
    };
    const uint64_t bootFt = util::BootTimeFileTimeUtc();
    int perChannelEvents = 0;
    int perChannelFindings = 0;
    const int maxRead = 150, maxEvents = 45, maxFindings = 20;
    EVT_HANDLE batch[16]{};
    bool stopChannel = false;
    while (!stopChannel && eventsRead < 1200 && perChannelEvents < maxRead) {
        DWORD returned = 0;
        BOOL ok = EvtNext(hq, 16, batch, 2500, 0, &returned);
        if (!ok || returned == 0) break;
        for (DWORD i = 0; i < returned; ++i) {
            EVT_HANDLE he = batch[i];
            if (stopChannel || perChannelEvents >= maxRead) { EvtClose(he); continue; }
            DWORD used = 0, props = 0;
            EvtRender(nullptr, he, EvtRenderEventXml, 0, nullptr, &used, &props);
            std::vector<wchar_t> buf(used / sizeof(wchar_t) + 2, L'\0');
            if (used > 0 && EvtRender(nullptr, he, EvtRenderEventXml, used, buf.data(), &used, &props)) {
                std::wstring xml(buf.data());
                std::wstring idText = TagText(xml, L"EventID");
                unsigned id = (unsigned)_wtoi(idText.c_str());
                std::wstring ch = TagText(xml, L"Channel");
                if (ch.empty()) ch = channel;
                std::wstring provider = TagAttr(xml, L"Provider", L"Name");
                std::wstring timeAttr = TagAttr(xml, L"TimeCreated", L"SystemTime");
                std::wstring computer = TagText(xml, L"Computer");
                // Boot-session policy: the channel is read newest-first, so once we reach
                // an event older than the current boot we can stop reading this channel.
                uint64_t eventFt = 0;
                bool inBoot = util::ParseUtcTimeToFileTime(timeAttr, eventFt) &&
                              eventFt + 5ULL * 10000000ULL >= bootFt;
                if (!inBoot) {
                    ++preBootStops;
                    stopChannel = true;
                    EvtClose(he);
                    continue;
                }
                ++perChannelEvents;
                ++eventsRead;
                if (!InterestingEventId(ch, id)) { EvtClose(he); continue; }
                auto vals = DataValues(xml);
                std::wstring data;
                for (const auto& v : vals) {
                    if (!data.empty()) data += L" | ";
                    data += v;
                }
                // Also include UserData/RenderingInfo text as fallback for Defender/PowerShell channels.
                if (data.empty()) data = TagText(xml, L"Message");
                std::wstring label = EventLabel(id);
                std::wstring summary = Trunc(data.empty() ? (provider + L" / " + computer) : data, 300);
                std::wstring hit;
                bool suspicious = ContainsAny(data, suspTokens, hit) || ContainsAny(xml, suspTokens, hit);
                bool tempExe = false;
                std::wstring low = ToLower(data);
                if ((low.find(L"\\temp\\") != std::wstring::npos || low.find(L"\\downloads\\") != std::wstring::npos ||
                     low.find(L"\\users\\public\\") != std::wstring::npos) &&
                    (low.find(L".exe") != std::wstring::npos || low.find(L".ps1") != std::wstring::npos ||
                     low.find(L".bat") != std::wstring::npos || low.find(L".vbs") != std::wstring::npos ||
                     low.find(L".cmd") != std::wstring::npos || low.find(L".dll") != std::wstring::npos)) {
                    tempExe = true;
                }
                std::wstring lc = ToLower(ch);
                bool logCleared = (id == 104 || id == 1102);
                bool defenderHit = lc.find(L"defender") != std::wstring::npos && (id == 1116 || id == 1117);
                bool defenderConfig = lc.find(L"defender") != std::wstring::npos && id == 5007 &&
                                      (low.find(L"exclusion") != std::wstring::npos ||
                                       low.find(L"disableantivirus") != std::wstring::npos ||
                                       low.find(L"disableantispyware") != std::wstring::npos ||
                                       low.find(L"disablerealtimemonitoring") != std::wstring::npos ||
                                       low.find(L"disablebehaviormonitoring") != std::wstring::npos ||
                                       low.find(L"disablescriptscanning") != std::wstring::npos ||
                                       low.find(L"disableioavprotection") != std::wstring::npos ||
                                       low.find(L"tamperprotection") != std::wstring::npos);
                bool serviceBad = id == 7045 && (tempExe || suspicious);
                bool sysmonBad = lc.find(L"sysmon") != std::wstring::npos &&
                                 (id == 8 || id == 10 || id == 1 || id == 3 || id == 11 || id == 22) &&
                                 (suspicious || tempExe);
                bool psBad = (id == 4104 || lc.find(L"powershell") != std::wstring::npos) && (suspicious || tempExe);
                bool processBad = id == 4688 && (suspicious || tempExe);
                bool isSuspicious = serviceBad || sysmonBad || psBad || processBad || defenderHit || defenderConfig || logCleared;
                if (perChannelEvents <= maxEvents) {
                    ActivityItem a;
                    a.category = L"Event Logs";
                    a.name = L"Event " + std::to_wstring(id) + L": " + label;
                    a.path = ch;
                    a.detail = summary;
                    a.severity = isSuspicious ? L"High" : L"Info";
                    a.timestamp = NormalizeTime(timeAttr);
                    ev.activity.push_back(std::move(a));
                }
                if (isSuspicious && perChannelFindings < maxFindings && findingsCount < 80) {
                    std::wstring sev = L"Medium";
                    std::wstring why;
                    if (logCleared || defenderHit || defenderConfig) { sev = L"High"; why = defenderHit ? L"Defender detection event" : (defenderConfig ? L"Defender configuration change" : L"Event log cleared"); }
                    else if (suspicious) { sev = L"High"; why = L"matched '" + hit + L"'"; }
                    if (tempExe) { if (why.empty()) why = L"user-writable executable path"; else why += L", user-writable executable path"; }
                    if (id == 7045 && sev == L"High") why = L"Service installation: " + why;
                    Finding f;
                    f.game = L"All Games";
                    f.category = L"Event Logs";
                    f.name = L"Suspicious Event " + std::to_wstring(id) + L": " + label +
                             L" (" + NormalizeTime(timeAttr) + L")";
                    f.severity = sev;
                    f.path = ch;
                    f.process = provider;
                    f.details = L"Channel " + ch + L" / Provider " + provider + L" / Time " + NormalizeTime(timeAttr) +
                                L" / Computer " + computer + L" / " + why + L" / " + summary;
                    f.timestamp = NormalizeTime(timeAttr);
                    ev.findings.push_back(std::move(f));
                    ++perChannelFindings;
                    ++findingsCount;
                }
            }
            EvtClose(he);
        }
    }
    EvtClose(hq);
}

// ---------------- WMI helpers ----------------

std::wstring VariantToString(const VARIANT& v) {
    switch (v.vt) {
    case VT_BSTR: return v.bstrVal ? std::wstring(v.bstrVal) : L"";
    case VT_BOOL: return v.boolVal ? L"true" : L"false";
    case VT_UI1: return std::to_wstring(v.bVal);
    case VT_I1: return std::to_wstring(v.cVal);
    case VT_I2: return std::to_wstring(v.iVal);
    case VT_I4: return std::to_wstring(v.lVal);
    case VT_UI2: return std::to_wstring(v.uiVal);
    case VT_UI4: return std::to_wstring(v.ulVal);
    case VT_I8: return std::to_wstring(v.llVal);
    case VT_UI8: return std::to_wstring(v.ullVal);
    case VT_INT: return std::to_wstring(v.intVal);
    case VT_UINT: return std::to_wstring(v.uintVal);
    case VT_NULL:
    case VT_EMPTY: return L"";
    default: return L"";
    }
}

struct WmiSession {
    IWbemLocator* loc = nullptr;
    bool comInit = false;
    bool ok() const { return loc != nullptr; }
};

bool StartWmi(WmiSession& ws) {
    HRESULT hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    if (SUCCEEDED(hr)) ws.comInit = true;
    else if (hr != RPC_E_CHANGED_MODE) return false;
    CoInitializeSecurity(nullptr, -1, nullptr, nullptr, RPC_C_AUTHN_LEVEL_DEFAULT,
                         RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE, nullptr);
    hr = CoCreateInstance(CLSID_WbemLocator, nullptr, CLSCTX_INPROC_SERVER, IID_IWbemLocator, (LPVOID*)&ws.loc);
    return SUCCEEDED(hr) && ws.loc != nullptr;
}

void StopWmi(WmiSession& ws) {
    if (ws.loc) { ws.loc->Release(); ws.loc = nullptr; }
    if (ws.comInit) CoUninitialize();
}

IWbemServices* ConnectWmi(IWbemLocator* loc, const std::wstring& ns) {
    if (!loc) return nullptr;
    IWbemServices* svc = nullptr;
    _bstr_t bns(ns.c_str());
    HRESULT hr = loc->ConnectServer(bns, nullptr, nullptr, nullptr, 0, nullptr, nullptr, &svc);
    if (FAILED(hr) || !svc) return nullptr;
    hr = CoSetProxyBlanket(svc, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, nullptr,
                           RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, nullptr, EOAC_NONE);
    if (FAILED(hr)) { svc->Release(); return nullptr; }
    return svc;
}

using Row = std::map<std::wstring, std::wstring>;
std::vector<Row> WmiQuery(IWbemServices* svc, const std::wstring& query, const std::vector<std::wstring>& props, int maxRows = 64) {
    std::vector<Row> rows;
    if (!svc) return rows;
    IEnumWbemClassObject* en = nullptr;
    _bstr_t lang(L"WQL"), q(query.c_str());
    HRESULT hr = svc->ExecQuery(lang, q, WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, nullptr, &en);
    if (FAILED(hr) || !en) return rows;
    while ((int)rows.size() < maxRows) {
        IWbemClassObject* obj = nullptr;
        ULONG got = 0;
        hr = en->Next(3000, 1, &obj, &got);
        if (FAILED(hr) || got == 0 || !obj) break;
        Row row;
        for (const auto& p : props) {
            VARIANT v;
            VariantInit(&v);
            row[p] = L"";
            if (SUCCEEDED(obj->Get(p.c_str(), 0, &v, nullptr, nullptr))) row[p] = VariantToString(v);
            VariantClear(&v);
        }
        rows.push_back(std::move(row));
        if (obj) obj->Release();
    }
    en->Release();
    return rows;
}

std::wstring RegSz(HKEY root, const wchar_t* sub, const wchar_t* name) {
    wchar_t buf[1024]{};
    DWORD cb = sizeof(buf), type = 0;
    if (RegGetValueW(root, sub, name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, &type, buf, &cb) == ERROR_SUCCESS) {
        buf[sizeof(buf) / sizeof(buf[0]) - 1] = 0;
        return buf;
    }
    return L"";
}

std::wstring RegDw(HKEY root, const wchar_t* sub, const wchar_t* name, bool& exists) {
    DWORD val = 0, cb = sizeof(val), type = 0;
    if (RegGetValueW(root, sub, name, RRF_RT_REG_DWORD, &type, &val, &cb) == ERROR_SUCCESS) {
        exists = true;
        return std::to_wstring(val);
    }
    exists = false;
    return L"";
}

bool RegKeyExists(HKEY root, const wchar_t* sub) {
    HKEY h = nullptr;
    if (RegOpenKeyExW(root, sub, 0, KEY_READ, &h) == ERROR_SUCCESS) { RegCloseKey(h); return true; }
    return false;
}

bool IsProcessElevated() {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
    TOKEN_ELEVATION elev{};
    DWORD cb = sizeof(elev);
    BOOL ok = GetTokenInformation(tok, TokenElevation, &elev, cb, &cb);
    CloseHandle(tok);
    return ok && elev.TokenIsElevated != 0;
}

void AddActivity(ScanEvidence& ev, const std::wstring& cat, const std::wstring& name, const std::wstring& path,
                 const std::wstring& detail, const std::wstring& sev = L"Info") {
    ActivityItem a;
    a.category = cat; a.name = name; a.path = path; a.detail = detail; a.severity = sev; a.timestamp = util::NowLocal();
    ev.activity.push_back(std::move(a));
}

void AddFinding(ScanEvidence& ev, const std::wstring& cat, const std::wstring& name, const std::wstring& severity,
                const std::wstring& path, const std::wstring& details) {
    Finding f;
    f.game = L"All Games"; f.category = cat; f.name = name; f.severity = severity; f.path = path; f.details = details;
    f.timestamp = util::NowLocal();
    ev.findings.push_back(std::move(f));
}

} // namespace

ScanEvidence RunEvtxScan(const std::vector<std::wstring>& selectedGames) {
    (void)selectedGames;
    ScanEvidence ev;
    const std::vector<std::wstring> channels = {
        L"Microsoft-Windows-PowerShell/Operational",
        L"Microsoft-Windows-Windows Defender/Operational",
        L"Microsoft-Windows-Sysmon/Operational",
        L"Security",
        L"System",
        L"Windows PowerShell",
        L"Application"
    };
    int read = 0, findings = 0, deniedCount = 0, channelsOk = 0;
    int preBootStops = 0;
    std::wstring deniedList;
    for (const auto& ch : channels) {
        bool denied = false;
        EVT_HANDLE probe = EvtQuery(nullptr, ch.c_str(), L"*", EvtQueryChannelPath | EvtQueryReverseDirection);
        if (!probe) {
            DWORD err = GetLastError();
            if (err == ERROR_ACCESS_DENIED || err == ERROR_PRIVILEGE_NOT_HELD) {
                ++deniedCount;
                if (!deniedList.empty()) deniedList += L", ";
                deniedList += ch;
            }
            continue;
        }
        EvtClose(probe);
        ++channelsOk;
        ScanChannel(ch, ev, read, findings, denied, preBootStops);
    }
    AddActivity(ev, L"System", L"EVTX Event Log Scan", L"wevtapi",
                L"Channels available: " + std::to_wstring(channelsOk) + L"/" + std::to_wstring(channels.size()) +
                    L"; events read from current boot: " + std::to_wstring(read) + L"; suspicious events: " +
                    std::to_wstring(findings) +
                    (preBootStops ? (L"; stopped at pre-boot history in " + std::to_wstring(preBootStops) + L" channel(s)") : L"") +
                    (deniedCount ? (L"; access denied: " + deniedList) : L""), L"Info");
    return ev;
}

ScanEvidence RunWmiHardwareScan(const std::vector<std::wstring>& selectedGames) {
    (void)selectedGames;
    ScanEvidence ev;
    int findings = 0;
    WmiSession ws;
    if (!StartWmi(ws)) {
        AddActivity(ev, L"System", L"WMI Hardware Scan", L"WMI", L"WMI/COM initialization failed", L"Info");
        return ev;
    }
    if (IWbemServices* svc = ConnectWmi(ws.loc, L"ROOT\\CIMV2")) {
        auto os = WmiQuery(svc, L"SELECT Caption, Version, BuildNumber, InstallDate, LastBootUpTime FROM Win32_OperatingSystem",
                           { L"Caption", L"Version", L"BuildNumber", L"LastBootUpTime" });
        if (!os.empty()) {
            AddActivity(ev, L"System", L"Operating System (WMI)", L"Win32_OperatingSystem",
                        os[0][L"Caption"] + L" " + os[0][L"Version"] + L" Build " + os[0][L"BuildNumber"] +
                            L"; last boot " + os[0][L"LastBootUpTime"], L"Info");
        }
        auto cs = WmiQuery(svc, L"SELECT Manufacturer, Model FROM Win32_ComputerSystem", { L"Manufacturer", L"Model" });
        if (!cs.empty()) AddActivity(ev, L"System", L"Computer System (WMI)", L"Win32_ComputerSystem",
                                     util::Trim(cs[0][L"Manufacturer"] + L" " + cs[0][L"Model"]), L"Info");
        auto bios = WmiQuery(svc, L"SELECT Manufacturer, SMBIOSBIOSVersion FROM Win32_BIOS", { L"Manufacturer", L"SMBIOSBIOSVersion" });
        if (!bios.empty()) AddActivity(ev, L"System", L"BIOS (WMI)", L"Win32_BIOS",
                                       util::Trim(bios[0][L"Manufacturer"] + L" " + bios[0][L"SMBIOSBIOSVersion"]), L"Info");
        auto cpu = WmiQuery(svc, L"SELECT Name FROM Win32_Processor", { L"Name" });
        if (!cpu.empty()) AddActivity(ev, L"System", L"CPU (WMI)", L"Win32_Processor", util::Trim(cpu[0][L"Name"]), L"Info");
        svc->Release();
    }
    const bool elevated = IsProcessElevated();
    if (elevated) {
        if (IWbemServices* svc = ConnectWmi(ws.loc, L"ROOT\\CIMV2\\Security\\MicrosoftTpm")) {
            auto tpm = WmiQuery(svc, L"SELECT SpecVersion, IsEnabled_InitialValue, IsActivated_InitialValue, IsOwned_InitialValue FROM Win32_Tpm",
                                { L"SpecVersion", L"IsEnabled_InitialValue", L"IsActivated_InitialValue", L"IsOwned_InitialValue" }, 4);
            if (!tpm.empty()) {
                const Row& r = tpm[0];
                std::wstring detail = L"SpecVersion=" + r.at(L"SpecVersion") + L"; enabled=" + r.at(L"IsEnabled_InitialValue") +
                                      L"; activated=" + r.at(L"IsActivated_InitialValue") + L"; owned=" + r.at(L"IsOwned_InitialValue");
                AddActivity(ev, L"System", L"TPM (WMI)", L"Win32_Tpm", detail, L"Info");
                if (r.at(L"IsEnabled_InitialValue") == L"false" || r.at(L"IsActivated_InitialValue") == L"false") {
                    AddFinding(ev, L"Security", L"TPM Disabled Or Not Activated", L"Low", L"Win32_Tpm", detail);
                    ++findings;
                }
            } else {
                AddActivity(ev, L"System", L"TPM (WMI)", L"Win32_Tpm", L"No TPM information reported", L"Info");
            }
            svc->Release();
        } else {
            AddActivity(ev, L"System", L"TPM (WMI)", L"Win32_Tpm", L"TPM namespace unavailable", L"Info");
        }
    } else {
        AddActivity(ev, L"System", L"TPM (WMI)", L"Win32_Tpm", L"TPM namespace requires elevation; skipped in non-elevated process", L"Info");
    }
    if (elevated) {
        if (IWbemServices* svc = ConnectWmi(ws.loc, L"ROOT\\CIMV2\\Security\\MicrosoftVolumeEncryption")) {
            auto vols = WmiQuery(svc, L"SELECT DriveLetter, ProtectionStatus, EncryptionMethod, ConversionStatus FROM Win32_EncryptableVolume",
                                 { L"DriveLetter", L"ProtectionStatus", L"EncryptionMethod", L"ConversionStatus" }, 32);
            if (vols.empty()) AddActivity(ev, L"System", L"BitLocker (WMI)", L"Win32_EncryptableVolume",
                                          L"No encryptable volumes reported", L"Info");
            for (const auto& r : vols) {
                std::wstring drive = r.at(L"DriveLetter");
                std::wstring prot = r.at(L"ProtectionStatus");
                std::wstring detail = L"Drive=" + (drive.empty() ? L"?" : drive) + L"; ProtectionStatus=" + prot +
                                      L"; EncryptionMethod=" + r.at(L"EncryptionMethod") + L"; ConversionStatus=" + r.at(L"ConversionStatus");
                AddActivity(ev, L"System", L"BitLocker Volume", L"Win32_EncryptableVolume", detail, L"Info");
                if (prot == L"0" && !drive.empty()) {
                    AddFinding(ev, L"Security", L"BitLocker Protection Off", L"Low", L"Win32_EncryptableVolume:" + drive, detail);
                    ++findings;
                }
            }
            svc->Release();
        } else {
            AddActivity(ev, L"System", L"BitLocker (WMI)", L"Win32_EncryptableVolume", L"Volume encryption namespace unavailable", L"Info");
        }
    } else {
        AddActivity(ev, L"System", L"BitLocker (WMI)", L"Win32_EncryptableVolume", L"Volume encryption namespace requires elevation; skipped in non-elevated process", L"Info");
    }
    StopWmi(ws);

    // Windows Update policy / status from registry.
    const wchar_t* wuKey = L"SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate";
    const wchar_t* auKey = L"SOFTWARE\\Policies\\Microsoft\\Windows\\WindowsUpdate\\AU";
    std::wstring wu;
    auto addField = [&](const std::wstring& label, HKEY root, const wchar_t* sub, const wchar_t* name) {
        std::wstring v = RegSz(root, sub, name);
        bool exists = false;
        if (v.empty()) v = RegDw(root, sub, name, exists);
        if (!v.empty()) {
            if (!wu.empty()) wu += L"; ";
            wu += label + L"=" + v;
        }
    };
    addField(L"WUServer", HKEY_LOCAL_MACHINE, wuKey, L"WUServer");
    addField(L"WUStatusServer", HKEY_LOCAL_MACHINE, wuKey, L"WUStatusServer");
    addField(L"TargetGroup", HKEY_LOCAL_MACHINE, wuKey, L"TargetGroup");
    addField(L"DeferFeatureUpdates", HKEY_LOCAL_MACHINE, wuKey, L"DeferFeatureUpdates");
    addField(L"DeferQualityUpdates", HKEY_LOCAL_MACHINE, wuKey, L"DeferQualityUpdates");
    addField(L"NoAutoUpdate", HKEY_LOCAL_MACHINE, auKey, L"NoAutoUpdate");
    addField(L"AUOptions", HKEY_LOCAL_MACHINE, auKey, L"AUOptions");
    addField(L"ScheduledInstallDay", HKEY_LOCAL_MACHINE, auKey, L"ScheduledInstallDay");
    AddActivity(ev, L"System", L"Windows Update Policy", L"HKLM\\" + std::wstring(wuKey),
                wu.empty() ? L"No WSUS/AU policy configured" : wu, L"Info");
    bool reboot = RegKeyExists(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired") ||
                  RegKeyExists(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending");
    AddActivity(ev, L"System", L"Windows Update Status", L"HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate",
                reboot ? L"Pending reboot detected" : L"No pending reboot detected", L"Info");
    AddActivity(ev, L"System", L"WMI Hardware Scan", L"WMI",
                L"WMI inventory complete; findings: " + std::to_wstring(findings), L"Info");
    return ev;
}
