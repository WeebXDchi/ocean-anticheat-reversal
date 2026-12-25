#include "util.h"
#include <bcrypt.h>
#include <shlobj.h>
#include <algorithm>
#include <cstdio>
#include <cwctype>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace util {

std::string Utf8(const std::wstring& s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring Widen(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), out.data(), n);
    return out;
}

std::wstring Lower(std::wstring s) {
    for (auto& c : s) c = (wchar_t)towlower(c);
    return s;
}

bool IContains(const std::wstring& hay, const std::wstring& needle) {
    if (needle.empty()) return true;
    return Lower(hay).find(Lower(needle)) != std::wstring::npos;
}

bool IEquals(const std::wstring& a, const std::wstring& b) {
    return Lower(a) == Lower(b);
}

bool StartsWithI(const std::wstring& s, const std::wstring& prefix) {
    if (s.size() < prefix.size()) return false;
    return Lower(s.substr(0, prefix.size())) == Lower(prefix);
}

std::wstring Trim(const std::wstring& s) {
    size_t a = 0, b = s.size();
    while (a < b && iswspace(s[a])) ++a;
    while (b > a && iswspace(s[b - 1])) --b;
    return s.substr(a, b - a);
}

std::wstring BaseName(const std::wstring& p) {
    size_t pos = p.find_last_of(L"\\/");
    return pos == std::wstring::npos ? p : p.substr(pos + 1);
}

std::wstring DirName(const std::wstring& p) {
    size_t pos = p.find_last_of(L"\\/");
    if (pos == std::wstring::npos) return L"";
    return p.substr(0, pos);
}

std::wstring ExtLower(const std::wstring& p) {
    std::wstring b = BaseName(p);
    size_t dot = b.rfind(L'.');
    if (dot == std::wstring::npos) return L"";
    return Lower(b.substr(dot));
}

bool FileExists(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

bool DirExists(const std::wstring& p) {
    DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

bool EnsureDir(const std::wstring& p) {
    if (p.empty()) return false;
    if (DirExists(p)) return true;
    std::wstring parent = DirName(p);
    if (!parent.empty() && parent != p && !DirExists(parent)) EnsureDir(parent);
    return CreateDirectoryW(p.c_str(), nullptr) || GetLastError() == ERROR_ALREADY_EXISTS;
}

std::wstring GetEnv(const wchar_t* name) {
    DWORD n = GetEnvironmentVariableW(name, nullptr, 0);
    if (!n) return L"";
    std::wstring out(n, L'\0');
    DWORD m = GetEnvironmentVariableW(name, out.data(), n);
    out.resize(m);
    return out;
}

std::wstring LocalAppData() {
    std::wstring v = GetEnv(L"LOCALAPPDATA");
    if (v.empty()) {
        wchar_t buf[MAX_PATH]{};
        if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, buf)))
            v = buf;
    }
    return v;
}

std::wstring StateDir() {
    return LocalAppData() + L"\\Ocean\\advent";
}

std::wstring NowLocal() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    wchar_t buf[64]{};
    swprintf(buf, 64, L"%04d-%02d-%02d %02d:%02d:%02d",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

std::wstring DateStamp() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    wchar_t buf[32]{};
    swprintf(buf, 32, L"%04d%02d%02d-%02d%02d%02d",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

namespace {
constexpr uint64_t kBootTimeSlackFt = 5ULL * 10000000ULL; // 5s for filesystem timestamp rounding

uint64_t FileTimeToU64(const FILETIME& ft) {
    ULARGE_INTEGER u{};
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    return u.QuadPart;
}

std::wstring FormatFileTimeUtcIso(uint64_t ft) {
    ULARGE_INTEGER u{};
    u.QuadPart = ft;
    FILETIME f{};
    f.dwLowDateTime = u.LowPart;
    f.dwHighDateTime = u.HighPart;
    SYSTEMTIME st{};
    if (!FileTimeToSystemTime(&f, &st)) return L"1970-01-01T00:00:00Z";
    wchar_t buf[40]{};
    swprintf(buf, 40, L"%04d-%02d-%02dT%02d:%02d:%02dZ",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}
} // namespace

uint64_t NowFileTimeUtc() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    return FileTimeToU64(ft);
}

uint64_t BootTimeFileTimeUtc() {
    static const uint64_t boot = []() -> uint64_t {
        const uint64_t now = NowFileTimeUtc();
        const uint64_t up = GetTickCount64() * 10000ULL;
        return now > up ? now - up : now;
    }();
    return boot;
}

std::wstring BootTimeUtcIso() {
    return FormatFileTimeUtcIso(BootTimeFileTimeUtc());
}

std::wstring BootTimeLocalString() {
    ULARGE_INTEGER u{};
    u.QuadPart = BootTimeFileTimeUtc();
    FILETIME ft{};
    ft.dwLowDateTime = u.LowPart;
    ft.dwHighDateTime = u.HighPart;
    FILETIME localFt{};
    SYSTEMTIME st{};
    if (!FileTimeToLocalFileTime(&ft, &localFt) || !FileTimeToSystemTime(&localFt, &st)) {
        return FormatFileTimeUtcIso(BootTimeFileTimeUtc());
    }
    wchar_t buf[40]{};
    swprintf(buf, 40, L"%04d-%02d-%02d %02d:%02d:%02d",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return buf;
}

bool ParseUtcTimeToFileTime(const std::wstring& s, uint64_t& out) {
    out = 0;
    if (s.size() < 19) return false;
    auto num = [&](size_t pos, size_t len) -> int {
        if (pos + len > s.size()) return -1;
        int v = 0;
        for (size_t i = 0; i < len; ++i) {
            wchar_t c = s[pos + i];
            if (c < L'0' || c > L'9') return -1;
            v = v * 10 + (int)(c - L'0');
        }
        return v;
    };
    int year = num(0, 4), month = num(5, 2), day = num(8, 2);
    int hour = num(11, 2), minute = num(14, 2), second = num(17, 2);
    if (year < 1601 || month < 1 || month > 12 || day < 1 || day > 31 ||
        hour < 0 || hour > 23 || minute < 0 || minute > 59 || second < 0 || second > 60) {
        return false;
    }
    if (s[4] != L'-' || s[7] != L'-' || (s[10] != L'T' && s[10] != L't' && s[10] != L' ') ||
        s[13] != L':' || s[16] != L':') {
        return false;
    }
    SYSTEMTIME st{};
    st.wYear = (WORD)year;
    st.wMonth = (WORD)month;
    st.wDay = (WORD)day;
    st.wHour = (WORD)hour;
    st.wMinute = (WORD)minute;
    st.wSecond = (WORD)(second == 60 ? 59 : second);
    FILETIME ft{};
    if (!SystemTimeToFileTime(&st, &ft)) return false;
    uint64_t t = FileTimeToU64(ft);
    // Optional fractional seconds (.fffffff) directly after the seconds field.
    if (s.size() > 19 && s[19] == L'.') {
        size_t pos = 20;
        uint64_t frac = 0;
        int digits = 0;
        while (pos < s.size() && digits < 7 && s[pos] >= L'0' && s[pos] <= L'9') {
            frac = frac * 10 + (uint64_t)(s[pos] - L'0');
            ++pos;
            ++digits;
        }
        while (digits < 7) { frac *= 10; ++digits; }
        t += frac;
    }
    out = t;
    return true;
}

bool IsSinceBootFileTime(uint64_t fileTime) {
    if (fileTime == 0) return false;
    return fileTime + kBootTimeSlackFt >= BootTimeFileTimeUtc();
}

bool IsFileTimeSinceBoot(const FILETIME& ft) {
    return IsSinceBootFileTime(FileTimeToU64(ft));
}

bool IsSinceBootPath(const std::wstring& path) {
    if (path.empty()) return false;
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &fad)) return false;
    return IsFileTimeSinceBoot(fad.ftLastWriteTime) || IsFileTimeSinceBoot(fad.ftCreationTime);
}

bool ResetSessionIfNewBoot(const std::wstring& stateDir) {
    EnsureDir(stateDir);
    const std::wstring marker = stateDir + L"\\boot-session.txt";
    const uint64_t currentBoot = BootTimeFileTimeUtc();
    uint64_t saved = 0;
    bool sameSession = false;
    std::string raw;
    if (ReadFileUtf8(marker, raw)) {
        std::wstring text = Trim(Widen(TrimAscii(raw)));
        if (ParseUtcTimeToFileTime(text, saved)) {
            const uint64_t diff = currentBoot > saved ? currentBoot - saved : saved - currentBoot;
            sameSession = diff <= 120ULL * 10000000ULL; // 2 min tolerance for clock/tick drift
        }
    }
    if (sameSession) return false;

    static const wchar_t* const stateFiles[] = {
        L"\\ocean.db", L"\\ocean.db-wal", L"\\ocean.db-shm",
        L"\\selftest.json", L"\\server-url.txt"
    };
    for (const wchar_t* f : stateFiles) {
        DeleteFileW((stateDir + f).c_str());
    }
    // Screenshots are per-session evidence; clear everything in screenshots\.
    const std::wstring shots = stateDir + L"\\screenshots";
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW((shots + L"\\*").c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            DeleteFileW((shots + L"\\" + fd.cFileName).c_str());
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    WriteFileUtf8(marker, Utf8(FormatFileTimeUtcIso(currentBoot)) + "\n");
    return true;
}

std::string JsonEscapeUtf8(const std::wstring& s) {
    return JsonEscapeUtf8(Utf8(s));
}

std::string JsonEscapeUtf8(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char b[8];
                snprintf(b, sizeof(b), "\\u%04x", c);
                out += b;
            } else {
                out.push_back((char)c);
            }
        }
    }
    return out;
}

bool ReadFileUtf8(const std::wstring& path, std::string& out) {
    out.clear();
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > 64 * 1024 * 1024) {
        CloseHandle(h);
        return false;
    }
    out.resize((size_t)sz.QuadPart);
    DWORD got = 0;
    BOOL ok = out.empty() || ReadFile(h, out.data(), (DWORD)out.size(), &got, nullptr);
    CloseHandle(h);
    if (!ok) return false;
    out.resize(got);
    return true;
}

bool WriteFileUtf8(const std::wstring& path, const std::string& data) {
    EnsureDir(DirName(path));
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wrote = 0;
    BOOL ok = data.empty() || WriteFile(h, data.data(), (DWORD)data.size(), &wrote, nullptr);
    CloseHandle(h);
    return ok && wrote == data.size();
}

std::string Sha256File(const std::wstring& path) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (f == INVALID_HANDLE_VALUE) return {};
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::string result;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        DWORD hashLen = 0, cb = 0;
        if (BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, (PUCHAR)&hashLen, sizeof(hashLen), &cb, 0) == 0 &&
            BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0) == 0) {
            std::vector<unsigned char> buf(64 * 1024);
            bool ok = true;
            for (;;) {
                DWORD rd = 0;
                if (!ReadFile(f, buf.data(), (DWORD)buf.size(), &rd, nullptr)) { ok = false; break; }
                if (rd == 0) break;
                if (BCryptHashData(hash, buf.data(), rd, 0) != 0) { ok = false; break; }
            }
            if (ok) {
                std::vector<unsigned char> digest(hashLen);
                if (BCryptFinishHash(hash, digest.data(), (DWORD)digest.size(), 0) == 0) {
                    static const char* hex = "0123456789abcdef";
                    result.reserve(digest.size() * 2);
                    for (unsigned char b : digest) {
                        result.push_back(hex[b >> 4]);
                        result.push_back(hex[b & 15]);
                    }
                }
            }
            BCryptDestroyHash(hash);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    CloseHandle(f);
    return result;
}

std::string TrimAscii(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (unsigned char)s[a] <= ' ') ++a;
    while (b > a && (unsigned char)s[b - 1] <= ' ') --b;
    return s.substr(a, b - a);
}

COLORREF ParseColor(const std::string& hex, COLORREF fallback) {
    std::string s = TrimAscii(hex);
    if (s.size() == 7 && s[0] == '#') s = s.substr(1);
    if (s.size() != 6) return fallback;
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    int r = val(s[0]), g = val(s[2]), b = val(s[4]);
    int r2 = val(s[1]), g2 = val(s[3]), b2 = val(s[5]);
    if (r < 0 || g < 0 || b < 0 || r2 < 0 || g2 < 0 || b2 < 0) return fallback;
    return RGB(r * 16 + r2, g * 16 + g2, b * 16 + b2);
}

std::wstring FromHexColor(const std::string& hex, const wchar_t* fallback) {
    // Kept for compatibility; colors are parsed directly via ParseColor.
    if (hex.size() == 7 && hex[0] == '#') return Widen(hex);
    return fallback ? fallback : L"#1F2A44";
}

std::string ToHexColor(COLORREF c) {
    char buf[16];
    snprintf(buf, sizeof(buf), "#%02X%02X%02X", GetRValue(c), GetGValue(c), GetBValue(c));
    return buf;
}

std::string UrlDecode(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    auto hex = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '+') out.push_back(' ');
        else if (s[i] == '%' && i + 2 < s.size()) {
            int a = hex(s[i + 1]), b = hex(s[i + 2]);
            if (a >= 0 && b >= 0) { out.push_back((char)(a * 16 + b)); i += 2; }
            else out.push_back(s[i]);
        } else out.push_back(s[i]);
    }
    return out;
}

std::string HtmlEscapeUtf8(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 16);
    for (char c : s) {
        switch (c) {
        case '&': out += "&amp;"; break;
        case '<': out += "&lt;"; break;
        case '>': out += "&gt;"; break;
        case '"': out += "&quot;"; break;
        default: out.push_back(c);
        }
    }
    return out;
}

} // namespace util
