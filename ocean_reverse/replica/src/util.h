#pragma once
#include <windows.h>
#include <string>
#include <vector>
#include <cstdint>

namespace util {
std::string Utf8(const std::wstring& s);
std::wstring Widen(const std::string& s);
std::wstring Lower(std::wstring s);
bool IContains(const std::wstring& hay, const std::wstring& needle);
bool IEquals(const std::wstring& a, const std::wstring& b);
bool StartsWithI(const std::wstring& s, const std::wstring& prefix);
std::wstring Trim(const std::wstring& s);
std::wstring BaseName(const std::wstring& p);
std::wstring DirName(const std::wstring& p);
std::wstring ExtLower(const std::wstring& p);
bool FileExists(const std::wstring& p);
bool DirExists(const std::wstring& p);
bool EnsureDir(const std::wstring& p);
std::wstring GetEnv(const wchar_t* name);
std::wstring LocalAppData();
std::wstring StateDir();
std::wstring NowLocal();
std::wstring DateStamp();
// Boot-session scoping: everything scan-related is confined to the current boot.
uint64_t NowFileTimeUtc();
uint64_t BootTimeFileTimeUtc();
std::wstring BootTimeUtcIso();
std::wstring BootTimeLocalString();
bool ParseUtcTimeToFileTime(const std::wstring& s, uint64_t& out);
bool IsSinceBootFileTime(uint64_t fileTime);
bool IsFileTimeSinceBoot(const FILETIME& ft);
bool IsSinceBootPath(const std::wstring& path);
// Wipes ocean.db / WAL / selftest / screenshots when the boot session changed.
// Returns true when a new boot session was detected and state was cleared.
bool ResetSessionIfNewBoot(const std::wstring& stateDir);
std::string JsonEscapeUtf8(const std::wstring& s);
std::string JsonEscapeUtf8(const std::string& s);
bool ReadFileUtf8(const std::wstring& path, std::string& out);
bool WriteFileUtf8(const std::wstring& path, const std::string& data);
std::string Sha256File(const std::wstring& path);
std::string TrimAscii(const std::string& s);
std::wstring FromHexColor(const std::string& hex, const wchar_t* fallback);
std::string ToHexColor(COLORREF c);
COLORREF ParseColor(const std::string& hex, COLORREF fallback);
std::string UrlDecode(const std::string& s);
std::string HtmlEscapeUtf8(const std::string& s);
} // namespace util
