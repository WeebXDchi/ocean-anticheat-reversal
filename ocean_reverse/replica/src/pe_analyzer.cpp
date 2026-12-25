#include "pe_analyzer.h"
#include "util.h"

#include <windows.h>
#include <tlhelp32.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <set>
#include <string>
#include <utility>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "wintrust.lib")
#pragma comment(lib, "crypt32.lib")

namespace {

constexpr uint64_t kMaxAnalyzedFileBytes = 64ULL * 1024ULL * 1024ULL;
constexpr size_t kMaxDirCandidates = 120;
constexpr size_t kMaxFilesAnalyzed = 80;
constexpr size_t kMaxProcessImages = 8;
constexpr double kHighEntropyThreshold = 7.2;
constexpr uint32_t kMinEntropySectionBytes = 512;

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

struct ByteView {
    const uint8_t* data = nullptr;
    size_t size = 0;
    bool Has(uint64_t off, uint64_t n) const {
        return off <= (uint64_t)size && n <= (uint64_t)size - off;
    }
};

uint16_t ReadU16(const uint8_t* p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

uint32_t ReadU32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

uint64_t ReadU64(const uint8_t* p) {
    return (uint64_t)ReadU32(p) | ((uint64_t)ReadU32(p + 4) << 32);
}

char AsciiLowerChar(char c) {
    return (c >= 'A' && c <= 'Z') ? (char)(c - 'A' + 'a') : c;
}

std::string AsciiLower(std::string s) {
    for (auto& c : s) c = AsciiLowerChar(c);
    return s;
}

bool IsPrintableAscii(unsigned char c) {
    return c >= 0x20 && c <= 0x7E;
}

std::string SanitizeAscii(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (unsigned char c : in) out.push_back(IsPrintableAscii(c) ? (char)c : '?');
    return out;
}

std::string SanitizeSectionName(const char* raw, size_t n) {
    std::string out;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)raw[i];
        if (c == 0) break;
        out.push_back(IsPrintableAscii(c) ? (char)c : '?');
    }
    return out;
}

std::string StripDllExtension(std::string nameLower) {
    static const char* kExts[] = { ".dll", ".ocx", ".sys" };
    for (const char* ext : kExts) {
        size_t len = strlen(ext);
        if (nameLower.size() > len && nameLower.compare(nameLower.size() - len, len, ext) == 0) {
            nameLower.resize(nameLower.size() - len);
            break;
        }
    }
    return nameLower;
}

// ---------------------------------------------------------------------------
// Math / hashing helpers
// ---------------------------------------------------------------------------

double ShannonEntropy(const uint8_t* data, size_t len) {
    if (!data || len == 0) return 0.0;
    size_t counts[256]{};
    for (size_t i = 0; i < len; ++i) ++counts[data[i]];
    double entropy = 0.0;
    const double inv = 1.0 / (double)len;
    for (int i = 0; i < 256; ++i) {
        if (counts[i] == 0) continue;
        double p = (double)counts[i] * inv;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

std::string Md5Hex(const std::string& data) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    std::string result;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_MD5_ALGORITHM, nullptr, 0) != 0) return result;
    DWORD objLen = 0, hashLen = 0, cb = 0;
    bool ok = BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objLen, sizeof(objLen), &cb, 0) == 0 &&
              BCryptGetProperty(alg, BCRYPT_HASH_LENGTH, (PUCHAR)&hashLen, sizeof(hashLen), &cb, 0) == 0 &&
              objLen > 0 && hashLen > 0;
    if (ok) {
        std::vector<UCHAR> obj(objLen);
        if (BCryptCreateHash(alg, &hash, obj.data(), objLen, nullptr, 0, 0) == 0) {
            if (BCryptHashData(hash, (PUCHAR)data.data(), (ULONG)data.size(), 0) == 0) {
                std::vector<UCHAR> digest(hashLen);
                if (BCryptFinishHash(hash, digest.data(), hashLen, 0) == 0) {
                    static const char* hex = "0123456789abcdef";
                    result.reserve((size_t)hashLen * 2);
                    for (UCHAR b : digest) {
                        result.push_back(hex[b >> 4]);
                        result.push_back(hex[b & 0x0F]);
                    }
                }
            }
            BCryptDestroyHash(hash);
        }
    }
    BCryptCloseAlgorithmProvider(alg, 0);
    return result;
}

// ---------------------------------------------------------------------------
// Formatting helpers
// ---------------------------------------------------------------------------

std::wstring Hex32(uint32_t v) {
    wchar_t buf[24]{};
    swprintf(buf, 24, L"0x%X", (unsigned)v);
    return buf;
}

std::wstring Hex64(uint64_t v) {
    wchar_t buf[32]{};
    swprintf(buf, 32, L"0x%llX", (unsigned long long)v);
    return buf;
}

std::wstring FormatFixed2(double v) {
    wchar_t buf[48]{};
    swprintf(buf, 48, L"%.2f", v);
    return buf;
}

std::wstring FormatUtcTimestamp(uint32_t ts) {
    if (ts == 0) return L"1970-01-01 00:00:00 UTC (no timestamp)";
    __time64_t t = (__time64_t)ts;
    struct tm tmv{};
    if (_gmtime64_s(&tmv, &t) != 0) return L"invalid timestamp";
    wchar_t buf[64]{};
    swprintf(buf, 64, L"%04d-%02d-%02d %02d:%02d:%02d UTC",
             tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday, tmv.tm_hour, tmv.tm_min, tmv.tm_sec);
    return buf;
}

std::wstring MachineName(uint16_t machine) {
    switch (machine) {
    case 0x014c: return L"x86";
    case 0x8664: return L"x64";
    case 0x01c0: return L"ARM";
    case 0x01c4: return L"ARMv7";
    case 0xaa64: return L"ARM64";
    case 0x0200: return L"IA64";
    case 0x0ebc: return L"EBC";
    case 0x5032: return L"RISC-V 32";
    case 0x5064: return L"RISC-V 64";
    case 0x5128: return L"RISC-V 128";
    default: {
        wchar_t buf[40]{};
        swprintf(buf, 40, L"Unknown(0x%04X)", (unsigned)machine);
        return buf;
    }
    }
}

std::wstring SubsystemName(uint16_t subsystem) {
    switch (subsystem) {
    case 0: return L"Unknown";
    case 1: return L"Native";
    case 2: return L"Windows GUI";
    case 3: return L"Windows CUI";
    case 5: return L"OS/2 CUI";
    case 7: return L"POSIX CUI";
    case 9: return L"Windows CE";
    case 10: return L"EFI Application";
    case 11: return L"EFI Boot Driver";
    case 12: return L"EFI Runtime Driver";
    case 13: return L"EFI ROM";
    case 14: return L"Xbox";
    case 16: return L"Windows Boot";
    default: {
        wchar_t buf[40]{};
        swprintf(buf, 40, L"Unknown(0x%04X)", (unsigned)subsystem);
        return buf;
    }
    }
}

std::wstring SectionFlagsText(const PeSectionInfo& s) {
    std::wstring f;
    f.push_back(s.readable ? L'R' : L'-');
    f.push_back(s.writable ? L'W' : L'-');
    f.push_back(s.executable ? L'X' : L'-');
    return f;
}

// ---------------------------------------------------------------------------
// RVA mapping / imports
// ---------------------------------------------------------------------------

bool RvaToFileOffset(const ByteView& v, const PeReport& r, uint32_t rva, uint64_t needed, uint64_t& outOff) {
    if (rva == 0) return false;
    uint64_t headerBytes = std::min<uint64_t>((uint64_t)r.sizeOfHeaders, (uint64_t)v.size);
    if ((uint64_t)rva < headerBytes) {
        if ((uint64_t)rva + needed <= headerBytes) {
            outOff = (uint64_t)rva;
            return true;
        }
        return false;
    }
    for (const auto& s : r.sections) {
        if (s.rawSize == 0) continue;
        uint64_t start = (uint64_t)s.virtualAddress;
        if ((uint64_t)rva < start) continue;
        uint64_t delta = (uint64_t)rva - start;
        if (delta >= (uint64_t)s.rawSize) continue;
        if (delta + needed > (uint64_t)s.rawSize) return false;
        uint64_t off = (uint64_t)s.rawPointer + delta;
        if (off > (uint64_t)v.size || needed > (uint64_t)v.size - off) return false;
        outOff = off;
        return true;
    }
    return false;
}

std::string ReadCStringAt(const ByteView& v, uint64_t off, size_t maxLen) {
    std::string s;
    if (off >= (uint64_t)v.size) return s;
    size_t pos = (size_t)off;
    size_t limit = (size_t)std::min<uint64_t>((uint64_t)v.size, off + (uint64_t)maxLen);
    for (; pos < limit; ++pos) {
        char c = (char)v.data[pos];
        if (c == '\0') break;
        s.push_back(c);
    }
    return s;
}

// Returns 2 for injection / evasion / remote / network / crypto APIs, 1 for other
// suspicious APIs, 0 for everything else. All entries are lowercase.
int ImportRisk(const std::string& funcLower) {
    static const std::set<std::string> kHigh = {
        "virtualallocex", "virtualprotectex", "writeprocessmemory", "readprocessmemory",
        "createremotethread", "createremotethreadex", "ntcreatethreadex", "rtlcreateuserthread",
        "ntunmapviewofsection", "zwunmapviewofsection", "queueuserapc", "ntqueueapcthread",
        "ntwritevirtualmemory", "ntreadvirtualmemory", "ntallocatevirtualmemory", "ntprotectvirtualmemory",
        "ntcreatesection", "ntmapviewofsection", "ntgetcontextthread", "ntsetcontextthread",
        "setwindowshookexa", "setwindowshookexw", "setwindowshookex", "ldrloaddll",
        "winexec", "shellexecutea", "shellexecutew", "shellexecuteexa", "shellexecuteexw",
        "urldownloadtofilea", "urldownloadtofilew", "urldownloadtofile",
        "winhttpopen", "winhttpconnect", "winhttpopenrequest", "winhttpsendrequest",
        "winhttpreaddata", "winhttpwritedata",
        "internetopena", "internetopenw", "internetopenurla", "internetopenurlw",
        "internetconnecta", "internetconnectw", "internetreadfile",
        "httpsendrequesta", "httpsendrequestw", "httpopenrequesta", "httpopenrequestw",
        "cryptencrypt", "cryptdecrypt", "cryptderivekey", "cryptgenkey",
        "bcryptencrypt", "bcryptdecrypt"
    };
    static const std::set<std::string> kStandard = {
        "loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw", "loadlibraryex",
        "getprocaddress", "virtualprotect", "virtualalloc", "virtualfree", "openprocess",
        "getasynckeystate", "getkeystate", "getkeyboardstate", "isdebuggerpresent",
        "checkremotedebuggerpresent", "createtoolhelp32snapshot",
        "process32first", "process32firstw", "process32next", "process32nextw",
        "module32first", "module32firstw", "thread32first", "thread32firstw",
        "getthreadcontext", "setthreadcontext", "suspendthread", "resumethread", "openthread",
        "duplicatethandle", "createthread", "terminatethread",
        "findwindowa", "findwindoww", "findwindowexa", "findwindowexw", "getwindowthreadprocessid",
        "enumprocesses", "k32enumprocesses", "k32enumprocessmodules",
        "getmodulefilenameexa", "getmodulefilenameexw", "deviceiocontrol",
        "createfilemappinga", "createfilemappingw", "mapviewoffile",
        "openfilemappinga", "openfilemappingw",
        "getcomputernamea", "getcomputernamew", "getusernamea", "getusernamew",
        "getvolumeinformationa", "getvolumeinformationw", "getsysteminfo", "globalmemorystatusex",
        "getforegroundwindow", "getwindowtexta", "getwindowtextw",
        "enumwindows", "blockinput", "keybd_event", "mouse_event", "sendinput",
        "postmessagea", "postmessagew", "sendmessagea", "sendmessagew",
        "regsetvalueexa", "regsetvalueexw", "openscmanagera", "openscmanagerw",
        "openservicea", "openservicew", "createservicea", "createservicew",
        "startservicea", "startservicew", "controlservice", "deleteservice",
        "lookupprivilegevaluea", "lookupprivilegevaluew", "adjusttokenprivileges",
        "openprocesstoken", "checktokenmembership"
    };
    if (kHigh.find(funcLower) != kHigh.end()) return 2;
    if (kStandard.find(funcLower) != kStandard.end()) return 1;
    return 0;
}

void ParseImports(const ByteView& v, PeReport& r) {
    const PeDataDirectory& dir = r.directories[1];
    if (dir.rva == 0 || dir.size == 0) return;
    uint64_t descOff = 0;
    if (!RvaToFileOffset(v, r, dir.rva, 20, descOff)) {
        r.importParseIssue = true;
        return;
    }

    std::set<std::string> dllSeen;
    std::set<std::string> suspiciousSeen;
    std::set<std::string> injectionSeen;
    std::vector<std::string> hashEntries;

    const uint64_t entrySize = r.is64 ? 8ULL : 4ULL;
    const uint64_t ordinalMask = r.is64 ? 0x8000000000000000ULL : 0x80000000ULL;
    const uint64_t rvaMask = r.is64 ? 0x7FFFFFFFFFFFFFFFULL : 0x7FFFFFFFULL;
    const uint32_t kMaxDlls = 512;
    const uint32_t kMaxFuncsPerDll = 4096;
    const uint32_t kMaxTotalFuncs = 16384;

    for (uint32_t di = 0; di < kMaxDlls; ++di) {
        if (r.importFuncCount >= kMaxTotalFuncs) {
            r.importParseIssue = true;
            break;
        }
        if (!v.Has(descOff, 20)) {
            r.importParseIssue = true;
            break;
        }
        const uint8_t* d = v.data + (size_t)descOff;
        uint32_t oft = ReadU32(d + 0);
        uint32_t timestamp = ReadU32(d + 4);
        uint32_t forwarder = ReadU32(d + 8);
        uint32_t nameRva = ReadU32(d + 12);
        uint32_t ft = ReadU32(d + 16);
        if (oft == 0 && timestamp == 0 && forwarder == 0 && nameRva == 0 && ft == 0) break;
        descOff += 20;
        if (nameRva == 0) {
            r.importParseIssue = true;
            continue;
        }
        uint64_t nameOff = 0;
        if (!RvaToFileOffset(v, r, nameRva, 1, nameOff)) {
            r.importParseIssue = true;
            continue;
        }
        std::string dll = SanitizeAscii(ReadCStringAt(v, nameOff, 256));
        if (dll.empty()) {
            r.importParseIssue = true;
            continue;
        }
        std::string dllLower = AsciiLower(dll);
        std::string hashDll = StripDllExtension(dllLower);
        if (dllSeen.insert(dllLower).second) {
            r.importedDlls.push_back(dll);
            ++r.importDllCount;
        }

        uint32_t thunkRva = oft != 0 ? oft : ft;
        uint64_t thunkOff = 0;
        bool thunkOk = thunkRva != 0 && RvaToFileOffset(v, r, thunkRva, entrySize, thunkOff);
        if (!thunkOk && oft != 0 && ft != 0 && ft != oft) {
            thunkOk = RvaToFileOffset(v, r, ft, entrySize, thunkOff);
        }
        if (!thunkOk) {
            r.importParseIssue = true;
            continue;
        }

        for (uint32_t fi = 0; fi < kMaxFuncsPerDll && r.importFuncCount < kMaxTotalFuncs; ++fi) {
            uint64_t entOff = thunkOff + (uint64_t)fi * entrySize;
            if (!v.Has(entOff, entrySize)) {
                r.importParseIssue = true;
                break;
            }
            uint64_t val = r.is64 ? ReadU64(v.data + (size_t)entOff) : (uint64_t)ReadU32(v.data + (size_t)entOff);
            if (val == 0) break;
            std::string func;
            bool ordinalImport = false;
            if ((val & ordinalMask) != 0) {
                uint32_t ord = (uint32_t)(val & 0xFFFFULL);
                func = "ord" + std::to_string(ord);
                ordinalImport = true;
            } else {
                uint64_t hnRva = val & rvaMask;
                if (hnRva == 0 || hnRva > 0xFFFFFFFFULL) {
                    r.importParseIssue = true;
                    continue;
                }
                uint64_t hnOff = 0;
                if (!RvaToFileOffset(v, r, (uint32_t)hnRva, 3, hnOff)) {
                    r.importParseIssue = true;
                    continue;
                }
                std::string fn = SanitizeAscii(ReadCStringAt(v, hnOff + 2, 256));
                if (fn.empty()) {
                    r.importParseIssue = true;
                    continue;
                }
                func = fn;
            }

            ++r.importFuncCount;
            std::string funcLower = AsciiLower(func);
            hashEntries.push_back(hashDll + "." + funcLower);

            if (r.imports.size() < 8192) {
                PeImportInfo imp;
                imp.dll = dll;
                imp.function = func;
                imp.ordinal = ordinalImport;
                r.imports.push_back(std::move(imp));
            }

            int risk = ImportRisk(funcLower);
            if (risk > 0 && suspiciousSeen.insert(funcLower).second) {
                r.suspiciousImports.push_back(dll + "!" + func);
                ++r.suspiciousImportCount;
                if (risk >= 2 && injectionSeen.insert(funcLower).second) {
                    r.injectionImports.push_back(dll + "!" + func);
                    ++r.injectionImportCount;
                }
            }
        }
    }

    if (!hashEntries.empty()) {
        std::string joined;
        joined.reserve(hashEntries.size() * 24);
        for (size_t i = 0; i < hashEntries.size(); ++i) {
            if (i) joined.push_back(',');
            joined += hashEntries[i];
        }
        r.imphash = Md5Hex(joined);
    }
}

// ---------------------------------------------------------------------------
// Overlay scan
// ---------------------------------------------------------------------------

void ScanRangeForEmbeddedPe(const uint8_t* base, uint64_t begin, uint64_t end, PeReport& r) {
    if (begin >= end) return;
    const uint8_t* p = base + (size_t)begin;
    const size_t len = (size_t)(end - begin);
    for (size_t i = 0; i + 2 <= len; ++i) {
        if (p[i] == 'M' && p[i + 1] == 'Z') {
            r.overlayHasMz = true;
            if (!r.overlayHasEmbeddedPe && i + 0x40 <= len) {
                uint32_t lf = ReadU32(p + i + 0x3C);
                if (lf >= 0x40) {
                    uint64_t peRel = (uint64_t)i + (uint64_t)lf;
                    if (peRel + 4 <= (uint64_t)len && memcmp(p + peRel, "PE\0\0", 4) == 0) {
                        r.overlayHasEmbeddedPe = true;
                        r.embeddedPeOffset = begin + (uint64_t)i;
                        r.overlayHasPe = true;
                    }
                }
            }
        }
        if (p[i] == 'P' && i + 4 <= len && p[i + 1] == 'E' && p[i + 2] == 0 && p[i + 3] == 0) {
            r.overlayHasPe = true;
        }
    }
}

// ---------------------------------------------------------------------------
// PE parser
// ---------------------------------------------------------------------------

bool ParsePe(const std::vector<uint8_t>& data, PeReport& r) {
    const uint8_t* base = data.data();
    const size_t n = data.size();
    ByteView v{base, n};
    r.fileSize = (uint64_t)n;

    if (n == 0) {
        r.error = "empty file";
        return false;
    }
    if (n < 64) {
        r.error = "file too small for DOS header";
        return false;
    }
    if (base[0] != 'M' || base[1] != 'Z') {
        r.error = "missing MZ signature";
        return false;
    }
    int32_t lfanew = (int32_t)ReadU32(base + 0x3C);
    if (lfanew < 0x40) {
        r.error = "invalid e_lfanew";
        return false;
    }
    uint64_t peOff = (uint64_t)(uint32_t)lfanew;
    if (!v.Has(peOff, 24)) {
        r.error = "e_lfanew points outside file";
        return false;
    }
    if (memcmp(base + (size_t)peOff, "PE\0\0", 4) != 0) {
        r.error = "missing PE signature";
        return false;
    }
    r.isPe = true;

    // Rich header presence in the DOS stub: "Rich" + XOR key followed backwards by XORed "DanS".
    if (peOff > 0x48) {
        const size_t limit = (size_t)peOff;
        for (size_t pos = 0x40; pos + 8 <= limit; ++pos) {
            if (base[pos] == 'R' && base[pos + 1] == 'i' && base[pos + 2] == 'c' && base[pos + 3] == 'h') {
                uint32_t key = ReadU32(base + pos + 4);
                for (size_t back = pos; back >= 0x44; back -= 4) {
                    if ((ReadU32(base + back - 4) ^ key) == 0x536E6144u) { // "DanS"
                        r.hasRichHeader = true;
                        r.richHeaderOffset = (uint32_t)(back - 4);
                        break;
                    }
                }
                if (r.hasRichHeader) break;
            }
        }
    }

    // COFF file header.
    const uint64_t coff = peOff + 4;
    r.machine = ReadU16(base + (size_t)coff + 0);
    uint16_t numSections = ReadU16(base + (size_t)coff + 2);
    r.timeDateStamp = ReadU32(base + (size_t)coff + 4);
    uint16_t sizeOfOpt = ReadU16(base + (size_t)coff + 16);
    r.characteristics = ReadU16(base + (size_t)coff + 18);
    r.declaredSections = numSections;
    r.isDll = (r.characteristics & 0x2000u) != 0;

    const uint64_t optOff = coff + 20;
    if (sizeOfOpt < 2 || !v.Has(optOff, sizeOfOpt)) {
        r.error = "optional header missing or truncated";
        return false;
    }
    uint16_t magic = ReadU16(base + (size_t)optOff);
    size_t minOpt = 0;
    if (magic == 0x10b) minOpt = 96;
    else if (magic == 0x20b) minOpt = 112;
    else {
        r.error = "unsupported optional header magic";
        return false;
    }
    if (sizeOfOpt < minOpt) {
        r.error = "optional header too small for PE32/PE32+";
        return false;
    }
    r.optionalMagic = magic;
    r.is64 = (magic == 0x20b);
    const uint8_t* opt = base + (size_t)optOff;
    r.entryPointRva = ReadU32(opt + 16);
    if (r.is64) r.imageBase = ReadU64(opt + 24);
    else r.imageBase = (uint64_t)ReadU32(opt + 28);
    r.sectionAlignment = ReadU32(opt + 32);
    r.fileAlignment = ReadU32(opt + 36);
    r.sizeOfImage = ReadU32(opt + 56);
    r.sizeOfHeaders = ReadU32(opt + 60);
    r.subsystem = ReadU16(opt + 68);

    r.numberOfRvaAndSizes = ReadU32(opt + (r.is64 ? 108 : 92));
    const size_t dirRel = r.is64 ? 112 : 96;
    const size_t dirBytes = (size_t)sizeOfOpt - dirRel;
    uint32_t maxDirs = (uint32_t)std::min<size_t>(16, dirBytes / 8);
    uint32_t copyDirs = std::min(r.numberOfRvaAndSizes, maxDirs);
    for (uint32_t i = 0; i < copyDirs; ++i) {
        r.directories[i].rva = ReadU32(opt + dirRel + (size_t)i * 8);
        r.directories[i].size = ReadU32(opt + dirRel + (size_t)i * 8 + 4);
    }

    // Section table.
    const uint64_t secTable = optOff + sizeOfOpt;
    const uint64_t headerSpan = std::min<uint64_t>((uint64_t)r.sizeOfHeaders, (uint64_t)n);
    if (numSections > 0) {
        if (secTable >= (uint64_t)n) {
            r.error = "section table outside file";
            return false;
        }
        size_t available = (size_t)(((uint64_t)n - secTable) / 40ULL);
        size_t parseCount = std::min<size_t>((size_t)numSections, available);
        if (parseCount > 256) {
            parseCount = 256;
            r.truncatedSections = true;
        }
        if (parseCount < (size_t)numSections) r.truncatedSections = true;
        r.sections.reserve(parseCount);
        for (size_t i = 0; i < parseCount; ++i) {
            const uint8_t* sp = base + (size_t)secTable + i * 40;
            PeSectionInfo s;
            s.name = SanitizeSectionName((const char*)sp, 8);
            if (s.name.empty()) s.name = "?";
            s.virtualSize = ReadU32(sp + 8);
            s.virtualAddress = ReadU32(sp + 12);
            s.rawSize = ReadU32(sp + 16);
            s.rawPointer = ReadU32(sp + 20);
            s.characteristics = ReadU32(sp + 36);
            s.executable = (s.characteristics & 0x20000000u) != 0;
            s.writable = (s.characteristics & 0x80000000u) != 0;
            s.readable = (s.characteristics & 0x40000000u) != 0;
            s.rwx = s.executable && s.writable;
            if (s.rwx) r.rwxSection = true;
            if (s.rawSize > 0) {
                uint64_t rp = (uint64_t)s.rawPointer;
                if (rp >= (uint64_t)n) {
                    r.sectionDataOutOfBounds = true;
                } else {
                    uint64_t avail = std::min<uint64_t>((uint64_t)s.rawSize, (uint64_t)n - rp);
                    if (avail < (uint64_t)s.rawSize) r.sectionDataOutOfBounds = true;
                    if (headerSpan > 0 && rp < headerSpan) r.sectionOverlapsHeaders = true;
                    s.entropy = ShannonEntropy(base + (size_t)rp, (size_t)avail);
                }
            }
            r.sections.push_back(std::move(s));
        }
    }

    // Entropy metrics over sections with at least 512 raw bytes.
    bool anyRelevantSection = false;
    for (const auto& s : r.sections) {
        if (s.rawSize < kMinEntropySectionBytes) continue;
        anyRelevantSection = true;
        if (s.entropy > r.maxSectionEntropy) r.maxSectionEntropy = s.entropy;
        if (s.entropy > kHighEntropyThreshold) ++r.highEntropySections;
    }
    if (!anyRelevantSection) {
        for (const auto& s : r.sections) {
            if (s.rawSize > 0 && s.entropy > r.maxSectionEntropy) r.maxSectionEntropy = s.entropy;
        }
    }
    r.highEntropy = r.highEntropySections > 0;

    // Entry point outside all sections (RVA 0 is treated as no entry point, e.g. resource DLLs).
    if (r.entryPointRva != 0) {
        bool inside = false;
        for (const auto& s : r.sections) {
            uint64_t span = std::max<uint64_t>((uint64_t)s.virtualSize, (uint64_t)s.rawSize);
            if (span == 0) continue;
            uint64_t start = (uint64_t)s.virtualAddress;
            if ((uint64_t)r.entryPointRva >= start && (uint64_t)r.entryPointRva < start + span) {
                inside = true;
                break;
            }
        }
        r.entryPointOutsideSections = !inside;
    }

    ParseImports(v, r);

    // Certificate table directory (file offset + size, not an RVA).
    const PeDataDirectory& secDir = r.directories[4];
    r.certOffset = secDir.rva;
    r.certSize = secDir.size;
    if (secDir.rva != 0 || secDir.size != 0) {
        r.hasCertificateDir = true;
        uint64_t cend = (uint64_t)secDir.rva + (uint64_t)secDir.size;
        if (secDir.rva == 0 || secDir.size == 0 || cend > (uint64_t)n || (uint64_t)secDir.rva >= (uint64_t)n) {
            r.certDirInvalid = true;
        } else {
            r.certDirValid = true;
        }
    }

    // Overlay: bytes after the last section raw end (and after headers/section table).
    uint64_t maxRawEnd = 0;
    for (const auto& s : r.sections) {
        if (s.rawSize == 0) continue;
        if ((uint64_t)s.rawPointer >= (uint64_t)n) continue;
        uint64_t end = (uint64_t)s.rawPointer + (uint64_t)s.rawSize;
        if (end > (uint64_t)n) end = (uint64_t)n;
        if (end > maxRawEnd) maxRawEnd = end;
    }
    uint64_t headerFloor = secTable + (uint64_t)r.sections.size() * 40ULL;
    if (headerFloor > (uint64_t)n) headerFloor = (uint64_t)n;
    uint64_t declaredHeaders = std::min<uint64_t>((uint64_t)r.sizeOfHeaders, (uint64_t)n);
    uint64_t overlayStart = std::max<uint64_t>(maxRawEnd, std::max<uint64_t>(declaredHeaders, headerFloor));
    if (overlayStart > (uint64_t)n) overlayStart = (uint64_t)n;
    r.overlayOffset = overlayStart;
    r.rawOverlaySize = (uint64_t)n - overlayStart;
    r.overlayDataSize = r.rawOverlaySize;

    std::vector<std::pair<uint64_t, uint64_t>> overlayRanges;
    if (r.certDirValid) {
        uint64_t cstart = (uint64_t)r.certOffset;
        uint64_t cend = cstart + (uint64_t)r.certSize;
        if (cstart >= overlayStart && cend <= (uint64_t)n) {
            r.certInOverlay = true;
            r.overlayDataSize = r.rawOverlaySize - (uint64_t)r.certSize;
            if (cstart > overlayStart) overlayRanges.push_back({ overlayStart, cstart });
            if (cend < (uint64_t)n) overlayRanges.push_back({ cend, (uint64_t)n });
        }
    }
    if (!r.certInOverlay && overlayStart < (uint64_t)n) {
        overlayRanges.push_back({ overlayStart, (uint64_t)n });
    }
    for (const auto& rg : overlayRanges) ScanRangeForEmbeddedPe(base, rg.first, rg.second, r);
    r.overlayLarge = r.overlayDataSize > 4096;

    r.parsed = true;
    return true;
}

// ---------------------------------------------------------------------------
// Anomaly evaluation
// ---------------------------------------------------------------------------

std::wstring RwxSectionNames(const PeReport& r) {
    std::wstring out;
    int shown = 0;
    for (const auto& s : r.sections) {
        if (!s.rwx) continue;
        if (shown > 0) out += L", ";
        out += util::Widen(s.name);
        ++shown;
        if (shown >= 4) {
            out += L", ...";
            break;
        }
    }
    return out;
}

void EvaluateReport(PeReport& r) {
    r.anomalies.clear();
    r.anomalyScore = 0;
    r.missingCertificate = !r.hasCertificateDir;
    r.invalidSignature = (r.signatureStatus == L"Invalid");

    auto add = [&](std::wstring text, int weight) {
        if (weight < 1) weight = 1;
        text += L" (+" + std::to_wstring(weight) + L")";
        r.anomalies.push_back(std::move(text));
        r.anomalyScore += weight;
    };

    // Digital signature state.
    if (r.invalidSignature || r.certDirInvalid) {
        add(L"Invalid digital signature / certificate table", 2);
    } else if (!r.hasCertificateDir) {
        add(L"Unsigned / missing certificate table", 1);
    }

    // Suspicious imports.
    if (r.suspiciousImportCount > 0) {
        int w = 1;
        if (r.injectionImportCount > 0) ++w;
        if (r.suspiciousImportCount >= 4) ++w;
        if (w > 3) w = 3;
        std::wstring names;
        size_t shown = std::min<size_t>(r.suspiciousImports.size(), 6);
        for (size_t i = 0; i < shown; ++i) {
            if (i) names += L", ";
            names += util::Widen(r.suspiciousImports[i]);
        }
        if (r.suspiciousImports.size() > shown) {
            names += L", +" + std::to_wstring(r.suspiciousImports.size() - shown) + L" more";
        }
        add(L"Suspicious imports (" + std::to_wstring(r.suspiciousImportCount) + L"): " + names, w);
    }

    if (r.rwxSection) {
        std::wstring names = RwxSectionNames(r);
        std::wstring text = L"RWX section";
        if (!names.empty()) text += L": " + names;
        add(text, 2);
    }

    if (r.highEntropy) {
        std::string bestName;
        double bestEntropy = 0.0;
        for (const auto& s : r.sections) {
            if (s.rawSize < kMinEntropySectionBytes) continue;
            if (s.entropy > bestEntropy) {
                bestEntropy = s.entropy;
                bestName = s.name;
            }
        }
        add(L"High entropy section " + util::Widen(bestName) + L" (" + FormatFixed2(bestEntropy) + L" > 7.2)", 1);
        if (r.highEntropySections >= 2) {
            add(L"Multiple high-entropy sections (" + std::to_wstring(r.highEntropySections) + L")", 1);
        }
    }

    // Packed hints: few imports + high entropy, multiple high-entropy sections, or overlay + few imports.
    const bool fewImports = r.importFuncCount <= 10;
    const bool packEntropyFewImports = r.highEntropy && fewImports;
    const bool packMultiEntropy = r.highEntropySections >= 2;
    const bool packOverlayFewImports = r.overlayLarge && fewImports;
    r.packedHints = packEntropyFewImports || packMultiEntropy || packOverlayFewImports;
    if (r.packedHints) {
        std::wstring why;
        if (packEntropyFewImports) why = L"high entropy + few imports";
        else if (packMultiEntropy) why = L"multiple high-entropy sections";
        else why = L"overlay + few imports";
        add(L"Packed hints: " + why, 1);
    }

    if (r.entryPointOutsideSections) {
        add(L"Entry point outside sections (RVA " + Hex32(r.entryPointRva) + L")", 2);
    }
    if (r.overlayLarge) {
        add(L"Overlay larger than 4 KB (" + std::to_wstring(r.overlayDataSize) + L" bytes)", 1);
    }
    if (r.overlayHasEmbeddedPe) {
        add(L"Embedded PE in overlay at file offset " + Hex64(r.embeddedPeOffset), 3);
    }
    if (r.sectionDataOutOfBounds) {
        add(L"Section raw data extends beyond end of file", 2);
    }
    if (r.sectionOverlapsHeaders) {
        add(L"Section raw data overlaps PE headers", 1);
    }
    if (r.sections.empty()) {
        add(L"PE has no sections", 2);
    }
    if (r.truncatedSections) {
        add(L"Section table truncated or oversized", 1);
    }
    if (r.importParseIssue) {
        add(L"Malformed import table entries", 1);
    }

    // A finding requires at least two anomaly entries (e.g. unsigned + suspicious imports),
    // except a validated embedded PE in the overlay which is sufficient on its own.
    r.highRiskCount = (int)r.anomalies.size();
    r.suspicious = r.highRiskCount >= 2 || r.overlayHasEmbeddedPe;
    if (!r.suspicious) r.severity = L"Info";
    else if (r.anomalyScore >= 3 || r.overlayHasEmbeddedPe) r.severity = L"High";
    else r.severity = L"Medium";
}

// ---------------------------------------------------------------------------
// WinVerifyTrust (offline: no revocation checks, cache-only URL retrieval)
// ---------------------------------------------------------------------------

LONG VerifyAuthenticodeFile(const std::wstring& path, DWORD& outCode) {
    outCode = 0;
    if (path.empty()) {
        outCode = (DWORD)TRUST_E_NOSIGNATURE;
        return TRUST_E_NOSIGNATURE;
    }
    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath = path.c_str();

    WINTRUST_DATA wd{};
    wd.cbStruct = sizeof(wd);
    wd.dwUIChoice = WTD_UI_NONE;
    wd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wd.dwUnionChoice = WTD_CHOICE_FILE;
    wd.pFile = &fileInfo;
    wd.dwStateAction = WTD_STATEACTION_VERIFY;
    wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

    // WINTRUST_ACTION_GENERIC_VERIFY_V2 {00AAC56B-CD44-11d0-8CC2-00C04FC295EE}
    static GUID kAction = { 0x00aac56b, 0xcd44, 0x11d0, { 0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };
    LONG hr = WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &kAction, &wd);
    outCode = (DWORD)hr;

    wd.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust((HWND)INVALID_HANDLE_VALUE, &kAction, &wd);
    return hr;
}

// ---------------------------------------------------------------------------
// File reading
// ---------------------------------------------------------------------------

bool ReadWholeFileBounded(const std::wstring& path, std::vector<uint8_t>& out, std::wstring& err) {
    out.clear();
    if (path.empty()) {
        err = L"empty path";
        return false;
    }
    // Never touch UNC/network paths. Allow extended-length local paths (\\?\C:\...).
    if (path.size() >= 2 && path[0] == L'\\' && path[1] == L'\\') {
        if (path.size() < 4 || (path[2] != L'?' && path[2] != L'.')) {
            err = L"network path skipped";
            return false;
        }
    }
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        err = L"open failed (error " + std::to_wstring(GetLastError()) + L")";
        return false;
    }
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0) {
        CloseHandle(h);
        err = L"empty file or unreadable size";
        return false;
    }
    if ((uint64_t)sz.QuadPart > kMaxAnalyzedFileBytes) {
        CloseHandle(h);
        err = L"file exceeds 64 MB limit";
        return false;
    }
    out.resize((size_t)sz.QuadPart);
    size_t total = 0;
    while (total < out.size()) {
        DWORD want = (DWORD)std::min<size_t>(out.size() - total, 1024u * 1024u);
        DWORD got = 0;
        if (!ReadFile(h, out.data() + total, want, &got, nullptr) || got == 0) break;
        total += got;
    }
    CloseHandle(h);
    if (total == 0) {
        out.clear();
        err = L"read failed";
        return false;
    }
    if (total < out.size()) out.resize(total);
    return true;
}

// ---------------------------------------------------------------------------
// Process / file scope helpers
// ---------------------------------------------------------------------------

struct ProcEntry {
    DWORD pid = 0;
    std::wstring name;
    std::wstring path;
};

struct ProcessFamilyDef {
    const wchar_t* label;
    const wchar_t* requiredGame; // nullptr => eligible only in full (All Games) scans
    std::vector<const wchar_t*> exactNames;
    std::vector<const wchar_t*> nameParts;
    std::vector<const wchar_t*> pathTokens;
};

const std::vector<ProcessFamilyDef>& ProcessFamilyDefs() {
    static const std::vector<ProcessFamilyDef> defs = {
        { L"FiveM", L"FiveM",
          { L"fivem.exe", L"fivem_roslauncher.exe", L"fivem_chromebrowser.exe", L"fivem_authbrowser.exe", L"fivem_launcher.exe" },
          {},
          { L"\\fivem\\", L"\\fivem.app\\", L"\\citizenfx\\" } },
        { L"RedM", L"RedM",
          { L"redm.exe", L"redm_launcher.exe", L"redm_roslauncher.exe", L"redm_chromebrowser.exe", L"redm_authbrowser.exe" },
          {},
          { L"\\redm\\", L"\\redm.app\\", L"\\citizenfx\\" } },
        { L"DayZ", L"DayZ",
          { L"dayz_x64.exe", L"dayz_be.exe", L"dayzserver_x64.exe", L"dayz.exe", L"dayzlauncher.exe" },
          { L"dayz" },
          { L"\\dayz\\", L"dayz_x64.exe" } },
        { L"SCUM", L"SCUM",
          { L"scum.exe", L"scumserver.exe", L"scum_dx11.exe", L"scum_launcher.exe" },
          { L"scum" },
          { L"\\scum\\", L"scum\\binaries" } },
        { L"Roblox", L"Roblox",
          { L"robloxplayerbeta.exe", L"robloxplayerlauncher.exe", L"robloxstudiobeta.exe", L"robloxplayerbeta_launcher.exe" },
          { L"roblox" },
          { L"\\roblox\\", L"robloxplayer", L"robloxstudio" } },
        { L"Rust", L"Rust",
          { L"rustclient.exe", L"rust.exe", L"rustdedicated.exe", L"rustlauncher.exe", L"rustclient_launcher.exe" },
          { L"rustclient", L"rustserver" },
          { L"\\rust\\", L"rustclient.exe" } },
        { L"Hytale", L"Hytale",
          { L"hytaleclient.exe", L"hytale.exe", L"hytalelauncher.exe" },
          { L"hytale" },
          { L"\\hytale\\", L"hytaleclient" } },
        { L"Bedrock", L"Minecraft",
          { L"minecraft.windows.exe", L"minecraftwindows.exe" },
          { L"minecraft.windows", L"minecraftwindows", L"minecraft bedrock" },
          { L"minecraft.windows", L"windowsapps\\microsoft.minecraftuwp", L"\\minecraft bedrock\\" } },
        { L"Minecraft", L"Minecraft",
          { L"javaw.exe", L"java.exe", L"minecraft.exe", L"minecraftlauncher.exe", L"minecraft.windows.exe" },
          { L"minecraft" },
          { L"\\.minecraft\\", L"\\minecraft\\", L"minecraftlauncher" } },
        { L"AltV", L"FiveM",
          { L"altv.exe", L"altv-launcher.exe", L"altv_launcher.exe" },
          { L"altv" },
          { L"\\altv\\", L"altv-launcher" } },
        { L"RageMP", L"FiveM",
          { L"ragemp_v.exe", L"ragemp.exe", L"ragemp_launcher.exe" },
          { L"ragemp" },
          { L"\\ragemp\\", L"ragemp_v" } },
        { L"SanAndreas", L"FiveM",
          { L"gta_sa.exe", L"gta-sa.exe", L"gta_sa_steam.exe", L"samp.exe", L"sa-mp.exe" },
          { L"gta_sa", L"gta-sa", L"sanandreas", L"san andreas", L"samp.exe" },
          { L"\\gta san andreas\\", L"gta_sa.exe", L"\\samp\\" } },
        { L"Cod", nullptr,
          { L"cod.exe", L"codmw.exe", L"codhq.exe", L"cod_hq.exe", L"modernwarfare.exe", L"warzone.exe" },
          { L"call of duty", L"callofduty", L"modernwarfare", L"modern warfare", L"blackops",
            L"black ops", L"warzone", L"codhq", L"cod_hq", L"codmw" },
          { L"\\call of duty\\", L"call of duty", L"modernwarfare", L"modern warfare", L"blackops", L"warzone" } },
        { L"FreeFire", nullptr,
          { L"freefire.exe", L"freefiremax.exe", L"garenafreefire.exe" },
          { L"freefire", L"free fire" },
          { L"\\free fire\\", L"freefire", L"garena\\free fire" } },
    };
    return defs;
}

std::vector<ProcEntry> SnapshotProcesses() {
    std::vector<ProcEntry> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            ProcEntry p;
            p.pid = pe.th32ProcessID;
            p.name = pe.szExeFile;
            if (p.pid != 0 && p.pid != GetCurrentProcessId()) {
                HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, p.pid);
                if (h) {
                    wchar_t buf[1024]{};
                    DWORD n = 1024;
                    if (QueryFullProcessImageNameW(h, 0, buf, &n)) p.path.assign(buf, n);
                    CloseHandle(h);
                }
            }
            out.push_back(std::move(p));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return out;
}

bool ProcessMatchesFamily(const ProcEntry& p, const ProcessFamilyDef& d) {
    std::wstring base = util::BaseName(p.path.empty() ? p.name : p.path);
    std::wstring bn = util::Lower(base);
    if (bn.empty()) bn = util::Lower(util::BaseName(p.name));
    for (auto n : d.exactNames) {
        if (bn == n) return true;
    }
    for (auto n : d.nameParts) {
        if (bn.find(n) != std::wstring::npos) return true;
    }
    if (!p.path.empty()) {
        std::wstring lp = util::Lower(p.path);
        for (auto t : d.pathTokens) {
            if (lp.find(t) != std::wstring::npos) return true;
        }
    }
    return false;
}

bool IsTrustedSecurityName(const std::wstring& text) {
    std::wstring low = util::Lower(text);
    static const wchar_t* allow[] = {
        L"eaanticheat", L"easyanticheat", L"battleye", L"beservice", L"vgk", L"vgc.exe",
        L"vanguard", L"riotclient", L"faceit", L"esea", L"gameguard", L"nprotect", L"xigncode",
        L"equ8", L"punkbuster", L"anticheat", L"anti-cheat", L"denuvo"
    };
    for (auto a : allow) {
        if (low.find(a) != std::wstring::npos) return true;
    }
    return false;
}

bool MatchSuspiciousFileNameToken(const std::wstring& basename, std::wstring& hit) {
    static const wchar_t* tokens[] = {
        L"xray", L"x-ray", L"freecam", L"free_cam", L"noclip", L"no_clip", L"aimbot", L"aim_bot",
        L"killaura", L"kill_aura", L"wallhack", L"wall_hack", L"autoclicker", L"auto_click", L"auto_clicker",
        L"triggerbot", L"silentaim", L"silent_aim", L"reach", L"bypass", L"inject", L"cheat", L"hacked", L"hack",
        L"executor", L"exploit", L"spoofer", L"modmenu", L"mod_menu", L"wurst", L"meteor", L"aristois",
        L"seppuku", L"salhack", L"krypton", L"asteria", L"bleachhack", L"rusherhack", L"rusher", L"jigsaw",
        L"sora", L"roccat", L"gameoverlay", L"nofall", L"flyhack", L"speedhack", L"esp_", L"_esp",
        L"liquidbounce", L"novoline", L"gamesense", L"fatality", L"neverlose", L"aimware", L"nixware",
        L"legendware", L"impactclient", L"impact client", L"future client", L"vape", L"horion", L"fullbright"
    };
    std::wstring low = util::Lower(basename);
    for (auto t : tokens) {
        if (low.find(t) != std::wstring::npos) {
            hit = t;
            return true;
        }
    }
    return false;
}

struct FileCandidate {
    std::wstring path;
    std::wstring token;
};

void CollectDirectoryCandidates(const std::wstring& root, int maxDepth, size_t visitBudget,
                                size_t& visited, std::set<std::wstring>& seen,
                                std::vector<FileCandidate>& out, size_t maxCandidates) {
    if (root.empty() || out.size() >= maxCandidates) return;
    if (!util::DirExists(root)) return;
    if (root.size() >= 2 && root[0] == L'\\' && root[1] == L'\\') return;

    struct Frame {
        std::wstring dir;
        int depth;
    };
    // Breadth-first so files closest to the root (most likely dropped artifacts) are
    // matched before the visit budget or candidate cap can be reached.
    std::deque<Frame> queue;
    queue.push_back(Frame{ root, 0 });
    while (!queue.empty() && out.size() < maxCandidates && visited < visitBudget) {
        Frame cur = std::move(queue.front());
        queue.pop_front();
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((cur.dir + L"\\*").c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if (visited >= visitBudget || out.size() >= maxCandidates) break;
            ++visited;
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                if (cur.depth < maxDepth) queue.push_back(Frame{ cur.dir + L"\\" + fd.cFileName, cur.depth + 1 });
                continue;
            }
            std::wstring ext = util::Lower(util::ExtLower(fd.cFileName));
            if (ext != L".exe" && ext != L".dll" && ext != L".sys") continue;
            if (IsTrustedSecurityName(fd.cFileName)) continue;
            // Boot-session policy: ignore executables not created/modified during this boot.
            if (!util::IsFileTimeSinceBoot(fd.ftLastWriteTime) && !util::IsFileTimeSinceBoot(fd.ftCreationTime)) continue;
            std::wstring token;
            if (!MatchSuspiciousFileNameToken(fd.cFileName, token)) continue;
            ULARGE_INTEGER sz{};
            sz.LowPart = fd.nFileSizeLow;
            sz.HighPart = fd.nFileSizeHigh;
            if (sz.QuadPart == 0 || sz.QuadPart > kMaxAnalyzedFileBytes) continue;
            std::wstring full = cur.dir + L"\\" + fd.cFileName;
            if (IsTrustedSecurityName(full)) continue;
            std::wstring key = util::Lower(full);
            if (!seen.insert(key).second) continue;
            FileCandidate fc;
            fc.path = std::move(full);
            fc.token = std::move(token);
            out.push_back(std::move(fc));
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
}

} // namespace

// ---------------------------------------------------------------------------
// Public single-file API
// ---------------------------------------------------------------------------

bool AnalyzePeBytes(const std::vector<uint8_t>& data, const std::wstring& path, PeReport& out) {
    out = PeReport{};
    out.path = path;
    if (!ParsePe(data, out)) return false;
    if (!out.hasCertificateDir) out.signatureStatus = L"Unsigned";
    else if (out.certDirInvalid) out.signatureStatus = L"Invalid";
    else out.signatureStatus = L"Unverified";
    EvaluateReport(out);
    return true;
}

bool AnalyzePeFile(const std::wstring& path, PeReport& out) {
    out = PeReport{};
    out.path = path;
    std::vector<uint8_t> data;
    std::wstring err;
    if (!ReadWholeFileBounded(path, data, err)) {
        out.error = util::Utf8(err);
        return false;
    }
    if (!ParsePe(data, out)) return false;

    if (!out.hasCertificateDir) {
        out.signatureStatus = L"Unsigned";
    } else if (out.certDirInvalid) {
        out.signatureStatus = L"Invalid";
    } else {
        out.signatureStatus = L"Unverified";
        if (!path.empty()) {
            DWORD code = 0;
            LONG hr = VerifyAuthenticodeFile(path, code);
            out.wvtChecked = true;
            out.signatureStatus = (hr == ERROR_SUCCESS) ? L"Signed" : L"Invalid";
        }
    }
    EvaluateReport(out);
    return true;
}

std::wstring FormatPeSummary(const PeReport& r) {
    if (!r.parsed) {
        return L"Not a valid PE: " + util::Widen(r.error.empty() ? std::string("parse failed") : r.error);
    }
    std::wstring out;
    out += r.is64 ? L"PE32+ " : L"PE32 ";
    out += MachineName(r.machine);
    out += r.isDll ? L" DLL" : L" EXE";
    out += L"; compiled " + FormatUtcTimestamp(r.timeDateStamp);
    out += L"; subsystem=" + SubsystemName(r.subsystem);
    out += L"; sections=" + std::to_wstring(r.sections.size());
    if (!r.sections.empty()) {
        out += L" (";
        size_t shown = std::min<size_t>(r.sections.size(), 10);
        for (size_t i = 0; i < shown; ++i) {
            if (i) out += L"/";
            out += util::Widen(r.sections[i].name);
        }
        if (r.sections.size() > shown) out += L"/...";
        out += L")";
    }
    out += L"; entropy_max=" + FormatFixed2(r.maxSectionEntropy);
    out += L"; overlay=" + std::to_wstring(r.overlayDataSize) + L"B";
    out += L"; signature=" + (r.signatureStatus.empty() ? std::wstring(L"Unsigned") : r.signatureStatus);
    out += L"; imphash=" + (r.imphash.empty() ? std::wstring(L"none") : util::Widen(r.imphash));
    out += L"; imports=" + std::to_wstring(r.importFuncCount) + L" (" + std::to_wstring(r.importDllCount) + L" DLL)";
    out += L"; suspicious_imports=" + std::to_wstring(r.suspiciousImportCount);
    if (!r.suspiciousImports.empty()) {
        out += L" [";
        size_t shown = std::min<size_t>(r.suspiciousImports.size(), 4);
        for (size_t i = 0; i < shown; ++i) {
            if (i) out += L", ";
            out += util::Widen(r.suspiciousImports[i]);
        }
        if (r.suspiciousImports.size() > shown) {
            out += L", +" + std::to_wstring(r.suspiciousImports.size() - shown) + L" more";
        }
        out += L"]";
    }
    if (r.anomalyScore > 0) out += L"; risk_score=" + std::to_wstring(r.anomalyScore);
    return out;
}

std::wstring FormatPeDetails(const PeReport& r) {
    if (!r.parsed) return FormatPeSummary(r);
    std::wstring out = FormatPeSummary(r);
    out += L"; entry=" + Hex32(r.entryPointRva);
    out += L"; imagebase=" + Hex64(r.imageBase);
    out += L"; rich=" + std::wstring(r.hasRichHeader ? L"yes" : L"no");
    if (r.certInOverlay) {
        out += L"; overlay_note=certificate table " + std::to_wstring(r.certSize) + L"B excluded from overlay";
    }
    out += L"; sections_detail=[";
    size_t shown = std::min<size_t>(r.sections.size(), 12);
    for (size_t i = 0; i < shown; ++i) {
        const auto& s = r.sections[i];
        if (i) out += L" | ";
        out += util::Widen(s.name);
        out += L" rva=" + Hex32(s.virtualAddress);
        out += L" vsize=" + Hex32(s.virtualSize);
        out += L" raw=" + Hex32(s.rawSize);
        out += L" ent=" + FormatFixed2(s.entropy);
        out += L" flags=" + SectionFlagsText(s);
    }
    if (r.sections.size() > shown) {
        out += L" | +" + std::to_wstring(r.sections.size() - shown) + L" more";
    }
    out += L"]";
    if (!r.importedDlls.empty()) {
        out += L"; dlls=[";
        size_t shownDlls = std::min<size_t>(r.importedDlls.size(), 10);
        for (size_t i = 0; i < shownDlls; ++i) {
            if (i) out += L", ";
            out += util::Widen(r.importedDlls[i]);
        }
        if (r.importedDlls.size() > shownDlls) {
            out += L", +" + std::to_wstring(r.importedDlls.size() - shownDlls) + L" more";
        }
        out += L"]";
    }
    if (!r.suspiciousImports.empty()) {
        out += L"; suspicious_api_detail=[";
        size_t shownSus = std::min<size_t>(r.suspiciousImports.size(), 16);
        for (size_t i = 0; i < shownSus; ++i) {
            if (i) out += L", ";
            out += util::Widen(r.suspiciousImports[i]);
        }
        if (r.suspiciousImports.size() > shownSus) {
            out += L", +" + std::to_wstring(r.suspiciousImports.size() - shownSus) + L" more";
        }
        out += L"]";
    }
    if (!r.anomalies.empty()) {
        out += L"; anomalies(" + std::to_wstring(r.anomalies.size()) + L", risk_score=" + std::to_wstring(r.anomalyScore) + L")=[";
        for (size_t i = 0; i < r.anomalies.size(); ++i) {
            if (i) out += L"; ";
            out += r.anomalies[i];
        }
        out += L"]";
    }
    return out;
}

// ---------------------------------------------------------------------------
// Bounded scan
// ---------------------------------------------------------------------------

ScanEvidence RunPeAnalysis(const std::vector<std::wstring>& selectedGames) {
    ScanEvidence evidence;

    std::set<std::wstring> seenActivity;
    std::set<std::wstring> seenFindings;

    auto addActivity = [&](const std::wstring& category, const std::wstring& name, const std::wstring& path,
                           const std::wstring& detail, const std::wstring& severity) {
        std::wstring key = util::Lower(category + L"|" + name + L"|" + path + L"|" + detail);
        if (!seenActivity.insert(key).second) return;
        ActivityItem a;
        a.category = category;
        a.name = name;
        a.path = path;
        a.detail = detail;
        a.severity = severity.empty() ? L"Info" : severity;
        a.timestamp = util::NowLocal();
        evidence.activity.push_back(std::move(a));
    };

    // Selected game resolution.
    bool explicitAll = selectedGames.empty();
    for (const auto& g : selectedGames) {
        if (util::IEquals(g, L"All Games")) explicitAll = true;
    }
    auto inSelected = [&](const std::wstring& game) {
        for (const auto& g : selectedGames) {
            if (util::IEquals(g, game)) return true;
        }
        return false;
    };
    bool allStandard = explicitAll;
    if (!allStandard) {
        allStandard = true;
        for (const auto& g : AllGameNames()) {
            if (!inSelected(g)) {
                allStandard = false;
                break;
            }
        }
    }
    auto isSelected = [&](const std::wstring& game) { return allStandard || inSelected(game); };

    size_t peImagesAnalyzed = 0;
    size_t peFilesAnalyzed = 0;
    size_t invalidSkipped = 0;
    std::set<std::wstring> analyzedPaths;

    auto analyzeTarget = [&](const std::wstring& path, const std::wstring& processName, bool isProcessImage,
                             const std::wstring& matchedToken) {
        PeReport report;
        if (!AnalyzePeFile(path, report)) {
            ++invalidSkipped;
            return false;
        }
        if (isProcessImage) ++peImagesAnalyzed;
        else ++peFilesAnalyzed;

        const std::wstring base = util::BaseName(path);
        const std::wstring summary = FormatPeSummary(report);
        const std::wstring details = FormatPeDetails(report);

        std::wstring actDetail;
        if (isProcessImage) {
            actDetail = L"Game process image";
            if (!processName.empty()) actDetail += L" (" + processName + L")";
            actDetail += L"; ";
            actDetail += summary;
        } else {
            actDetail = summary;
        }
        if (!matchedToken.empty()) actDetail += L"; filename token '" + matchedToken + L"'";

        const std::wstring actSeverity = (report.anomalyScore > 0) ? L"Medium" : L"Info";
        addActivity(L"PE", base, path, actDetail, actSeverity);

        if (report.suspicious) {
            std::wstring key = util::Lower(path);
            if (seenFindings.insert(key).second) {
                Finding f;
                f.game = L"All Games";
                f.category = L"PE Analysis";
                f.name = L"Suspicious PE: " + base;
                f.severity = report.severity;
                f.path = path;
                f.process = isProcessImage ? processName : L"";
                f.sha256 = util::Widen(util::Sha256File(path));
                std::wstring fdet = details;
                if (isProcessImage && !processName.empty()) {
                    fdet = L"Running game process image (" + processName + L"); " + fdet;
                }
                if (!matchedToken.empty()) fdet += L"; filename token matched '" + matchedToken + L"'";
                f.details = std::move(fdet);
                f.timestamp = util::NowLocal();
                evidence.findings.push_back(std::move(f));
            }
        }
        return true;
    };

    // 1) Game process images (up to 8 attempts, deduplicated by image path).
    struct ProcCandidate {
        ProcEntry proc;
        int priority = 1;
    };
    std::vector<ProcCandidate> procCandidates;
    {
        std::set<std::wstring> procSeen;
        std::vector<ProcEntry> procs = SnapshotProcesses();
        for (const auto& p : procs) {
            if (p.pid == 0 || p.pid == GetCurrentProcessId()) continue;
            if (p.path.empty()) continue;
            if (p.path.size() >= 2 && p.path[0] == L'\\' && p.path[1] == L'\\') {
                if (p.path.size() < 4 || (p.path[2] != L'?' && p.path[2] != L'.')) continue;
            }
            if (IsTrustedSecurityName(p.path) || IsTrustedSecurityName(util::BaseName(p.path))) continue;

            bool matched = false;
            for (const auto& d : ProcessFamilyDefs()) {
                bool eligible = allStandard;
                if (!eligible && d.requiredGame != nullptr) eligible = isSelected(d.requiredGame);
                if (!eligible) continue;
                if (ProcessMatchesFamily(p, d)) {
                    matched = true;
                    break;
                }
            }
            if (!matched) continue;

            std::wstring key = util::Lower(p.path);
            if (!procSeen.insert(key).second) continue;

            WIN32_FILE_ATTRIBUTE_DATA fad{};
            if (!GetFileAttributesExW(p.path.c_str(), GetFileExInfoStandard, &fad)) continue;
            ULARGE_INTEGER sz{};
            sz.LowPart = fad.nFileSizeLow;
            sz.HighPart = fad.nFileSizeHigh;
            if (sz.QuadPart == 0 || sz.QuadPart > kMaxAnalyzedFileBytes) continue;

            int priority = 1;
            std::wstring tok;
            std::wstring lp = util::Lower(p.path);
            bool badLoc = lp.find(L"\\temp\\") != std::wstring::npos ||
                          lp.find(L"\\downloads\\") != std::wstring::npos ||
                          lp.find(L"\\users\\public\\") != std::wstring::npos ||
                          lp.find(L"\\desktop\\") != std::wstring::npos;
            if (badLoc || MatchSuspiciousFileNameToken(util::BaseName(p.path), tok)) priority = 0;
            procCandidates.push_back(ProcCandidate{ p, priority });
        }
    }
    std::stable_sort(procCandidates.begin(), procCandidates.end(),
                     [](const ProcCandidate& a, const ProcCandidate& b) { return a.priority < b.priority; });
    {
        size_t attempts = 0;
        for (const auto& pc : procCandidates) {
            if (attempts >= kMaxProcessImages) break;
            std::wstring key = util::Lower(pc.proc.path);
            if (!analyzedPaths.insert(key).second) continue;
            ++attempts;
            analyzeTarget(pc.proc.path, pc.proc.name, true, L"");
        }
    }

    // 2) Suspicious-token executables in flagged locations.
    std::vector<FileCandidate> fileCandidates;
    {
        std::set<std::wstring> collectSeen = analyzedPaths;
        size_t visited = 0;
        auto collectRoot = [&](const std::wstring& root, int maxDepth, size_t budget) {
            if (fileCandidates.size() >= kMaxDirCandidates) return;
            if (root.empty()) return;
            if (root.size() >= 2 && root[0] == L'\\' && root[1] == L'\\') return;
            size_t limit = visited + budget;
            CollectDirectoryCandidates(root, maxDepth, limit, visited, collectSeen, fileCandidates, kMaxDirCandidates);
        };

        const std::wstring temp = util::GetEnv(L"TEMP").empty() ? (util::LocalAppData() + L"\\Temp") : util::GetEnv(L"TEMP");
        const std::wstring userProfile = util::GetEnv(L"USERPROFILE");
        const std::wstring appData = util::GetEnv(L"APPDATA");
        const std::wstring localAppData = util::LocalAppData();

        collectRoot(temp, 2, 50000);
        if (!userProfile.empty()) collectRoot(userProfile + L"\\Downloads", 2, 50000);
        if (isSelected(L"Minecraft") && !appData.empty()) {
            collectRoot(appData + L"\\.minecraft\\mods", 2, 20000);
            collectRoot(appData + L"\\.minecraft\\config", 2, 15000);
            collectRoot(appData + L"\\.minecraft\\versions", 4, 30000);
        }
        if (isSelected(L"FiveM") && !localAppData.empty()) {
            collectRoot(localAppData + L"\\FiveM\\FiveM.app\\plugins", 3, 15000);
        }
        if (isSelected(L"RedM") && !localAppData.empty()) {
            collectRoot(localAppData + L"\\RedM\\RedM.app\\plugins", 3, 15000);
        }
    }
    for (const auto& fc : fileCandidates) {
        if (peFilesAnalyzed >= kMaxFilesAnalyzed) break;
        std::wstring key = util::Lower(fc.path);
        if (analyzedPaths.count(key) != 0) continue;
        analyzeTarget(fc.path, L"", false, fc.token);
    }

    // 3) System summary activity.
    int highCount = 0;
    for (const auto& f : evidence.findings) {
        if (util::IEquals(f.severity, L"High")) ++highCount;
    }
    std::wstring sysDetail = L"Analyzed " + std::to_wstring(peFilesAnalyzed) + L" executable file(s) and " +
                             std::to_wstring(peImagesAnalyzed) + L" game process image(s); skipped " +
                             std::to_wstring(invalidSkipped) + L" non-PE/unreadable; findings: " +
                             std::to_wstring(evidence.findings.size());
    std::wstring sysSeverity = L"Info";
    if (!evidence.findings.empty()) sysSeverity = highCount > 0 ? L"High" : L"Medium";
    addActivity(L"System", L"PE Analyzer", L"", sysDetail, sysSeverity);

    return evidence;
}
