#include "disk_forensics.h"
#include "util.h"

#include <windows.h>
#include <winioctl.h>

#include <cstdint>
#include <cstring>
#include <cwchar>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

// Fallback definitions in case an older SDK does not expose these control codes.
#ifndef FSCTL_ENUM_USN_DATA
#define FSCTL_ENUM_USN_DATA CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 44, METHOD_NEITHER, FILE_ANY_ACCESS)
#endif
#ifndef FSCTL_GET_NTFS_VOLUME_DATA
#define FSCTL_GET_NTFS_VOLUME_DATA CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 25, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif

namespace {

// ---------------------------------------------------------------------------
// Limits and constants
// ---------------------------------------------------------------------------
constexpr wchar_t kVolumePath[] = L"\\\\.\\C:";
constexpr wchar_t kVolumeRoot[] = L"C:\\";
constexpr uint64_t kFrnMask = 0x0000FFFFFFFFFFFFULL; // low 48 bits = MFT record number
constexpr size_t kSuspiciousCap = 40;
constexpr size_t kMaxNameChars = 255;

// USN Journal enumeration.
constexpr DWORD kUsnBufferBytes = 1024 * 1024; // 1 MiB output buffer per FSCTL call
constexpr uint64_t kUsnRecordCap = 200000;     // hard cap on records examined
constexpr size_t kUsnMaxDepth = 12;            // parent-walk depth for path rebuild
constexpr DWORD kUsnMaxCalls = 4096;           // safety bound on DeviceIoControl calls

// Raw $MFT scan.
constexpr DWORD kMftChunkBytes = 4 * 1024 * 1024;       // 4 MiB sequential read chunks
constexpr uint64_t kMftMaxBytes = 112ULL * 1024 * 1024; // ~112 MiB read budget
constexpr size_t kMftRecordCap = 80000;                 // hard cap on MFT records
constexpr size_t kMftMaxDepth = 16;                     // parent-walk depth for path rebuild
constexpr size_t kMaxAttrsPerRecord = 512;

// MFT record flags.
constexpr uint16_t kRecordInUse = 0x0001;
constexpr uint16_t kRecordIsDirectory = 0x0002;

// Attribute type codes.
constexpr uint32_t kAttrStandardInformation = 0x10;
constexpr uint32_t kAttrFileName = 0x30;
constexpr uint32_t kAttrData = 0x80;
constexpr uint32_t kAttrEnd = 0xFFFFFFFFu;

// ---------------------------------------------------------------------------
// On-disk layouts (field access is done byte-wise through the helpers below)
// ---------------------------------------------------------------------------
struct MftEnumDataV0Raw {
    uint64_t StartFileReferenceNumber;
    int64_t LowUsn;
    int64_t HighUsn;
};
static_assert(sizeof(MftEnumDataV0Raw) == 24, "MFT_ENUM_DATA_V0 layout mismatch");

#pragma pack(push, 1)
struct NtfsVolumeDataRaw {
    int64_t VolumeSerialNumber;
    int64_t NumberSectors;
    int64_t TotalClusters;
    int64_t FreeClusters;
    int64_t TotalReserved;
    uint32_t BytesPerSector;
    uint32_t BytesPerCluster;
    uint32_t BytesPerFileRecordSegment;
    uint32_t ClustersPerFileRecordSegment;
    int64_t MftValidDataLength;
    int64_t MftStartLcn;
    int64_t Mft2StartLcn;
    int64_t MftZoneStart;
    int64_t MftZoneEnd;
};
#pragma pack(pop)
static_assert(sizeof(NtfsVolumeDataRaw) == 96, "NTFS_VOLUME_DATA_BUFFER layout mismatch");

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------
uint16_t Rd16(const uint8_t* p) {
    uint16_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

uint32_t Rd32(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

uint64_t Rd64(const uint8_t* p) {
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

void Wr16(uint8_t* p, uint16_t v) {
    std::memcpy(p, &v, sizeof(v));
}

std::wstring HexFixed(uint64_t value, int digits) {
    static const wchar_t kHex[] = L"0123456789ABCDEF";
    std::wstring s(static_cast<size_t>(digits), L'0');
    for (int i = digits - 1; i >= 0; --i) {
        s[static_cast<size_t>(i)] = kHex[static_cast<size_t>(value & 0xFULL)];
        value >>= 4;
    }
    return s;
}

std::wstring Hex32(uint32_t value) {
    return L"0x" + HexFixed(value, 8);
}

std::wstring Hex16(uint16_t value) {
    return L"0x" + HexFixed(value, 4);
}

std::wstring Win32ErrorText(DWORD err) {
    wchar_t* msg = nullptr;
    DWORD n = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
                                 FORMAT_MESSAGE_IGNORE_INSERTS,
                             nullptr, err, 0, reinterpret_cast<LPWSTR>(&msg), 0, nullptr);
    std::wstring text;
    if (n != 0 && msg != nullptr) {
        text.assign(msg, n);
        LocalFree(msg);
        while (!text.empty() &&
               (text.back() == L'\r' || text.back() == L'\n' || text.back() == L' ' ||
                text.back() == L'.')) {
            text.pop_back();
        }
    }
    if (text.empty()) text = L"Windows error";
    return text + L" (error " + std::to_wstring(err) + L")";
}

// Converts UTF-16LE on-disk bytes into a display-safe name. Control characters
// and path separators are neutralized so an untrusted name cannot break paths.
std::wstring ReadDiskName(const uint8_t* data, size_t byteLen) {
    size_t chars = byteLen / 2;
    if (chars > kMaxNameChars) chars = kMaxNameChars;
    std::wstring out;
    out.reserve(chars);
    for (size_t i = 0; i < chars; ++i) {
        wchar_t c = static_cast<wchar_t>(Rd16(data + i * 2));
        if (c == 0) break;
        if (c < 0x20 || c == 0x7F || c == L'\\' || c == L'/') c = L'_';
        out.push_back(c);
    }
    return out;
}

// ---------------------------------------------------------------------------
// Clean-room suspicious filename tokens
// ---------------------------------------------------------------------------
struct CheatToken {
    const wchar_t* text;
    bool high;
};

const std::vector<CheatToken>& CheatTokens() {
    static const std::vector<CheatToken> tokens = {
        // Core list.
        { L"xray", true },          { L"x-ray", true },          { L"freecam", false },
        { L"noclip", false },       { L"aimbot", true },         { L"killaura", true },
        { L"wallhack", true },      { L"autoclicker", true },    { L"inject", true },
        { L"cheat", true },         { L"hack", true },           { L"bypass", true },
        { L"executor", true },      { L"exploit", true },        { L"modmenu", true },
        { L"wurst", true },         { L"meteor", false },        { L"aristois", true },
        { L"seppuku", true },       { L"salhack", true },        { L"krypton", true },
        { L"asteria", true },       { L"bleachhack", true },     { L"rusherhack", true },
        { L"liquidbounce", true },  { L"novoline", true },       { L"gamesense", true },
        { L"fatality", true },      { L"neverlose", true },      { L"aimware", true },
        { L"nixware", true },       { L"legendware", true },     { L"impactclient", true },
        { L"future client", true }, { L"vape", true },           { L"horion", true },
        { L"fullbright", false },
        // Additional clean-room variants / closely related client names.
        { L"free_cam", false },     { L"no_clip", false },       { L"aim_bot", true },
        { L"kill_aura", true },     { L"wall_hack", true },      { L"auto_clicker", true },
        { L"auto_click", true },    { L"triggerbot", true },     { L"silentaim", true },
        { L"silent_aim", true },    { L"spoofer", true },        { L"nofall", true },
        { L"flyhack", true },       { L"speedhack", true },      { L"mod_menu", true },
        { L"futureclient", true },  { L"impact client", true },  { L"fdpclient", true },
        { L"dripclient", true },    { L"entropyclient", true },  { L"blazeclient", true },
    };
    return tokens;
}

bool IsKnownSecurityName(const std::wstring& lowerName) {
    return lowerName.find(L"anticheat") != std::wstring::npos ||
           lowerName.find(L"easyanticheat") != std::wstring::npos ||
           lowerName.find(L"battleye") != std::wstring::npos ||
           lowerName.find(L"anti-cheat") != std::wstring::npos ||
           lowerName.find(L"anti_cheat") != std::wstring::npos;
}

bool MatchSuspiciousName(const std::wstring& basename, std::wstring& matchedToken,
                         std::wstring& severity) {
    matchedToken.clear();
    severity.clear();
    if (basename.empty()) return false;
    std::wstring lower = util::Lower(basename);
    if (IsKnownSecurityName(lower)) return false;
    // Prefer the longest matching token so specific client names (e.g.
    // "rusherhack") are reported instead of their generic substring ("hack").
    const CheatToken* best = nullptr;
    size_t bestLen = 0;
    for (const auto& t : CheatTokens()) {
        const size_t len = std::wcslen(t.text);
        if (len <= bestLen) continue;
        if (lower.find(t.text) != std::wstring::npos) {
            best = &t;
            bestLen = len;
        }
    }
    if (best == nullptr) return false;
    matchedToken = best->text;
    severity = best->high ? L"High" : L"Medium";
    return true;
}

// ---------------------------------------------------------------------------
// Evidence builders
// ---------------------------------------------------------------------------
void AddSuspiciousEntry(ScanEvidence& ev, const std::wstring& category, const std::wstring& title,
                        const std::wstring& severity, const std::wstring& path,
                        const std::wstring& details) {
    const std::wstring ts = util::NowLocal();

    Finding f;
    f.game = L"All Games";
    f.category = category;
    f.name = title;
    f.severity = severity;
    f.path = path;
    f.details = details;
    f.timestamp = ts;
    ev.findings.push_back(std::move(f));

    ActivityItem a;
    a.category = category;
    a.name = title;
    a.path = path;
    a.detail = details;
    a.severity = severity;
    a.timestamp = ts;
    ev.activity.push_back(std::move(a));
}

void AddSystemActivity(ScanEvidence& ev, const std::wstring& name, const std::wstring& path,
                       const std::wstring& detail, const std::wstring& severity) {
    ActivityItem a;
    a.category = L"System";
    a.name = name;
    a.path = path;
    a.detail = detail;
    a.severity = severity;
    a.timestamp = util::NowLocal();
    ev.activity.push_back(std::move(a));
}

// ===========================================================================
// 1) USN Journal scan
// ===========================================================================
struct UsnNode {
    std::wstring name;
    uint64_t parent = 0;
    bool isDir = false;
};

struct UsnHit {
    uint64_t frn = 0;
    uint64_t parent = 0;
    std::wstring name;
    std::wstring token;
    std::wstring severity;
    uint32_t reason = 0;
    bool isDir = false;
};

struct UsnParsedRecord {
    uint64_t frn = 0;
    uint64_t parent = 0;
    uint32_t reason = 0;
    uint64_t timestamp = 0; // FILETIME from USN record TimeStamp
    std::wstring name;
    bool isDir = false;
};

enum class UsnParseResult {
    Ok,
    Invalid,
    UnsupportedVersion,
};

// Parses a single USN_RECORD_V2 or USN_RECORD_V3 from an untrusted buffer.
// All offsets/lengths are validated against recLen before any access.
UsnParseResult ParseUsnRecord(const uint8_t* rec, size_t recLen, UsnParsedRecord& out) {
    out = UsnParsedRecord{};
    if (rec == nullptr || recLen < 8) return UsnParseResult::Invalid;

    const uint16_t major = Rd16(rec + 4);
    if (major != 2 && major != 3) return UsnParseResult::UnsupportedVersion;

    const bool v2 = (major == 2);
    const size_t headerSize = v2 ? 60u : 76u;
    if (recLen < headerSize) return UsnParseResult::Invalid;

    // V2: FRN @8, parent @16, reason @40, attributes @52, nameLen @56, nameOff @58.
    // V3: FRN (128-bit) @8, parent (128-bit) @24, reason @56, attributes @68,
    //     nameLen @72, nameOff @74. The low 64 bits of the file IDs are used.
    const uint64_t frnRaw = Rd64(rec + 8);
    const uint64_t parentRaw = Rd64(rec + (v2 ? 16u : 24u));
    const uint64_t timestamp = Rd64(rec + (v2 ? 32u : 48u));
    const uint32_t reason = Rd32(rec + (v2 ? 40u : 56u));
    const uint32_t fileAttributes = Rd32(rec + (v2 ? 52u : 68u));
    const uint16_t nameLen = Rd16(rec + (v2 ? 56u : 72u));
    const uint16_t nameOff = Rd16(rec + (v2 ? 58u : 74u));

    if (nameLen == 0 || (nameLen & 1u) != 0) return UsnParseResult::Invalid;
    if (nameOff < headerSize) return UsnParseResult::Invalid;
    if (static_cast<size_t>(nameOff) > recLen) return UsnParseResult::Invalid;
    if (static_cast<size_t>(nameLen) > recLen - static_cast<size_t>(nameOff)) {
        return UsnParseResult::Invalid;
    }

    std::wstring name = ReadDiskName(rec + nameOff, nameLen);
    if (name.empty()) return UsnParseResult::Invalid;

    out.frn = frnRaw & kFrnMask;
    out.parent = parentRaw & kFrnMask;
    out.reason = reason;
    out.timestamp = timestamp;
    out.isDir = (fileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    out.name = std::move(name);
    return UsnParseResult::Ok;
}

// Rebuilds C:\...\name by walking parent FRNs up to 12 levels. Falls back to
// the basename alone when no parent link can be resolved. Root directory FRN 5
// (or a "." node) terminates the walk successfully.
std::wstring BuildUsnPath(const std::unordered_map<uint64_t, UsnNode>& nodes,
                          uint64_t parentFrn, const std::wstring& name) {
    const std::wstring* parts[kUsnMaxDepth]{};
    size_t partCount = 0;
    uint64_t visited[kUsnMaxDepth]{};
    size_t visitedCount = 0;
    bool atRoot = false;
    uint64_t cur = parentFrn;

    for (size_t level = 0; level < kUsnMaxDepth; ++level) {
        if (cur == 0) break;
        if (cur == 5) { // NTFS root directory
            atRoot = true;
            break;
        }
        bool seen = false;
        for (size_t i = 0; i < visitedCount; ++i) {
            if (visited[i] == cur) {
                seen = true;
                break;
            }
        }
        if (seen) break;
        visited[visitedCount++] = cur;

        auto it = nodes.find(cur);
        if (it == nodes.end()) break;
        const UsnNode& node = it->second;
        if (node.name.empty()) break;
        if (node.name == L".") {
            atRoot = true;
            break;
        }
        parts[partCount++] = &node.name;
        uint64_t next = node.parent;
        if (next == cur) break;
        cur = next;
    }

    if (partCount == 0 && !atRoot) return name; // fallback: basename only

    std::wstring path = kVolumeRoot;
    for (size_t i = partCount; i > 0; --i) {
        path += *parts[i - 1];
        path += L"\\";
    }
    path += name;
    return path;
}

void AddUsnSystemActivity(ScanEvidence& ev, const std::wstring& status, uint64_t recordsEnumerated,
                          uint64_t invalidRecords, uint64_t suspiciousMatched, size_t emitted,
                          bool hadError) {
    std::wstring detail = L"USN status: " + status +
                          L"; records enumerated: " + std::to_wstring(recordsEnumerated) +
                          L"; suspicious entries: " + std::to_wstring(suspiciousMatched);
    if (suspiciousMatched > emitted) {
        detail += L" (emitted " + std::to_wstring(emitted) + L")";
    }
    if (invalidRecords > 0) {
        detail += L"; invalid records skipped: " + std::to_wstring(invalidRecords);
    }
    AddSystemActivity(ev, L"USN Journal Scan", kVolumePath, detail, hadError ? L"Low" : L"Info");
}

void RunUsnJournalScan(ScanEvidence& ev) {
    HANDLE vol = CreateFileW(kVolumePath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             nullptr, OPEN_EXISTING, 0, nullptr);
    if (vol == INVALID_HANDLE_VALUE) {
        const DWORD err = GetLastError();
        AddUsnSystemActivity(ev, L"open failed: " + Win32ErrorText(err), 0, 0, 0, 0, true);
        return;
    }

    std::vector<uint8_t> buffer(kUsnBufferBytes);
    std::unordered_map<uint64_t, UsnNode> nodes;
    nodes.max_load_factor(0.8f);
    nodes.reserve(static_cast<size_t>(kUsnRecordCap) + 16);

    std::vector<UsnHit> hits;
    hits.reserve(kSuspiciousCap);

    MftEnumDataV0Raw input{};
    input.StartFileReferenceNumber = 0;
    input.LowUsn = 0;
    input.HighUsn = MAXLONGLONG;

    uint64_t recordsSeen = 0;
    uint64_t recordsEnumerated = 0;
    uint64_t invalidRecords = 0;
    uint64_t suspiciousMatched = 0;
    bool capReached = false;
    bool stop = false;
    bool hadError = false;
    std::wstring status;

    for (DWORD call = 0; call < kUsnMaxCalls && !stop; ++call) {
        DWORD bytesReturned = 0;
        const BOOL ok = DeviceIoControl(vol, FSCTL_ENUM_USN_DATA, &input,
                                        static_cast<DWORD>(sizeof(input)), buffer.data(),
                                        static_cast<DWORD>(buffer.size()), &bytesReturned,
                                        nullptr);
        if (!ok) {
            const DWORD err = GetLastError();
            if (err == ERROR_HANDLE_EOF) {
                status = L"end of USN journal reached (ERROR_HANDLE_EOF)";
            } else if (recordsEnumerated == 0) {
                status = L"FSCTL_ENUM_USN_DATA failed: " + Win32ErrorText(err);
                hadError = true;
            } else {
                status = L"enumeration stopped: " + Win32ErrorText(err);
                hadError = true;
            }
            break;
        }
        if (bytesReturned < sizeof(uint64_t) || bytesReturned > buffer.size()) {
            status = L"unexpected USN enumeration buffer size";
            hadError = true;
            break;
        }

        const uint64_t nextStart = Rd64(buffer.data());
        size_t offset = sizeof(uint64_t);
        size_t slotsInBuffer = 0;
        bool parseError = false;

        while (offset + 4 <= bytesReturned) {
            if (recordsSeen >= kUsnRecordCap) {
                capReached = true;
                stop = true;
                break;
            }
            const uint32_t recLen = Rd32(buffer.data() + offset);
            if (recLen < 8 || static_cast<size_t>(recLen) > bytesReturned - offset) {
                parseError = true;
                break;
            }
            ++recordsSeen;
            ++slotsInBuffer;

            UsnParsedRecord parsed;
            const UsnParseResult pr = ParseUsnRecord(buffer.data() + offset, recLen, parsed);
            if (pr == UsnParseResult::Ok) {
                ++recordsEnumerated;
                UsnNode& node = nodes[parsed.frn];
                node.name = parsed.name;
                node.parent = parsed.parent;
                node.isDir = parsed.isDir;

                std::wstring token;
                std::wstring severity;
                // Boot-session policy: only USN records with timestamps during this boot count.
                if (util::IsSinceBootFileTime(parsed.timestamp) &&
                    MatchSuspiciousName(parsed.name, token, severity)) {
                    ++suspiciousMatched;
                    if (hits.size() < kSuspiciousCap) {
                        UsnHit h;
                        h.frn = parsed.frn;
                        h.parent = parsed.parent;
                        h.name = parsed.name;
                        h.token = token;
                        h.severity = severity;
                        h.reason = parsed.reason;
                        h.isDir = parsed.isDir;
                        hits.push_back(std::move(h));
                    }
                }
            } else {
                ++invalidRecords;
            }
            offset += recLen;
        }

        if (stop) break;
        if (parseError) {
            status = L"malformed USN record encountered; enumeration stopped";
            hadError = true;
            break;
        }
        if (slotsInBuffer == 0) {
            status = L"end of USN journal reached (no records returned)";
            break;
        }
        if (nextStart == input.StartFileReferenceNumber) {
            status = L"end of USN journal reached (no cursor progress)";
            break;
        }
        input.StartFileReferenceNumber = nextStart;
    }

    CloseHandle(vol);

    if (capReached) {
        status = L"record cap reached (" + std::to_wstring(kUsnRecordCap) + L" records)";
    } else if (status.empty()) {
        status = L"stopped at enumeration call limit (" + std::to_wstring(kUsnMaxCalls) +
                 L" calls)";
    }

    for (const auto& hit : hits) {
        const std::wstring path = BuildUsnPath(nodes, hit.parent, hit.name);
        const std::wstring details = L"USN journal record matched '" + hit.token + L"' (reason " +
                                     Hex32(hit.reason) + L")";
        AddSuspiciousEntry(ev, L"USN", L"Suspicious USN Entry: " + hit.name, hit.severity, path,
                           details);
    }

    AddUsnSystemActivity(ev, status, recordsEnumerated, invalidRecords, suspiciousMatched,
                         hits.size(), hadError);
}

// ===========================================================================
// 2) NTFS MFT scan
// ===========================================================================
struct MftEntry {
    std::wstring name;
    uint64_t parent = 0;
    uint64_t size = 0;
    uint64_t timestamp = 0; // FILETIME from $STANDARD_INFORMATION
    bool hasName = false;
    bool inUse = false;
    bool isDir = false;
};

struct MftHit {
    uint64_t recordNumber = 0;
    std::wstring name;
    std::wstring token;
    std::wstring severity;
    uint64_t parent = 0;
    uint64_t size = 0;
    uint64_t timestamp = 0;
    uint16_t flags = 0;
    bool inUse = false;
    bool isDir = false;
};

struct MftParsedRecord {
    std::wstring name;
    uint64_t parent = 0;
    uint64_t size = 0;
    uint64_t timestamp = 0;
    uint16_t flags = 0;
    bool hasName = false;
    bool inUse = false;
    bool isDir = false;
    bool fixupFailed = false;
};

// Applies the NTFS update sequence array (USA) fixup to a raw FILE record.
// The USA lives in the record header (offset at +4, count at +6). The first
// word is the update sequence number (USN); every 512-byte sector's last two
// bytes must equal the USN and are then replaced with the original bytes
// stored in the USA.
bool ApplyUsaFixup(uint8_t* rec, size_t recSize) {
    if (recSize < 512) return false;
    const uint16_t usaOffset = Rd16(rec + 4);
    const uint16_t usaCount = Rd16(rec + 6);
    if (usaCount < 2) return false;
    const size_t sectors = static_cast<size_t>(usaCount - 1);
    if (sectors > recSize / 512) return false;
    const size_t usaBytes = static_cast<size_t>(usaCount) * 2;
    if (usaOffset < 42) return false;
    // Valid USA arrays sit right after the record header in the first sector.
    if (static_cast<size_t>(usaOffset) + usaBytes > 512) return false;
    if (static_cast<size_t>(usaOffset) + usaBytes > recSize) return false;

    const uint16_t usn = Rd16(rec + usaOffset);
    for (size_t i = 0; i < sectors; ++i) {
        const size_t pos = (i + 1) * 512 - 2;
        if (pos + 2 > recSize) return false;
        if (Rd16(rec + pos) != usn) return false; // torn or corrupt record
        Wr16(rec + pos, Rd16(rec + usaOffset + 2 * (i + 1)));
    }
    return true;
}

// Parses one raw $MFT record in place (after USA fixup). Returns true for a
// structurally valid "FILE" record; out.hasName tells whether a usable
// $FILE_NAME was found. All disk fields are bounds-checked.
bool ParseMftRecord(uint8_t* rec, size_t recSize, MftParsedRecord& out) {
    out = MftParsedRecord{};
    if (rec == nullptr || recSize < 512) {
        out.fixupFailed = true;
        return false;
    }
    if (std::memcmp(rec, "FILE", 4) != 0) return false;
    if (!ApplyUsaFixup(rec, recSize)) {
        out.fixupFailed = true;
        return false;
    }

    const uint16_t flags = Rd16(rec + 0x16);
    const uint16_t firstAttr = Rd16(rec + 0x14);
    const uint32_t usedSize = Rd32(rec + 0x18);
    out.flags = flags;
    out.inUse = (flags & kRecordInUse) != 0;
    out.isDir = (flags & kRecordIsDirectory) != 0;

    if (firstAttr < 42 || static_cast<size_t>(firstAttr) > recSize) return true;

    size_t limit = recSize;
    if (usedSize >= static_cast<uint32_t>(firstAttr) && usedSize <= recSize) {
        limit = usedSize;
    }

    bool haveName = false;
    int bestRank = 100;
    std::wstring bestName;
    uint64_t bestParent = 0;
    uint64_t bestFnRealSize = 0;
    uint64_t bestFnTime = 0;

    uint64_t siTime = 0;
    bool haveDataSize = false;
    uint64_t dataSize = 0;

    size_t off = firstAttr;
    for (size_t iter = 0; iter < kMaxAttrsPerRecord && off + 4 <= limit; ++iter) {
        const uint32_t type = Rd32(rec + off);
        if (type == kAttrEnd) break;
        if (off + 16 > limit) break;

        const uint8_t* attr = rec + off;
        const uint32_t attrLen = Rd32(attr + 4);
        if (attrLen < 16 || static_cast<size_t>(attrLen) > limit - off) break;

        const uint8_t nonResident = attr[8];
        const uint8_t attrNameLen = attr[9];

        if (type == kAttrStandardInformation && nonResident == 0 && attrLen >= 24) {
            const uint32_t valLen = Rd32(attr + 16);
            const uint16_t valOff = Rd16(attr + 20);
            if (valOff >= 24 && static_cast<size_t>(valOff) <= attrLen &&
                static_cast<size_t>(valLen) <= static_cast<size_t>(attrLen) - valOff &&
                valLen >= 16) {
                const uint64_t created = Rd64(attr + valOff);
                const uint64_t modified = Rd64(attr + valOff + 8);
                siTime = modified != 0 ? modified : created;
            }
        } else if (type == kAttrFileName && nonResident == 0 && attrLen >= 24) {
            const uint32_t valLen = Rd32(attr + 16);
            const uint16_t valOff = Rd16(attr + 20);
            if (valOff >= 24 && static_cast<size_t>(valOff) <= attrLen &&
                static_cast<size_t>(valLen) <= static_cast<size_t>(attrLen) - valOff &&
                valLen >= 66) {
                const uint8_t* v = attr + valOff;
                const uint8_t fnNameLen = v[64];
                const uint8_t fnNs = v[65];
                const uint32_t need = 66u + static_cast<uint32_t>(fnNameLen) * 2u;
                if (fnNameLen > 0 && need <= valLen) {
                    // Prefer Win32 names over pure DOS 8.3 names when both exist.
                    int rank = 4;
                    switch (fnNs) {
                        case 3: rank = 0; break; // Win32 & DOS
                        case 1: rank = 1; break; // Win32
                        case 0: rank = 2; break; // POSIX
                        case 2: rank = 3; break; // DOS 8.3
                        default: rank = 4; break;
                    }
                    if (!haveName || rank < bestRank) {
                        std::wstring nm =
                            ReadDiskName(v + 66, static_cast<size_t>(fnNameLen) * 2);
                        if (!nm.empty()) {
                            haveName = true;
                            bestRank = rank;
                            bestName = std::move(nm);
                            bestParent = Rd64(v) & kFrnMask;
                            bestFnRealSize = Rd64(v + 48);
                            const uint64_t fnCreated = Rd64(v + 8);
                            const uint64_t fnModified = Rd64(v + 16);
                            bestFnTime = fnModified != 0 ? fnModified : fnCreated;
                        }
                    }
                }
            }
        } else if (type == kAttrData && attrNameLen == 0) {
            // Unnamed $DATA stream carries the file's logical size.
            if (nonResident == 0) {
                if (attrLen >= 24) {
                    const uint32_t valLen = Rd32(attr + 16);
                    const uint16_t valOff = Rd16(attr + 20);
                    if (valOff >= 24 && static_cast<size_t>(valOff) <= attrLen &&
                        static_cast<size_t>(valLen) <= static_cast<size_t>(attrLen) - valOff) {
                        haveDataSize = true;
                        dataSize = valLen;
                    }
                }
            } else if (attrLen >= 56) {
                // Non-resident header: RealSize is at attribute offset +48.
                haveDataSize = true;
                dataSize = Rd64(attr + 48);
            }
        }

        off += attrLen;
    }

    if (haveName) {
        out.hasName = true;
        out.name = std::move(bestName);
        out.parent = bestParent;
        out.size = haveDataSize ? dataSize : (out.isDir ? 0ULL : bestFnRealSize);
        const uint64_t ts = siTime != 0 ? siTime : bestFnTime;
        out.timestamp = ts;
    }
    return true;
}

// Rebuilds C:\...\name by walking parent records up to 16 levels. Falls back
// to "\$MFT\<name>" when no parent link can be resolved.
std::wstring BuildMftPath(const std::vector<MftEntry>& entries, uint64_t parentFrn,
                          const std::wstring& name) {
    const std::wstring* parts[kMftMaxDepth]{};
    size_t partCount = 0;
    uint64_t visited[kMftMaxDepth]{};
    size_t visitedCount = 0;
    bool atRoot = false;
    uint64_t cur = parentFrn;

    for (size_t level = 0; level < kMftMaxDepth; ++level) {
        if (cur == 0) break;
        if (cur == 5) { // NTFS root directory
            atRoot = true;
            break;
        }
        bool seen = false;
        for (size_t i = 0; i < visitedCount; ++i) {
            if (visited[i] == cur) {
                seen = true;
                break;
            }
        }
        if (seen) break;
        visited[visitedCount++] = cur;

        if (cur >= entries.size()) break;
        const MftEntry& entry = entries[static_cast<size_t>(cur)];
        if (!entry.hasName || entry.name.empty()) break;
        if (entry.name == L".") {
            atRoot = true;
            break;
        }
        parts[partCount++] = &entry.name;
        const uint64_t next = entry.parent;
        if (next == cur) break;
        cur = next;
    }

    if (partCount == 0 && !atRoot) return L"\\$MFT\\" + name;

    std::wstring path = kVolumeRoot;
    for (size_t i = partCount; i > 0; --i) {
        path += *parts[i - 1];
        path += L"\\";
    }
    path += name;
    return path;
}

void AddMftFailure(ScanEvidence& ev, const std::wstring& why) {
    AddSystemActivity(ev, L"NTFS MFT Scan", kVolumePath,
                      L"MFT status: " + why + L"; records parsed: 0; bytes read: 0", L"Low");
}

void RunMftScan(ScanEvidence& ev) {
    HANDLE vol = CreateFileW(kVolumePath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             nullptr, OPEN_EXISTING, 0, nullptr);
    if (vol == INVALID_HANDLE_VALUE) {
        AddMftFailure(ev, L"open failed: " + Win32ErrorText(GetLastError()));
        return;
    }

    NtfsVolumeDataRaw volData{};
    DWORD returned = 0;
    if (!DeviceIoControl(vol, FSCTL_GET_NTFS_VOLUME_DATA, nullptr, 0, &volData,
                         static_cast<DWORD>(sizeof(volData)), &returned, nullptr)) {
        const DWORD err = GetLastError();
        CloseHandle(vol);
        AddMftFailure(ev, L"FSCTL_GET_NTFS_VOLUME_DATA failed: " + Win32ErrorText(err));
        return;
    }

    const uint32_t bytesPerCluster = volData.BytesPerCluster;
    uint32_t recordSize = volData.BytesPerFileRecordSegment;
    std::wstring error;
    if (bytesPerCluster < 512 || bytesPerCluster > (16u * 1024u * 1024u) ||
        (bytesPerCluster & (bytesPerCluster - 1u)) != 0) {
        error = L"invalid BytesPerCluster in volume data";
    } else if (recordSize == 0) {
        recordSize = 1024; // defensive fallback; MFT records are 512-byte multiples
    } else if (recordSize < 512 || recordSize > 65536 || (recordSize % 512) != 0) {
        error = L"invalid BytesPerFileRecordSegment in volume data";
    }
    if (error.empty() && volData.MftStartLcn < 0) {
        error = L"invalid MftStartLcn in volume data";
    }
    uint64_t startOffset = 0;
    if (error.empty()) {
        const uint64_t lcn = static_cast<uint64_t>(volData.MftStartLcn);
        if (lcn > UINT64_MAX / static_cast<uint64_t>(bytesPerCluster)) {
            error = L"MftStartLcn offset overflow";
        } else {
            startOffset = lcn * static_cast<uint64_t>(bytesPerCluster);
        }
    }
    if (!error.empty()) {
        CloseHandle(vol);
        AddMftFailure(ev, error);
        return;
    }

    uint64_t recordCap = kMftRecordCap;
    const uint64_t byBytes = kMftMaxBytes / recordSize;
    if (byBytes < recordCap) recordCap = byBytes;
    bool limitedByValidData = false;
    if (volData.MftValidDataLength > 0) {
        const uint64_t byValid = static_cast<uint64_t>(volData.MftValidDataLength) / recordSize;
        if (byValid > 0 && byValid < recordCap) {
            recordCap = byValid;
            limitedByValidData = true;
        }
    }
    if (recordCap == 0) {
        CloseHandle(vol);
        AddMftFailure(ev, L"no readable $MFT records within scan limits");
        return;
    }

    const uint32_t recordsPerChunk = kMftChunkBytes / recordSize;
    const uint32_t chunkBytes = recordsPerChunk * recordSize;
    std::vector<uint8_t> chunk(chunkBytes);
    std::vector<MftEntry> entries;
    entries.resize(static_cast<size_t>(recordCap));
    std::vector<MftHit> hits;
    hits.reserve(kSuspiciousCap);

    uint64_t recordsExamined = 0;
    uint64_t recordsParsed = 0;
    uint64_t bytesReadTotal = 0;
    uint64_t suspiciousMatched = 0;
    uint64_t nonFileRecords = 0;
    uint64_t fixupFailures = 0;
    bool hadError = false;
    std::wstring status;

    while (recordsExamined < recordCap) {
        const uint64_t remaining = recordCap - recordsExamined;
        const uint32_t recsThisChunk = remaining < static_cast<uint64_t>(recordsPerChunk)
                                           ? static_cast<uint32_t>(remaining)
                                           : recordsPerChunk;
        // Raw volume reads must be sector aligned. Round the request up to a
        // 4 KiB boundary (chunkBytes is always a 4 MiB multiple of it) so the
        // final partial chunk also works on 4Kn volumes.
        const DWORD wantRecordsBytes = recsThisChunk * recordSize;
        DWORD want = (wantRecordsBytes + 4095u) & ~4095u;
        if (want > chunkBytes) want = chunkBytes;
        const uint64_t fileOffset =
            startOffset + recordsExamined * static_cast<uint64_t>(recordSize);
        if (fileOffset < startOffset || fileOffset > 0x7FFFFFFFFFFFFFFFULL) {
            status = L"$MFT offset out of range";
            hadError = true;
            break;
        }

        LARGE_INTEGER li{};
        li.QuadPart = static_cast<LONGLONG>(fileOffset);
        if (!SetFilePointerEx(vol, li, nullptr, FILE_BEGIN)) {
            status = L"$MFT seek failed: " + Win32ErrorText(GetLastError());
            hadError = true;
            break;
        }
        DWORD got = 0;
        if (!ReadFile(vol, chunk.data(), want, &got, nullptr)) {
            const DWORD err = GetLastError();
            status = L"$MFT read failed at offset " + std::to_wstring(fileOffset) + L": " +
                     Win32ErrorText(err);
            hadError = true;
            break;
        }
        if (got == 0) {
            status = L"end of readable $MFT data";
            break;
        }
        if (got > want) got = want;
        bytesReadTotal += got;
        const uint32_t complete = got / recordSize;

        uint32_t processed = 0;
        for (; processed < complete && processed < recsThisChunk; ++processed) {
            const uint64_t recIndex = recordsExamined + processed;
            uint8_t* rec = chunk.data() + static_cast<size_t>(processed) * recordSize;
            MftParsedRecord parsed;
            if (!ParseMftRecord(rec, recordSize, parsed)) {
                if (parsed.fixupFailed) {
                    ++fixupFailures;
                } else {
                    ++nonFileRecords;
                }
                continue;
            }
            ++recordsParsed;
            if (!parsed.hasName) continue;

            MftEntry& entry = entries[static_cast<size_t>(recIndex)];
            entry.name = parsed.name;
            entry.parent = parsed.parent;
            entry.size = parsed.size;
            entry.timestamp = parsed.timestamp;
            entry.hasName = true;
            entry.inUse = parsed.inUse;
            entry.isDir = parsed.isDir;

            std::wstring token;
            std::wstring severity;
            // Boot-session policy: only MFT entries modified/created during this boot count.
            if (util::IsSinceBootFileTime(parsed.timestamp) &&
                MatchSuspiciousName(parsed.name, token, severity)) {
                ++suspiciousMatched;
                if (hits.size() < kSuspiciousCap) {
                    MftHit h;
                    h.recordNumber = recIndex;
                    h.name = parsed.name;
                    h.token = token;
                    h.severity = severity;
                    h.parent = parsed.parent;
                    h.size = parsed.size;
                    h.timestamp = parsed.timestamp;
                    h.flags = parsed.flags;
                    h.inUse = parsed.inUse;
                    h.isDir = parsed.isDir;
                    hits.push_back(std::move(h));
                }
            }
        }

        recordsExamined += processed;
        if (processed < recsThisChunk) {
            status = L"short read; reached end of readable $MFT data";
            break;
        }
    }

    CloseHandle(vol);

    if (status.empty()) {
        if (recordsExamined >= recordCap) {
            if (limitedByValidData) {
                status = L"reached end of $MFT valid data (" +
                         std::to_wstring(recordsExamined) + L" records)";
            } else {
                status = L"scan cap reached (" + std::to_wstring(recordsExamined) +
                         L" records)";
            }
        } else {
            status = L"completed";
        }
    }

    for (const auto& hit : hits) {
        const std::wstring path = BuildMftPath(entries, hit.parent, hit.name);
        const std::wstring details = L"MFT record #" + std::to_wstring(hit.recordNumber) +
                                     L" matched '" + hit.token + L"' (flags " + Hex16(hit.flags) +
                                     (hit.inUse ? L", in-use" : L", deleted") +
                                     (hit.isDir ? L", directory" : L", file") + L", size " +
                                     std::to_wstring(hit.size) + L" bytes)";
        AddSuspiciousEntry(ev, L"MFT", L"Suspicious MFT Record: " + hit.name, hit.severity, path,
                           details);
    }

    std::wstring detail = L"MFT status: " + status +
                          L"; records parsed: " + std::to_wstring(recordsParsed) +
                          L"; bytes read: " + std::to_wstring(bytesReadTotal) +
                          L"; suspicious entries: " + std::to_wstring(suspiciousMatched);
    if (suspiciousMatched > hits.size()) {
        detail += L" (emitted " + std::to_wstring(hits.size()) + L")";
    }
    if (fixupFailures > 0) {
        detail += L"; fixup failures: " + std::to_wstring(fixupFailures);
    }
    if (nonFileRecords > 0) {
        detail += L"; non-FILE records: " + std::to_wstring(nonFileRecords);
    }
    AddSystemActivity(ev, L"NTFS MFT Scan", kVolumePath, detail, hadError ? L"Low" : L"Info");
}

} // namespace

ScanEvidence RunDiskForensics(const std::vector<std::wstring>& selectedGames) {
    // Disk-wide artifacts are attributed to "All Games" (like other cross-game
    // scanners) so they stay visible regardless of the selected game subset.
    (void)selectedGames;

    ScanEvidence evidence;
    evidence.findings.reserve(kSuspiciousCap * 2);
    evidence.activity.reserve(kSuspiciousCap * 3);

    RunUsnJournalScan(evidence);
    RunMftScan(evidence);
    return evidence;
}
