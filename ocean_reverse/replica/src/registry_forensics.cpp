#include "registry_forensics.h"
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <set>
#include <string>
#include <vector>

// Offline, read-only forensic checks:
//   A) Minimal Windows registry hive (regf) reader (hbin cells, nk/vk, lf/lh/li/ri, db).
//   B) Structured Amcache.hve scan (Root\InventoryApplicationFile).
//   C) Offline SYSTEM hive checks (USBSTOR history, Services with suspicious ImagePath/name).
//   D) SRUM/ESE (SRUDB.dat) bounded printable string heuristics.
// Everything is local-only, bounded, and defensive against malformed input.

namespace {

const wchar_t* const kAllGames = L"All Games";

// ---------------------------------------------------------------------------
// Small shared helpers
// ---------------------------------------------------------------------------

std::wstring TruncateText(const std::wstring& s, size_t maxLen) {
    if (s.size() <= maxLen) return s;
    return s.substr(0, maxLen) + L"...";
}

std::wstring WinErrStatus(DWORD err) {
    switch (err) {
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
    case ERROR_INVALID_NAME:
        return L"not found";
    case ERROR_ACCESS_DENIED:
        return L"access denied";
    case ERROR_SHARING_VIOLATION:
    case ERROR_LOCK_VIOLATION:
        return L"file locked";
    default:
        return L"error " + std::to_wstring((unsigned long)err);
    }
}

std::wstring GetSystemRootDir() {
    std::wstring root = util::GetEnv(L"SystemRoot");
    if (root.empty()) root = L"C:\\Windows";
    while (root.size() > 3 && (root.back() == L'\\' || root.back() == L'/')) root.pop_back();
    return root;
}

// ---------------------------------------------------------------------------
// Bounded local file reader (read-only, shared access so live hives/DBs work)
// ---------------------------------------------------------------------------

struct BoundedFile {
    bool opened = false;
    DWORD openErr = 0;
    DWORD readErr = 0;
    bool sizeKnown = false;
    uint64_t fileSize = 0;
    size_t bytesRead = 0;
    bool truncated = false; // read cap reached, or oversized file rejected
    bool oversized = false;
    std::vector<uint8_t> data;
};

BoundedFile ReadBoundedFile(const std::wstring& path, uint64_t maxBytes, bool rejectOversize) {
    BoundedFile r;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        r.openErr = GetLastError();
        return r;
    }
    r.opened = true;
    LARGE_INTEGER sz{};
    if (GetFileSizeEx(h, &sz) && sz.QuadPart >= 0) {
        r.sizeKnown = true;
        r.fileSize = (uint64_t)sz.QuadPart;
    }
    if (rejectOversize && r.sizeKnown && r.fileSize > maxBytes) {
        r.oversized = true;
        r.truncated = true;
        CloseHandle(h);
        return r;
    }
    uint64_t want = maxBytes;
    if (r.sizeKnown) want = (std::min)(r.fileSize, maxBytes);
    if (want > (uint64_t)0x7FFFFFFF) want = 0x7FFFFFFF; // hard sanity cap; callers use far smaller limits
    if (want > 0) {
        r.data.resize((size_t)want);
        size_t got = 0;
        while (got < r.data.size()) {
            uint64_t left = (uint64_t)(r.data.size() - got);
            DWORD chunk = (DWORD)(std::min)(left, (uint64_t)(16u * 1024u * 1024u));
            DWORD rd = 0;
            if (!ReadFile(h, r.data.data() + got, chunk, &rd, nullptr)) {
                r.readErr = GetLastError();
                break;
            }
            if (rd == 0) break;
            got += rd;
        }
        r.data.resize(got);
        r.bytesRead = got;
        if (r.sizeKnown) {
            if ((uint64_t)got < r.fileSize && r.readErr == 0) r.fileSize = got; // shrank while reading
            if (r.fileSize > maxBytes) r.truncated = true;
        } else {
            r.fileSize = got;
            if ((uint64_t)got >= maxBytes) r.truncated = true;
        }
    } else {
        r.bytesRead = 0;
    }
    CloseHandle(h);
    return r;
}

// ---------------------------------------------------------------------------
// Evidence collector (same shape/conventions as scanner.cpp's Collector)
// ---------------------------------------------------------------------------

struct EvidenceCollector {
    std::vector<Finding> findings;
    std::vector<ActivityItem> activity;
    std::set<std::wstring> seenFindings;
    std::set<std::wstring> seenActivity;
    size_t findingLimit = 200;
    size_t activityLimit = 512;

    void Add(const std::wstring& game, const std::wstring& category, const std::wstring& name,
             const std::wstring& severity, const std::wstring& path, const std::wstring& details) {
        if (findings.size() >= findingLimit) return;
        std::wstring key = util::Lower(game + L"|" + category + L"|" + name + L"|" + path);
        if (!seenFindings.insert(key).second) return;
        Finding f;
        f.game = game;
        f.category = category;
        f.name = name;
        f.severity = severity;
        f.path = path;
        f.details = details;
        f.timestamp = util::NowLocal();
        findings.push_back(std::move(f));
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

// ---------------------------------------------------------------------------
// Suspicious-token lists (ASCII only; matched against lower-cased text)
// ---------------------------------------------------------------------------

struct NameToken {
    const wchar_t* text;
    bool high;
};

// Same token list as requested: xray ... fullbright.
// High = strong cheat-tool/client indicator, false = weaker/dual-use term (Medium).
const NameToken kNameTokens[] = {
    { L"xray", true },          { L"x-ray", true },        { L"freecam", false },
    { L"noclip", false },       { L"aimbot", true },       { L"killaura", true },
    { L"wallhack", true },      { L"autoclicker", true },  { L"inject", true },
    { L"cheat", true },         { L"hack", true },         { L"bypass", true },
    { L"executor", true },      { L"exploit", true },      { L"modmenu", true },
    { L"wurst", true },         { L"meteor", false },      { L"aristois", true },
    { L"seppuku", true },       { L"salhack", true },      { L"krypton", true },
    { L"asteria", true },       { L"bleachhack", true },   { L"rusherhack", true },
    { L"liquidbounce", true },  { L"novoline", true },     { L"gamesense", true },
    { L"fatality", true },      { L"neverlose", true },    { L"aimware", true },
    { L"nixware", true },       { L"legendware", true },   { L"impactclient", true },
    { L"future client", true }, { L"vape", true },         { L"horion", true },
    { L"fullbright", false },
};

bool IsTrustedSecurityName(const std::wstring& lower) {
    static const wchar_t* const allow[] = { L"anticheat", L"easyanticheat", L"battleye", L"anti-cheat" };
    for (const wchar_t* a : allow) {
        if (lower.find(a) != std::wstring::npos) return true;
    }
    return false;
}

bool MatchNameToken(const std::wstring& lowerText, std::wstring& hit, bool& high) {
    for (const auto& t : kNameTokens) {
        if (lowerText.find(t.text) != std::wstring::npos) {
            hit = t.text;
            high = t.high;
            return true;
        }
    }
    return false;
}

struct NetToken {
    const wchar_t* text;
    bool high;
};

// Suspicious network indicators: webhook/exfil hosts, raw-file paste hosts,
// tunneling relays, and common cheat-distribution/community invite patterns.
const NetToken kNetTokens[] = {
    { L"discord.com/api/webhooks", true },
    { L"discordapp.com/api/webhooks", true },
    { L"/api/webhooks/", true },
    { L"pastebin.com", true },
    { L"raw.githubusercontent.com", true },
    { L"raw.github.com", true },
    { L"githubusercontent.com", true },
    { L"ngrok.io", true },
    { L"ngrok-free.app", true },
    { L"ngrok.app", true },
    { L"webhook.site", true },
    { L"transfer.sh", true },
    { L"requestbin", true },
    { L"trycloudflare.com", true },
    { L"paste.ee", false },
    { L"hastebin.com", false },
    { L"pipedream.net", false },
    { L"anonfiles.com", false },
    { L"gofile.io", false },
    { L"mega.nz", false },
    { L"mediafire.com", false },
    { L"dropbox.com", false },
    { L"t.me/", false },
    { L"telegram.me", false },
    { L"discord.gg/", false },
    { L"discord.com/invite/", false },
    { L"bit.ly", false },
    { L"tinyurl.com", false },
    { L"catbox.moe", false },
    { L"file.io", false },
    { L"0x0.st", false },
    { L"temp.sh", false },
    { L"bashupload.com", false },
    { L"cdn.discordapp.com/attachments", false },
    { L"linkvertise", false },
    { L"work.ink", false },
    { L"loot-link", false },
    { L"/raw/main/", false },
    { L"/raw/master/", false },
};

bool MatchNetworkToken(const std::wstring& lowerText, std::wstring& hit, bool& high) {
    for (const auto& t : kNetTokens) {
        if (lowerText.find(t.text) != std::wstring::npos) {
            hit = t.text;
            high = t.high;
            return true;
        }
    }
    return false;
}

// ---------------------------------------------------------------------------
// A) Minimal Windows registry hive (regf) reader
// ---------------------------------------------------------------------------

uint16_t RdU16(const uint8_t* p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

uint32_t RdU32(const uint8_t* p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

std::wstring DecodeHiveName(const uint8_t* p, size_t chars, bool compressed) {
    std::wstring out;
    if (chars == 0) return out;
    out.resize(chars);
    if (compressed) {
        for (size_t i = 0; i < chars; ++i) out[i] = (wchar_t)p[i];
    } else {
        for (size_t i = 0; i < chars; ++i) {
            out[i] = (wchar_t)((uint16_t)p[2 * i] | ((uint16_t)p[2 * i + 1] << 8));
        }
    }
    return out;
}

// Reads only local files with shared access. All offsets are relative to the
// first hbin (file offset 0x1000); every cell/name/data access is bounds-checked.
class RegistryHive {
public:
    struct Cell {
        const uint8_t* data = nullptr;
        size_t size = 0;
    };
    struct Value {
        std::wstring name;
        uint32_t type = 0;
        std::vector<uint8_t> data;
    };
    struct Key {
        uint32_t cellOffset = 0;
        uint16_t flags = 0;
        uint32_t parent = 0;
        uint32_t numSubkeys = 0;
        uint32_t subkeyList = 0;
        uint32_t numValues = 0;
        uint32_t valueList = 0;
        std::wstring name;
    };

    bool Load(const std::wstring& path, size_t maxBytes);
    bool IsLoaded() const { return loaded_; }
    const std::wstring& Status() const { return status_; }
    size_t Bytes() const { return data_.size(); }
    const Key& Root() const { return root_; }

    bool FindKey(const std::wstring& path, Key& out) const;
    bool FindKey(const std::vector<std::wstring>& components, Key& out) const;
    bool Child(const Key& base, const std::wstring& name, Key& out) const;
    bool ChildPath(const Key& base, const std::vector<std::wstring>& components, Key& out) const;
    bool Subkeys(const Key& key, std::vector<Key>& out, size_t maxSubkeys) const;
    bool Values(const Key& key, std::vector<Value>& out, size_t maxValues) const;

private:
    struct Hbin {
        uint32_t start = 0;
        uint32_t size = 0;
    };

    uint16_t U16(size_t abs) const { return RdU16(data_.data() + abs); }
    uint32_t U32(size_t abs) const { return RdU32(data_.data() + abs); }
    bool CellAt(uint32_t offset, Cell& out) const;
    bool ReadKey(uint32_t offset, Key& out) const;
    bool ReadValue(uint32_t offset, Value& out) const;
    bool CollectSubkeyList(uint32_t listOffset, std::vector<uint32_t>& out, size_t maxOffsets) const;

    bool loaded_ = false;
    std::wstring status_;
    std::vector<uint8_t> data_;
    std::vector<Hbin> hbins_;
    size_t binsSize_ = 0;
    uint32_t rootOffset_ = 0;
    Key root_;
};

bool RegistryHive::Load(const std::wstring& path, size_t maxBytes) {
    loaded_ = false;
    status_.clear();
    data_.clear();
    hbins_.clear();
    binsSize_ = 0;
    rootOffset_ = 0;
    root_ = Key{};

    auto fail = [&](const std::wstring& why) -> bool {
        status_ = why;
        data_.clear();
        hbins_.clear();
        binsSize_ = 0;
        rootOffset_ = 0;
        root_ = Key{};
        return false;
    };

    BoundedFile f = ReadBoundedFile(path, (uint64_t)maxBytes, true);
    if (!f.opened) { status_ = WinErrStatus(f.openErr); return false; }
    if (f.oversized) {
        status_ = L"file size " + std::to_wstring((unsigned long long)f.fileSize) + L" bytes exceeds limit of " +
                 std::to_wstring((unsigned long long)maxBytes) + L" bytes";
        return false;
    }
    if (f.readErr != 0) {
        status_ = L"read failed (" + WinErrStatus(f.readErr) + L")";
        return false;
    }
    data_ = std::move(f.data);
    if (data_.size() < 4096 + 0x20) return fail(L"invalid hive (file too small)");
    if (std::memcmp(data_.data(), "regf", 4) != 0) return fail(L"invalid hive (missing regf signature)");

    uint32_t major = U32(0x14);
    uint32_t fileType = U32(0x1C);
    rootOffset_ = U32(0x24);
    uint32_t hdrBins = U32(0x28);
    if (major != 1) return fail(L"invalid hive (unsupported major version " + std::to_wstring(major) + L")");
    if (fileType != 0) return fail(L"invalid hive (not a primary hive file)");
    if (hdrBins < 0x1000) return fail(L"invalid hive (bad hive bins size)");
    size_t avail = data_.size() - 4096;
    binsSize_ = (std::min)((size_t)hdrBins, avail);
    if (binsSize_ < 0x1000) return fail(L"invalid hive (truncated hive bins)");

    // Walk hbin blocks sequentially, validating each header and extent.
    size_t pos = 0;
    while (pos + 0x20 <= binsSize_) {
        const uint8_t* p = data_.data() + 4096 + pos;
        if (std::memcmp(p, "hbin", 4) != 0) {
            if (hbins_.empty()) return fail(L"invalid hive (missing hbin signature)");
            break; // trailing bytes after last valid hbin
        }
        uint32_t hOff = RdU32(p + 4);
        uint32_t hSize = RdU32(p + 8);
        if ((uint64_t)hOff != (uint64_t)pos || hSize < 0x1000 || (hSize % 8) != 0 ||
            (uint64_t)pos + (uint64_t)hSize > (uint64_t)binsSize_) {
            if (hbins_.empty()) return fail(L"invalid hive (bad hbin header)");
            break;
        }
        hbins_.push_back(Hbin{ (uint32_t)pos, hSize });
        pos += hSize;
    }
    if (hbins_.empty()) return fail(L"invalid hive (no hive bins)");
    if (rootOffset_ == 0) return fail(L"invalid hive (missing root cell offset)");

    loaded_ = true;
    Key rk;
    if (!ReadKey(rootOffset_, rk)) return fail(L"invalid hive (bad root key cell)");
    root_ = std::move(rk);
    return true;
}

bool RegistryHive::CellAt(uint32_t offset, Cell& out) const {
    if (!loaded_ || hbins_.empty() || (uint64_t)offset >= (uint64_t)binsSize_) return false;
    // Find the last hbin with start <= offset.
    size_t lo = 0, hi = hbins_.size();
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (hbins_[mid].start <= offset) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return false;
    const Hbin& hb = hbins_[lo - 1];
    uint64_t hbStart = (uint64_t)hb.start;
    uint64_t hbEnd = hbStart + (uint64_t)hb.size;
    if ((uint64_t)offset < hbStart + 0x20) return false;   // inside hbin header
    if ((uint64_t)offset + 4 > hbEnd) return false;
    if ((uint64_t)offset + 4 > (uint64_t)4096 + (uint64_t)data_.size()) return false;
    int32_t raw = (int32_t)RdU32(data_.data() + 4096 + (size_t)offset);
    if (raw >= 0) return false; // free cell (or zero) - not allocated
    int64_t cellSize = -(int64_t)raw; // INT32_MIN safe via int64
    if (cellSize < 4) return false;
    uint64_t cellEnd = (uint64_t)offset + (uint64_t)cellSize;
    if (cellEnd > hbEnd) return false; // cell must fit inside its hbin
    if (cellEnd > (uint64_t)4096 + (uint64_t)data_.size()) return false;
    out.data = data_.data() + 4096 + (size_t)offset + 4;
    out.size = (size_t)cellSize - 4;
    return true;
}

bool RegistryHive::ReadKey(uint32_t offset, Key& out) const {
    Cell cell;
    if (!CellAt(offset, cell)) return false;
    if (cell.size < 0x4C || std::memcmp(cell.data, "nk", 2) != 0) return false;
    const uint8_t* p = cell.data;
    uint16_t flags = RdU16(p + 0x02);
    uint32_t parent = RdU32(p + 0x10);
    uint32_t numSub = RdU32(p + 0x14);
    uint32_t subList = RdU32(p + 0x1C);
    uint32_t numVal = RdU32(p + 0x24);
    uint32_t valList = RdU32(p + 0x28);
    uint16_t nameLen = RdU16(p + 0x48);
    bool compressed = (flags & 0x0020) != 0;
    if (nameLen > 512) return false; // registry key names are at most 255 chars
    size_t need = compressed ? (size_t)nameLen : (size_t)nameLen * 2;
    if (0x4C + need > cell.size) return false;
    Key k;
    k.cellOffset = offset;
    k.flags = flags;
    k.parent = parent;
    k.numSubkeys = numSub;
    k.subkeyList = subList;
    k.numValues = numVal;
    k.valueList = valList;
    k.name = DecodeHiveName(p + 0x4C, nameLen, compressed);
    out = std::move(k);
    return true;
}

bool RegistryHive::ReadValue(uint32_t offset, Value& out) const {
    Cell cell;
    if (!CellAt(offset, cell)) return false;
    if (cell.size < 0x14 || std::memcmp(cell.data, "vk", 2) != 0) return false;
    const uint8_t* p = cell.data;
    uint16_t nameLen = RdU16(p + 0x02);
    uint32_t dataLenRaw = RdU32(p + 0x04);
    uint32_t dataOff = RdU32(p + 0x08);
    uint32_t type = RdU32(p + 0x0C);
    uint16_t flags = RdU16(p + 0x10);
    bool compressed = (flags & 0x0001) != 0;
    if (nameLen > 16383) return false;
    size_t need = compressed ? (size_t)nameLen : (size_t)nameLen * 2;
    if (0x14 + need > cell.size) return false;

    Value v;
    v.name = DecodeHiveName(p + 0x14, nameLen, compressed);
    v.type = type;

    bool inlineData = (dataLenRaw & 0x80000000u) != 0;
    uint32_t dataLen = dataLenRaw & 0x7FFFFFFFu;
    const size_t kMaxValueBytes = 16u * 1024u * 1024u;
    if (inlineData) {
        if (dataLen > 4) dataLen = 4; // inline data is at most 4 bytes
        v.data.assign(p + 0x08, p + 0x08 + dataLen);
    } else if (dataLen > 0) {
        if (dataLen > kMaxValueBytes) dataLen = (uint32_t)kMaxValueBytes;
        Cell dc;
        if (!CellAt(dataOff, dc)) return false;
        if (dataLen > 16344 && dc.size >= 8 && std::memcmp(dc.data, "db", 2) == 0) {
            // Big-data cell: "db", u16 segment count, u32 segment offsets.
            uint16_t segs = RdU16(dc.data + 0x02);
            size_t maxSegs = (dc.size - 4) / 4;
            if (segs > 0 && (size_t)segs <= maxSegs) {
                v.data.reserve((std::min)((size_t)dataLen, (size_t)4u * 1024u * 1024u));
                size_t remaining = (size_t)dataLen;
                const size_t kBigDataChunk = 16344; // per-format big-data segment data size
                for (size_t s = 0; s < (size_t)segs && remaining > 0; ++s) {
                    uint32_t segOff = RdU32(dc.data + 0x04 + s * 4);
                    Cell sc;
                    if (!CellAt(segOff, sc) || sc.size == 0) break;
                    // Cell payload includes 8-byte alignment padding; only the chunk size is real data.
                    size_t take = (std::min)(sc.size, remaining);
                    if (take > kBigDataChunk) take = kBigDataChunk;
                    v.data.insert(v.data.end(), sc.data, sc.data + take);
                    remaining -= take;
                }
            } else {
                size_t take = (std::min)((size_t)dataLen, dc.size);
                v.data.assign(dc.data, dc.data + take);
            }
        } else {
            size_t take = (std::min)((size_t)dataLen, dc.size);
            v.data.assign(dc.data, dc.data + take);
        }
    }
    out = std::move(v);
    return true;
}

bool RegistryHive::CollectSubkeyList(uint32_t listOffset, std::vector<uint32_t>& out, size_t maxOffsets) const {
    out.clear();
    if (listOffset == 0) return false;
    struct Item {
        uint32_t off;
        int depth;
    };
    std::vector<Item> stack;
    std::vector<uint32_t> temp;
    stack.push_back(Item{ listOffset, 0 });
    size_t listsProcessed = 0;
    const size_t kMaxLists = 4096;
    const size_t kMaxStack = 65536;
    while (!stack.empty() && out.size() < maxOffsets && listsProcessed < kMaxLists) {
        Item it = stack.back();
        stack.pop_back();
        if (it.depth > 4) continue;
        Cell cell;
        if (!CellAt(it.off, cell) || cell.size < 4) continue;
        ++listsProcessed;
        const uint8_t* p = cell.data;
        uint16_t count = RdU16(p + 0x02);
        if (std::memcmp(p, "lf", 2) == 0 || std::memcmp(p, "lh", 2) == 0) {
            size_t maxCount = (cell.size - 4) / 8;
            size_t n = (std::min)((size_t)count, maxCount);
            for (size_t i = 0; i < n && out.size() < maxOffsets; ++i) {
                out.push_back(RdU32(p + 4 + i * 8));
            }
        } else if (std::memcmp(p, "li", 2) == 0) {
            size_t maxCount = (cell.size - 4) / 4;
            size_t n = (std::min)((size_t)count, maxCount);
            for (size_t i = 0; i < n && out.size() < maxOffsets; ++i) {
                out.push_back(RdU32(p + 4 + i * 4));
            }
        } else if (std::memcmp(p, "ri", 2) == 0) {
            size_t maxCount = (cell.size - 4) / 4;
            size_t n = (std::min)((size_t)count, maxCount);
            temp.clear();
            temp.reserve(n);
            for (size_t i = 0; i < n; ++i) temp.push_back(RdU32(p + 4 + i * 4));
            size_t room = stack.size() < kMaxStack ? kMaxStack - stack.size() : 0;
            size_t pushN = (std::min)(temp.size(), room);
            for (size_t i = pushN; i > 0; --i) stack.push_back(Item{ temp[i - 1], it.depth + 1 });
        }
        // Unknown list signatures are ignored defensively.
    }
    return !out.empty();
}

bool RegistryHive::Child(const Key& base, const std::wstring& name, Key& out) const {
    std::vector<Key> kids;
    if (!Subkeys(base, kids, 16384)) return false;
    for (const auto& k : kids) {
        if (util::IEquals(k.name, name)) {
            out = k;
            return true;
        }
    }
    return false;
}

bool RegistryHive::ChildPath(const Key& base, const std::vector<std::wstring>& components, Key& out) const {
    Key cur = base;
    for (const auto& c : components) {
        if (c.empty()) continue;
        Key next;
        if (!Child(cur, c, next)) return false;
        cur = std::move(next);
    }
    out = std::move(cur);
    return true;
}

bool RegistryHive::FindKey(const std::vector<std::wstring>& components, Key& out) const {
    if (!loaded_) return false;
    size_t start = 0;
    if (!components.empty() && !components[0].empty() && util::IEquals(components[0], root_.name)) start = 1;
    Key cur = root_;
    for (size_t i = start; i < components.size(); ++i) {
        if (components[i].empty()) continue;
        Key next;
        if (!Child(cur, components[i], next)) return false;
        cur = std::move(next);
    }
    out = std::move(cur);
    return true;
}

bool RegistryHive::FindKey(const std::wstring& path, Key& out) const {
    std::vector<std::wstring> comps;
    std::wstring cur;
    for (wchar_t ch : path) {
        if (ch == L'\\' || ch == L'/') {
            if (!cur.empty()) {
                comps.push_back(cur);
                cur.clear();
            }
        } else {
            cur.push_back(ch);
        }
    }
    if (!cur.empty()) comps.push_back(cur);
    return FindKey(comps, out);
}

bool RegistryHive::Subkeys(const Key& key, std::vector<Key>& out, size_t maxSubkeys) const {
    out.clear();
    if (key.numSubkeys == 0 || key.subkeyList == 0) return true;
    std::vector<uint32_t> offs;
    CollectSubkeyList(key.subkeyList, offs, maxSubkeys);
    out.reserve((std::min)(offs.size(), maxSubkeys));
    for (uint32_t off : offs) {
        if (out.size() >= maxSubkeys) break;
        Key k;
        if (ReadKey(off, k)) out.push_back(std::move(k));
    }
    return true;
}

bool RegistryHive::Values(const Key& key, std::vector<Value>& out, size_t maxValues) const {
    out.clear();
    if (key.numValues == 0 || key.valueList == 0) return true;
    Cell list;
    if (!CellAt(key.valueList, list) || list.size < 4) return false;
    size_t maxInCell = list.size / 4;
    size_t count = (size_t)key.numValues;
    if (count > maxInCell) count = maxInCell;
    if (count > maxValues) count = maxValues;
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        uint32_t off = RdU32(list.data + i * 4);
        Value v;
        if (ReadValue(off, v)) out.push_back(std::move(v));
    }
    return true;
}

bool ValueDword(const RegistryHive::Value& v, uint32_t& out) {
    if (v.data.size() < 4) return false;
    out = RdU32(v.data.data());
    return true;
}

bool ValueQword(const RegistryHive::Value& v, uint64_t& out) {
    if (v.data.size() < 8) return false;
    out = (uint64_t)RdU32(v.data.data()) | ((uint64_t)RdU32(v.data.data() + 4) << 32);
    return true;
}

// Fixed-size UTF-16LE decode with an upper bound on produced characters.
std::wstring DecodeUtf16(const uint8_t* p, size_t n, size_t maxChars) {
    std::wstring out;
    size_t chars = n / 2;
    if (chars > maxChars) chars = maxChars;
    out.reserve(chars);
    for (size_t i = 0; i < chars; ++i) {
        wchar_t ch = (wchar_t)((uint16_t)p[2 * i] | ((uint16_t)p[2 * i + 1] << 8));
        if (ch == 0) break;
        out.push_back(ch);
    }
    return out;
}

std::wstring ConvSz(const RegistryHive::Value& v) {
    return DecodeUtf16(v.data.data(), v.data.size(), 8192);
}

std::wstring ConvMultiSz(const RegistryHive::Value& v) {
    std::wstring out;
    size_t chars = v.data.size() / 2;
    size_t i = 0;
    while (i < chars && out.size() < 8192) {
        size_t start = i;
        while (i < chars) {
            wchar_t ch = (wchar_t)((uint16_t)v.data[2 * i] | ((uint16_t)v.data[2 * i + 1] << 8));
            if (ch == 0) break;
            ++i;
        }
        if (i > start) {
            std::wstring part = DecodeUtf16(v.data.data() + start * 2, (i - start) * 2, 8192 - out.size());
            if (!out.empty()) out += L"; ";
            out += part;
        }
        if (i == start) ++i; // empty string / NUL separator
        else if (i < chars) ++i; // skip terminating NUL
    }
    return out;
}

std::wstring ValueString(const RegistryHive::Value& v) {
    switch (v.type) {
    case 1: // REG_SZ
    case 2: // REG_EXPAND_SZ
    case 6: // REG_LINK
        return ConvSz(v);
    case 7: // REG_MULTI_SZ
        return ConvMultiSz(v);
    case 4: { // REG_DWORD
        uint32_t d = 0;
        if (ValueDword(v, d)) return std::to_wstring((unsigned long long)d);
        break;
    }
    case 5: { // REG_DWORD_BIG_ENDIAN
        if (v.data.size() >= 4) {
            uint32_t d = ((uint32_t)v.data[0] << 24) | ((uint32_t)v.data[1] << 16) |
                         ((uint32_t)v.data[2] << 8) | (uint32_t)v.data[3];
            return std::to_wstring((unsigned long long)d);
        }
        break;
    }
    case 11: { // REG_QWORD
        uint64_t q = 0;
        if (ValueQword(v, q)) return std::to_wstring((unsigned long long)q);
        break;
    }
    default:
        break;
    }
    return L"";
}

// Numeric-leaning value to decimal text (Size in Amcache is QWORD/DWORD or SZ).
std::wstring ValueNumericText(const RegistryHive::Value& v) {
    if (v.type == 1 || v.type == 2) return util::Trim(ConvSz(v));
    if (v.type == 4) {
        uint32_t d = 0;
        if (ValueDword(v, d)) return std::to_wstring((unsigned long long)d);
    }
    if (v.type == 11) {
        uint64_t q = 0;
        if (ValueQword(v, q)) return std::to_wstring((unsigned long long)q);
    }
    if (v.type == 3 || v.type == 0) {
        if (v.data.size() >= 8) {
            uint64_t q = (uint64_t)RdU32(v.data.data()) | ((uint64_t)RdU32(v.data.data() + 4) << 32);
            return std::to_wstring((unsigned long long)q);
        }
        if (v.data.size() >= 4) return std::to_wstring((unsigned long long)RdU32(v.data.data()));
        return L"";
    }
    return util::Trim(ValueString(v));
}

std::wstring HexString(const uint8_t* p, size_t n) {
    static const wchar_t hex[] = L"0123456789abcdef";
    std::wstring out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        out.push_back(hex[p[i] >> 4]);
        out.push_back(hex[p[i] & 0x0F]);
    }
    return out;
}

// FileId is usually a REG_SZ SHA1 hex string, but accept REG_BINARY as hex too.
std::wstring FileIdText(const RegistryHive::Value& v) {
    if (v.type == 3) return HexString(v.data.data(), (std::min)(v.data.size(), (size_t)64));
    return util::Trim(ValueString(v));
}

const RegistryHive::Value* FindRegValue(const std::vector<RegistryHive::Value>& vals, const wchar_t* name) {
    for (const auto& v : vals) {
        if (util::IEquals(v.name, name)) return &v;
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// B) Structured Amcache scan
// ---------------------------------------------------------------------------

void ScanAmcacheAt(EvidenceCollector& c, const std::wstring& hivePath) {
    const size_t kMaxHiveBytes = 256u * 1024u * 1024u;
    const size_t kMaxEntries = 40000;
    const size_t kMaxInventoryApps = 20000;
    const size_t kMaxFindings = 60;
    const size_t kMaxActivity = 60;

    RegistryHive hive;
    if (!hive.Load(hivePath, kMaxHiveBytes)) {
        c.AddActivity(L"System", L"Amcache Hive Scan", hivePath,
                      L"Status: " + hive.Status() + L"; entries: 0; suspicious: 0", L"Info");
        return;
    }

    RegistryHive::Key fileKey;
    bool haveKey = hive.FindKey(std::vector<std::wstring>{ L"Root", L"InventoryApplicationFile" }, fileKey);
    if (!haveKey) haveKey = hive.FindKey(std::wstring(L"InventoryApplicationFile"), fileKey);

    size_t entriesScanned = 0;
    size_t suspiciousFound = 0;
    size_t findingsAdded = 0;
    size_t activityAdded = 0;
    bool entryCap = false;

    if (haveKey) {
        std::vector<RegistryHive::Key> entryKeys;
        hive.Subkeys(fileKey, entryKeys, kMaxEntries + 1);
        if (entryKeys.size() > kMaxEntries) {
            entryCap = true;
            entryKeys.resize(kMaxEntries);
        }
        entriesScanned = entryKeys.size();
        for (const auto& ek : entryKeys) {
            std::vector<RegistryHive::Value> vals;
            if (!hive.Values(ek, vals, 64)) continue;
            const RegistryHive::Value* pPath = FindRegValue(vals, L"LowerCaseLongPath");
            if (!pPath) continue;
            std::wstring path = util::Trim(ValueString(*pPath));
            if (path.empty()) continue;
            std::wstring base = util::BaseName(path);
            if (base.empty() || base.size() > 512) continue;
            std::wstring lowerBase = util::Lower(base);
            if (IsTrustedSecurityName(lowerBase)) continue;
            std::wstring hit;
            bool high = false;
            if (!MatchNameToken(lowerBase, hit, high)) continue;
            ++suspiciousFound;
            if (findingsAdded >= kMaxFindings) continue;

            std::wstring fileId;
            if (const RegistryHive::Value* pFileId = FindRegValue(vals, L"FileId")) fileId = FileIdText(*pFileId);
            if (fileId.empty()) {
                // Entry key name is usually the FileId/SHA1; use it when it is hex-like.
                std::wstring kn = util::Trim(ek.name);
                bool hexLike = kn.size() >= 8 && kn.size() <= 64;
                if (hexLike) {
                    for (wchar_t ch : kn) {
                        if (!((ch >= L'0' && ch <= L'9') || (ch >= L'a' && ch <= L'f') || (ch >= L'A' && ch <= L'F'))) {
                            hexLike = false;
                            break;
                        }
                    }
                }
                if (hexLike) fileId = kn;
            }
            std::wstring publisher;
            if (const RegistryHive::Value* pPub = FindRegValue(vals, L"Publisher")) {
                publisher = util::Trim(ValueString(*pPub));
            }
            std::wstring sizeText;
            if (const RegistryHive::Value* pSize = FindRegValue(vals, L"Size")) {
                sizeText = util::Trim(ValueNumericText(*pSize));
            }

            std::wstring sev = high ? L"High" : L"Medium";
            std::wstring details = L"Amcache.hve entry matched '" + hit + L"'";
            if (!fileId.empty()) details += L"; FileId/SHA1: " + TruncateText(fileId, 80);
            if (!publisher.empty()) details += L"; Publisher: " + TruncateText(publisher, 120);
            if (!sizeText.empty()) details += L"; Size: " + TruncateText(sizeText, 40);

            c.Add(kAllGames, L"Amcache", L"Suspicious Amcache Entry: " + base, sev, path, details);
            ++findingsAdded;
            if (activityAdded < kMaxActivity) {
                c.AddActivity(L"Amcache", base, path, details, sev);
                ++activityAdded;
            }
        }
    }

    // Optional inventory summary count (metadata only, no path field in those entries).
    size_t appEntries = 0;
    bool appCap = false;
    RegistryHive::Key appKey;
    bool haveAppKey = hive.FindKey(std::vector<std::wstring>{ L"Root", L"InventoryApplication" }, appKey);
    if (!haveAppKey) haveAppKey = hive.FindKey(std::wstring(L"InventoryApplication"), appKey);
    if (haveAppKey) {
        std::vector<RegistryHive::Key> apps;
        hive.Subkeys(appKey, apps, kMaxInventoryApps + 1);
        if (apps.size() > kMaxInventoryApps) {
            appCap = true;
            appEntries = kMaxInventoryApps;
        } else {
            appEntries = apps.size();
        }
    }

    std::wstring detail = L"Status: ";
    detail += haveKey ? L"scanned" : L"scanned (InventoryApplicationFile key not found)";
    detail += L"; entries: " + std::to_wstring(entriesScanned);
    if (entryCap) detail += L" (entry cap " + std::to_wstring(kMaxEntries) + L" reached)";
    detail += L"; suspicious: " + std::to_wstring(suspiciousFound);
    if (suspiciousFound > findingsAdded) detail += L" (reported " + std::to_wstring(findingsAdded) + L")";
    if (appEntries > 0 || appCap) {
        detail += L"; InventoryApplication entries: " + std::to_wstring(appEntries);
        if (appCap) detail += L" (capped)";
    }
    detail += L"; hive bytes: " + std::to_wstring((unsigned long long)hive.Bytes());
    c.AddActivity(L"System", L"Amcache Hive Scan", hivePath, detail, L"Info");
}

void ScanAmcacheHive(EvidenceCollector& c) {
    ScanAmcacheAt(c, GetSystemRootDir() + L"\\AppCompat\\Programs\\Amcache.hve");
}

// ---------------------------------------------------------------------------
// C) Offline SYSTEM hive checks
// ---------------------------------------------------------------------------

void ScanSystemAt(EvidenceCollector& c, const std::wstring& livePath, const std::wstring& backupPath) {
    const size_t kMaxHiveBytes = 128u * 1024u * 1024u;

    RegistryHive hive;
    std::wstring usedPath = livePath;
    std::wstring liveStatus;
    bool loaded = hive.Load(livePath, kMaxHiveBytes);
    if (!loaded) {
        liveStatus = hive.Status();
        usedPath = backupPath;
        loaded = hive.Load(backupPath, kMaxHiveBytes);
        if (!loaded) {
            c.AddActivity(L"System", L"SYSTEM Hive Scan", livePath,
                          L"Status: not readable; live hive: " + liveStatus + L"; RegBack copy: " + hive.Status(),
                          L"Info");
            return;
        }
    }
    bool fromBackup = (usedPath == backupPath);

    // Prefer ControlSet001 as requested; fall back to Select\Current or any ControlSetNNN.
    RegistryHive::Key cs;
    bool haveCs = hive.FindKey(std::wstring(L"ControlSet001"), cs);
    if (!haveCs) {
        RegistryHive::Key sel;
        if (hive.FindKey(std::wstring(L"Select"), sel)) {
            std::vector<RegistryHive::Value> sv;
            if (hive.Values(sel, sv, 8)) {
                if (const RegistryHive::Value* pCur = FindRegValue(sv, L"Current")) {
                    uint32_t cur = 0;
                    if (ValueDword(*pCur, cur) && cur > 0 && cur < 100) {
                        std::wstring num = std::to_wstring(cur);
                        while (num.size() < 3) num = L"0" + num;
                        if (hive.FindKey(std::wstring(L"ControlSet") + num, cs)) haveCs = true;
                    }
                }
            }
        }
    }
    if (!haveCs) {
        std::vector<RegistryHive::Key> roots;
        if (hive.Subkeys(hive.Root(), roots, 64)) {
            for (const auto& rk : roots) {
                if (util::StartsWithI(rk.name, L"ControlSet")) {
                    cs = rk;
                    haveCs = true;
                    break;
                }
            }
        }
    }

    const size_t kMaxUsb = 80;
    const size_t kMaxServices = 4096;
    const size_t kMaxServiceFindings = 30;
    size_t usbCount = 0;
    size_t servicesScanned = 0;
    size_t servicesSuspicious = 0;
    size_t serviceFindings = 0;
    bool usbCap = false, svcCap = false;

    if (haveCs) {
        std::wstring csName = cs.name;

        // USBSTOR device class keys -> USB activity entries (cap 80).
        RegistryHive::Key usbKey;
        if (hive.ChildPath(cs, std::vector<std::wstring>{ L"Enum", L"USBSTOR" }, usbKey)) {
            std::vector<RegistryHive::Key> devs;
            hive.Subkeys(usbKey, devs, kMaxUsb + 1);
            if (devs.size() > kMaxUsb) {
                usbCap = true;
                devs.resize(kMaxUsb);
            }
            usbCount = devs.size();
            for (const auto& d : devs) {
                std::wstring pretty = d.name;
                for (auto& ch : pretty) {
                    if (ch == L'&' || ch == L'_') ch = L' ';
                }
                c.AddActivity(L"USB", pretty, L"HKLM\\SYSTEM\\" + csName + L"\\Enum\\USBSTOR\\" + d.name,
                              L"USB mass-storage device recorded in offline SYSTEM hive", L"Info");
            }
        }

        // Services: suspicious service name token, or ImagePath in temp/downloads/public.
        RegistryHive::Key svcKey;
        if (hive.Child(cs, L"Services", svcKey)) {
            std::vector<RegistryHive::Key> svcs;
            hive.Subkeys(svcKey, svcs, kMaxServices + 1);
            if (svcs.size() > kMaxServices) {
                svcCap = true;
                svcs.resize(kMaxServices);
            }
            for (const auto& sk : svcs) {
                if (serviceFindings >= kMaxServiceFindings) break;
                ++servicesScanned;
                std::vector<RegistryHive::Value> vals;
                if (!hive.Values(sk, vals, 32)) continue;
                const RegistryHive::Value* pImg = FindRegValue(vals, L"ImagePath");
                std::wstring img = pImg ? util::Trim(ValueString(*pImg)) : L"";
                if (img.size() >= 2 && img.front() == L'"' && img.back() == L'"') {
                    img = img.substr(1, img.size() - 2);
                }
                std::wstring lowerName = util::Lower(sk.name);
                std::wstring hit;
                bool high = false;
                bool tokenHit = false;
                if (!IsTrustedSecurityName(lowerName)) tokenHit = MatchNameToken(lowerName, hit, high);
                std::wstring lowerImg = util::Lower(img);
                bool badPath = !img.empty() &&
                               (lowerImg.find(L"\\temp\\") != std::wstring::npos ||
                                lowerImg.find(L"\\downloads\\") != std::wstring::npos ||
                                lowerImg.find(L"\\users\\public\\") != std::wstring::npos ||
                                lowerImg.find(L"%temp%") != std::wstring::npos ||
                                lowerImg.find(L"%tmp%") != std::wstring::npos);
                if (!tokenHit && !badPath) continue;
                ++servicesSuspicious;
                std::wstring why;
                if (tokenHit) why = L"service name token '" + hit + L"'";
                if (badPath) {
                    if (!why.empty()) why += L" and ";
                    why += L"user-writable path (temp/downloads/public)";
                }
                std::wstring keyPath = L"HKLM\\SYSTEM\\" + csName + L"\\Services\\" + sk.name;
                std::wstring details = L"Offline SYSTEM hive service matched " + why +
                                       L"; ImagePath: " + TruncateText(img.empty() ? std::wstring(L"(none)") : img, 240);
                c.Add(kAllGames, L"Registry Hive", L"Suspicious Service: " + sk.name, L"High",
                      img.empty() ? keyPath : img, details);
                c.AddActivity(L"Registry Hive", sk.name, img.empty() ? keyPath : img, details, L"High");
                ++serviceFindings;
            }
        }
    }

    std::wstring detail = L"Status: scanned";
    if (fromBackup) detail += L" (RegBack copy)";
    if (!haveCs) detail += L"; control set not found";
    detail += L"; hive bytes: " + std::to_wstring((unsigned long long)hive.Bytes());
    detail += L"; USBSTOR devices: " + std::to_wstring(usbCount);
    if (usbCap) detail += L" (capped at " + std::to_wstring(kMaxUsb) + L")";
    detail += L"; services scanned: " + std::to_wstring(servicesScanned);
    detail += L"; suspicious services: " + std::to_wstring(servicesSuspicious);
    if (svcCap) detail += L" (service enumeration capped at " + std::to_wstring(kMaxServices) + L")";
    c.AddActivity(L"System", L"SYSTEM Hive Scan", usedPath, detail, L"Info");
}

void ScanSystemHive(EvidenceCollector& c) {
    std::wstring sysroot = GetSystemRootDir();
    ScanSystemAt(c, sysroot + L"\\System32\\config\\SYSTEM", sysroot + L"\\System32\\config\\RegBack\\SYSTEM");
}

// ---------------------------------------------------------------------------
// D) SRUM / ESE string heuristics (bounded scan of SRUDB.dat)
// ---------------------------------------------------------------------------

bool IsAsciiDriveLetter(wchar_t ch) {
    return (ch >= L'A' && ch <= L'Z') || (ch >= L'a' && ch <= L'z');
}

// Extracts drive-letter executable paths ("X:\...\name.exe") from a string.
void ExtractExePaths(const std::wstring& s, const std::wstring& lower, std::vector<std::wstring>& out) {
    out.clear();
    size_t pos = 0;
    while (out.size() < 4) {
        size_t e = lower.find(L".exe", pos);
        if (e == std::wstring::npos) break;
        pos = e + 4;
        if (e < 2) continue;
        size_t sep = lower.rfind(L":\\", e);
        if (sep == std::wstring::npos || sep < 1) continue;
        if (!IsAsciiDriveLetter(s[sep - 1])) continue;
        size_t start = sep - 1;
        size_t end = e + 4;
        if (end - start < 8 || end - start > 400) continue;
        bool ok = true;
        for (size_t i = start; i < end; ++i) {
            wchar_t ch = s[i];
            if (ch < 0x20 || ch == 0x7F || ch == L'"' || ch == L'*' || ch == L'?' || ch == L'<' ||
                ch == L'>' || ch == L'|') {
                ok = false;
                break;
            }
        }
        if (!ok) continue;
        out.push_back(s.substr(start, end - start));
    }
}

// Extracts http(s) URLs from a string.
void ExtractUrls(const std::wstring& s, const std::wstring& lower, std::vector<std::wstring>& out) {
    out.clear();
    size_t pos = 0;
    while (out.size() < 4) {
        size_t a = lower.find(L"http://", pos);
        size_t b = lower.find(L"https://", pos);
        size_t st = (std::min)(a, b);
        if (st == std::wstring::npos || st + 8 >= s.size()) break;
        size_t e = st;
        while (e < s.size() && e - st < 300) {
            wchar_t ch = s[e];
            if (ch <= 0x20 || ch == 0x7F || ch == L'"' || ch == L'\'' || ch == L'<' || ch == L'>' ||
                ch == L'|' || ch == L'`' || ch == L'{' || ch == L'}') {
                break;
            }
            ++e;
        }
        while (e > st && (s[e - 1] == L')' || s[e - 1] == L'.' || s[e - 1] == L',' ||
                          s[e - 1] == L';' || s[e - 1] == L']')) {
            --e;
        }
        if (e > st + 7) out.push_back(s.substr(st, e - st));
        pos = (e > st) ? e : st + 1;
    }
}

bool IsKnownTld(const std::wstring& tld) {
    static const wchar_t* const tlds[] = {
        L"com", L"net", L"org", L"info", L"biz", L"io", L"co", L"me", L"tv", L"cc", L"gg", L"ru", L"su", L"ua",
        L"by", L"kz", L"uk", L"de", L"fr", L"nl", L"se", L"no", L"fi", L"dk", L"pl", L"it", L"es", L"pt", L"gr",
        L"tr", L"ro", L"bg", L"cz", L"sk", L"hu", L"at", L"ch", L"be", L"ie", L"is", L"us", L"ca", L"mx", L"br",
        L"ar", L"cl", L"au", L"nz", L"in", L"cn", L"jp", L"kr", L"tw", L"hk", L"sg", L"my", L"id", L"th", L"vn",
        L"ph", L"ir", L"il", L"ae", L"sa", L"eg", L"za", L"pw", L"to", L"ws", L"cx", L"am", L"fm", L"la", L"ly",
        L"gl", L"so", L"ac", L"ms", L"tk", L"ml", L"ga", L"cf", L"gq", L"xyz", L"top", L"site", L"online",
        L"store", L"shop", L"club", L"live", L"life", L"world", L"fun", L"space", L"website", L"host", L"cloud",
        L"app", L"dev", L"mobi", L"name", L"pro", L"asia", L"wiki", L"tech", L"support", L"services", L"network",
        L"systems", L"digital", L"agency", L"email", L"link", L"click", L"download", L"stream", L"video", L"media",
        L"news", L"blog", L"today", L"tips", L"tools", L"lol", L"wtf", L"ink", L"work", L"vip", L"icu", L"buzz",
        L"monster", L"quest", L"rest", L"bar", L"cafe", L"pub", L"love", L"date", L"review", L"trade", L"webcam",
        L"science", L"party", L"racing", L"win", L"bid", L"loan", L"men", L"country", L"cricket", L"gdn", L"ooo",
    };
    for (const wchar_t* t : tlds) {
        if (tld == t) return true;
    }
    return false;
}

// Whole-string bare hostname/domain check (labels, dots, known-ish TLD).
bool LooksLikeHostname(const std::wstring& text) {
    if (text.size() < 4 || text.size() > 253) return false;
    auto isAlnum = [](wchar_t c) {
        return (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9');
    };
    size_t labelStart = 0;
    size_t dots = 0;
    size_t lastDot = std::wstring::npos;
    for (size_t i = 0; i <= text.size(); ++i) {
        if (i == text.size() || text[i] == L'.') {
            size_t len = i - labelStart;
            if (len == 0 || len > 63) return false;
            if (text[labelStart] == L'-' || text[i - 1] == L'-') return false;
            if (i < text.size()) {
                ++dots;
                lastDot = i;
            }
            labelStart = i + 1;
        } else {
            wchar_t ch = text[i];
            if (!isAlnum(ch) && ch != L'-') return false;
        }
    }
    if (dots < 1 || lastDot == std::wstring::npos) return false;
    std::wstring tld = util::Lower(text.substr(lastDot + 1));
    if (tld.size() < 2 || tld.size() > 24) return false;
    for (wchar_t ch : tld) {
        if (!(ch >= L'a' && ch <= L'z')) return false;
    }
    if (IsKnownTld(tld)) return true;
    return util::StartsWithI(text, L"www.");
}

struct SruSuspicious {
    bool isExe = false;
    std::wstring label;
    std::wstring path;
    std::wstring hit;
    bool high = false;
    bool reported = false;
};

struct SruAnalysis {
    static const size_t kNotableCap = 60;
    static const size_t kSusCap = 120;
    static const size_t kTrackCap = 60000;

    std::vector<std::wstring> notableExe;
    std::vector<std::wstring> notableUrl;
    std::set<std::wstring> seenExe;
    std::set<std::wstring> seenUrl;
    std::set<std::wstring> seenSus;
    std::set<std::wstring> susPathKeys;
    std::vector<SruSuspicious> sus;
    size_t uniqueExe = 0;
    size_t uniqueUrl = 0;
    size_t susTotal = 0;

    void AddSuspiciousExe(const std::wstring& path, const std::wstring& base, const std::wstring& hit, bool high) {
        std::wstring key = L"exe|" + util::Lower(path) + L"|" + util::Lower(hit);
        bool isNew = seenSus.size() >= kTrackCap ? true : seenSus.insert(key).second;
        if (!isNew) return;
        ++susTotal;
        susPathKeys.insert(L"e|" + util::Lower(path));
        if (sus.size() < kSusCap) {
            SruSuspicious s;
            s.isExe = true;
            s.label = base;
            s.path = path;
            s.hit = hit;
            s.high = high;
            sus.push_back(std::move(s));
        }
    }

    void AddSuspiciousNet(const std::wstring& target, const std::wstring& hit, bool high) {
        std::wstring key = L"net|" + util::Lower(target) + L"|" + util::Lower(hit);
        bool isNew = seenSus.size() >= kTrackCap ? true : seenSus.insert(key).second;
        if (!isNew) return;
        ++susTotal;
        susPathKeys.insert(L"n|" + util::Lower(target));
        if (sus.size() < kSusCap) {
            SruSuspicious s;
            s.isExe = false;
            s.label = TruncateText(target, 80);
            s.path = target;
            s.hit = hit;
            s.high = high;
            sus.push_back(std::move(s));
        }
    }

    void ConsiderExe(const std::wstring& path) {
        std::wstring key = util::Lower(path);
        bool isNew = seenExe.size() >= kTrackCap ? true : seenExe.insert(key).second;
        if (!isNew) return;
        ++uniqueExe;
        if (notableExe.size() < kNotableCap) notableExe.push_back(path);
        std::wstring base = util::BaseName(path);
        if (base.empty()) return;
        std::wstring lowerBase = util::Lower(base);
        if (IsTrustedSecurityName(lowerBase)) return;
        std::wstring hit;
        bool high = false;
        if (MatchNameToken(lowerBase, hit, high)) AddSuspiciousExe(path, base, hit, high);
    }

    void ConsiderUrlOrHost(const std::wstring& url) {
        std::wstring key = util::Lower(url);
        bool isNew = seenUrl.size() >= kTrackCap ? true : seenUrl.insert(key).second;
        if (!isNew) return;
        ++uniqueUrl;
        if (notableUrl.size() < kNotableCap) notableUrl.push_back(url);
        std::wstring hit;
        bool high = false;
        bool flagged = false;
        if (MatchNetworkToken(key, hit, high)) flagged = true;
        else if (!IsTrustedSecurityName(key) && MatchNameToken(key, hit, high)) flagged = true;
        if (flagged) AddSuspiciousNet(url, hit, high);
    }

    void ProcessString(const std::wstring& raw) {
        std::wstring s = util::Trim(raw);
        if (s.size() < 5) return;
        std::wstring lower = util::Lower(s);

        if (lower.find(L".exe") != std::wstring::npos && lower.find(L":\\") != std::wstring::npos) {
            std::vector<std::wstring> paths;
            ExtractExePaths(s, lower, paths);
            for (const auto& p : paths) ConsiderExe(p);
        }

        bool hasScheme = lower.find(L"http://") != std::wstring::npos ||
                         lower.find(L"https://") != std::wstring::npos;
        bool urlFound = false;
        if (hasScheme) {
            std::vector<std::wstring> urls;
            ExtractUrls(s, lower, urls);
            for (const auto& u : urls) {
                ConsiderUrlOrHost(u);
                urlFound = true;
            }
        }
        if (!hasScheme && LooksLikeHostname(s)) ConsiderUrlOrHost(s);

        if (!urlFound) {
            std::wstring hit;
            bool high = false;
            if (MatchNetworkToken(lower, hit, high)) {
                std::wstring target = s.size() > 300 ? s.substr(0, 300) : s;
                AddSuspiciousNet(target, hit, high);
            }
        }
    }

    void ScanBytes(const uint8_t* d, size_t n) {
        std::wstring s;
        // Printable ASCII runs (>= 5 chars), split into 1024-char chunks.
        size_t i = 0;
        while (i < n) {
            uint8_t b = d[i];
            if (b >= 0x20 && b <= 0x7E) {
                size_t st = i;
                while (i < n && d[i] >= 0x20 && d[i] <= 0x7E) ++i;
                size_t len = i - st;
                if (len >= 5) {
                    size_t off = 0;
                    while (off < len) {
                        size_t take = (std::min)((size_t)1024, len - off);
                        if (take >= 5) {
                            s.resize(take);
                            for (size_t k = 0; k < take; ++k) s[k] = (wchar_t)d[st + off + k];
                            ProcessString(s);
                        }
                        off += take;
                    }
                }
            } else {
                ++i;
            }
        }
        // UTF-16LE printable ASCII runs (>= 5 chars, NUL high byte).
        i = 0;
        while (i + 1 < n) {
            if (d[i + 1] == 0 && d[i] >= 0x20 && d[i] <= 0x7E) {
                size_t st = i;
                size_t count = 0;
                while (i + 1 < n && d[i + 1] == 0 && d[i] >= 0x20 && d[i] <= 0x7E && count < 1024) {
                    ++count;
                    i += 2;
                }
                if (count >= 5) {
                    s.resize(count);
                    for (size_t k = 0; k < count; ++k) s[k] = (wchar_t)d[st + 2 * k];
                    ProcessString(s);
                }
            } else {
                ++i;
            }
        }
    }
};

void ScanSrumAt(EvidenceCollector& c, const std::wstring& path) {
    const uint64_t kMaxBytes = 128ull * 1024ull * 1024ull;

    BoundedFile f = ReadBoundedFile(path, kMaxBytes, false);
    if (!f.opened) {
        c.AddActivity(L"System", L"SRUM/ESE Scan", path,
                      L"Status: " + WinErrStatus(f.openErr) + L"; bytes read: 0; findings: 0", L"Info");
        return;
    }
    if (f.bytesRead == 0) {
        std::wstring st = (f.readErr != 0) ? (L"read failed (" + WinErrStatus(f.readErr) + L")") : L"empty file";
        c.AddActivity(L"System", L"SRUM/ESE Scan", path,
                      L"Status: " + st + L"; bytes read: 0; findings: 0", L"Info");
        return;
    }

    SruAnalysis a;
    a.ScanBytes(f.data.data(), f.data.size());
    size_t fileSize = (size_t)f.fileSize;
    size_t bytesRead = f.bytesRead;
    DWORD readErr = f.readErr;
    bool truncated = f.truncated;
    std::vector<uint8_t>().swap(f.data); // release the buffer before building output

    const size_t kMaxPerKind = 30;
    const size_t kMaxSruActivity = 40;
    size_t exeFindings = 0;
    size_t netFindings = 0;
    for (auto& s : a.sus) {
        if (s.reported) continue;
        if (s.isExe) {
            if (exeFindings >= kMaxPerKind) continue;
            std::wstring details = L"SRUM/ESE string evidence matched token '" + s.hit + L"' in executable path";
            c.Add(kAllGames, L"SRUM", L"Suspicious SRUM Executable: " + s.label, s.high ? L"High" : L"Medium",
                  s.path, details);
            s.reported = true;
            ++exeFindings;
        } else {
            if (netFindings >= kMaxPerKind) continue;
            std::wstring details = L"SRUM/ESE string evidence matched '" + s.hit + L"' in network string";
            c.Add(kAllGames, L"SRUM", L"Suspicious SRUM Network Indicator: " + s.label,
                  s.high ? L"High" : L"Medium", s.path, details);
            s.reported = true;
            ++netFindings;
        }
    }

    size_t actCount = 0;
    std::set<std::wstring> actKeys;
    for (const auto& s : a.sus) {
        if (!s.reported || actCount >= kMaxSruActivity) continue;
        std::wstring key = (s.isExe ? L"e|" : L"n|") + util::Lower(s.path);
        if (!actKeys.insert(key).second) continue;
        std::wstring detail = s.isExe
            ? (L"SRUM/ESE string evidence: executable path matched '" + s.hit + L"'")
            : (L"SRUM/ESE string evidence: network string matched '" + s.hit + L"'");
        c.AddActivity(L"SRUM", s.label, s.path, detail, s.high ? L"High" : L"Medium");
        ++actCount;
    }
    for (const auto& p : a.notableExe) {
        if (actCount >= kMaxSruActivity) break;
        std::wstring key = L"e|" + util::Lower(p);
        if (a.susPathKeys.count(key) || !actKeys.insert(key).second) continue;
        c.AddActivity(L"SRUM", util::BaseName(p), p, L"Executable path observed in SRUM/ESE string evidence", L"Info");
        ++actCount;
    }
    for (const auto& u : a.notableUrl) {
        if (actCount >= kMaxSruActivity) break;
        std::wstring key = L"n|" + util::Lower(u);
        if (a.susPathKeys.count(key) || !actKeys.insert(key).second) continue;
        c.AddActivity(L"SRUM", TruncateText(u, 120), u, L"URL/domain observed in SRUM/ESE string evidence", L"Info");
        ++actCount;
    }

    size_t totalFindings = exeFindings + netFindings;
    std::wstring status = L"scanned";
    if (readErr != 0) status = L"partial read (" + WinErrStatus(readErr) + L")";
    else if (truncated) status = L"scanned (read cap reached)";
    std::wstring detail = L"Status: " + status + L"; bytes read: " + std::to_wstring(bytesRead);
    if (fileSize > bytesRead) detail += L" of " + std::to_wstring(fileSize);
    detail += L"; executable paths observed: " + std::to_wstring(a.uniqueExe);
    detail += L"; URLs/domains observed: " + std::to_wstring(a.uniqueUrl);
    detail += L"; suspicious strings: " + std::to_wstring(a.susTotal);
    detail += L"; findings: " + std::to_wstring(totalFindings);
    detail += L"; activity entries: " + std::to_wstring(actCount);
    c.AddActivity(L"System", L"SRUM/ESE Scan", path, detail, L"Info");
}

void ScanSrum(EvidenceCollector& c) {
    ScanSrumAt(c, GetSystemRootDir() + L"\\System32\\sru\\SRUDB.dat");
}

} // namespace

ScanEvidence RunRegistryForensics(const std::vector<std::wstring>& selectedGames) {
    (void)selectedGames;
    EvidenceCollector c;
    ScanAmcacheHive(c);
    ScanSystemHive(c);
    ScanSrum(c);
    return ScanEvidence{ std::move(c.findings), std::move(c.activity) };
}
