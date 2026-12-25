#include "lua_engine.h"
#include "util.h"
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <algorithm>
#include <cstring>

extern "C" {
#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
}

#pragma comment(lib, "psapi.lib")

namespace {

struct MemHandle {
    HANDLE h = nullptr;
    DWORD pid = 0;
};

struct RunState {
    const std::function<void(const LuaFlag&)>* onFlag = nullptr;
    const std::function<void(const LuaActivity&)>* onActivity = nullptr;
    int flags = 0;
    int instructions = 0;
};

RunState* GetRunState(lua_State* L) {
    lua_getfield(L, LUA_REGISTRYINDEX, "ocean_run");
    auto* rs = reinterpret_cast<RunState*>(lua_touserdata(L, -1));
    lua_pop(L, 1);
    return rs;
}

void EmitActivity(RunState* rs, const std::wstring& category, const std::wstring& name,
                  const std::wstring& detail, const std::wstring& severity = L"Info") {
    if (!rs || !rs->onActivity || !*rs->onActivity) return;
    LuaActivity a;
    a.category = category; a.name = name; a.detail = detail; a.severity = severity;
    (*rs->onActivity)(a);
}

std::wstring LuaStringW(lua_State* L, int idx) {
    size_t len = 0;
    const char* s = luaL_tolstring(L, idx, &len);
    std::wstring out = s ? util::Widen(std::string(s, len)) : L"";
    lua_pop(L, 1);
    return out;
}

bool ReadRemote(HANDLE h, uint64_t addr, void* buf, size_t len) {
    SIZE_T got = 0;
    return ReadProcessMemory(h, reinterpret_cast<LPCVOID>((uintptr_t)addr), buf, len, &got) && got == len;
}

bool ReadRemoteString(HANDLE h, uint64_t addr, std::string& out, size_t maxLen = 512) {
    out.clear();
    char buf[64];
    while (out.size() < maxLen) {
        size_t want = std::min<size_t>(sizeof(buf), maxLen - out.size());
        SIZE_T got = 0;
        if (!ReadProcessMemory(h, reinterpret_cast<LPCVOID>((uintptr_t)(addr + out.size())), buf, want, &got) || got == 0)
            return !out.empty();
        for (size_t i = 0; i < got; ++i) {
            if (buf[i] == 0) return true;
            out.push_back(buf[i]);
        }
    }
    return true;
}

uint64_t ResolveRemoteExport(const MemHandle& m, uint64_t base, const std::string& name, int depth = 0);

bool FindModuleByName(const MemHandle& m, const std::wstring& query, HMODULE& outMod, MODULEINFO& outInfo, std::wstring& outPath) {
    outMod = nullptr;
    outInfo = {};
    outPath.clear();
    if (!m.h) return false;
    HMODULE mods[1024]{};
    DWORD needed = 0;
    if (!EnumProcessModulesEx(m.h, mods, sizeof(mods), &needed, LIST_MODULES_ALL)) return false;
    size_t count = std::min<size_t>(needed / sizeof(HMODULE), 1024);
    std::wstring q = util::Lower(query);
    for (size_t i = 0; i < count; ++i) {
        wchar_t buf[MAX_PATH * 4]{};
        if (!GetModuleFileNameExW(m.h, mods[i], buf, (DWORD)(sizeof(buf) / sizeof(buf[0])))) continue;
        std::wstring path = buf;
        std::wstring base = util::Lower(util::BaseName(path));
        if (i == 0 && q.empty()) {
            outMod = mods[i]; outPath = path;
            GetModuleInformation(m.h, mods[i], &outInfo, sizeof(outInfo));
            return true;
        }
        if (!q.empty() && (base == q || base.find(q) != std::wstring::npos || util::Lower(path).find(q) != std::wstring::npos)) {
            outMod = mods[i]; outPath = path;
            if (!GetModuleInformation(m.h, mods[i], &outInfo, sizeof(outInfo))) return false;
            return true;
        }
    }
    return false;
}

uint64_t ResolveRemoteExport(const MemHandle& m, uint64_t base, const std::string& name, int depth) {
    if (!m.h || base == 0 || depth > 8) return 0;
    unsigned char dos[64];
    if (!ReadRemote(m.h, base, dos, sizeof(dos))) return 0;
    if (dos[0] != 'M' || dos[1] != 'Z') return 0;
    LONG lfanew = *reinterpret_cast<LONG*>(dos + 0x3C);
    if (lfanew <= 0) return 0;
    unsigned char nt[4];
    if (!ReadRemote(m.h, base + (uint64_t)lfanew, nt, 4) || nt[0] != 'P' || nt[1] != 'E') return 0;
    unsigned char optHead[0x78];
    uint64_t opt = base + (uint64_t)lfanew + 24;
    if (!ReadRemote(m.h, opt, optHead, sizeof(optHead))) return 0;
    WORD magic = *reinterpret_cast<WORD*>(optHead);
    size_t ddOff = (magic == 0x20B) ? 0x70 : 0x60;
    if (ddOff + 8 > sizeof(optHead)) return 0;
    DWORD expRva = *reinterpret_cast<DWORD*>(optHead + ddOff);
    DWORD expSize = *reinterpret_cast<DWORD*>(optHead + ddOff + 4);
    if (!expRva) return 0;
    unsigned char expDir[40];
    if (!ReadRemote(m.h, base + expRva, expDir, sizeof(expDir))) return 0;
    DWORD numNames = *reinterpret_cast<DWORD*>(expDir + 0x18);
    DWORD addrFuncs = *reinterpret_cast<DWORD*>(expDir + 0x1C);
    DWORD addrNames = *reinterpret_cast<DWORD*>(expDir + 0x20);
    DWORD addrOrd = *reinterpret_cast<DWORD*>(expDir + 0x24);
    if (numNames == 0 || numNames > 100000) return 0;
    for (DWORD i = 0; i < numNames; ++i) {
        DWORD nameRva = 0;
        if (!ReadRemote(m.h, base + addrNames + (uint64_t)i * 4, &nameRva, 4) || !nameRva) continue;
        std::string cur;
        if (!ReadRemoteString(m.h, base + nameRva, cur, 256)) continue;
        if (cur != name) continue;
        WORD ord = 0;
        if (!ReadRemote(m.h, base + addrOrd + (uint64_t)i * 2, &ord, 2)) return 0;
        DWORD funRva = 0;
        if (!ReadRemote(m.h, base + addrFuncs + (uint64_t)ord * 4, &funRva, 4)) return 0;
        if (expSize && funRva >= expRva && funRva < expRva + expSize) {
            // Forwarded export: "DLL.Function" (or API-set style "api-ms-...Function").
            std::string fwd;
            if (!ReadRemoteString(m.h, base + funRva, fwd, 256)) return 0;
            size_t dot = fwd.rfind('.');
            if (dot == std::string::npos || dot == 0 || dot + 1 >= fwd.size()) return 0;
            std::wstring dll = util::Widen(fwd.substr(0, dot));
            if (dll.find(L'.') == std::wstring::npos) dll += L".dll";
            HMODULE fmod = nullptr;
            MODULEINFO finfo{};
            std::wstring fpath;
            if (!FindModuleByName(m, dll, fmod, finfo, fpath)) return 0;
            return ResolveRemoteExport(m, (uint64_t)(uintptr_t)finfo.lpBaseOfDll, fwd.substr(dot + 1), depth + 1);
        }
        return base + funRva;
    }
    return 0;
}

MemHandle* CheckMem(lua_State* L, int idx = 1) {
    return reinterpret_cast<MemHandle*>(luaL_checkudata(L, idx, "OceanMem"));
}

// ---------- memory handle methods ----------

int mem_gc(lua_State* L) {
    auto* m = reinterpret_cast<MemHandle*>(luaL_testudata(L, 1, "OceanMem"));
    if (m && m->h && m->h != INVALID_HANDLE_VALUE) { CloseHandle(m->h); m->h = nullptr; }
    return 0;
}

int mem_close(lua_State* L) {
    auto* m = CheckMem(L);
    if (m->h && m->h != INVALID_HANDLE_VALUE) { CloseHandle(m->h); m->h = nullptr; }
    return 0;
}

int mem_read(lua_State* L) {
    auto* m = CheckMem(L);
    lua_Integer addr = luaL_checkinteger(L, 2);
    lua_Integer len = luaL_optinteger(L, 3, 0);
    if (!m->h || len <= 0 || len > 4 * 1024 * 1024) { lua_pushnil(L); return 1; }
    std::string buf((size_t)len, '\0');
    SIZE_T got = 0;
    if (!ReadProcessMemory(m->h, reinterpret_cast<LPCVOID>((uintptr_t)addr), buf.data(), (SIZE_T)len, &got) || got == 0) {
        lua_pushnil(L); return 1;
    }
    lua_pushlstring(L, buf.data(), got);
    return 1;
}

int mem_cstr(lua_State* L) {
    auto* m = CheckMem(L);
    lua_Integer addr = luaL_checkinteger(L, 2);
    lua_Integer maxLen = luaL_optinteger(L, 3, 256);
    if (!m->h || maxLen <= 0) { lua_pushnil(L); return 1; }
    if (maxLen > 65536) maxLen = 65536;
    std::string out;
    char buf[128];
    while ((lua_Integer)out.size() < maxLen) {
        size_t want = (size_t)std::min<lua_Integer>(sizeof(buf), maxLen - (lua_Integer)out.size());
        SIZE_T got = 0;
        if (!ReadProcessMemory(m->h, reinterpret_cast<LPCVOID>((uintptr_t)(addr + (lua_Integer)out.size())), buf, want, &got) || got == 0) {
            if (out.empty()) { lua_pushnil(L); return 1; }
            break;
        }
        bool done = false;
        for (size_t i = 0; i < got; ++i) {
            if (buf[i] == 0) { done = true; break; }
            out.push_back(buf[i]);
        }
        if (done) break;
    }
    lua_pushlstring(L, out.data(), out.size());
    return 1;
}

template <typename T>
int mem_read_typed(lua_State* L) {
    auto* m = CheckMem(L);
    lua_Integer addr = luaL_checkinteger(L, 2);
    T v{};
    if (!m->h || !ReadRemote(m->h, (uint64_t)addr, &v, sizeof(T))) { lua_pushnil(L); return 1; }
    lua_pushinteger(L, (lua_Integer)v);
    return 1;
}

int mem_u8(lua_State* L) { return mem_read_typed<unsigned char>(L); }
int mem_u16(lua_State* L) { return mem_read_typed<unsigned short>(L); }
int mem_u32(lua_State* L) { return mem_read_typed<unsigned int>(L); }
int mem_i32(lua_State* L) { return mem_read_typed<int>(L); }
int mem_u64(lua_State* L) { return mem_read_typed<unsigned long long>(L); }

int mem_modules(lua_State* L) {
    auto* m = CheckMem(L);
    lua_newtable(L);
    if (!m->h) return 1;
    HMODULE mods[1024]{};
    DWORD needed = 0;
    if (!EnumProcessModulesEx(m->h, mods, sizeof(mods), &needed, LIST_MODULES_ALL)) return 1;
    size_t count = std::min<size_t>(needed / sizeof(HMODULE), 1024);
    int n = 0;
    for (size_t i = 0; i < count; ++i) {
        wchar_t buf[MAX_PATH * 4]{};
        if (!GetModuleFileNameExW(m->h, mods[i], buf, (DWORD)(sizeof(buf) / sizeof(buf[0])))) continue;
        MODULEINFO mi{};
        if (!GetModuleInformation(m->h, mods[i], &mi, sizeof(mi))) continue;
        std::wstring path = buf;
        lua_newtable(L);
        lua_pushstring(L, util::Utf8(util::BaseName(path)).c_str()); lua_setfield(L, -2, "name");
        lua_pushstring(L, util::Utf8(path).c_str()); lua_setfield(L, -2, "path");
        lua_pushinteger(L, (lua_Integer)(uintptr_t)mi.lpBaseOfDll); lua_setfield(L, -2, "base");
        lua_pushinteger(L, (lua_Integer)mi.SizeOfImage); lua_setfield(L, -2, "size");
        lua_rawseti(L, -2, ++n);
    }
    return 1;
}

int mem_module(lua_State* L) {
    auto* m = CheckMem(L);
    const char* q = luaL_optstring(L, 2, "");
    std::wstring query = util::Widen(q ? q : "");
    HMODULE mod = nullptr; MODULEINFO mi{}; std::wstring path;
    if (!FindModuleByName(*m, query, mod, mi, path)) { lua_pushnil(L); return 1; }
    lua_newtable(L);
    lua_pushstring(L, util::Utf8(util::BaseName(path)).c_str()); lua_setfield(L, -2, "name");
    lua_pushstring(L, util::Utf8(path).c_str()); lua_setfield(L, -2, "path");
    lua_pushinteger(L, (lua_Integer)(uintptr_t)mi.lpBaseOfDll); lua_setfield(L, -2, "base");
    lua_pushinteger(L, (lua_Integer)mi.SizeOfImage); lua_setfield(L, -2, "size");
    return 1;
}

int mem_regions(lua_State* L) {
    auto* m = CheckMem(L);
    lua_newtable(L);
    if (!m->h) return 1;
    uint64_t addr = 0;
    MEMORY_BASIC_INFORMATION mbi{};
    int n = 0;
    while (addr < 0x7FFFFFFF0000ULL && n < 4096) {
        if (VirtualQueryEx(m->h, reinterpret_cast<LPCVOID>((uintptr_t)addr), &mbi, sizeof(mbi)) == 0) break;
        lua_newtable(L);
        lua_pushinteger(L, (lua_Integer)(uintptr_t)mbi.BaseAddress); lua_setfield(L, -2, "base");
        lua_pushinteger(L, (lua_Integer)mbi.RegionSize); lua_setfield(L, -2, "size");
        lua_pushinteger(L, (lua_Integer)mbi.State); lua_setfield(L, -2, "state");
        lua_pushinteger(L, (lua_Integer)mbi.Protect); lua_setfield(L, -2, "protect");
        lua_pushinteger(L, (lua_Integer)mbi.Type); lua_setfield(L, -2, "type");
        lua_rawseti(L, -2, ++n);
        uint64_t next = (uint64_t)(uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (next <= addr) break;
        addr = next;
    }
    return 1;
}

int mem_export(lua_State* L) {
    auto* m = CheckMem(L);
    const char* modName = luaL_optstring(L, 2, "");
    const char* expName = luaL_checkstring(L, 3);
    HMODULE mod = nullptr; MODULEINFO mi{}; std::wstring path;
    if (!FindModuleByName(*m, util::Widen(modName ? modName : ""), mod, mi, path)) { lua_pushnil(L); return 1; }
    uint64_t addr = ResolveRemoteExport(*m, (uint64_t)(uintptr_t)mi.lpBaseOfDll, expName ? expName : "");
    if (!addr) { lua_pushnil(L); return 1; }
    lua_pushinteger(L, (lua_Integer)addr);
    return 1;
}

int mem_index(lua_State* L) {
    auto* m = CheckMem(L);
    const char* key = luaL_checkstring(L, 2);
    if (std::strcmp(key, "pid") == 0) { lua_pushinteger(L, (lua_Integer)m->pid); return 1; }
    if (lua_getmetatable(L, 1)) {
        lua_pushvalue(L, 2);
        lua_rawget(L, -2);
        if (lua_isfunction(L, -1)) return 1;
        lua_pop(L, 2);
    }
    lua_pushnil(L);
    return 1;
}

// ---------- global scan API ----------

int scan_flag(lua_State* L) {
    RunState* rs = GetRunState(L);
    if (!rs || !rs->onFlag || !*rs->onFlag) { lua_pushboolean(L, 0); return 1; }
    LuaFlag f;
    f.name = LuaStringW(L, 1);
    if (lua_istable(L, 2)) {
        lua_getfield(L, 2, "details"); if (lua_isstring(L, -1)) f.details = util::Widen(lua_tostring(L, -1)); lua_pop(L, 1);
    } else if (!lua_isnoneornil(L, 2)) {
        f.details = LuaStringW(L, 2);
    }
    int optIdx = lua_istable(L, 2) ? 2 : 3;
    if (lua_istable(L, optIdx)) {
        auto getS = [&](const char* k, std::wstring& dst) {
            lua_getfield(L, optIdx, k);
            if (lua_isstring(L, -1)) dst = util::Widen(lua_tostring(L, -1));
            lua_pop(L, 1);
        };
        std::wstring v;
        getS("category", v); if (!v.empty()) f.category = v;
        v.clear(); getS("severity", v); if (!v.empty()) f.severity = v;
        v.clear(); getS("game", v); if (!v.empty()) f.game = v;
        getS("path", f.path);
        getS("process", f.process);
        getS("sha256", f.sha256);
        v.clear(); getS("description", v); if (!v.empty() && f.details.empty()) f.details = v;
    }
    if (f.name.empty()) { lua_pushboolean(L, 0); return 1; }
    (*rs->onFlag)(f);
    rs->flags++;
    lua_pushboolean(L, 1);
    return 1;
}

int scan_activity(lua_State* L) {
    RunState* rs = GetRunState(L);
    std::wstring cat = lua_isstring(L, 1) ? util::Widen(lua_tostring(L, 1)) : L"Lua";
    std::wstring name = lua_isstring(L, 2) ? util::Widen(lua_tostring(L, 2)) : L"script";
    std::wstring detail = lua_isstring(L, 3) ? util::Widen(lua_tostring(L, 3)) : L"";
    EmitActivity(rs, cat, name, detail, L"Info");
    lua_pushboolean(L, 1);
    return 1;
}

int scan_log(lua_State* L) {
    RunState* rs = GetRunState(L);
    std::wstring msg = LuaStringW(L, 1);
    EmitActivity(rs, L"Lua", L"Script log", msg, L"Info");
    lua_pushboolean(L, 1);
    return 1;
}

int scan_file_exists(lua_State* L) {
    const char* p = luaL_checkstring(L, 1);
    lua_pushboolean(L, util::FileExists(util::Widen(p ? p : "")) ? 1 : 0);
    return 1;
}

int scan_read_file(lua_State* L) {
    const char* p = luaL_checkstring(L, 1);
    lua_Integer maxLen = luaL_optinteger(L, 2, 4 * 1024 * 1024);
    if (maxLen <= 0) maxLen = 1;
    if (maxLen > 8 * 1024 * 1024) maxLen = 8 * 1024 * 1024;
    HANDLE h = CreateFileW(util::Widen(p ? p : "").c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) { lua_pushnil(L); return 1; }
    std::string out;
    out.resize((size_t)maxLen);
    DWORD got = 0;
    BOOL ok = ReadFile(h, out.data(), (DWORD)out.size(), &got, nullptr);
    CloseHandle(h);
    if (!ok) { lua_pushnil(L); return 1; }
    out.resize(got);
    lua_pushlstring(L, out.data(), out.size());
    return 1;
}

int scan_file_sha256(lua_State* L) {
    const char* p = luaL_checkstring(L, 1);
    std::string h = util::Sha256File(util::Widen(p ? p : ""));
    if (h.empty()) { lua_pushnil(L); return 1; }
    lua_pushlstring(L, h.data(), h.size());
    return 1;
}

int scan_sleep(lua_State* L) {
    lua_Integer ms = luaL_optinteger(L, 1, 10);
    if (ms < 0) ms = 0;
    if (ms > 500) ms = 500;
    Sleep((DWORD)ms);
    return 0;
}

int scan_processes(lua_State* L) {
    lua_newtable(L);
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 1;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    int n = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (++n > 2000) break;
            lua_newtable(L);
            lua_pushinteger(L, (lua_Integer)pe.th32ProcessID); lua_setfield(L, -2, "pid");
            lua_pushstring(L, util::Utf8(pe.szExeFile).c_str()); lua_setfield(L, -2, "name");
            std::wstring path;
            HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
            if (hp) {
                wchar_t buf[MAX_PATH * 4]{};
                DWORD sz = (DWORD)(sizeof(buf) / sizeof(buf[0]));
                if (QueryFullProcessImageNameW(hp, 0, buf, &sz)) path = buf;
                CloseHandle(hp);
            }
            lua_pushstring(L, util::Utf8(path).c_str()); lua_setfield(L, -2, "path");
            lua_rawseti(L, -2, n);
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return 1;
}

int scan_memory(lua_State* L) {
    DWORD pid = 0;
    if (lua_isinteger(L, 1) || lua_isnumber(L, 1)) {
        pid = (DWORD)lua_tointeger(L, 1);
    } else if (lua_isstring(L, 1)) {
        std::wstring want = util::Lower(util::Widen(lua_tostring(L, 1)));
        if (want.size() > 4 && want.substr(want.size() - 4) == L".exe") want = want.substr(0, want.size() - 4);
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe{};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(snap, &pe)) {
                do {
                    std::wstring bn = util::Lower(pe.szExeFile);
                    if (bn == want || bn == want + L".exe" || bn.find(want) == 0) { pid = pe.th32ProcessID; break; }
                } while (Process32NextW(snap, &pe));
            }
            CloseHandle(snap);
        }
    } else {
        lua_pushnil(L); return 1;
    }
    if (!pid) { lua_pushnil(L); return 1; }
    HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!h) { lua_pushnil(L); return 1; }
    auto* m = reinterpret_cast<MemHandle*>(lua_newuserdatauv(L, sizeof(MemHandle), 0));
    m->h = h;
    m->pid = pid;
    luaL_setmetatable(L, "OceanMem");
    return 1;
}

void RegisterMemMethods(lua_State* L) {
    static const luaL_Reg methods[] = {
        { "close", mem_close }, { "read", mem_read }, { "reads", mem_read }, { "cstr", mem_cstr },
        { "u8", mem_u8 }, { "u16", mem_u16 }, { "u32", mem_u32 }, { "i32", mem_i32 }, { "u64", mem_u64 },
        { "modules", mem_modules }, { "module", mem_module }, { "regions", mem_regions }, { "export", mem_export },
        { "__gc", mem_gc },
        { nullptr, nullptr }
    };
    if (luaL_newmetatable(L, "OceanMem")) {
        luaL_setfuncs(L, methods, 0);
        lua_pushcfunction(L, mem_index);
        lua_setfield(L, -2, "__index");
    }
    lua_pop(L, 1);
}

void ScriptHook(lua_State* L, lua_Debug* ar) {
    (void)ar;
    RunState* rs = GetRunState(L);
    if (!rs) return;
    rs->instructions += 10000;
    if (rs->instructions > 3000000) {
        luaL_error(L, "Lua script instruction limit exceeded");
    }
}

bool LoadAndRunFile(const std::wstring& path, const std::wstring& name,
                    const std::function<void(const LuaFlag&)>& onFlag,
                    const std::function<void(const LuaActivity&)>& onActivity,
                    int& outFlags) {
    std::string source;
    if (!util::ReadFileUtf8(path, source)) {
        LuaActivity a; a.category = L"Lua"; a.name = name; a.detail = L"Could not read script"; a.severity = L"Medium";
        onActivity(a);
        return false;
    }
    if (source.size() >= 3 && (unsigned char)source[0] == 0xEF &&
        (unsigned char)source[1] == 0xBB && (unsigned char)source[2] == 0xBF) {
        source.erase(0, 3);
    }
    if (source.size() > 1024 * 1024) source.resize(1024 * 1024);
    lua_State* L = luaL_newstate();
    if (!L) return false;
    RunState rs;
    rs.onFlag = &onFlag;
    rs.onActivity = &onActivity;
    rs.instructions = 0;
    rs.flags = 0;
    lua_pushlightuserdata(L, &rs);
    lua_setfield(L, LUA_REGISTRYINDEX, "ocean_run");
    luaL_requiref(L, LUA_GNAME, luaopen_base, 1); lua_pop(L, 1);
    luaL_requiref(L, LUA_TABLIBNAME, luaopen_table, 1); lua_pop(L, 1);
    luaL_requiref(L, LUA_STRLIBNAME, luaopen_string, 1); lua_pop(L, 1);
    luaL_requiref(L, LUA_MATHLIBNAME, luaopen_math, 1); lua_pop(L, 1);
    luaL_requiref(L, LUA_UTF8LIBNAME, luaopen_utf8, 1); lua_pop(L, 1);
    // Remove unsafe globals from base.
    const char* blocked[] = { "dofile", "loadfile", "load", "require", "collectgarbage", "rawlen" };
    for (auto b : blocked) { lua_pushnil(L); lua_setglobal(L, b); }
    RegisterMemMethods(L);
    // scan table
    lua_newtable(L);
    struct Fn { const char* name; lua_CFunction fn; };
    static const Fn fns[] = {
        { "flag", scan_flag }, { "activity", scan_activity }, { "log", scan_log },
        { "file_exists", scan_file_exists }, { "read_file", scan_read_file },
        { "file_sha256", scan_file_sha256 }, { "sleep", scan_sleep },
        { "processes", scan_processes }, { "memory", scan_memory }
    };
    for (auto& f : fns) { lua_pushcfunction(L, f.fn); lua_setfield(L, -2, f.name); }
    lua_setglobal(L, "scan");
    // Make print() go to activity log instead of stdout.
    lua_pushcfunction(L, scan_log); lua_setglobal(L, "print");
    lua_sethook(L, ScriptHook, LUA_MASKCOUNT, 10000);
    int rc = luaL_loadbufferx(L, source.data(), source.size(), util::Utf8(path).c_str(), "t");
    if (rc == LUA_OK) rc = lua_pcall(L, 0, 0, 0);
    if (rc != LUA_OK) {
        std::wstring err = L"Lua error: " + util::Widen(lua_tostring(L, -1) ? lua_tostring(L, -1) : "unknown");
        LuaActivity a; a.category = L"Lua"; a.name = name; a.detail = err; a.severity = L"Medium";
        onActivity(a);
        lua_close(L);
        return false;
    }
    outFlags += rs.flags;
    {
        LuaActivity a; a.category = L"Lua"; a.name = name;
        a.detail = L"Script executed · " + std::to_wstring(rs.flags) + L" flag(s)";
        a.severity = rs.flags > 0 ? L"High" : L"Info";
        onActivity(a);
    }
    lua_close(L);
    return true;
}

} // namespace

int RunLuaScripts(const std::wstring& scriptDir,
                  const std::function<void(const LuaFlag&)>& onFlag,
                  const std::function<void(const LuaActivity&)>& onActivity,
                  int* outScripts,
                  int* outFlags) {
    int scripts = 0, flags = 0;
    if (!scriptDir.empty()) {
        WIN32_FIND_DATAW fd{};
        HANDLE h = FindFirstFileW((scriptDir + L"\\*.lua").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
                if (scripts >= 64) break;
                std::wstring name = fd.cFileName;
                int before = flags;
                (void)before;
                LoadAndRunFile(scriptDir + L"\\" + name, name, onFlag, onActivity, flags);
                ++scripts;
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
    if (outScripts) *outScripts = scripts;
    if (outFlags) *outFlags = flags;
    return scripts;
}
