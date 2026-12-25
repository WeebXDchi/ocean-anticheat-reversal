#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include "server.h"
#include "app.h"
#include "util.h"
#include "scanner.h"
#include <algorithm>
#include <atomic>
#include <map>
#include <mutex>
#include <sstream>
#include <thread>
#include <vector>

#pragma comment(lib, "ws2_32.lib")

namespace {

std::atomic<bool> gSrvRunning{false};
SOCKET gListenSocket = INVALID_SOCKET;
std::thread gAcceptThread;
int gSrvPort = 0;
std::mutex gSrvMutex;
std::mutex gScanRequestMutex;
unsigned long long gLastScanRequestTick = 0;
long long gLastScanRequestId = 0;
int gLastScanRequestCount = 0;

std::string LoadDashboardResource() {
    HRSRC res = FindResourceW(nullptr, MAKEINTRESOURCEW(101), RT_RCDATA);
    if (res) {
        DWORD sz = SizeofResource(nullptr, res);
        HGLOBAL h = LoadResource(nullptr, res);
        void* p = h ? LockResource(h) : nullptr;
        if (p && sz) return std::string((const char*)p, sz);
    }
    return "<!doctype html><meta charset=utf-8><body style='background:#1F2A44;color:#E6F0FF;font-family:Segoe UI'>"
           "<h1>Ocean dashboard unavailable</h1><p>Embedded dashboard resource missing.</p></body>";
}

void SendAll(SOCKET s, const char* data, size_t len) {
    size_t off = 0;
    while (off < len) {
        int n = send(s, data + off, (int)std::min<size_t>(len - off, 65536), 0);
        if (n <= 0) break;
        off += (size_t)n;
    }
}

void SendResponse(SOCKET s, int code, const char* reason, const std::string& contentType, const std::string& body) {
    char hdr[1024];
    int n = snprintf(hdr, sizeof(hdr),
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %zu\r\n"
                     "Cache-Control: no-store\r\n"
                     "X-Content-Type-Options: nosniff\r\n"
                     "Connection: close\r\n\r\n",
                     code, reason, contentType.c_str(), body.size());
    SendAll(s, hdr, (size_t)n);
    if (!body.empty()) SendAll(s, body.data(), body.size());
}

std::map<std::string, std::string> ParseQuery(const std::string& q) {
    std::map<std::string, std::string> out;
    size_t p = 0;
    while (p < q.size()) {
        size_t amp = q.find('&', p);
        std::string item = q.substr(p, amp == std::string::npos ? std::string::npos : amp - p);
        size_t eq = item.find('=');
        if (eq != std::string::npos) {
            std::string k = util::UrlDecode(item.substr(0, eq));
            std::string v = util::UrlDecode(item.substr(eq + 1));
            out[k] = v;
        }
        if (amp == std::string::npos) break;
        p = amp + 1;
    }
    return out;
}

std::wstring QueryW(const std::map<std::string, std::string>& q, const char* key) {
    auto it = q.find(key);
    return it == q.end() ? L"" : util::Widen(it->second);
}

std::string FindingsJson(const std::map<std::string, std::string>& q) {
    std::vector<Finding> all;
    // Default to the newest scan so repeated scans never duplicate the visible result list.
    // scan=latest|current (default), scan=all, or scan=<scanId> selects history explicitly.
    std::string scanFilter = "latest";
    auto sit = q.find("scan");
    if (sit != q.end()) {
        std::string v = util::TrimAscii(sit->second);
        if (!v.empty()) scanFilter = v;
    }
    if (scanFilter == "all") {
        AppDb().GetFindings(all, 5000, true);
    } else {
        long long sid = 0;
        if (scanFilter == "latest" || scanFilter == "current") AppDb().GetLatestScanId(sid);
        else sid = atoll(scanFilter.c_str());
        if (sid > 0) AppDb().GetFindingsForScan(sid, all, 5000, true);
    }
    std::wstring fgame = QueryW(q, "game");
    std::wstring fsev = QueryW(q, "severity");
    std::wstring fcat = QueryW(q, "category");
    std::wstring fq = QueryW(q, "q");
    int limit = 1000;
    auto lt = q.find("limit");
    if (lt != q.end()) {
        int v = atoi(lt->second.c_str());
        if (v > 0 && v <= 5000) limit = v;
    }
    std::ostringstream os;
    os << "[";
    bool first = true;
    int emitted = 0;
    for (const auto& f : all) {
        if (emitted >= limit) break;
        if (!fgame.empty() && !util::IContains(f.game, fgame)) continue;
        if (!fsev.empty() && !util::IEquals(f.severity, fsev)) continue;
        if (!fcat.empty() && !util::IContains(f.category, fcat)) continue;
        if (!fq.empty()) {
            if (!util::IContains(f.name, fq) && !util::IContains(f.path, fq) &&
                !util::IContains(f.process, fq) && !util::IContains(f.details, fq) &&
                !util::IContains(f.sha256, fq)) continue;
        }
        if (!first) os << ",";
        first = false;
        os << "{"
           << "\"id\":" << f.id << ","
           << "\"scanId\":" << f.scanId << ","
           << "\"game\":\"" << util::JsonEscapeUtf8(f.game) << "\","
           << "\"category\":\"" << util::JsonEscapeUtf8(f.category) << "\","
           << "\"name\":\"" << util::JsonEscapeUtf8(f.name) << "\","
           << "\"severity\":\"" << util::JsonEscapeUtf8(f.severity) << "\","
           << "\"path\":\"" << util::JsonEscapeUtf8(f.path) << "\","
           << "\"process\":\"" << util::JsonEscapeUtf8(f.process) << "\","
           << "\"sha256\":\"" << util::JsonEscapeUtf8(f.sha256) << "\","
           << "\"details\":\"" << util::JsonEscapeUtf8(f.details) << "\","
           << "\"timestamp\":\"" << util::JsonEscapeUtf8(f.timestamp) << "\""
           << "}";
        ++emitted;
    }
    os << "]";
    return os.str();
}

std::string ActivityJson(const std::map<std::string, std::string>& q) {
    std::vector<ActivityItem> all;
    std::string scanFilter = "latest";
    auto sit = q.find("scan");
    if (sit != q.end()) {
        std::string v = util::TrimAscii(sit->second);
        if (!v.empty()) scanFilter = v;
    }
    if (scanFilter == "all") {
        std::vector<ScanSummary> scans;
        AppDb().GetScans(scans, 50);
        for (const auto& sc : scans) {
            std::vector<ActivityItem> part;
            AppDb().GetActivityForScan(sc.id, part, 5000);
            for (auto& a : part) {
                if (all.size() >= 5000) break;
                all.push_back(std::move(a));
            }
            if (all.size() >= 5000) break;
        }
    } else {
        long long sid = 0;
        if (scanFilter == "latest" || scanFilter == "current") AppDb().GetLatestScanId(sid);
        else sid = atoll(scanFilter.c_str());
        if (sid > 0) AppDb().GetActivityForScan(sid, all, 5000);
    }
    std::wstring fcat = QueryW(q, "category");
    std::wstring fq = QueryW(q, "q");
    std::wstring fsev = QueryW(q, "severity");
    int limit = 3000;
    auto lt = q.find("limit");
    if (lt != q.end()) {
        int v = atoi(lt->second.c_str());
        if (v > 0 && v <= 5000) limit = v;
    }
    std::ostringstream os;
    os << "[";
    bool first = true;
    int emitted = 0;
    for (const auto& a : all) {
        if (emitted >= limit) break;
        if (!fcat.empty() && !util::IContains(a.category, fcat)) continue;
        if (!fsev.empty() && !util::IEquals(a.severity, fsev)) continue;
        if (!fq.empty()) {
            if (!util::IContains(a.name, fq) && !util::IContains(a.path, fq) &&
                !util::IContains(a.detail, fq) && !util::IContains(a.category, fq)) continue;
        }
        if (!first) os << ",";
        first = false;
        os << "{"
           << "\"id\":" << a.id << ","
           << "\"scanId\":" << a.scanId << ","
           << "\"time\":\"" << util::JsonEscapeUtf8(a.timestamp) << "\","
           << "\"category\":\"" << util::JsonEscapeUtf8(a.category) << "\","
           << "\"name\":\"" << util::JsonEscapeUtf8(a.name) << "\","
           << "\"path\":\"" << util::JsonEscapeUtf8(a.path) << "\","
           << "\"detail\":\"" << util::JsonEscapeUtf8(a.detail) << "\","
           << "\"severity\":\"" << util::JsonEscapeUtf8(a.severity) << "\""
           << "}";
        ++emitted;
    }
    os << "]";
    return os.str();
}

std::string ScansJson(const std::map<std::string, std::string>& q) {
    int limit = 50;
    auto lt = q.find("limit");
    if (lt != q.end()) {
        int v = atoi(lt->second.c_str());
        if (v > 0 && v <= 200) limit = v;
    }
    std::vector<ScanSummary> scans;
    AppDb().GetScans(scans, limit);
    std::ostringstream os;
    os << "[";
    for (size_t i = 0; i < scans.size(); ++i) {
        if (i) os << ",";
        os << "{"
           << "\"id\":" << scans[i].id << ","
           << "\"started\":\"" << util::JsonEscapeUtf8(scans[i].started) << "\","
           << "\"finished\":\"" << util::JsonEscapeUtf8(scans[i].finished) << "\","
           << "\"games\":\"" << util::JsonEscapeUtf8(scans[i].games) << "\","
           << "\"findings\":" << scans[i].findingCount << ","
           << "\"activity\":" << scans[i].activityCount
           << "}";
    }
    os << "]";
    return os.str();
}

std::string StatsJson() {
    DbStats s;
    AppDb().GetStats(s);
    std::ostringstream os;
    os << "{"
       << "\"scans\":" << s.scans << ","
       << "\"latestScanId\":" << s.latestScanId << ","
       << "\"findings\":" << s.findings << ","
       << "\"totalFindings\":" << s.totalFindings << ","
       << "\"activity\":" << s.activity << ","
       << "\"totalActivity\":" << s.totalActivity << ","
       << "\"high\":" << s.high << ","
       << "\"scanning\":" << (AppIsScanning() ? "true" : "false") << ","
       << "\"progress\":" << AppProgress() << ","
       << "\"elapsedSeconds\":" << AppScanElapsedSeconds() << ","
       << "\"uptimeSeconds\":" << (unsigned long long)(GetTickCount64() / 1000ULL) << ","
       << "\"status\":\"" << util::JsonEscapeUtf8(AppStatusText()) << "\","       << "\"serverUrl\":\"" << util::JsonEscapeUtf8(AppServerUrl()) << "\","
       << "\"byCategory\":[";
    for (size_t i = 0; i < s.byCategory.size(); ++i) {
        if (i) os << ",";
        os << "{\"category\":\"" << util::JsonEscapeUtf8(s.byCategory[i].first)
           << "\",\"count\":" << s.byCategory[i].second << "}";
    }
    os << "],\"byGame\":[";
    for (size_t i = 0; i < s.byGame.size(); ++i) {
        if (i) os << ",";
        os << "{\"game\":\"" << util::JsonEscapeUtf8(s.byGame[i].first)
           << "\",\"count\":" << s.byGame[i].second << "}";
    }
    os << "]}";
    return os.str();
}

void HandleClient(SOCKET client) {
    DWORD timeout = 5000;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
    std::string req;
    req.reserve(8192);
    char buf[4096];
    while (req.size() < 65536) {
        int n = recv(client, buf, sizeof(buf), 0);
        if (n <= 0) break;
        req.append(buf, (size_t)n);
        if (req.find("\r\n\r\n") != std::string::npos) break;
    }
    size_t lineEnd = req.find("\r\n");
    std::string line = req.substr(0, lineEnd);
    std::istringstream ls(line);
    std::string method, target, proto;
    ls >> method >> target >> proto;
    if (method.empty() || target.empty()) {
        SendResponse(client, 400, "Bad Request", "application/json", "{\"ok\":false,\"error\":\"bad request\"}");
        closesocket(client);
        return;
    }
    std::string path = target, query;
    size_t qpos = target.find('?');
    if (qpos != std::string::npos) {
        path = target.substr(0, qpos);
        query = target.substr(qpos + 1);
    }
    auto q = ParseQuery(query);

    if (method == "GET" && (path == "/" || path == "/index.html")) {
        SendResponse(client, 200, "OK", "text/html; charset=utf-8", LoadDashboardResource());
    } else if (method == "GET" && path.rfind("/custom-gui/theme/", 0) == 0) {
        SendResponse(client, 200, "OK", "application/json; charset=utf-8", AppThemeJsonUtf8());
    } else if (method == "GET" && path == "/api/theme") {
        SendResponse(client, 200, "OK", "application/json; charset=utf-8", AppThemeJsonUtf8());
    } else if (method == "GET" && path == "/api/findings") {
        SendResponse(client, 200, "OK", "application/json; charset=utf-8", FindingsJson(q));
    } else if (method == "GET" && path == "/api/activity") {
        SendResponse(client, 200, "OK", "application/json; charset=utf-8", ActivityJson(q));
    } else if (method == "GET" && path == "/api/stats") {
        SendResponse(client, 200, "OK", "application/json; charset=utf-8", StatsJson());
    } else if (method == "GET" && path == "/api/scans") {
        SendResponse(client, 200, "OK", "application/json; charset=utf-8", ScansJson(q));
    } else if (method == "GET" && path == "/api/health") {
        SendResponse(client, 200, "OK", "application/json; charset=utf-8",
                     "{\"ok\":true,\"app\":\"Ocean\",\"localOnly\":true}");
    } else if (method == "GET" && path == "/api/screenshot") {
        std::string image;
        std::wstring file = util::StateDir() + L"\\screenshots\\latest.bmp";
        if (util::FileExists(file) && util::ReadFileUtf8(file, image) && !image.empty()) {
            SendResponse(client, 200, "OK", "image/bmp", image);
        } else {
            SendResponse(client, 404, "Not Found", "application/json; charset=utf-8",
                         "{\"ok\":false,\"error\":\"no screenshot captured\"}");
        }
    } else if ((method == "POST" || method == "GET") && path == "/api/scan") {
        auto it = q.find("games");
        std::string param = it == q.end() ? "" : it->second;
        std::vector<std::wstring> games;
        if (util::TrimAscii(param).empty()) games = AppSelectedGames();
        else games = ParseGameSelection(param);
        if (games.empty()) {
            SendResponse(client, 400, "Bad Request", "application/json; charset=utf-8",
                         "{\"ok\":false,\"error\":\"no valid games selected\"}");
        } else {
            std::lock_guard<std::mutex> scanLk(gScanRequestMutex);
            if (AppIsScanning()) {
                SendResponse(client, 409, "Conflict", "application/json; charset=utf-8",
                             "{\"ok\":false,\"error\":\"scan already running\"}");
            } else {
                unsigned long long now = GetTickCount64();
                // Debounce duplicate submits (double-click / held Enter). A scan requested less than
                // 1.2s after the previous one finished returns the previous result instead of
                // inserting another identical scan + findings into SQLite.
                if (gLastScanRequestTick && now - gLastScanRequestTick < 1200) {
                    std::ostringstream os;
                    os << "{\"ok\":true,\"findings\":" << gLastScanRequestCount
                       << ",\"scanId\":" << gLastScanRequestId << ",\"duplicateIgnored\":true}";
                    SendResponse(client, 200, "OK", "application/json; charset=utf-8", os.str());
                } else {
                    int count = 0;
                    long long scanId = 0;
                    bool ok = AppRunScanSync(games, count, scanId);
                    if (!ok) {
                        SendResponse(client, 409, "Conflict", "application/json; charset=utf-8",
                                     "{\"ok\":false,\"error\":\"scan already running\"}");
                    } else {
                        gLastScanRequestTick = GetTickCount64();
                        gLastScanRequestId = scanId;
                        gLastScanRequestCount = count;
                        std::ostringstream os;
                        os << "{\"ok\":true,\"findings\":" << count << ",\"scanId\":" << scanId << "}";
                        SendResponse(client, 200, "OK", "application/json; charset=utf-8", os.str());
                    }
                }
            }
        }
    } else {
        SendResponse(client, 404, "Not Found", "application/json; charset=utf-8",
                     "{\"ok\":false,\"error\":\"not found\"}");
    }
    closesocket(client);
}

void AcceptLoop() {
    while (gSrvRunning.load()) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(gListenSocket, &rfds);
        timeval tv{0, 300000};
        int sel = select(0, &rfds, nullptr, nullptr, &tv);
        if (sel <= 0) continue;
        SOCKET c = accept(gListenSocket, nullptr, nullptr);
        if (c == INVALID_SOCKET) continue;
        std::thread(HandleClient, c).detach();
    }
}

} // namespace

bool StartHttpServer(int preferredPort, std::wstring& outUrl) {
    std::lock_guard<std::mutex> lk(gSrvMutex);
    if (gSrvRunning.load()) { outUrl = AppServerUrl(); return true; }
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return false;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) { WSACleanup(); return false; }
    BOOL excl = TRUE;
    setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&excl, sizeof(excl));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    bool bound = false;
    int port = preferredPort;
    for (int tries = 0; tries < 30; ++tries, ++port) {
        addr.sin_port = htons((u_short)port);
        if (bind(s, (sockaddr*)&addr, sizeof(addr)) == 0) { bound = true; break; }
    }
    if (!bound || listen(s, SOMAXCONN) != 0) {
        closesocket(s);
        WSACleanup();
        return false;
    }
    gListenSocket = s;
    sockaddr_in actual{};
    int alen = sizeof(actual);
    getsockname(s, (sockaddr*)&actual, &alen);
    gSrvPort = ntohs(actual.sin_port);
    gSrvRunning.store(true);
    outUrl = L"http://127.0.0.1:" + std::to_wstring(gSrvPort) + L"/";
    AppSetServerUrl(outUrl);
    util::WriteFileUtf8(util::StateDir() + L"\\server-url.txt", util::Utf8(outUrl));
    gAcceptThread = std::thread(AcceptLoop);
    return true;
}

void StopHttpServer() {
    std::lock_guard<std::mutex> lk(gSrvMutex);
    if (!gSrvRunning.exchange(false)) return;
    if (gListenSocket != INVALID_SOCKET) {
        closesocket(gListenSocket);
        gListenSocket = INVALID_SOCKET;
    }
    if (gAcceptThread.joinable()) gAcceptThread.join();
    WSACleanup();
}
