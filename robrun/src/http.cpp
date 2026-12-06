#include "http.h"
#include <windows.h>
#include <winhttp.h>
#include <cstdio>

namespace {

struct Url {
    std::wstring host;
    std::wstring path;
    INTERNET_PORT port = INTERNET_DEFAULT_HTTPS_PORT;
    bool https = true;
};

bool parse(const std::string& in, Url& out) {
    std::string s = in;
    if (s.rfind("https://", 0) == 0) { out.https = true; out.port = INTERNET_DEFAULT_HTTPS_PORT; s = s.substr(8); }
    else if (s.rfind("http://", 0) == 0) { out.https = false; out.port = INTERNET_DEFAULT_HTTP_PORT; s = s.substr(7); }
    else return false;

    const size_t slash = s.find('/');
    std::string host = slash == std::string::npos ? s : s.substr(0, slash);
    std::string path = slash == std::string::npos ? "/" : s.substr(slash);

    const size_t colon = host.find(':');
    if (colon != std::string::npos) {
        out.port = static_cast<INTERNET_PORT>(std::atoi(host.substr(colon + 1).c_str()));
        host = host.substr(0, colon);
    }
    out.host.assign(host.begin(), host.end());
    out.path.assign(path.begin(), path.end());
    return !out.host.empty();
}

struct Session {
    HINTERNET session = nullptr;
    HINTERNET connect = nullptr;
    HINTERNET request = nullptr;
    ~Session() {
        if (request) WinHttpCloseHandle(request);
        if (connect) WinHttpCloseHandle(connect);
        if (session) WinHttpCloseHandle(session);
    }
};

bool open(const std::string& url, Session& s, std::string& err) {
    Url u;
    if (!parse(url, u)) { err = "bad url"; return false; }

    s.session = WinHttpOpen(L"robrun/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                            WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!s.session) { err = "WinHttpOpen failed"; return false; }

    s.connect = WinHttpConnect(s.session, u.host.c_str(), u.port, 0);
    if (!s.connect) { err = "connect failed"; return false; }

    const DWORD flags = u.https ? WINHTTP_FLAG_SECURE : 0;
    s.request = WinHttpOpenRequest(s.connect, L"GET", u.path.c_str(), nullptr,
                                   WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags);
    if (!s.request) { err = "open request failed"; return false; }

    if (!WinHttpSendRequest(s.request, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
        err = "send failed";
        return false;
    }
    if (!WinHttpReceiveResponse(s.request, nullptr)) { err = "receive failed"; return false; }

    DWORD code = 0, len = sizeof(code);
    WinHttpQueryHeaders(s.request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                        WINHTTP_HEADER_NAME_BY_INDEX, &code, &len, WINHTTP_NO_HEADER_INDEX);
    if (code != 200) { err = "http " + std::to_string(code); return false; }
    return true;
}

} // namespace

namespace http {

bool get(const std::string& url, std::string& body, std::string& err) {
    body.clear();
    Session s;
    if (!open(url, s, err)) return false;

    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(s.request, &avail)) { err = "query failed"; return false; }
        if (avail == 0) break;
        if (body.size() + avail > 64u * 1024u * 1024u) { err = "manifest too large"; return false; }

        const size_t old = body.size();
        body.resize(old + avail);
        DWORD got = 0;
        if (!WinHttpReadData(s.request, &body[old], avail, &got)) { err = "read failed"; return false; }
        body.resize(old + got);
    }
    return true;
}

bool download(const std::string& url, const std::wstring& path, std::string& err) {
    Session s;
    if (!open(url, s, err)) return false;

    FILE* f = nullptr;
    if (_wfopen_s(&f, path.c_str(), L"wb") != 0 || !f) { err = "cannot open output"; return false; }

    bool ok = true;
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(s.request, &avail)) { err = "query failed"; ok = false; break; }
        if (avail == 0) break;
        if (avail > 8u * 1024u * 1024u) { err = "chunk too large"; ok = false; break; }

        std::string chunk(avail, '\0');
        DWORD got = 0;
        if (!WinHttpReadData(s.request, chunk.data(), avail, &got)) { err = "read failed"; ok = false; break; }
        if (got && fwrite(chunk.data(), 1, got, f) != got) { err = "write failed"; ok = false; break; }
    }
    std::fclose(f);
    if (!ok) DeleteFileW(path.c_str());
    return ok;
}

} // namespace http
