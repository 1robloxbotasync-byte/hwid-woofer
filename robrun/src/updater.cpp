#include "updater.h"
#include "hash.h"
#include "http.h"

#include <windows.h>
#include <cstdio>
#include <cstdlib>

namespace {

// Minimal scanner for the manifest schema. Anything unexpected is a parse
// failure, never a silent default.
std::string field(const std::string& body, const std::string& key) {
    const std::string needle = "\"" + key + "\"";
    size_t p = body.find(needle);
    if (p == std::string::npos) return {};
    p = body.find(':', p + needle.size());
    if (p == std::string::npos) return {};
    p = body.find('"', p);
    if (p == std::string::npos) return {};
    const size_t end = body.find('"', p + 1);
    if (end == std::string::npos) return {};
    return body.substr(p + 1, end - p - 1);
}

bool parse_manifest(const std::string& body, updater::Info& out) {
    out.version = field(body, "version");
    out.notes = field(body, "notes");
    if (out.version.empty()) return false;

    const size_t files_at = body.find("\"files\"");
    if (files_at == std::string::npos) return false;
    const size_t arr_begin = body.find('[', files_at);
    if (arr_begin == std::string::npos) return false;

    size_t p = arr_begin;
    for (;;) {
        const size_t obj = body.find('{', p);
        if (obj == std::string::npos) break;
        const size_t close = body.find('}', obj);
        if (close == std::string::npos) break;

        const std::string chunk = body.substr(obj, close - obj + 1);
        updater::File f;
        f.name = field(chunk, "name");
        f.url = field(chunk, "url");
        f.sha256 = field(chunk, "sha256");
        if (!f.name.empty() && !f.url.empty() && !f.sha256.empty())
            out.files.push_back(f);

        p = close + 1;
    }
    out.valid = !out.files.empty();
    return out.valid;
}

int part(const std::string& v, int idx) {
    int n = 0, cur = 0;
    for (size_t i = 0; i <= v.size(); ++i) {
        if (i == v.size() || v[i] == '.') {
            if (n == idx) return cur;
            ++n;
            cur = 0;
        } else if (v[i] >= '0' && v[i] <= '9') {
            cur = cur * 10 + (v[i] - '0');
        }
    }
    return 0;
}

} // namespace

namespace updater {

bool check(const std::string& manifest_url, Info& out, std::string& err) {
    out = Info{};
    if (manifest_url.empty()) { err = "no update url"; return false; }
    std::string body;
    if (!http::get(manifest_url, body, err)) return false;
    return parse_manifest(body, out);
}

bool is_newer(const std::string& candidate, const std::string& current) {
    for (int i = 0; i < 3; ++i) {
        const int a = part(candidate, i);
        const int b = part(current, i);
        if (a != b) return a > b;
    }
    return false;
}

bool apply(const Info& info, const std::wstring& app_dir, std::string& err) {
    if (!info.valid) { err = "invalid manifest"; return false; }

    std::wstring script;
    script += L"@echo off\r\n";
    script += L"setlocal\r\n";
    script += L":wait\r\n";
    script += L"tasklist /FI \"PID eq %1\" 2>nul | find \"%1\" >nul\r\n";
    script += L"if not errorlevel 1 (\r\n";
    script += L"  timeout /t 1 /nobreak >nul\r\n";
    script += L"  goto wait\r\n";
    script += L")\r\n";

    for (const File& f : info.files) {
        const std::wstring name(f.name.begin(), f.name.end());
        const std::wstring target = app_dir + L"\\" + name;
        const std::wstring staged = target + L".new";

        if (!http::download(f.url, staged, err)) return false;

        const std::string got = hash::sha256_file(staged);
        if (got.empty() || _stricmp(got.c_str(), f.sha256.c_str()) != 0) {
            DeleteFileW(staged.c_str());
            err = "hash mismatch on " + f.name;
            return false;
        }
        script += L"move /y \"" + name + L".new\" \"" + name + L"\" >nul\r\n";
    }

    script += L"start \"\" \"robruncheat.exe\"\r\n";
    script += L"del \"%~f0\"\r\n";

    const std::wstring bat = app_dir + L"\\update.bat";
    FILE* f = nullptr;
    if (_wfopen_s(&f, bat.c_str(), L"wb") != 0 || !f) { err = "cannot write update.bat"; return false; }
    fwrite(script.data(), sizeof(wchar_t), script.size(), f);
    fclose(f);

    wchar_t cmd[512];
    _snwprintf_s(cmd, _TRUNCATE, L"cmd.exe /c \"%ls\" %lu", bat.c_str(), GetCurrentProcessId());

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmd, nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        err = "cannot start updater";
        return false;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

} // namespace updater
