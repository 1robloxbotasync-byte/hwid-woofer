#include "overlay.h"

#include <d3d11.h>
#include <imgui.h>
#include <imgui_impl_dx11.h>
#include <imgui_impl_win32.h>

#include <atomic>
#include <deque>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "updater.h"
#include "version.h"

#include "engine.h"
#include "features.h"
#include "inject.h"
#include "mem.h"

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND, UINT, WPARAM, LPARAM);

namespace {

ID3D11Device*           g_dev = nullptr;
ID3D11DeviceContext*    g_ctx = nullptr;
IDXGISwapChain*         g_swap = nullptr;
ID3D11RenderTargetView* g_rtv = nullptr;

HWND g_hwnd = nullptr;
bool g_menu_open = false;
bool g_running = true;
int  g_sw = 0;
int  g_sh = 0;

Config*      g_cfg = nullptr;
mem::Process g_proc;
drv::Driver  g_driver;
bool         g_driver_ok = false;
Engine       g_engine;
Features     g_feat;
ULONGLONG    g_last_attach = 0;
std::vector<EspEntry> g_esp;

char g_proc_buf[128] = {};
char g_mod_buf[128] = {};
char g_rva_buf[32] = {};
char g_chain_buf[192] = {};
char g_dump[6144] = {};
int  g_fps = 0;

std::deque<std::string> g_log;
std::mutex              g_log_mutex;
int                     g_bind_target = 0;
bool                    g_injected = false;
bool                    g_launch_tried = false;

void log_line(const std::string& s) {
    std::lock_guard<std::mutex> lock(g_log_mutex);
    g_log.push_back(s);
    if (g_log.size() > 300) g_log.pop_front();
}

std::mutex        g_up_mutex;
updater::Info     g_up_info;
std::string       g_up_status = "not checked";
std::atomic<bool> g_up_busy{false};

std::wstring app_dir() {
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring p(self);
    const size_t slash = p.find_last_of(L"\\");
    return slash == std::wstring::npos ? L"." : p.substr(0, slash);
}

void check_for_update() {
    if (g_up_busy.exchange(true)) return;
    const std::string url = g_cfg->update_url;
    std::thread([url] {
        updater::Info info;
        std::string err;
        const bool ok = updater::check(url, info, err);
        std::lock_guard<std::mutex> lock(g_up_mutex);
        if (!ok) {
            g_up_status = "check failed: " + err;
        } else if (updater::is_newer(info.version, ROBRUN_VERSION)) {
            g_up_info = info;
            g_up_status = "update " + info.version + " available";
        } else {
            g_up_info = updater::Info{};
            g_up_status = "up to date (" ROBRUN_VERSION ")";
        }
        g_up_busy = false;
    }).detach();
}

constexpr UINT kTrayMsg  = WM_APP + 1;
constexpr int  kMenuShow = 1001;
constexpr int  kMenuEsp  = 1002;
constexpr int  kMenuInj  = 1003;
constexpr int  kMenuQuit = 1004;

void set_menu_mode(bool want_open);

void show_tray_menu(HWND h) {
    POINT pt{};
    GetCursorPos(&pt);
    HMENU m = CreatePopupMenu();
    AppendMenuW(m, MF_STRING, kMenuShow, g_menu_open ? L"Hide menu" : L"Show menu");
    AppendMenuW(m, MF_STRING, kMenuEsp, L"Toggle ESP");
    AppendMenuW(m, MF_STRING, kMenuInj, L"Inject probe");
    AppendMenuW(m, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(m, MF_STRING, kMenuQuit, L"Quit");
    SetForegroundWindow(h);
    const UINT cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_NONOTIFY, pt.x, pt.y, 0, h, nullptr);
    DestroyMenu(m);
    switch (cmd) {
    case kMenuShow: set_menu_mode(!g_menu_open); break;
    case kMenuEsp:  if (g_cfg) g_cfg->esp_enabled = !g_cfg->esp_enabled; break;
    case kMenuInj:  g_injected = false; break;
    case kMenuQuit: g_running = false; break;
    default: break;
    }
}

LRESULT CALLBACK WndProc(HWND h, UINT msg, WPARAM w, LPARAM l) {
    if (msg == kTrayMsg) {
        if (LOWORD(l) == WM_RBUTTONUP) show_tray_menu(h);
        else if (LOWORD(l) == WM_LBUTTONDBLCLK) set_menu_mode(!g_menu_open);
        return 0;
    }
    if (ImGui_ImplWin32_WndProcHandler(h, msg, w, l)) return TRUE;

    const bool key_down = (msg == WM_KEYDOWN || msg == WM_SYSKEYDOWN);
    const bool mouse_down = (msg == WM_LBUTTONDOWN || msg == WM_RBUTTONDOWN || msg == WM_MBUTTONDOWN ||
                             msg == WM_XBUTTONDOWN);
    if (g_bind_target != 0 && (key_down || mouse_down)) {
        int vk = 0;
        if (key_down) vk = static_cast<int>(w);
        else if (msg == WM_LBUTTONDOWN) vk = VK_LBUTTON;
        else if (msg == WM_RBUTTONDOWN) vk = VK_RBUTTON;
        else if (msg == WM_MBUTTONDOWN) vk = VK_MBUTTON;
        else vk = (GET_XBUTTON_WPARAM(w) == XBUTTON1) ? VK_XBUTTON1 : VK_XBUTTON2;

        if (vk != VK_ESCAPE) {
            if (g_bind_target == 1) g_cfg->aim_key = vk;
            else if (g_bind_target == 2) g_cfg->trigger_key = vk;
            else if (g_bind_target == 3) g_cfg->panic_key = vk;
            log_line("key bound: vk " + std::to_string(vk));
        }
        g_bind_target = 0;
        return 0;
    }

    if (msg == WM_DISPLAYCHANGE) {
        g_sw = GetSystemMetrics(SM_CXSCREEN);
        g_sh = GetSystemMetrics(SM_CYSCREEN);
        if (!g_menu_open) SetWindowPos(h, HWND_TOPMOST, 0, 0, g_sw, g_sh, SWP_SHOWWINDOW);
        return 0;
    }
    if (msg == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(h, msg, w, l);
}

void set_clickthrough(bool on) {
    LONG ex = GetWindowLongW(g_hwnd, GWL_EXSTYLE);
    if (on) ex |= (WS_EX_TRANSPARENT | WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW);
    else    ex &= ~WS_EX_TRANSPARENT;
    SetWindowLongW(g_hwnd, GWL_EXSTYLE, ex);
}

// Closed: full-screen, click-through, draws only the ESP.
// Open: shrunk to the menu rect and interactive, so the taskbar and every other
// window stay clickable while the menu is up.
void set_menu_mode(bool want_open) {
    g_menu_open = want_open;
    if (!g_hwnd) return;

    if (g_menu_open) {
        set_clickthrough(false);
        const int w = 560, h = 640;
        SetWindowPos(g_hwnd, HWND_TOPMOST, 60, 60, w, h, SWP_SHOWWINDOW);
        SetForegroundWindow(g_hwnd);
    } else {
        SetWindowPos(g_hwnd, HWND_TOPMOST, 0, 0, g_sw, g_sh, SWP_SHOWWINDOW);
        set_clickthrough(true);
    }
}

void add_tray(HWND h) {
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = h;
    nid.uID = 1;
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    nid.uCallbackMessage = kTrayMsg;
    nid.hIcon = LoadIconA(nullptr, IDI_APPLICATION);
    wcscpy_s(nid.szTip, L"ROB RUN");
    Shell_NotifyIconW(NIM_ADD, &nid);
}

void remove_tray(HWND h) {
    NOTIFYICONDATAW nid{};
    nid.cbSize = sizeof(nid);
    nid.hWnd = h;
    nid.uID = 1;
    Shell_NotifyIconW(NIM_DELETE, &nid);
}

bool create_window(HINSTANCE inst) {
    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = WndProc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursorA(nullptr, IDC_ARROW);
    // Random class name: nothing stable for a scanner to match on.
    static wchar_t cls[32];
    wsprintfW(cls, L"w%08X", static_cast<unsigned>(GetTickCount64() ^ 0xA5C3E1F7u));
    wc.lpszClassName = cls;
    if (!RegisterClassExW(&wc)) return false;

    g_sw = GetSystemMetrics(SM_CXSCREEN);
    g_sh = GetSystemMetrics(SM_CYSCREEN);

    g_hwnd = CreateWindowExW(
        WS_EX_TOPMOST | WS_EX_TRANSPARENT | WS_EX_LAYERED | WS_EX_TOOLWINDOW,
        wc.lpszClassName, L"robrun", WS_POPUP,
        0, 0, g_sw, g_sh, nullptr, nullptr, inst, nullptr);
    if (!g_hwnd) return false;

    SetLayeredWindowAttributes(g_hwnd, RGB(0, 0, 0), 255, LWA_COLORKEY);
    // Keep the overlay out of captures: clips, screenshots and OBS miss it.
    SetWindowDisplayAffinity(g_hwnd, WDA_EXCLUDEFROMCAPTURE);
    SetWindowTextW(g_hwnd, L"ROB RUN");
    SendMessageW(g_hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(LoadIconA(nullptr, IDI_APPLICATION)));
    SendMessageW(g_hwnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(LoadIconA(nullptr, IDI_APPLICATION)));
    ShowWindow(g_hwnd, SW_SHOW);
    UpdateWindow(g_hwnd);
    return true;
}

bool create_device() {
    DXGI_SWAP_CHAIN_DESC sd{};
    sd.BufferCount = 2;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = g_hwnd;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    const D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0 };
    D3D_FEATURE_LEVEL got{};

    HRESULT hr = D3D11CreateDeviceAndSwapChain(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0,
        levels, 2, D3D11_SDK_VERSION, &sd, &g_swap, &g_dev, &got, &g_ctx);
    if (FAILED(hr)) return false;

    ID3D11Texture2D* back = nullptr;
    if (FAILED(g_swap->GetBuffer(0, __uuidof(ID3D11Texture2D), reinterpret_cast<void**>(&back))) || !back)
        return false;
    hr = g_dev->CreateRenderTargetView(back, nullptr, &g_rtv);
    back->Release();
    return SUCCEEDED(hr);
}

// Registers and starts the kernel driver. Needs elevation, so it re-launches
// itself through the runas verb rather than failing silently.
void install_driver() {
    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring dir(self);
    const size_t slash = dir.find_last_of(L"\\");
    if (slash != std::wstring::npos) dir = dir.substr(0, slash + 1);

    const std::wstring sys = dir + L"driver\\robrun_driver.sys";
    std::wstring args = L"/c sc create RobRunDriver type= kernel binPath= \"" + sys +
                        L"\" && sc start RobRunDriver && pause";
    ShellExecuteW(nullptr, L"runas", L"cmd.exe", args.c_str(), nullptr, SW_SHOWNORMAL);
    log_line("driver install requested");
}

void try_inject() {
    if (g_injected || !g_cfg->auto_inject || !g_proc.alive() || !g_driver_ok) return;

    wchar_t self[MAX_PATH]{};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::wstring dir(self);
    const size_t slash = dir.find_last_of(L"\\");
    if (slash != std::wstring::npos) dir = dir.substr(0, slash + 1);

    const std::wstring probe(g_cfg->probe_path.begin(), g_cfg->probe_path.end());
    if (inject::remote_load_library(g_proc, g_driver, dir + probe)) {
        g_injected = true;
        log_line("probe injected: " + g_cfg->probe_path);
    } else {
        log_line("probe inject failed");
    }
}

void tick_attach() {
    if (g_proc.alive()) { try_inject(); return; }
    if (!g_cfg->auto_attach) return;

    const ULONGLONG now = GetTickCount64();
    if (now - g_last_attach < 2000) return;
    g_last_attach = now;

    const std::wstring exe(g_cfg->process_name.begin(), g_cfg->process_name.end());
    if (!g_proc.attach(exe.c_str())) {
        g_engine.init(nullptr, 0);
        g_injected = false;
        if (g_cfg->auto_launch && !g_launch_tried) {
            g_launch_tried = true;
            ShellExecuteW(nullptr, L"open", L"steam://rungameid/4262460", nullptr, nullptr, SW_SHOWNORMAL);
            log_line("launching game through steam");
        }
        return;
    }
    log_line("attached pid " + std::to_string(g_proc.pid()));
    g_injected = false;
    if (g_driver.ok()) {
        g_driver_ok = g_driver.map(g_proc.pid());
        g_proc.set_driver(g_driver_ok ? &g_driver : nullptr);
    }
    const std::wstring mod(g_cfg->module_name.begin(), g_cfg->module_name.end());
    const mem::ModuleInfo mi = g_proc.module(mod.c_str());
    g_engine.init(g_cfg, mi.base);
}

ImU32 to_col(const float* c, int a = 235) {
    return IM_COL32(static_cast<int>(c[0] * 255.f), static_cast<int>(c[1] * 255.f),
                    static_cast<int>(c[2] * 255.f), a);
}

void draw_esp() {
    if (!g_cfg->esp_enabled) return;
    // While the menu is open the window is menu-sized, so screen-space ESP
    // would land outside it. Draw only in overlay mode.
    if (g_menu_open) return;
    ImDrawList* dl = ImGui::GetBackgroundDrawList();
    if (!dl) return;

    if (g_cfg->aim_enabled && g_cfg->aim_fov_px > 0.f) {
        dl->AddCircle(ImVec2(g_sw * 0.5f, g_sh * 0.5f), g_cfg->aim_fov_px,
                      IM_COL32(255, 255, 255, 70), 64, 1.0f);
    }

    if (g_cfg->crosshair) {
        const float cx = g_sw * 0.5f, cy = g_sh * 0.5f;
        dl->AddLine(ImVec2(cx - 7, cy), ImVec2(cx + 7, cy), IM_COL32(0, 0, 0, 200), 1.f);
        dl->AddLine(ImVec2(cx, cy - 7), ImVec2(cx, cy + 7), IM_COL32(0, 0, 0, 200), 1.f);
        dl->AddLine(ImVec2(cx - 6, cy), ImVec2(cx + 6, cy), IM_COL32(255, 255, 255, 220), 1.f);
        dl->AddLine(ImVec2(cx, cy - 6), ImVec2(cx, cy + 6), IM_COL32(255, 255, 255, 220), 1.f);
    }

    if (g_cfg->radar_enabled && g_engine.have_local()) {
        const float r = g_cfg->radar_size * 0.5f;
        const ImVec2 c(g_sw - r - 30.f, r + 30.f);
        dl->AddCircleFilled(c, r, IM_COL32(10, 14, 22, 170), 48);
        dl->AddCircle(c, r, IM_COL32(90, 200, 255, 120), 48, 1.5f);
        const Vec3 lp = g_engine.local_pos();
        for (const Player& p : g_engine.players()) {
            if (g_cfg->esp_team_check && p.team == g_engine.local_team()) continue;
            const float dx = (p.pos.x - lp.x) * g_cfg->radar_scale;
            const float dz = (p.pos.z - lp.z) * g_cfg->radar_scale;
            if (dx * dx + dz * dz > r * r) continue;
            dl->AddCircleFilled(ImVec2(c.x + dx, c.y - dz), 3.f, IM_COL32(255, 70, 70, 230), 8);
        }
        dl->AddCircleFilled(c, 3.f, IM_COL32(90, 200, 255, 230), 8);
    }

    for (const EspEntry& e : g_esp) {
        const ImU32 col = e.enemy ? to_col(g_cfg->col_enemy) : to_col(g_cfg->col_team);
        if (g_cfg->esp_box) {
            dl->AddRect(ImVec2(e.x0, e.y0), ImVec2(e.x1, e.y1), col, 0.f, 0, g_cfg->esp_thickness);
            dl->AddRect(ImVec2(e.x0 - 1, e.y0 - 1), ImVec2(e.x1 + 1, e.y1 + 1),
                        IM_COL32(0, 0, 0, 160), 0.f, 0, 1.0f);
        }
        if (g_cfg->esp_health) {
            const float bar_w = 3.f;
            const float h = e.y1 - e.y0;
            const float frac = e.health <= 0.f ? 0.f : (e.health > 100.f ? 1.f : e.health / 100.f);
            const float bx = e.x0 - bar_w - 3.f;
            dl->AddRectFilled(ImVec2(bx, e.y0), ImVec2(bx + bar_w, e.y1), IM_COL32(0, 0, 0, 180));
            dl->AddRectFilled(ImVec2(bx, e.y1 - h * frac), ImVec2(bx + bar_w, e.y1),
                              IM_COL32(80, 220, 90, 230));
        }
        if (g_cfg->esp_name && e.name[0]) {
            const ImVec2 sz = ImGui::CalcTextSize(e.name);
            dl->AddText(ImVec2((e.x0 + e.x1) * 0.5f - sz.x * 0.5f, e.y0 - sz.y - 3.f),
                        IM_COL32(255, 255, 255, 240), e.name);
        }
        if (g_cfg->esp_distance) {
            char buf[32];
            std::snprintf(buf, sizeof(buf), "%dm", static_cast<int>(e.dist));
            const ImVec2 sz = ImGui::CalcTextSize(buf);
            dl->AddText(ImVec2((e.x0 + e.x1) * 0.5f - sz.x * 0.5f, e.y1 + 2.f),
                        IM_COL32(210, 210, 210, 220), buf);
        }
    }
}

// Walks a candidate chain and hex-dumps the result, so offsets can be found
// live instead of restarting the build for every guess.
void resolve_probe() {
    g_dump[0] = '\0';
    if (!g_proc.alive() || !g_engine.inited()) {
        std::snprintf(g_dump, sizeof(g_dump), "not attached");
        return;
    }

    const uint64_t rva = std::strtoull(g_rva_buf, nullptr, 0);
    uintptr_t cur = g_engine.base() + static_cast<uintptr_t>(rva);

    std::string out;
    char line[192];
    std::snprintf(line, sizeof(line), "base   0x%016llX\nrva    +0x%llX\nstart  0x%016llX\n",
                  static_cast<unsigned long long>(g_engine.base()),
                  static_cast<unsigned long long>(rva),
                  static_cast<unsigned long long>(cur));
    out += line;

    std::string chain(g_chain_buf);
    size_t pos = 0;
    int step = 0;
    while (pos <= chain.size()) {
        const size_t comma = chain.find(',', pos);
        std::string part = chain.substr(pos, comma == std::string::npos ? std::string::npos : comma - pos);
        const size_t b = part.find_first_not_of(" \t");
        const size_t e = part.find_last_not_of(" \t");
        if (b != std::string::npos) {
            part = part.substr(b, e - b + 1);
            const uint64_t off = std::strtoull(part.c_str(), nullptr, 0);
            const uintptr_t next = g_proc.read_ptr(cur + off);
            std::snprintf(line, sizeof(line), "hop %-2d  +0x%llX -> 0x%016llX\n", step,
                          static_cast<unsigned long long>(off),
                          static_cast<unsigned long long>(next));
            out += line;
            if (next <= 0x10000) {
                out += "chain broke here\n";
                cur = 0;
                break;
            }
            cur = next;
            ++step;
        }
        if (comma == std::string::npos) break;
        pos = comma + 1;
    }

    if (cur) {
        out += "\n";
        unsigned char buf[128] = {};
        if (g_proc.read(cur, buf, sizeof(buf))) {
            for (size_t row = 0; row < sizeof(buf); row += 16) {
                std::snprintf(line, sizeof(line), "%016llX  ", static_cast<unsigned long long>(cur + row));
                out += line;
                for (size_t c = 0; c < 16; ++c) {
                    std::snprintf(line, sizeof(line), "%02X ", buf[row + c]);
                    out += line;
                }
                out += " ";
                for (size_t c = 0; c < 16; ++c) {
                    const unsigned char ch = buf[row + c];
                    out += (ch >= 32 && ch < 127) ? static_cast<char>(ch) : '.';
                }
                out += "\n";
            }
        } else {
            out += "read failed\n";
        }
    }

    std::snprintf(g_dump, sizeof(g_dump), "%s", out.c_str());
}

void draw_menu() {
    if (!g_menu_open) return;

    ImGui::SetNextWindowSize(ImVec2(460, 540), ImGuiCond_FirstUseEver);
    ImGui::SetNextWindowPos(ImVec2(60, 60), ImGuiCond_FirstUseEver);
    ImGui::Begin("ROB RUN", &g_menu_open, ImGuiWindowFlags_NoCollapse);

    if (g_proc.alive()) ImGui::TextColored(ImVec4(0.4f, 0.9f, 0.4f, 1.f), "attached  pid %lu  (%s)", g_proc.pid(), g_driver_ok ? "driver" : "rpm");
    else               ImGui::TextColored(ImVec4(0.9f, 0.4f, 0.4f, 1.f), "waiting for %s", g_cfg->process_name.c_str());
    ImGui::SameLine();
    ImGui::TextDisabled("| %d entities | %d fps", static_cast<int>(g_esp.size()), g_fps);

    if (ImGui::BeginTabBar("tabs")) {
        if (ImGui::BeginTabItem("Visuals")) {
            ImGui::Checkbox("master switch", &g_cfg->esp_enabled);
            ImGui::Checkbox("boxes", &g_cfg->esp_box);
            ImGui::SameLine();
            ImGui::Checkbox("health", &g_cfg->esp_health);
            ImGui::Checkbox("names", &g_cfg->esp_name);
            ImGui::SameLine();
            ImGui::Checkbox("distance", &g_cfg->esp_distance);
            ImGui::Separator();
            ImGui::Checkbox("hide teammates", &g_cfg->esp_team_check);
            ImGui::SameLine();
            ImGui::Checkbox("skip dormant", &g_cfg->esp_dormant_check);
            ImGui::SliderFloat("max distance (m)", &g_cfg->esp_max_dist, 10.f, 1000.f, "%.0f");
            ImGui::SliderFloat("thickness", &g_cfg->esp_thickness, 1.f, 4.f, "%.1f");
            ImGui::ColorEdit4("enemy", g_cfg->col_enemy);
            ImGui::ColorEdit4("team", g_cfg->col_team);
            ImGui::Separator();
            ImGui::Checkbox("crosshair", &g_cfg->crosshair);
            ImGui::SameLine();
            ImGui::Checkbox("radar", &g_cfg->radar_enabled);
            ImGui::SliderFloat("radar size", &g_cfg->radar_size, 80.f, 400.f, "%.0f");
            ImGui::SliderFloat("radar scale", &g_cfg->radar_scale, 0.05f, 1.5f, "%.2f");
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Aimbot")) {
            ImGui::Checkbox("enabled", &g_cfg->aim_enabled);
            ImGui::Checkbox("aim at head", &g_cfg->aim_head);
            ImGui::SameLine();
            ImGui::Checkbox("skip teammates", &g_cfg->aim_team_check);
            ImGui::SliderFloat("fov (px)", &g_cfg->aim_fov_px, 10.f, 600.f, "%.0f");
            ImGui::SliderFloat("smooth", &g_cfg->aim_smooth, 1.f, 30.f, "%.1f");
            ImGui::SliderFloat("max distance (m)", &g_cfg->aim_max_dist, 10.f, 600.f, "%.0f");
            const char* modes[] = { "closest to crosshair", "closest to me", "lowest health" };
            ImGui::Combo("target", &g_cfg->target_mode, modes, 3);
            ImGui::TextDisabled("key: VK 0x%X", g_cfg->aim_key);
            ImGui::SameLine();
            if (ImGui::Button("bind##aim")) g_bind_target = 1;
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Trigger")) {
            ImGui::Checkbox("enabled", &g_cfg->trigger_enabled);
            ImGui::SameLine();
            ImGui::Checkbox("skip teammates", &g_cfg->trigger_team_check);
            ImGui::SliderFloat("radius (px)", &g_cfg->trigger_radius_px, 1.f, 30.f, "%.0f");
            ImGui::SliderInt("delay (ms)", &g_cfg->trigger_delay_ms, 0, 300);
            ImGui::TextDisabled("key: VK 0x%X", g_cfg->trigger_key);
            ImGui::SameLine();
            if (ImGui::Button("bind##trig")) g_bind_target = 2;
            ImGui::TextDisabled("panic key: VK 0x%X", g_cfg->panic_key);
            ImGui::SameLine();
            if (ImGui::Button("bind##panic")) g_bind_target = 3;
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Config")) {
            ImGui::InputText("process", g_proc_buf, sizeof(g_proc_buf));
            ImGui::InputText("module", g_mod_buf, sizeof(g_mod_buf));
            if (ImGui::Button("apply + reconnect")) {
                g_cfg->process_name = g_proc_buf;
                g_cfg->module_name = g_mod_buf;
                g_proc.detach();
                g_engine.init(nullptr, 0);
                g_last_attach = 0;
            }
            ImGui::SameLine();
            if (ImGui::Button("save config.ini")) g_cfg->save("config.ini");
            ImGui::SameLine();
            if (ImGui::Button("reload")) g_cfg->load("config.ini");
            ImGui::Separator();
            if (ImGui::Button("inject probe")) { g_injected = false; try_inject(); }
            ImGui::SameLine();
            ImGui::TextDisabled(g_injected ? "injected" : "not injected");
            ImGui::SameLine();
            if (ImGui::Button("install driver")) install_driver();
            ImGui::SameLine();
            ImGui::TextDisabled(g_driver_ok ? "driver ok" : "no driver");

            ImGui::Separator();
            ImGui::Checkbox("auto attach", &g_cfg->auto_attach);
            ImGui::SameLine();
            ImGui::Checkbox("auto inject", &g_cfg->auto_inject);
            ImGui::SameLine();
            ImGui::Checkbox("auto launch", &g_cfg->auto_launch);

            ImGui::Separator();
            ImGui::TextDisabled("profile");
            char prof[64]{};
            strncpy_s(prof, sizeof(prof), g_cfg->profile.c_str(), _TRUNCATE);
            if (ImGui::InputText("##profile", prof, sizeof(prof))) g_cfg->profile = prof;
            if (ImGui::Button("save profile")) {
                g_cfg->save("config_" + g_cfg->profile + ".ini");
                log_line("profile saved: " + g_cfg->profile);
            }
            ImGui::SameLine();
            if (ImGui::Button("load profile")) {
                if (g_cfg->load("config_" + g_cfg->profile + ".ini")) log_line("profile loaded: " + g_cfg->profile);
            }
            ImGui::Separator();
            ImGui::TextDisabled("offsets: %s / %s",
                                g_cfg->entity_list_rva ? "set" : "empty",
                                g_cfg->off_pos ? "set" : "empty");
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Log")) {
            std::lock_guard<std::mutex> lock(g_log_mutex);
            ImGui::BeginChild("log", ImVec2(0, 0), true);
            for (const std::string& line : g_log) ImGui::TextUnformatted(line.c_str());
            if (!g_log.empty()) ImGui::SetScrollHereY(1.0f);
            ImGui::EndChild();
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Updates")) {
            ImGui::Text("installed: %s", ROBRUN_VERSION);
            std::string status;
            {
                std::lock_guard<std::mutex> lock(g_up_mutex);
                status = g_up_status;
            }
            ImGui::TextWrapped("%s", status.c_str());
            if (g_up_busy) ImGui::TextDisabled("checking...");
            if (ImGui::Button("check now")) check_for_update();
            ImGui::SameLine();
            if (ImGui::Button("save config")) g_cfg->save("config.ini");

            ImGui::Separator();
            ImGui::TextWrapped("manifest url - https, JSON with version + files[].name/url/sha256");
            char url_buf[512]{};
            strncpy_s(url_buf, sizeof(url_buf), g_cfg->update_url.c_str(), _TRUNCATE);
            if (ImGui::InputText("##url", url_buf, sizeof(url_buf))) g_cfg->update_url = url_buf;
            ImGui::Checkbox("check on start", &g_cfg->update_auto);

            ImGui::Separator();
            {
                std::lock_guard<std::mutex> lock(g_up_mutex);
                if (g_up_info.valid) {
                    ImGui::Text("latest: %s", g_up_info.version.c_str());
                    if (!g_up_info.notes.empty()) ImGui::TextWrapped("%s", g_up_info.notes.c_str());
                    if (ImGui::Button("install and restart")) {
                        std::string err;
                        if (updater::apply(g_up_info, app_dir(), err)) g_running = false;
                        else g_up_status = "install failed: " + err;
                    }
                }
            }
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Probe")) {
            ImGui::TextWrapped("resolve module.base + rva, then dereference each offset in order.");
            ImGui::InputText("rva", g_rva_buf, sizeof(g_rva_buf));
            ImGui::InputText("chain", g_chain_buf, sizeof(g_chain_buf));
            if (ImGui::Button("resolve")) resolve_probe();
            ImGui::BeginChild("dump", ImVec2(0, 0), true);
            ImGui::TextUnformatted(g_dump);
            ImGui::EndChild();
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
    ImGui::End();
}

void handle_hotkeys() {
    static bool insert_down = false;
    const bool down = (GetAsyncKeyState(VK_INSERT) & 0x8000) != 0;
    if (down && !insert_down) {
        set_menu_mode(!g_menu_open);
    }
    insert_down = down;

    if (GetAsyncKeyState(g_cfg->panic_key) & 0x8000) g_running = false;
}

} // namespace

namespace overlay {

int run(Config* cfg) {
    if (!cfg) return 1;
    g_cfg = cfg;

    strncpy_s(g_proc_buf, sizeof(g_proc_buf), cfg->process_name.c_str(), _TRUNCATE);
    strncpy_s(g_mod_buf, sizeof(g_mod_buf), cfg->module_name.c_str(), _TRUNCATE);

    g_driver_ok = g_driver.open();
    if (cfg->update_auto && !cfg->update_url.empty()) check_for_update();

    HINSTANCE inst = GetModuleHandleW(nullptr);
    if (!create_window(inst)) return 1;
    add_tray(g_hwnd);
    if (!create_device()) return 1;

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGui::GetIO().ConfigFlags |= ImGuiConfigFlags_NoMouseCursorChange;
    ImGui::StyleColorsDark();
    ImGui_ImplWin32_Init(g_hwnd);
    ImGui_ImplDX11_Init(g_dev, g_ctx);

    // Start as a visible app window, not a silent background process.
    set_menu_mode(true);

    LARGE_INTEGER freq{}, start{}, now{};
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&start);
    int frames = 0;

    while (g_running) {
        MSG msg;
        while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
            if (msg.message == WM_QUIT) g_running = false;
        }
        if (!g_running) break;

        handle_hotkeys();
        tick_attach();

        g_engine.set_screen(g_sw, g_sh);
        if (g_proc.alive()) g_engine.update(g_proc);

        g_feat.build(g_engine, *g_cfg, g_sw, g_sh, g_esp);
        if (g_proc.alive()) {
            g_feat.aimbot(g_engine, *g_cfg, g_sw, g_sh);
            g_feat.triggerbot(g_engine, *g_cfg, g_sw, g_sh);
        }

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        draw_esp();
        draw_menu();

        ImGui::Render();
        const float clear[4] = { 0.f, 0.f, 0.f, 0.f };
        g_ctx->OMSetRenderTargets(1, &g_rtv, nullptr);
        g_ctx->ClearRenderTargetView(g_rtv, clear);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
        g_swap->Present(0, 0);

        ++frames;
        QueryPerformanceCounter(&now);
        const double elapsed = static_cast<double>(now.QuadPart - start.QuadPart) / static_cast<double>(freq.QuadPart);
        if (elapsed >= 0.5) {
            g_fps = static_cast<int>(frames / elapsed);
            frames = 0;
            start = now;
        }
        Sleep(1);
    }

    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    remove_tray(g_hwnd);
    if (g_rtv) g_rtv->Release();
    if (g_swap) g_swap->Release();
    if (g_ctx) g_ctx->Release();
    if (g_dev) g_dev->Release();
    if (g_hwnd) DestroyWindow(g_hwnd);
    return 0;
}

} // namespace overlay
