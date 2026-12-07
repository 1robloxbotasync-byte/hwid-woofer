#include "app.h"
#include "util.h"

#include <windows.h>
#include <commctrl.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <uxtheme.h>
#include <windowsx.h>

#include <cstdint>
#include <cstdio>
#include <iterator>
#include <string>
#include <unordered_map>

namespace {

/* ------------------------------------------------------------------ */
/* Palette                                                             */
/* ------------------------------------------------------------------ */

constexpr COLORREF kBg = RGB(9, 6, 14);
constexpr COLORREF kPanel = RGB(20, 13, 31);
constexpr COLORREF kPanelHover = RGB(30, 20, 46);
constexpr COLORREF kPanelPress = RGB(38, 25, 58);
constexpr COLORREF kPanelOff = RGB(16, 11, 24);
constexpr COLORREF kAccent = RGB(124, 58, 237);
constexpr COLORREF kAccentHover = RGB(139, 92, 246);
constexpr COLORREF kAccentPress = RGB(104, 45, 205);
constexpr COLORREF kAccentEdge = RGB(167, 139, 250);
constexpr COLORREF kBorder = RGB(47, 31, 70);
constexpr COLORREF kBorderHover = RGB(90, 60, 132);
constexpr COLORREF kText = RGB(236, 229, 248);
constexpr COLORREF kTextDim = RGB(160, 141, 190);
constexpr COLORREF kTextOff = RGB(96, 84, 116);
constexpr COLORREF kOk = RGB(74, 222, 128);
constexpr COLORREF kWarn = RGB(250, 190, 70);
constexpr COLORREF kErr = RGB(255, 92, 122);

/* ------------------------------------------------------------------ */
/* Ids and window handles                                              */
/* ------------------------------------------------------------------ */

constexpr wchar_t kWindowClass[] = L"HwidSpoofUi";
constexpr wchar_t kWindowTitle[] = L"HWID Spoofer";

constexpr int kIdSeed = 1000;
constexpr int kIdSkipDriver = 1001;
constexpr int kIdSkipRegistry = 1002;
constexpr int kIdSkipNetwork = 1003;
constexpr int kIdDryRun = 1004;
/* Last of the tick boxes: contiguous ids are how the state array is indexed. */
constexpr int kIdReveal = 1005;
constexpr int kIdSpoof = 1010;
constexpr int kIdInstall = 1011;
constexpr int kIdReapply = 1012;
constexpr int kIdVerify = 1013;
constexpr int kIdStatus = 1014;
constexpr int kIdRestore = 1015;
constexpr int kIdUninstall = 1016;
constexpr int kIdElevate = 1017;
constexpr int kIdRestart = 1018;
constexpr int kIdTemp = 1019;
constexpr int kIdLog = 1020;

constexpr UINT kMsgDone = WM_APP + 1;

HWND g_window = nullptr;
HWND g_title = nullptr;
HWND g_subtitle = nullptr;
HWND g_kernelBadge = nullptr;
HWND g_seedLabel = nullptr;
HWND g_seed = nullptr;
HWND g_log = nullptr;
HWND g_status = nullptr;
HWND g_skipDriver = nullptr;
HWND g_skipRegistry = nullptr;
HWND g_skipNetwork = nullptr;
HWND g_dryRun = nullptr;
HWND g_reveal = nullptr;
HWND g_elevate = nullptr;
HWND g_buttons[9]{};

HBRUSH g_bgBrush = nullptr;
HBRUSH g_panelBrush = nullptr;
HFONT g_titleFont = nullptr;
HFONT g_modeFont = nullptr;
HFONT g_uiFont = nullptr;
HFONT g_smallFont = nullptr;
HFONT g_tinyFont = nullptr;
HFONT g_logFont = nullptr;

HANDLE g_thread = nullptr;
bool g_running = false;
bool g_elevated = false;
/* Set when the handoff was attempted and no elevated copy appeared. */
bool g_handoffMissed = false;
app::Mode g_lastMode = app::Mode::None;
app::Options g_base;
std::unordered_map<HWND, bool> g_hover;

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

std::wstring SelfImageName()
{
    const std::wstring exe = util::ExePath();
    const size_t slash = exe.find_last_of(L"\\/");
    return slash == std::wstring::npos ? exe : exe.substr(slash + 1);
}

/*
 * Copies of this image that are running. The relaunch is only real when that
 * number grows: ShellExecuteEx can return success and still leave nothing
 * behind, and a window that closes with no child and no message reads as a
 * crash.
 */
DWORD CountSelfProcesses()
{
    const std::wstring name = SelfImageName();
    if (name.empty()) {
        return 0;
    }
    const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) {
        return 0;
    }
    DWORD count = 0;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (Process32FirstW(snapshot, &entry)) {
        do {
            if (_wcsicmp(entry.szExeFile, name.c_str()) == 0) {
                count++;
            }
        } while (Process32NextW(snapshot, &entry));
    }
    CloseHandle(snapshot);
    return count;
}

/*
 * Consent is granted before ShellExecuteEx returns, so the child is already on
 * its way. A slow disk or a security product inspecting the image can still
 * delay the process entry; 4 s covers that without leaving a second window
 * behind when the child is merely late.
 */
bool WaitForElevatedChild(DWORD baseline)
{
    const ULONGLONG deadline = GetTickCount64() + 4000;
    for (;;) {
        if (CountSelfProcesses() > baseline) {
            return true;
        }
        if (GetTickCount64() >= deadline) {
            return false;
        }
        Sleep(50);
    }
}

int Scale(int value)
{
    static const int factor = []
    {
        const HDC screen = GetDC(nullptr);
        const int dpi = screen != nullptr ? GetDeviceCaps(screen, LOGPIXELSX) : 96;
        if (screen != nullptr) {
            ReleaseDC(nullptr, screen);
        }
        return dpi <= 0 ? 100 : (dpi * 100) / 96;
    }();
    return (value * factor) / 100;
}

void SetStatus(const std::wstring& text, COLORREF colour)
{
    if (g_status == nullptr) {
        return;
    }
    SetWindowTextW(g_status, text.c_str());
    InvalidateRect(g_status, nullptr, TRUE);
    /* The colour is looked up by handle in WM_CTLCOLORSTATIC. */
    SetPropW(g_status, L"colour", reinterpret_cast<HANDLE>(static_cast<INT_PTR>(colour)));
}

void AppendLog(const std::wstring& line)
{
    if (g_log == nullptr) {
        return;
    }
    if (GetWindowTextLengthW(g_log) > 400000) {
        SetWindowTextW(g_log, L"");
    }
    const int length = GetWindowTextLengthW(g_log);
    const std::wstring text = line + L"\r\n";
    SendMessageW(g_log, EM_SETSEL, static_cast<WPARAM>(length), static_cast<LPARAM>(length));
    SendMessageW(g_log, EM_REPLACESEL, FALSE, reinterpret_cast<LPARAM>(text.c_str()));
}

COLORREF StatusColour()
{
    const HANDLE value = GetPropW(g_status, L"colour");
    return static_cast<COLORREF>(reinterpret_cast<INT_PTR>(value));
}

COLORREF BadgeColour()
{
    const HANDLE value = GetPropW(g_kernelBadge, L"colour");
    return static_cast<COLORREF>(reinterpret_cast<INT_PTR>(value));
}

/*
 * Re-read boot policy and the on-disk image. Cheap enough to run after every
 * job, and it keeps the badge honest when a driver was signed or replaced
 * while the window was open.
 */
void RefreshKernel()
{
    if (g_kernelBadge == nullptr) {
        return;
    }

    const app::KernelGate gate = app::InspectKernel(g_base.driverPath);
    SetWindowTextW(g_kernelBadge, gate.summary.c_str());

    COLORREF colour = kTextDim;
    if (gate.canStart) {
        colour = kOk;
    } else if (gate.signerValid) {
        colour = kWarn;
    }
    SetPropW(g_kernelBadge, L"colour",
             reinterpret_cast<HANDLE>(static_cast<INT_PTR>(colour)));
    InvalidateRect(g_kernelBadge, nullptr, TRUE);
}

HWND MakeButton(HWND parent, int id, const wchar_t* text, int x, int y, int w, int h)
{
    const HWND control = CreateWindowExW(
        0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW, Scale(x),
        Scale(y), Scale(w), Scale(h), parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),
        nullptr, nullptr);
    SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(g_uiFont), TRUE);
    return control;
}

HWND MakeCheck(HWND parent, int id, const wchar_t* text, int x, int y, int w)
{
    const HWND control = CreateWindowExW(
        0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_OWNERDRAW,
        Scale(x), Scale(y), Scale(w), Scale(26), parent,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), nullptr, nullptr);
    SendMessageW(control, WM_SETFONT, reinterpret_cast<WPARAM>(g_uiFont), TRUE);
    return control;
}

/*
 * BS_OWNERDRAW replaces the button type, so BS_AUTOCHECKBOX does nothing.
 * The tick state is ours; the ids below are contiguous on purpose.
 */
/*
 * Skip driver starts ticked: the filter is the one thing a kernel anti-cheat
 * refuses, so the default has to leave it out. Untick it to get the disk and
 * volume serials back and accept that the game stops launching.
 */
bool g_checkState[5] = {true, false, false, false, false};

bool IsCheckId(int id)
{
    return id >= kIdSkipDriver && id <= kIdReveal;
}

int CheckSlot(int id)
{
    return id - kIdSkipDriver;
}

bool CheckState(int id)
{
    const int slot = CheckSlot(id);
    return slot >= 0 && slot < static_cast<int>(std::size(g_checkState)) &&
           g_checkState[slot];
}

void ToggleCheck(int id)
{
    const int slot = CheckSlot(id);
    if (slot >= 0 && slot < static_cast<int>(std::size(g_checkState))) {
        g_checkState[slot] = !g_checkState[slot];
    }
}

/* ------------------------------------------------------------------ */
/* Ownerdraw                                                           */
/* ------------------------------------------------------------------ */

bool IsPrimary(int id)
{
    return id == kIdSpoof || id == kIdInstall;
}

/* Temporary is the loud-but-not-hero action: accent edge, dark fill. */
bool IsAccentOutline(int id)
{
    return id == kIdTemp;
}

void FillRectColour(HDC dc, const RECT& rect, COLORREF colour)
{
    const HBRUSH brush = CreateSolidBrush(colour);
    FillRect(dc, &rect, brush);
    DeleteObject(brush);
}

void DrawActionButton(const DRAWITEMSTRUCT* item)
{
    const bool disabled = (item->itemState & ODS_DISABLED) != 0;
    const bool pressed = (item->itemState & ODS_SELECTED) != 0;
    const bool hovered = g_hover[item->hwndItem];
    const bool primary = IsPrimary(item->CtlID);

    RECT rect = item->rcItem;
    FillRectColour(item->hDC, rect, kBg);

    COLORREF fill;
    COLORREF edge;
    COLORREF text;
    if (disabled) {
        fill = kPanelOff;
        edge = kBorder;
        text = kTextOff;
    } else if (primary) {
        fill = pressed ? kAccentPress : (hovered ? kAccentHover : kAccent);
        edge = kAccentEdge;
        text = RGB(255, 255, 255);
    } else if (IsAccentOutline(item->CtlID)) {
        fill = pressed ? kPanelPress : (hovered ? kPanelHover : kPanel);
        edge = kAccentEdge;
        text = kAccentEdge;
    } else {
        fill = pressed ? kPanelPress : (hovered ? kPanelHover : kPanel);
        edge = hovered ? kBorderHover : kBorder;
        text = kText;
    }

    const HBRUSH brush = CreateSolidBrush(fill);
    const HPEN pen = CreatePen(PS_SOLID, 1, edge);
    const HGDIOBJ oldBrush = SelectObject(item->hDC, brush);
    const HGDIOBJ oldPen = SelectObject(item->hDC, pen);
    RoundRect(item->hDC, rect.left, rect.top, rect.right, rect.bottom, Scale(10), Scale(10));
    SelectObject(item->hDC, oldBrush);
    SelectObject(item->hDC, oldPen);
    DeleteObject(brush);
    DeleteObject(pen);

    wchar_t label[128]{};
    GetWindowTextW(item->hwndItem, label, static_cast<int>(std::size(label)));

    SetBkMode(item->hDC, TRANSPARENT);
    SetTextColor(item->hDC, text);
    DrawTextW(item->hDC, label, -1, &rect, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

void DrawCheckBox(const DRAWITEMSTRUCT* item)
{
    const bool disabled = (item->itemState & ODS_DISABLED) != 0;
    const bool pressed = (item->itemState & ODS_SELECTED) != 0;
    const bool hovered = g_hover[item->hwndItem];
    const bool checked = CheckState(item->CtlID);

    RECT rect = item->rcItem;
    FillRectColour(item->hDC, rect, kBg);

    const int box = Scale(17);
    RECT boxRect{rect.left, rect.top + (rect.bottom - rect.top - box) / 2,
                 rect.left + box, rect.top + (rect.bottom - rect.top - box) / 2 + box};

    COLORREF fill = checked ? (pressed ? kAccentPress : (hovered ? kAccentHover : kAccent))
                            : (hovered ? kPanelHover : kPanelOff);
    if (disabled) {
        fill = kPanelOff;
    }
    const HBRUSH brush = CreateSolidBrush(fill);
    const HPEN pen = CreatePen(PS_SOLID, 1,
                               disabled ? kBorder : (checked ? kAccentEdge
                                                             : (hovered ? kBorderHover : kBorder)));
    const HGDIOBJ oldBrush = SelectObject(item->hDC, brush);
    const HGDIOBJ oldPen = SelectObject(item->hDC, pen);
    RoundRect(item->hDC, boxRect.left, boxRect.top, boxRect.right, boxRect.bottom, Scale(5),
              Scale(5));
    SelectObject(item->hDC, oldBrush);
    SelectObject(item->hDC, oldPen);
    DeleteObject(brush);
    DeleteObject(pen);

    if (checked) {
        const HPEN tick = CreatePen(PS_SOLID, Scale(2), RGB(255, 255, 255));
        const HGDIOBJ oldPen2 = SelectObject(item->hDC, tick);
        const int cx = boxRect.left + box / 2;
        const int cy = boxRect.top + box / 2;
        MoveToEx(item->hDC, cx - Scale(4), cy, nullptr);
        LineTo(item->hDC, cx - Scale(1), cy + Scale(3));
        LineTo(item->hDC, cx + Scale(5), cy - Scale(4));
        SelectObject(item->hDC, oldPen2);
        DeleteObject(tick);
    }

    wchar_t label[128]{};
    GetWindowTextW(item->hwndItem, label, static_cast<int>(std::size(label)));

    RECT textRect = rect;
    textRect.left = boxRect.right + Scale(8);
    SetBkMode(item->hDC, TRANSPARENT);
    SetTextColor(item->hDC, disabled ? kTextOff : (hovered ? kText : kTextDim));
    DrawTextW(item->hDC, label, -1, &textRect, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
}

LRESULT CALLBACK ButtonSubclass(HWND window, UINT message, WPARAM wparam, LPARAM lparam,
                                UINT_PTR subclassId, DWORD_PTR data)
{
    UNREFERENCED_PARAMETER(subclassId);
    UNREFERENCED_PARAMETER(data);

    switch (message) {
    case WM_MOUSEMOVE:
        if (!g_hover[window]) {
            g_hover[window] = true;
            InvalidateRect(window, nullptr, TRUE);
            TRACKMOUSEEVENT track{sizeof(track), TME_LEAVE, window, 0};
            TrackMouseEvent(&track);
        }
        break;
    case WM_MOUSELEAVE:
        g_hover[window] = false;
        InvalidateRect(window, nullptr, TRUE);
        break;
    default:
        break;
    }
    return DefSubclassProc(window, message, wparam, lparam);
}

/* ------------------------------------------------------------------ */
/* Job plumbing                                                        */
/* ------------------------------------------------------------------ */

void SetBusy(bool busy)
{
    for (HWND button : g_buttons) {
        if (button != nullptr) {
            EnableWindow(button, busy ? FALSE : TRUE);
            InvalidateRect(button, nullptr, TRUE);
        }
    }
    if (g_elevate != nullptr) {
        EnableWindow(g_elevate, (busy || g_elevated) ? FALSE : TRUE);
        InvalidateRect(g_elevate, nullptr, TRUE);
    }
    EnableWindow(g_seed, busy ? FALSE : TRUE);
    EnableWindow(g_skipDriver, busy ? FALSE : TRUE);
    EnableWindow(g_skipRegistry, busy ? FALSE : TRUE);
    EnableWindow(g_skipNetwork, busy ? FALSE : TRUE);
    EnableWindow(g_dryRun, busy ? FALSE : TRUE);
    EnableWindow(g_reveal, busy ? FALSE : TRUE);
}

bool ReadSeed(uint64_t& seed, std::wstring& error)
{
    const int length = GetWindowTextLengthW(g_seed);
    if (length == 0) {
        seed = 0;
        return true;
    }
    std::wstring text(static_cast<size_t>(length) + 1, L'\0');
    GetWindowTextW(g_seed, text.data(), length + 1);
    text.resize(static_cast<size_t>(length));
    if (!app::ParseSeed(text, seed)) {
        error = L"The seed must be a non-zero decimal or 0x-prefixed hex value.";
        return false;
    }
    return true;
}

DWORD WINAPI JobThread(LPVOID parameter)
{
    app::Options* options = static_cast<app::Options*>(parameter);
    const int code = app::Run(*options);
    delete options;
    PostMessageW(g_window, kMsgDone, static_cast<WPARAM>(code), 0);
    return 0;
}

void StartJob(app::Mode mode)
{
    if (g_running) {
        return;
    }
    if (!g_elevated) {
        MessageBoxW(g_window, L"Administrator rights are required for this action.",
                    kWindowTitle, MB_ICONWARNING | MB_OK);
        return;
    }

    uint64_t seed = 0;
    std::wstring error;
    if (!ReadSeed(seed, error)) {
        MessageBoxW(g_window, error.c_str(), kWindowTitle, MB_ICONWARNING | MB_OK);
        return;
    }

    app::Options* options = new app::Options(g_base);
    options->mode = mode;
    options->seed = seed;
    options->perma = (mode == app::Mode::Install) || g_base.perma;
    options->noDriver = CheckState(kIdSkipDriver);
    options->noRegistry = CheckState(kIdSkipRegistry);
    options->noNetwork = CheckState(kIdSkipNetwork);
    options->dryRun = CheckState(kIdDryRun);
    options->reveal = CheckState(kIdReveal);
    options->verbose = true;
    /* The tick is the whole decision: skipped driver means user-mode identity. */
    options->kernel = !options->noDriver;
    options->gameSafe = options->noDriver;
    app::ApplyModeDefaults(*options);
    if (mode == app::Mode::Reapply) {
        options->keepProfile = true;
    }

    SetBusy(true);
    SetStatus(L"Working...", kWarn);
    g_running = true;
    g_lastMode = mode;
    AppendLog(L"");
    g_thread = CreateThread(nullptr, 0, JobThread, options, 0, nullptr);
    if (g_thread == nullptr) {
        delete options;
        g_running = false;
        SetBusy(false);
        SetStatus(L"Cannot start the worker thread.", kErr);
        return;
    }
}

const wchar_t* DoneMessage(app::Mode mode)
{
    switch (mode) {
    case app::Mode::Temp:
        return L"Temporary identity live - reboots back to the machine's own";
    case app::Mode::Spoof:
    case app::Mode::Install:
        return L"Done - reboot so every consumer sees the new identity";
    case app::Mode::Reapply:
        return L"Done - reboot if any value still reads the old one";
    case app::Mode::Verify:
        return L"Verify finished - read the log for mismatches";
    case app::Mode::Status:
        return L"Status read - kernel state is in the badge and the log";
    case app::Mode::Restore:
        return CheckState(kIdReveal)
                   ? L"Originals restored - printed in clear, reveal is on"
                   : L"Originals restored - masked in the log, reboot to retire cached copies";
    case app::Mode::Uninstall:
        return L"Uninstalled - service and image removed";
    default:
        return L"Done";
    }
}

void FinishJob(int exitCode)
{
    if (g_thread != nullptr) {
        WaitForSingleObject(g_thread, 5000);
        CloseHandle(g_thread);
        g_thread = nullptr;
    }
    g_running = false;
    SetBusy(false);
    RefreshKernel();

    if (exitCode == 0) {
        SetStatus(DoneMessage(g_lastMode), kOk);
        return;
    }

    /*
     * The engine already knows which component failed. Naming it here beats
     * "see the log": the user gets the answer without opening anything.
     */
    std::wstring detail;
    for (const std::wstring& issue : app::LastIssues()) {
        if (!detail.empty()) {
            detail += L", ";
        }
        detail += issue;
    }
    if (detail.empty()) {
        detail = L"see the log";
    }
    SetStatus(L"Finished - " + detail, kErr);
}

/* ------------------------------------------------------------------ */
/* Dark mode opt-in                                                    */
/* ------------------------------------------------------------------ */

/*
 * Uxtheme's dark mode is undocumented but stable since 1809: ordinal 135
 * sets the app preference, 133 opts a window in. Without it the edit
 * scrollbars and the client edge stay light and the theme looks half done.
 */
void EnableDarkMode(HWND window)
{
    const HMODULE uxtheme = GetModuleHandleW(L"uxtheme.dll");
    if (uxtheme != nullptr) {
        using SetPreferredAppModeFn = int(WINAPI*)(int);
        using AllowDarkModeFn = BOOL(WINAPI*)(HWND, BOOL);

        const auto setMode = reinterpret_cast<SetPreferredAppModeFn>(
            GetProcAddress(uxtheme, reinterpret_cast<LPCSTR>(135)));
        const auto allow = reinterpret_cast<AllowDarkModeFn>(
            GetProcAddress(uxtheme, reinterpret_cast<LPCSTR>(133)));
        if (setMode != nullptr) {
            (VOID)setMode(1);
        }
        if (allow != nullptr) {
            (VOID)allow(window, TRUE);
        }
    }
    (VOID)SetWindowTheme(window, L"DarkMode_Explorer", nullptr);
}

/* ------------------------------------------------------------------ */
/* Icon                                                                */
/* ------------------------------------------------------------------ */

/*
 * A generated badge beats IDI_APPLICATION: the shipped build has no .rc and
 * therefore no icon resource, so without this the taskbar shows Windows'
 * generic white window.
 */
HICON MakeAppIcon()
{
    constexpr int size = 32;

    BITMAPV5HEADER header{};
    header.bV5Size = sizeof(header);
    header.bV5Width = size;
    header.bV5Height = -size;
    header.bV5Planes = 1;
    header.bV5BitCount = 32;
    header.bV5Compression = BI_BITFIELDS;
    header.bV5RedMask = 0x00FF0000;
    header.bV5GreenMask = 0x0000FF00;
    header.bV5BlueMask = 0x000000FF;
    header.bV5AlphaMask = 0xFF000000;

    void* bits = nullptr;
    const HDC screen = GetDC(nullptr);
    const HBITMAP colour = CreateDIBSection(screen, reinterpret_cast<BITMAPINFO*>(&header),
                                            DIB_RGB_COLORS, &bits, nullptr, 0);
    ReleaseDC(nullptr, screen);
    if (colour == nullptr || bits == nullptr) {
        return LoadIconW(nullptr, IDI_APPLICATION);
    }

    const HDC dc = CreateCompatibleDC(nullptr);
    const HGDIOBJ oldBitmap = SelectObject(dc, colour);

    RECT full{0, 0, size, size};
    HBRUSH fill = CreateSolidBrush(kAccent);
    FillRect(dc, &full, fill);
    DeleteObject(fill);

    RECT stripe{0, 0, size, 4};
    fill = CreateSolidBrush(kAccentEdge);
    FillRect(dc, &stripe, fill);
    DeleteObject(fill);

    const HFONT font = CreateFontW(-22, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                   OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                   DEFAULT_PITCH, L"Segoe UI");
    const HGDIOBJ oldFont = SelectObject(dc, font);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, kBg);
    DrawTextW(dc, L"H", -1, &full, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(dc, oldFont);
    DeleteObject(font);

    SelectObject(dc, oldBitmap);
    DeleteDC(dc);

    /* GDI leaves alpha at zero; the badge is meant to be opaque. */
    auto* pixels = static_cast<uint32_t*>(bits);
    for (int index = 0; index < size * size; index++) {
        pixels[index] |= 0xFF000000u;
    }

    const HBITMAP mask = CreateBitmap(size, size, 1, 1, nullptr);
    ICONINFO info{};
    info.fIcon = TRUE;
    info.hbmMask = mask;
    info.hbmColor = colour;
    const HICON icon = CreateIconIndirect(&info);
    DeleteObject(colour);
    DeleteObject(mask);
    return icon != nullptr ? icon : LoadIconW(nullptr, IDI_APPLICATION);
}

/* ------------------------------------------------------------------ */
/* Window construction                                                 */
/* ------------------------------------------------------------------ */

void CreateFonts()
{
    g_titleFont = CreateFontW(-Scale(26), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                              DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                              CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI Semibold");
    g_modeFont = CreateFontW(-Scale(16), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI Semibold");
    g_uiFont = CreateFontW(-Scale(15), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                           OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                           DEFAULT_PITCH, L"Segoe UI");
    g_smallFont = CreateFontW(-Scale(12), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                              DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                              CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    g_tinyFont = CreateFontW(-Scale(11), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                             DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                             CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Segoe UI");
    g_logFont = CreateFontW(-Scale(13), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                            OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                            FIXED_PITCH, L"Consolas");
}

/* One card: a drawn button plus the two lines that say what it does. */
HWND MakeModeCard(HWND window, int id, const wchar_t* label, int x, int y, int w)
{
    const HWND button = MakeButton(window, id, label, x + 14, y + 14, w - 28, 46);
    SendMessageW(button, WM_SETFONT, reinterpret_cast<WPARAM>(g_modeFont), TRUE);
    return button;
}

void CreateControls(HWND window)
{
    CreateFonts();
    g_bgBrush = CreateSolidBrush(kBg);
    g_panelBrush = CreateSolidBrush(kPanel);

    g_title = CreateWindowExW(0, L"STATIC", L"HWID SPOOFER", WS_CHILD | WS_VISIBLE, Scale(30),
                              Scale(18), Scale(460), Scale(38), window, nullptr, nullptr, nullptr);
    SendMessageW(g_title, WM_SETFONT, reinterpret_cast<WPARAM>(g_titleFont), TRUE);

    g_subtitle = CreateWindowExW(0, L"STATIC",
                                 L"kernel-assisted hardware identity  \xB7  temporary, permanent, reversible",
                                 WS_CHILD | WS_VISIBLE, Scale(32), Scale(56), Scale(600),
                                 Scale(20), window, nullptr, nullptr, nullptr);
    SendMessageW(g_subtitle, WM_SETFONT, reinterpret_cast<WPARAM>(g_smallFont), TRUE);

    /*
     * Boot-policy state belongs next to the version, not buried in the log:
     * it decides whether firmware, disk and volume surfaces can be touched
     * at all, and it is the first thing worth knowing on a new machine.
     */
    g_kernelBadge = CreateWindowExW(0, L"STATIC", L"",
                                    WS_CHILD | WS_VISIBLE | SS_RIGHT, Scale(540), Scale(24),
                                    Scale(430), Scale(20), window, nullptr, nullptr, nullptr);
    SendMessageW(g_kernelBadge, WM_SETFONT, reinterpret_cast<WPARAM>(g_smallFont), TRUE);

    const std::wstring versionText = std::wstring(L"v") + app::kVersion;
    const HWND version = CreateWindowExW(0, L"STATIC", versionText.c_str(),
                                         WS_CHILD | WS_VISIBLE | SS_RIGHT, Scale(870),
                                         Scale(48), Scale(100), Scale(18), window, nullptr,
                                         nullptr, nullptr);
    SendMessageW(version, WM_SETFONT, reinterpret_cast<WPARAM>(g_tinyFont), TRUE);

    g_buttons[0] = MakeModeCard(window, kIdTemp, L"TEMPORARY", 30, 96, 300);
    g_buttons[1] = MakeModeCard(window, kIdInstall, L"PERMANENT", 350, 96, 300);
    g_buttons[2] = MakeModeCard(window, kIdRestore, L"RESTORE", 670, 96, 300);

    g_buttons[3] = MakeButton(window, kIdReapply, L"Reapply", 30, 224, 120, 36);
    g_buttons[4] = MakeButton(window, kIdVerify, L"Verify", 158, 224, 108, 36);
    g_buttons[5] = MakeButton(window, kIdStatus, L"Status", 274, 224, 108, 36);
    g_buttons[6] = MakeButton(window, kIdRestart, L"Restart PC", 390, 224, 130, 36);
    g_buttons[7] = MakeButton(window, kIdUninstall, L"Uninstall", 528, 224, 124, 36);
    if (!g_elevated) {
        g_elevate = MakeButton(window, kIdElevate, L"Restart as admin", 660, 224, 200, 36);
    }

    g_seed = CreateWindowExW(0, L"EDIT", L"",
                             WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL, Scale(30),
                             Scale(298), Scale(240), Scale(28), window,
                             reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdSeed)), nullptr,
                             nullptr);
    SendMessageW(g_seed, WM_SETFONT, reinterpret_cast<WPARAM>(g_uiFont), TRUE);
    SendMessageW(g_seed, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN,
                 MAKELPARAM(Scale(8), Scale(8)));

    g_skipDriver = MakeCheck(window, kIdSkipDriver, L"skip driver", 292, 300, 110);
    g_skipRegistry = MakeCheck(window, kIdSkipRegistry, L"skip registry", 406, 300, 118);
    g_skipNetwork = MakeCheck(window, kIdSkipNetwork, L"skip network", 528, 300, 118);
    g_dryRun = MakeCheck(window, kIdDryRun, L"dry run", 650, 300, 92);
    /* Reveal is the one tick that changes what the log says, not what the tool
       does. It sits with the other ticks because that is where it will be
       looked for, and it is off on every start. */
    g_reveal = MakeCheck(window, kIdReveal, L"reveal reals", 750, 300, 120);

    g_log = CreateWindowExW(
        0, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_VSCROLL | ES_MULTILINE | ES_READONLY |
            ES_AUTOVSCROLL,
        Scale(44), Scale(382), Scale(912), Scale(300), window,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kIdLog)), nullptr, nullptr);
    SendMessageW(g_log, WM_SETFONT, reinterpret_cast<WPARAM>(g_logFont), TRUE);
    SendMessageW(g_log, EM_SETMARGINS, EC_LEFTMARGIN | EC_RIGHTMARGIN,
                 MAKELPARAM(Scale(8), Scale(8)));
    (VOID)SetWindowTheme(g_log, L"DarkMode_Explorer", nullptr);

    g_status = CreateWindowExW(0, L"STATIC", L"Starting...", WS_CHILD | WS_VISIBLE, Scale(32),
                               Scale(706), Scale(860), Scale(22), window, nullptr, nullptr,
                               nullptr);
    SendMessageW(g_status, WM_SETFONT, reinterpret_cast<WPARAM>(g_smallFont), TRUE);

    SetStatus(L"Idle", kTextDim);
    RefreshKernel();

    EnableDarkMode(window);
    EnableDarkMode(g_log);
    EnableDarkMode(g_seed);

    for (HWND button : g_buttons) {
        SetWindowSubclass(button, ButtonSubclass, 1, 0);
    }
    if (g_elevate != nullptr) {
        SetWindowSubclass(g_elevate, ButtonSubclass, 1, 0);
    }
    for (HWND check : {g_skipDriver, g_skipRegistry, g_skipNetwork, g_dryRun, g_reveal}) {
        SetWindowSubclass(check, ButtonSubclass, 1, 0);
    }

    AppendLog(L"HWID Spoofer " + std::wstring(app::kVersion));
    AppendLog(L"");
    AppendLog(L"Temporary   new identity now; a boot task restores it at the next boot");
    AppendLog(L"Permanent   new identity, auto-start driver, re-armed at every boot");
    AppendLog(L"Restore     put the machine's real identifiers back, revert everything");
    AppendLog(L"Reapply     push the stored profile again after a reboot");
    AppendLog(L"Verify      read every surface back and compare to the profile");
    AppendLog(L"Status      driver filters, SMBIOS state, stored config, tasks");
    AppendLog(L"Restart PC  reboot so registry, hostname and volumes settle");
    AppendLog(L"Uninstall   restore, delete the config, remove the service and tasks");
    AppendLog(L"");
    AppendLog(L"real values are masked in this log; only profile values print in clear");
    AppendLog(L"tick \"reveal reals\" before a job to print them in clear instead");

    app::Options probe;
    app::ApplyDefaults(probe);
    if (!util::FileExists(probe.driverPath)) {
        AppendLog(L"driver file missing: " + probe.driverPath);
        AppendLog(L"build it with build.ps1 and a WDK, then sign it");
    } else {
        AppendLog(L"driver file: " + probe.driverPath);
    }

    const app::KernelGate gate = app::InspectKernel(probe.driverPath);
    AppendLog(std::wstring(L"platform: Secure Boot ") + (gate.secureBoot ? L"on" : L"off") +
              L", test signing " + (gate.testSigning ? L"on" : L"off") +
              L", memory integrity " + (gate.hvci ? L"on" : L"off"));
    if (!gate.signer.empty()) {
        AppendLog(L"driver signed by: " + gate.signer);
    }
    if (!gate.canStart) {
        AppendLog(L"kernel surfaces unavailable: " + gate.blocker);
        AppendLog(L"registry, hostname and network surfaces apply without the driver");
        if (gate.secureBoot) {
            AppendLog(L"Secure Boot is left on; no boot setting is changed by this tool");
        }
    }

    if (!g_elevated) {
        if (g_handoffMissed) {
            AppendLog(L"elevation handoff did not land: no elevated copy started");
            AppendLog(L"the window stays open read-only; use Restart as admin");
        }
        AppendLog(L"running unelevated: actions are disabled until you restart as admin");
    }
}

void PaintChrome(HWND window)
{
    PAINTSTRUCT paint{};
    const HDC dc = BeginPaint(window, &paint);

    RECT client{};
    GetClientRect(window, &client);
    FillRect(dc, &client, g_bgBrush);

    /* Accent rule across the top and a hairline under the header. */
    RECT rule{0, 0, client.right, Scale(3)};
    RECT headerRule{Scale(30), Scale(84), client.right - Scale(30), Scale(85)};
    FillRectColour(dc, rule, kAccent);
    FillRectColour(dc, headerRule, kBorder);

    const auto panelFrame = [&](const RECT& frame, COLORREF fill, COLORREF edge) {
        const HBRUSH brush = CreateSolidBrush(fill);
        const HPEN pen = CreatePen(PS_SOLID, 1, edge);
        const HGDIOBJ oldBrush = SelectObject(dc, brush);
        const HGDIOBJ oldPen = SelectObject(dc, pen);
        RoundRect(dc, frame.left, frame.top, frame.right, frame.bottom, Scale(12), Scale(12));
        SelectObject(dc, oldBrush);
        SelectObject(dc, oldPen);
        DeleteObject(brush);
        DeleteObject(pen);
    };

    /* One frame per mode card, so the three choices read as three doors. */
    for (int index = 0; index < 3; index++) {
        RECT card{Scale(30 + index * 320), Scale(96), Scale(330 + index * 320), Scale(202)};
        panelFrame(card, kPanelOff, kBorder);
    }

    /*
     * Text that sits on a panel is drawn here, not with a STATIC control: a
     * static paints its own background from WM_CTLCOLORSTATIC, and a black
     * rectangle behind a caption on a purple panel is exactly the seam that
     * makes a dark UI look assembled from spare parts.
     */
    const auto caption = [&](const wchar_t* text, int x, int y, int w, HFONT font,
                             COLORREF colour) {
        RECT area{Scale(x), Scale(y), Scale(x + w), Scale(y + Scale(18))};
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, colour);
        const HGDIOBJ previous = SelectObject(dc, font);
        DrawTextW(dc, text, -1, &area, DT_LEFT | DT_TOP | DT_SINGLELINE | DT_END_ELLIPSIS);
        SelectObject(dc, previous);
    };

    const wchar_t* cardLines[3][2] = {
        {L"New identity now, reverted at the next boot.",
         L"one boot cycle \xB7 no stored config"},
        {L"New identity, re-armed at every boot.",
         L"auto-start driver \xB7 SYSTEM reapply task"},
        {L"Put this machine's real identifiers back.",
         L"registry \xB7 SMBIOS \xB7 MACs \xB7 driver config"},
    };
    for (int index = 0; index < 3; index++) {
        const int left = 46 + index * 320;
        caption(cardLines[index][0], left, 166, 268, g_smallFont, kTextDim);
        caption(cardLines[index][1], left, 184, 268, g_tinyFont, kTextOff);
    }

    /* Options strip behind the seed field and the ticks. */
    RECT options{Scale(24), Scale(270), client.right - Scale(24), Scale(340)};
    panelFrame(options, RGB(13, 8, 20), RGB(30, 20, 46));

    /* The seed field gets its own lit edge; without it the edit is invisible
       on the strip. */
    RECT input{Scale(30), Scale(297), Scale(270), Scale(327)};
    panelFrame(input, RGB(24, 16, 36), kBorderHover);
    caption(L"SEED  \xB7  OPTIONAL", 30, 278, 240, g_tinyFont, kTextOff);

    /* Activity frame, with its header drawn on the panel. */
    RECT logFrame{Scale(30), Scale(352), client.right - Scale(30), Scale(700)};
    panelFrame(logFrame, kPanel, kBorder);
    caption(L"ACTIVITY", 46, 360, 200, g_tinyFont, kTextOff);

    /* Status hairline. */
    RECT strip{Scale(30), Scale(697), client.right - Scale(30), Scale(698)};
    FillRectColour(dc, strip, kBorder);

    EndPaint(window, &paint);
}

LRESULT OnCtlColour(UINT message, WPARAM wparam, LPARAM lparam)
{
    const HDC dc = reinterpret_cast<HDC>(wparam);
    const HWND control = reinterpret_cast<HWND>(lparam);
    SetBkMode(dc, OPAQUE);
    SetBkColor(dc, kPanel);
    SetTextColor(dc, kText);

    if (control == g_title) {
        SetBkColor(dc, kBg);
        SetTextColor(dc, kAccentEdge);
    } else if (control == g_subtitle || control == g_seedLabel) {
        SetBkColor(dc, kBg);
        SetTextColor(dc, kTextDim);
    } else if (control == g_kernelBadge) {
        SetBkColor(dc, kBg);
        SetTextColor(dc, BadgeColour());
    } else if (control == g_status) {
        SetBkColor(dc, kBg);
        SetTextColor(dc, StatusColour());
    } else if (control == g_log) {
        SetBkColor(dc, kPanel);
        SetTextColor(dc, RGB(214, 206, 230));
        return reinterpret_cast<LRESULT>(g_panelBrush);
    } else if (control == g_seed) {
        SetBkColor(dc, RGB(24, 16, 36));
        SetTextColor(dc, kText);
        static HBRUSH input = CreateSolidBrush(RGB(24, 16, 36));
        return reinterpret_cast<LRESULT>(input);
    }
    UNREFERENCED_PARAMETER(message);
    SetTextColor(dc, kTextDim);
    return reinterpret_cast<LRESULT>(g_bgBrush);
}

LRESULT OnDrawItem(const DRAWITEMSTRUCT* item)
{
    if (item == nullptr || item->CtlType != ODT_BUTTON) {
        return FALSE;
    }
    if (IsPrimary(item->CtlID) || IsAccentOutline(item->CtlID) ||
        item->CtlID == kIdReapply || item->CtlID == kIdVerify ||
        item->CtlID == kIdStatus || item->CtlID == kIdRestore || item->CtlID == kIdUninstall ||
        item->CtlID == kIdRestart || item->CtlID == kIdElevate) {
        DrawActionButton(item);
        return TRUE;
    }
    if (IsCheckId(item->CtlID)) {
        DrawCheckBox(item);
        return TRUE;
    }
    return FALSE;
}

LRESULT CALLBACK WindowProc(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    switch (message) {
    case WM_CREATE:
        g_window = window;
        CreateControls(window);
        return 0;

    case WM_ERASEBKGND:
        return 1;

    case WM_PAINT:
        PaintChrome(window);
        return 0;

    case WM_GETMINMAXINFO: {
        auto* info = reinterpret_cast<MINMAXINFO*>(lparam);
        info->ptMinTrackSize.x = Scale(1000);
        info->ptMinTrackSize.y = Scale(740);
        return 0;
    }

    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLOREDIT:
        return OnCtlColour(message, wparam, lparam);

    case WM_DRAWITEM:
        return OnDrawItem(reinterpret_cast<const DRAWITEMSTRUCT*>(lparam));

    case WM_COMMAND: {
        const int id = LOWORD(wparam);
        if (HIWORD(wparam) != BN_CLICKED) {
            break;
        }
        if (IsCheckId(id)) {
            ToggleCheck(id);
            InvalidateRect(reinterpret_cast<HWND>(lparam), nullptr, TRUE);
            if (id == kIdReveal) {
                /* Lines already in the box keep whatever they printed as. Say
                   that out loud, or the tick looks broken. */
                AppendLog(CheckState(kIdReveal)
                              ? L"reveal on: the next job prints real values in clear"
                              : L"reveal off: the next job masks real values again");
            }
            return 0;
        }
        switch (id) {
        case kIdTemp:
            StartJob(app::Mode::Temp);
            return 0;
        case kIdSpoof:
            StartJob(app::Mode::Spoof);
            return 0;
        case kIdInstall:
            StartJob(app::Mode::Install);
            return 0;
        case kIdReapply:
            StartJob(app::Mode::Reapply);
            return 0;
        case kIdVerify:
            StartJob(app::Mode::Verify);
            return 0;
        case kIdStatus:
            StartJob(app::Mode::Status);
            return 0;
        case kIdRestore:
            StartJob(app::Mode::Restore);
            return 0;
        case kIdRestart: {
            if (MessageBoxW(window,
                            L"Restart now? Registry, hostname and volume changes settle on boot.",
                            kWindowTitle, MB_ICONQUESTION | MB_YESNO) != IDYES) {
                return 0;
            }
            std::wstring error;
            if (util::RebootNow(error)) {
                SetStatus(L"Restarting in 5 seconds", kWarn);
            } else {
                MessageBoxW(window, error.c_str(), kWindowTitle, MB_ICONWARNING | MB_OK);
                SetStatus(L"Restart request failed", kErr);
            }
            return 0;
        }
        case kIdUninstall:
            if (MessageBoxW(window, L"Restore every value and remove the driver service?",
                            kWindowTitle, MB_ICONQUESTION | MB_YESNO) == IDYES) {
                StartJob(app::Mode::Uninstall);
            }
            return 0;
        case kIdElevate: {
            const DWORD before = CountSelfProcesses();
            SetStatus(L"Waiting for the elevated copy", kWarn);
            if (util::RelaunchElevatedDetached(L"") && WaitForElevatedChild(before)) {
                DestroyWindow(window);
            } else {
                MessageBoxW(window,
                            L"The elevated copy did not start. Nothing was changed; "
                            L"try again or launch hwidspoof.exe as administrator.",
                            kWindowTitle, MB_ICONWARNING | MB_OK);
                SetStatus(L"Not elevated - actions disabled", kErr);
            }
            return 0;
        }
        default:
            break;
        }
        break;
    }

    case kMsgDone:
        FinishJob(static_cast<int>(wparam));
        return 0;

    case WM_CLOSE:
        if (g_running) {
            MessageBoxW(window, L"A job is still running. Wait for it to finish.", kWindowTitle,
                        MB_ICONINFORMATION | MB_OK);
            return 0;
        }
        DestroyWindow(window);
        return 0;

    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;

    default:
        break;
    }
    return DefWindowProcW(window, message, wparam, lparam);
}

} // namespace

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE previous, PWSTR commandLine, int show)
{
    UNREFERENCED_PARAMETER(previous);
    UNREFERENCED_PARAMETER(show);

    SetProcessDPIAware();
    SetConsoleOutputCP(CP_UTF8);

    INITCOMMONCONTROLSEX controls{sizeof(controls), ICC_STANDARD_CLASSES};
    (VOID)InitCommonControlsEx(&controls);

    /* Any argument means a headless run; the CLI parser owns it. */
    if (commandLine != nullptr && commandLine[0] != L'\0') {
        /*
         * A GUI-subsystem image gets no console of its own, so a headless run
         * would print into nothing. Borrow the caller's console when there is
         * one; when there is not, the log file still gets every line.
         */
        const HANDLE stdOut = GetStdHandle(STD_OUTPUT_HANDLE);
        if (stdOut == nullptr || stdOut == INVALID_HANDLE_VALUE) {
            if (AttachConsole(ATTACH_PARENT_PROCESS)) {
                FILE* console = nullptr;
                (VOID)freopen_s(&console, "CONOUT$", "w", stdout);
                (VOID)freopen_s(&console, "CONOUT$", "w", stderr);
            }
        }

        int argc = 0;
        wchar_t** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
        if (argv == nullptr) {
            return 1;
        }
        app::Options options;
        std::wstring error;
        const bool parsed = app::ParseArgs(argc, argv, options, error);
        LocalFree(argv);

        util::SetLogFile(util::JoinPath(util::ExeDirectory(), L"hwidspoof.log"));
        if (!parsed) {
            util::Logf(util::Level::Error, L"%ls", error.c_str());
            return 1;
        }
        if (options.mode == app::Mode::None) {
            app::PrintUsage();
            return 0;
        }
        if (app::NeedsElevation(options) && !util::IsElevated()) {
            MessageBoxW(nullptr, L"Run this elevated.", kWindowTitle, MB_ICONWARNING | MB_OK);
            return 1;
        }
        return app::Run(options);
    }

    app::ApplyDefaults(g_base);
    util::SetLogFile(util::JoinPath(util::ExeDirectory(), L"hwidspoof.log"));
    util::SetVerbose(true);
    util::SetLogSink([](const std::wstring& line) { AppendLog(line); });

    /*
     * Elevation is not fatal. Try the relaunch once; if the prompt is
     * cancelled or the child never appears, build the window read-only with a
     * restart button instead of vanishing, which is what a failed UAC used to
     * look like.
     */
    g_elevated = util::IsElevated();
    if (!g_elevated) {
        const DWORD before = CountSelfProcesses();
        if (util::RelaunchElevatedDetached(L"") && WaitForElevatedChild(before)) {
            return 0;
        }
        g_handoffMissed = true;
    }

    WNDCLASSEXW windowClass{};
    windowClass.cbSize = sizeof(windowClass);
    windowClass.lpfnWndProc = WindowProc;
    windowClass.hInstance = instance;
    windowClass.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    windowClass.hbrBackground = nullptr;
    windowClass.lpszClassName = kWindowClass;
    const HICON bigIcon = static_cast<HICON>(LoadImageW(
        instance, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXICON),
        GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR));
    const HICON smallIcon = static_cast<HICON>(LoadImageW(
        instance, MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON),
        GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR));
    windowClass.hIcon = bigIcon != nullptr ? bigIcon : MakeAppIcon();
    windowClass.hIconSm = smallIcon != nullptr ? smallIcon : windowClass.hIcon;
    if (RegisterClassExW(&windowClass) == 0) {
        return 1;
    }

    RECT rect{0, 0, Scale(1000), Scale(740)};
    AdjustWindowRect(&rect, WS_OVERLAPPEDWINDOW, FALSE);
    const HWND window = CreateWindowExW(
        0, kWindowClass, kWindowTitle,
        (WS_OVERLAPPEDWINDOW & ~WS_THICKFRAME & ~WS_MAXIMIZEBOX) | WS_CLIPCHILDREN,
        CW_USEDEFAULT, CW_USEDEFAULT, rect.right - rect.left, rect.bottom - rect.top, nullptr,
        nullptr, instance, nullptr);
    if (window == nullptr) {
        return 1;
    }

    /*
     * Dark title bar. 20 is DWMWA_USE_IMMERSIVE_DARK_MODE on current builds,
     * 19 on 1809-1909; sending both is harmless because the wrong one fails.
     */
    {
        const BOOL dark = TRUE;
        (VOID)DwmSetWindowAttribute(window, 20, &dark, sizeof(dark));
        (VOID)DwmSetWindowAttribute(window, 19, &dark, sizeof(dark));
    }

    ShowWindow(window, SW_SHOW);
    UpdateWindow(window);

    if (g_elevated) {
        SetStatus(L"Elevated", kOk);
    } else {
        SetStatus(L"Not elevated - actions disabled", kErr);
    }

    MSG message{};
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    return static_cast<int>(message.wParam);
}
