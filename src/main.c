/* The window, the watch list and the tray icon. All measuring is in engine.c. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <windowsx.h>
#include <commctrl.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include "engine.h"

#define APP L"ISTJM"
#define REG_KEY L"Software\\ISTJM"
#define MAX_WATCH 20
#define WATCH_EVERY_MS (5 * 60 * 1000)
#define CONFIRM_AFTER_MS 15000

enum { ID_TARGET = 100, ID_CHECK, ID_WATCH, ID_REMOVE, ID_STEPS, ID_WATCHES, ID_OPEN_APP, ID_EXIT, ID_FOUND };
enum { WM_STEP = WM_APP + 1, WM_ANSWER, WM_WATCHED, WM_NETWORK, WM_FOUND, WM_TRAY };
enum { TIMER_WATCH = 1, TIMER_TYPING };
#define TYPING_PAUSE_MS 800

typedef struct { int id; StepState state; wchar_t name[160], detail[160]; } StepMessage;
typedef struct { Target target; Answer answer; } Job;
typedef struct { Target target; unsigned number; char text[600]; } Lookup;
typedef struct { wchar_t name[300]; Target target; Verdict known; int has_known; ULONGLONG due; } Watch;

static HWND window, where_label, prompt_label, target_box, check_button, found_box, title_label, why_label, steps_list,
            watch_button, watch_label, watch_list, remove_button;
static HFONT font, big_font;
static HBRUSH band_brush;
static COLORREF band_color = RGB(71, 85, 105);
static RECT band;
static UINT dpi = 96, show_message, taskbar_message;
static int checking, watching;
static Watch watches[MAX_WATCH];
static int watch_count;
static Target last_target;
static int have_target;
static Target looked_up;            /* what found_box is about */
static unsigned lookup_number;      /* so that a slow, older lookup cannot replace a newer one */

static int px(int value) { return MulDiv(value, (int)dpi, 96); }
static void widen(const char *from, wchar_t *to, int size) {
    if (!MultiByteToWideChar(CP_UTF8, 0, from, -1, to, size)) to[size - 1] = 0;
}

/* ---------- worker threads ---------- */

static void post_step(void *context, int id, StepState state, const char *name, const char *detail) {
    (void)context;
    StepMessage *m = calloc(1, sizeof *m);
    if (!m) return;
    m->id = id;
    m->state = state;
    widen(name, m->name, 160);
    widen(detail, m->detail, 160);
    if (!PostMessageW(window, WM_STEP, 0, (LPARAM)m)) free(m);
}

static void no_step(void *context, int id, StepState state, const char *name, const char *detail) {
    (void)context; (void)id; (void)state; (void)name; (void)detail;
}

static DWORD WINAPI check_thread(void *data) {
    Job *job = data;
    engine_check(&job->target, post_step, NULL, &job->answer);
    if (!PostMessageW(window, WM_ANSWER, 0, (LPARAM)job)) free(job);
    return 0;
}

/* wParam of WM_WATCHED carries the last known verdict + 1, or 0. */
typedef struct { Job *job; int known; } WatchJob;

static DWORD WINAPI watch_thread(void *data) {
    WatchJob w = *(WatchJob *)data;
    free(data);
    engine_check(&w.job->target, no_step, NULL, &w.job->answer);
    /* One bad moment is not news: a change must show twice before it counts. */
    if (w.known && (int)w.job->answer.verdict != w.known - 1) {
        Answer again;
        Sleep(CONFIRM_AFTER_MS);
        engine_check(&w.job->target, no_step, NULL, &again);
        if (again.verdict != w.job->answer.verdict) again.verdict = V_UNCLEAR, snprintf(again.title, sizeof again.title, "Unsteady, checking again soon");
        w.job->answer = again;
    }
    if (!PostMessageW(window, WM_WATCHED, 0, (LPARAM)w.job)) free(w.job);
    return 0;
}

static DWORD WINAPI network_thread(void *unused) {
    (void)unused;
    char *text = calloc(1, 200);
    if (text) engine_network(text, 200);
    if (text && !PostMessageW(window, WM_NETWORK, 0, (LPARAM)text)) free(text);
    return 0;
}

static DWORD WINAPI lookup_thread(void *data) {
    Lookup *l = data;
    engine_identify(&l->target, l->text, sizeof l->text);
    if (!PostMessageW(window, WM_FOUND, 0, (LPARAM)l)) free(l);
    return 0;
}

static int start_thread(LPTHREAD_START_ROUTINE run, void *data) {
    HANDLE h = CreateThread(NULL, 0, run, data, 0, NULL);
    if (h) CloseHandle(h);
    return h != NULL;
}

/* ---------- small helpers ---------- */

static void set_band(COLORREF color, const wchar_t *title, const wchar_t *why) {
    band_color = color;
    DeleteObject(band_brush);
    band_brush = CreateSolidBrush(color);
    SetWindowTextW(title_label, title);
    SetWindowTextW(why_label, why);
    RECT all = band;
    InvalidateRect(window, &all, TRUE);
    InvalidateRect(title_label, NULL, TRUE);
    InvalidateRect(why_label, NULL, TRUE);
}

static COLORREF verdict_color(Verdict v) {
    switch (v) {
    case V_OPEN: return RGB(21, 112, 60);
    case V_ISP: case V_BLOCKED: return RGB(176, 32, 32);
    case V_REGION: return RGB(124, 45, 150);
    case V_DOWN: return RGB(161, 72, 0);
    case V_SHAKY: return RGB(140, 92, 0);
    default: return RGB(71, 85, 105);
    }
}

static void list_text(HWND list, int row, int column, const wchar_t *text) {
    LVITEMW item = { .mask = LVIF_TEXT, .iItem = row, .iSubItem = column, .pszText = (wchar_t *)text };
    SendMessageW(list, LVM_SETITEMTEXTW, (WPARAM)row, (LPARAM)&item);
}

static int list_add(HWND list, const wchar_t *text, LPARAM data) {
    LVITEMW item = { .mask = LVIF_TEXT | LVIF_PARAM, .iItem = ListView_GetItemCount(list), .pszText = (wchar_t *)text, .lParam = data };
    return (int)SendMessageW(list, LVM_INSERTITEMW, 0, (LPARAM)&item);
}

static void notify(const wchar_t *title, const wchar_t *text) {
    NOTIFYICONDATAW n = { .cbSize = sizeof n, .hWnd = window, .uID = 1, .uFlags = NIF_INFO, .dwInfoFlags = NIIF_USER | NIIF_LARGE_ICON };
    n.hBalloonIcon = LoadImageW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_SHARED);
    _snwprintf(n.szInfoTitle, 63, L"%ls", title);
    _snwprintf(n.szInfo, 255, L"%ls", text);
    Shell_NotifyIconW(NIM_MODIFY, &n);
}

static void add_tray_icon(void) {
    NOTIFYICONDATAW n = { .cbSize = sizeof n, .hWnd = window, .uID = 1, .uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP, .uCallbackMessage = WM_TRAY };
    n.hIcon = LoadImageW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(1), IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_SHARED);
    wcscpy(n.szTip, APP);
    Shell_NotifyIconW(NIM_ADD, &n);
}

static void show_window(void) {
    ShowWindow(window, IsIconic(window) ? SW_RESTORE : SW_SHOW);
    SetForegroundWindow(window);
}

/* ---------- watch list ---------- */

static void save_watches(void) {
    wchar_t text[MAX_WATCH * 300 + 1];
    size_t used = 0;
    for (int i = 0; i < watch_count; i++) {
        size_t n = wcslen(watches[i].name) + 1;
        wmemcpy(text + used, watches[i].name, n);
        used += n;
    }
    text[used++] = 0;
    RegSetKeyValueW(HKEY_CURRENT_USER, REG_KEY, L"Watch", REG_MULTI_SZ, text, (DWORD)(used * sizeof *text));
}

static int find_watch(const Target *t) {
    for (int i = 0; i < watch_count; i++)
        if (!strcmp(watches[i].target.host, t->host) && watches[i].target.port == t->port) return i;
    return -1;
}

static void update_watch_controls(void) {
    EnableWindow(watch_button, have_target && !checking && find_watch(&last_target) < 0 && watch_count < MAX_WATCH);
    EnableWindow(remove_button, ListView_GetNextItem(watch_list, -1, LVNI_SELECTED) >= 0);
}

static void add_watch(const Target *t) {
    char name[300];
    if (watch_count >= MAX_WATCH || find_watch(t) >= 0) return;
    Watch *w = &watches[watch_count++];
    memset(w, 0, sizeof *w);
    w->target = *t;
    target_text(t, name, sizeof name);
    widen(name, w->name, 300);
    int row = list_add(watch_list, w->name, 0);
    list_text(watch_list, row, 1, L"Waiting for its first check");
}

static void load_watches(void) {
    wchar_t text[MAX_WATCH * 300 + 2] = { 0 };
    DWORD size = sizeof text - 2 * sizeof *text;
    if (RegGetValueW(HKEY_CURRENT_USER, REG_KEY, L"Watch", RRF_RT_REG_MULTI_SZ, NULL, text, &size)) return;
    for (wchar_t *p = text; *p; p += wcslen(p) + 1) {
        Target t;
        if (!parse_target(p, &t)) add_watch(&t);
    }
}

static void record_watch(const Job *job) {
    int i = find_watch(&job->target);
    if (i < 0) return;   /* removed while it was being checked */
    Watch *w = &watches[i];
    Verdict v = job->answer.verdict;
    wchar_t title[96], text[400], when[32];
    SYSTEMTIME now;
    widen(job->answer.title, title, 96);
    GetLocalTime(&now);
    GetTimeFormatEx(LOCALE_NAME_USER_DEFAULT, TIME_NOSECONDS, &now, NULL, when, 32);
    list_text(watch_list, i, 1, title);
    list_text(watch_list, i, 2, when);
    w->due = GetTickCount64() + WATCH_EVERY_MS;
    if (v == V_OFFLINE || v == V_UNCLEAR || v == V_SHAKY) return;   /* not news about the site */
    if (w->has_known && w->known != v) {
        _snwprintf(text, 399, L"%ls: %ls", w->name, title);
        text[399] = 0;
        notify(v == V_OPEN ? L"A site you watch is back" : L"A site you watch has changed", text);
    }
    w->known = v;
    w->has_known = 1;
}

/* Checks one watched site at a time, the most overdue first. */
static void run_watches(void) {
    int next = -1;
    ULONGLONG now = GetTickCount64();
    if (watching) return;
    for (int i = 0; i < watch_count; i++)
        if (watches[i].due <= now && (next < 0 || watches[i].due < watches[next].due)) next = i;
    if (next < 0) return;
    WatchJob *w = calloc(1, sizeof *w);
    Job *job = calloc(1, sizeof *job);
    if (w && job) {
        job->target = watches[next].target;
        w->job = job;
        w->known = watches[next].has_known ? (int)watches[next].known + 1 : 0;
        if (start_thread(watch_thread, w)) {
            watching = 1;
            list_text(watch_list, next, 1, L"Checking\x2026");
            return;
        }
    }
    free(w);
    free(job);
}

/* ---------- a check started by the user ---------- */

/* Finds the IP address of the typed site, or the name behind the typed IP. */
static void begin_lookup(void) {
    wchar_t text[2048];
    Target t;
    KillTimer(window, TIMER_TYPING);
    GetWindowTextW(target_box, text, 2048);
    if (parse_target(text, &t)) {   /* not a complete address yet */
        lookup_number++;
        looked_up.host[0] = 0;
        SetWindowTextW(found_box, L"");
        return;
    }
    if (!strcmp(t.host, looked_up.host)) return;
    Lookup *l = calloc(1, sizeof *l);
    if (!l) return;
    l->target = looked_up = t;
    l->number = ++lookup_number;
    SetWindowTextW(found_box, t.is_ip ? L"Finding the name behind this IP\x2026" : L"Finding its IP address\x2026");
    if (!start_thread(lookup_thread, l)) free(l);
}

static void begin_check(void) {
    wchar_t text[2048], message[200];
    Target t;
    if (checking) return;
    GetWindowTextW(target_box, text, 2048);
    const char *error = parse_target(text, &t);
    if (error) {
        widen(error, message, 200);
        set_band(RGB(71, 85, 105), L"Please check the address", message);
        SetFocus(target_box);
        return;
    }
    begin_lookup();
    Job *job = calloc(1, sizeof *job);
    if (!job) return;
    job->target = last_target = t;
    if (!start_thread(check_thread, job)) { free(job); return; }
    checking = have_target = 1;
    char name[300];
    wchar_t title[340];
    target_text(&t, name, sizeof name);
    widen(name, text, 300);
    _snwprintf(title, 339, L"Checking %ls\x2026", text);
    title[339] = 0;
    set_band(RGB(30, 78, 140), title, L"Each step appears below as it happens. If the site does not open, this can take up to a minute.");
    ListView_DeleteAllItems(steps_list);
    EnableWindow(check_button, FALSE);
    start_thread(network_thread, NULL);
    update_watch_controls();
}

static void show_step(const StepMessage *m) {
    static const wchar_t *const MARK[] = { L"\x2026 ", L"\x2713 ", L"\x2717 ", L"\x2013 " };
    wchar_t detail[170];
    LVFINDINFOW find = { .flags = LVFI_PARAM, .lParam = m->id };
    int row = (int)SendMessageW(steps_list, LVM_FINDITEMW, (WPARAM)-1, (LPARAM)&find);
    if (row < 0) row = list_add(steps_list, m->name, m->id);
    _snwprintf(detail, 169, L"%ls%ls", MARK[m->state], m->detail);
    detail[169] = 0;
    list_text(steps_list, row, 1, detail);
    ListView_EnsureVisible(steps_list, row, FALSE);
}

static void show_answer(const Job *job) {
    wchar_t name[300], title[420], why[800], part[512];
    char text[300];
    target_text(&job->target, text, sizeof text);
    widen(text, name, 300);
    widen(job->answer.title, part, 512);
    _snwprintf(title, 419, L"%ls: %ls", name, part);
    title[419] = 0;
    widen(job->answer.why, part, 512);
    _snwprintf(why, 799, L"%ls\r\n", part);
    why[799] = 0;
    widen(job->answer.advice, part, 512);
    wcsncat(why, part, 799 - wcslen(why));
    set_band(verdict_color(job->answer.verdict), title, why);
    checking = 0;
    EnableWindow(check_button, TRUE);
    update_watch_controls();
    if (GetForegroundWindow() != window) FlashWindow(window, TRUE);
}

/* ---------- window ---------- */

static HWND make(const wchar_t *class, const wchar_t *text, DWORD style, DWORD ex, int id) {
    return CreateWindowExW(ex, class, text, WS_CHILD | WS_VISIBLE | style, 0, 0, 0, 0, window, (HMENU)(INT_PTR)id, GetModuleHandleW(NULL), NULL);
}

static HWND make_list(int id, const wchar_t *const *columns) {
    HWND list = make(WC_LISTVIEWW, L"", LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS | LVS_NOSORTHEADER | WS_TABSTOP, WS_EX_CLIENTEDGE, id);
    ListView_SetExtendedListViewStyle(list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP);
    for (int i = 0; columns[i]; i++) {
        LVCOLUMNW c = { .mask = LVCF_TEXT, .pszText = (wchar_t *)columns[i] };
        SendMessageW(list, LVM_INSERTCOLUMNW, (WPARAM)i, (LPARAM)&c);
    }
    return list;
}

static void set_fonts(void) {
    NONCLIENTMETRICSW m = { .cbSize = sizeof m };
    HFONT old = font, old_big = big_font;
    SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof m, &m, 0, dpi);
    m.lfMessageFont.lfHeight = -px(14);
    font = CreateFontIndirectW(&m.lfMessageFont);
    m.lfMessageFont.lfHeight = -px(21);
    m.lfMessageFont.lfWeight = FW_SEMIBOLD;
    big_font = CreateFontIndirectW(&m.lfMessageFont);
    for (HWND c = GetWindow(window, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT))
        SendMessageW(c, WM_SETFONT, (WPARAM)(c == title_label ? big_font : font), TRUE);
    DeleteObject(old);
    DeleteObject(old_big);
}

static void layout(void) {
    RECT r;
    GetClientRect(window, &r);
    int m = px(14), w = r.right - 2 * m, row = px(30), y = m, button = px(110);
    int scroll = GetSystemMetricsForDpi(SM_CXVSCROLL, dpi) + px(6);
    MoveWindow(where_label, m, y, w, px(20), TRUE);                                    y += px(28);
    MoveWindow(prompt_label, m, y, w, px(20), TRUE);                                   y += px(22);
    MoveWindow(target_box, m, y, w - button - px(8), row, TRUE);
    MoveWindow(check_button, m + w - button, y, button, row, TRUE);                    y += row + px(6);
    MoveWindow(found_box, m, y, w, px(58), TRUE);                                      y += px(64);
    SetRect(&band, m, y, m + w, y + px(136));
    MoveWindow(title_label, m + px(14), y + px(10), w - px(28), px(30), TRUE);
    MoveWindow(why_label, m + px(14), y + px(44), w - px(28), px(84), TRUE);           y += px(148);
    int left = r.bottom - y - m - px(12) - row - px(6);
    int steps = left * 6 / 10, watched = left - steps;
    MoveWindow(steps_list, m, y, w, steps, TRUE);                                      y += steps + px(12);
    MoveWindow(watch_label, m, y + px(6), w - 2 * button - px(76), px(20), TRUE);
    MoveWindow(watch_button, m + w - 2 * button - px(68), y, button + px(60), row, TRUE);
    MoveWindow(remove_button, m + w - button, y, button, row, TRUE);                   y += row + px(6);
    MoveWindow(watch_list, m, y, w, watched, TRUE);
    int inner = w - scroll;
    ListView_SetColumnWidth(steps_list, 0, inner * 55 / 100);
    ListView_SetColumnWidth(steps_list, 1, inner * 45 / 100);
    ListView_SetColumnWidth(watch_list, 0, inner * 38 / 100);
    ListView_SetColumnWidth(watch_list, 1, inner * 45 / 100);
    ListView_SetColumnWidth(watch_list, 2, inner * 17 / 100);
    InvalidateRect(window, NULL, TRUE);
}

static void create_controls(void) {
    static const wchar_t *const STEPS[] = { L"Step", L"Result", NULL }, *const WATCHES[] = { L"Site", L"Status", L"Checked", NULL };
    where_label = make(L"STATIC", L"Finding out who your internet provider is\x2026", SS_ENDELLIPSIS | SS_NOPREFIX, 0, 0);
    prompt_label = make(L"STATIC", L"&Site or IP address", 0, 0, 0);
    target_box = make(L"EDIT", L"", ES_AUTOHSCROLL | WS_TABSTOP, WS_EX_CLIENTEDGE, ID_TARGET);
    SendMessageW(target_box, EM_LIMITTEXT, 2000, 0);
    SendMessageW(target_box, EM_SETCUEBANNER, TRUE, (LPARAM)L"example.com or 1.2.3.4");
    check_button = make(L"BUTTON", L"&Check", BS_DEFPUSHBUTTON | WS_TABSTOP, 0, ID_CHECK);
    found_box = make(L"EDIT", L"", ES_MULTILINE | ES_READONLY | ES_AUTOHSCROLL, 0, ID_FOUND);   /* text can be copied */
    title_label = make(L"STATIC", L"Is it blocked, or just down?", SS_ENDELLIPSIS | SS_NOPREFIX, 0, 0);
    why_label = make(L"STATIC", L"Type a site above and press Check. You will see whether your provider blocks it, "
                                L"it is not allowed in your country, or it is down for everyone.", SS_NOPREFIX, 0, 0);
    steps_list = make_list(ID_STEPS, STEPS);
    watch_label = make(L"STATIC", L"Watched sites (every 5 min while open)", SS_ENDELLIPSIS, 0, 0);
    watch_button = make(L"BUTTON", L"&Watch this site", WS_TABSTOP | WS_DISABLED, 0, ID_WATCH);
    remove_button = make(L"BUTTON", L"&Remove", WS_TABSTOP | WS_DISABLED, 0, ID_REMOVE);
    watch_list = make_list(ID_WATCHES, WATCHES);
    band_brush = CreateSolidBrush(band_color);
    set_fonts();
    layout();
}

static void tray_menu(void) {
    POINT at;
    HMENU menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, ID_OPEN_APP, L"Open ISTJM");
    AppendMenuW(menu, MF_STRING, ID_EXIT, L"Exit");
    SetMenuDefaultItem(menu, ID_OPEN_APP, FALSE);
    GetCursorPos(&at);
    SetForegroundWindow(window);
    TrackPopupMenu(menu, TPM_RIGHTBUTTON, at.x, at.y, 0, window, NULL);
    DestroyMenu(menu);
}

static void remove_watch(void) {
    int i = ListView_GetNextItem(watch_list, -1, LVNI_SELECTED);
    if (i < 0) return;
    memmove(watches + i, watches + i + 1, (size_t)(watch_count - i - 1) * sizeof *watches);
    watch_count--;
    ListView_DeleteItem(watch_list, i);
    save_watches();
    update_watch_controls();
    SetFocus(target_box);
}

static LRESULT CALLBACK window_proc(HWND h, UINT message, WPARAM wp, LPARAM lp) {
    if (message == show_message && message) { show_window(); return 0; }
    if (message == taskbar_message && message) { add_tray_icon(); return 0; }   /* Explorer restarted */
    switch (message) {
    case WM_CREATE:
        window = h;
        dpi = GetDpiForWindow(h);
        create_controls();
        add_tray_icon();
        load_watches();
        start_thread(network_thread, NULL);
        SetTimer(h, TIMER_WATCH, 5000, NULL);
        return 0;
    case WM_TIMER: if (wp == TIMER_TYPING) begin_lookup(); else run_watches(); return 0;
    case WM_SIZE: if (wp != SIZE_MINIMIZED) layout(); return 0;
    case WM_GETMINMAXINFO:
        ((MINMAXINFO *)lp)->ptMinTrackSize.x = px(560);
        ((MINMAXINFO *)lp)->ptMinTrackSize.y = px(660);
        return 0;
    case WM_DPICHANGED: {
        const RECT *r = (const RECT *)lp;
        dpi = HIWORD(wp);
        set_fonts();
        SetWindowPos(h, NULL, r->left, r->top, r->right - r->left, r->bottom - r->top, SWP_NOZORDER | SWP_NOACTIVATE);
        layout();
        return 0;
    }
    case WM_PAINT: {
        PAINTSTRUCT paint;
        HDC dc = BeginPaint(h, &paint);
        FillRect(dc, &band, band_brush);
        EndPaint(h, &paint);
        return 0;
    }
    case WM_CTLCOLORSTATIC:
        if ((HWND)lp == title_label || (HWND)lp == why_label) {
            SetTextColor((HDC)wp, RGB(255, 255, 255));
            SetBkColor((HDC)wp, band_color);
            return (LRESULT)band_brush;
        }
        SetBkColor((HDC)wp, GetSysColor(COLOR_WINDOW));
        SetTextColor((HDC)wp, GetSysColor(COLOR_WINDOWTEXT));
        return (LRESULT)GetSysColorBrush(COLOR_WINDOW);
    case WM_COMMAND:
        switch (LOWORD(wp)) {
        case ID_TARGET: if (HIWORD(wp) == EN_CHANGE) SetTimer(h, TIMER_TYPING, TYPING_PAUSE_MS, NULL); break;
        case ID_CHECK: case IDOK: begin_check(); break;
        case ID_WATCH: if (have_target) { add_watch(&last_target); save_watches(); update_watch_controls(); run_watches(); } break;
        case ID_REMOVE: remove_watch(); break;
        case ID_OPEN_APP: show_window(); break;
        case ID_EXIT: DestroyWindow(h); break;
        }
        return 0;
    case WM_NOTIFY:
        if (((NMHDR *)lp)->idFrom == ID_WATCHES && ((NMHDR *)lp)->code == LVN_ITEMCHANGED) update_watch_controls();
        return 0;
    case WM_STEP: show_step((StepMessage *)lp); free((void *)lp); return 0;
    case WM_ANSWER: show_answer((Job *)lp); free((void *)lp); return 0;
    case WM_WATCHED: watching = 0; record_watch((Job *)lp); free((void *)lp); run_watches(); return 0;
    case WM_NETWORK: {
        wchar_t text[260], name[200];
        widen((char *)lp, name, 200);
        free((void *)lp);
        _snwprintf(text, 259, name[0] ? L"Your internet: %ls" : L"Your internet provider could not be identified", name);
        text[259] = 0;
        SetWindowTextW(where_label, text);
        return 0;
    }
    case WM_FOUND: {
        Lookup *l = (Lookup *)lp;
        wchar_t text[600];
        widen(l->text, text, 600);
        if (l->number == lookup_number) SetWindowTextW(found_box, text);
        free(l);
        return 0;
    }
    case WM_TRAY:
        if (LOWORD(lp) == WM_LBUTTONUP || LOWORD(lp) == NIN_BALLOONUSERCLICK) show_window();
        else if (LOWORD(lp) == WM_RBUTTONUP) tray_menu();
        return 0;
    case WM_ACTIVATE: if (LOWORD(wp) && !GetFocus()) SetFocus(target_box); return DefWindowProcW(h, message, wp, lp);
    case WM_DESTROY: {
        NOTIFYICONDATAW n = { .cbSize = sizeof n, .hWnd = h, .uID = 1 };
        Shell_NotifyIconW(NIM_DELETE, &n);
        PostQuitMessage(0);
        return 0;
    }
    }
    return DefWindowProcW(h, message, wp, lp);
}

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE unused, wchar_t *line, int show) {
    (void)unused; (void)line;
    show_message = RegisterWindowMessageW(L"ISTJM.Show");
    taskbar_message = RegisterWindowMessageW(L"TaskbarCreated");
    CreateMutexW(NULL, FALSE, L"ISTJM.Running");   /* the installer looks for this too */
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND other = FindWindowW(APP, NULL);
        DWORD process = 0;
        GetWindowThreadProcessId(other, &process);
        AllowSetForegroundWindow(process);
        if (other) PostMessageW(other, show_message, 0, 0);
        return 0;
    }
    if (!engine_start()) {
        MessageBoxW(NULL, L"Windows networking could not be started.", APP, MB_ICONERROR);
        return 1;
    }
    INITCOMMONCONTROLSEX controls = { sizeof controls, ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&controls);
    WNDCLASSEXW c = { .cbSize = sizeof c, .lpfnWndProc = window_proc, .hInstance = instance, .lpszClassName = APP,
        .hIcon = LoadIconW(instance, MAKEINTRESOURCEW(1)), .hCursor = LoadCursorW(NULL, IDC_ARROW),
        .hbrBackground = GetSysColorBrush(COLOR_WINDOW) };
    RegisterClassExW(&c);
    UINT screen = GetDpiForSystem();
    HWND h = CreateWindowExW(WS_EX_CONTROLPARENT, APP, L"ISTJM: is it blocked, or just down?", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
        CW_USEDEFAULT, CW_USEDEFAULT, MulDiv(680, (int)screen, 96), MulDiv(740, (int)screen, 96), NULL, NULL, instance, NULL);
    if (!h) return 1;
    RECT at;   /* keep the whole window on small screens */
    MONITORINFO monitor = { .cbSize = sizeof monitor };
    GetWindowRect(h, &at);
    GetMonitorInfoW(MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST), &monitor);
    int height = min(at.bottom - at.top, monitor.rcWork.bottom - monitor.rcWork.top);
    int top = max(monitor.rcWork.top, min(at.top, monitor.rcWork.bottom - height));
    SetWindowPos(h, NULL, at.left, top, at.right - at.left, height, SWP_NOZORDER | SWP_NOACTIVATE);
    ShowWindow(h, show);
    SetFocus(target_box);
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0)
        if (!IsDialogMessageW(h, &m)) { TranslateMessage(&m); DispatchMessageW(&m); }
    return 0;
}
