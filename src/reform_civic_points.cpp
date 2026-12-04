// reform-civic-points v5
// 让「改革政府」界面的国策点数上限，在勾选/取消国策时立即重算。
//
// v5 相对 v4 的改动：**彻底不用 CRT**（v4 崩在 _invoke_watson / 0xC0000409，
// 即 CRT 判定参数非法后 fastfail）。日志、路径、数字格式化全部改成 kernel32：
//   CreateFileW / SetFilePointer / WriteFile / wsprintfW / WideCharToMultiByte
//
// 引擎事实（2026-12-04 反汇编 + Frida 实测）：
//   改革窗口控制器 ctor  RVA 0x016E6670（rcx = 控制器 this）
//   全量重建             RVA 0x016E7290
//   上限 getter          RVA 0x007EE990（rcx = 国家对象；返回上限）
//   已用 getter          RVA 0x0059CCB0（rcx = 控制器+0x258）
//
//   重建里的算法：
//       lea rcx,[rsi+0x258] ; call 已用
//       mov rcx,玩家        ; call 上限     <-- 读的是“已生效国家”，勾的还没进去
//       sub ebx,eax         ; left = total - used
//
//   上限 getter：
//       mov r8d,[rcx+0x364c]        ; 数组长度
//       mov r9,[rcx+0x3640]         ; dword 数组
//       找 == 0x11f 的元素，找到就用它/1000，找不到返回常量（实测 2）
//
//   官方公式（common/governments/civics/00_README.txt:33）：
//       上限 = 2 + max(0, country_government_civic_points_add)
//
// 本插件：钩 ctor 记住控制器；钩上限 getter，窗口在时改用「待定容器」里的同一条目
// 自己算；取不到就调用原函数（绝不返回垃圾值）。

#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <tlhelp32.h>
#include <MinHook.h>

// ---------------------------------------------------------------- 引擎地址（RVA）
static ULONG_PTR g_base = 0;

static const ULONG_PTR RVA_CTOR      = 0x016E6670ULL;
static const ULONG_PTR RVA_GET_TOTAL = 0x007EE990ULL;

static const int OFF_PENDING = 0x258;
static const int OFF_MOD_ARR = 0x3640;
static const int OFF_MOD_CNT = 0x364c;
static const int CIVIC_POINTS_TAG = 0x11f;
static const int CIVIC_POINTS_BASE = 2;

static const int PATCH_CTOR = 5;
static const BYTE PROLOG_CTOR[5] = { 0x48, 0x89, 0x5C, 0x24, 0x10 };
static const int PATCH_TOTAL = 7;
static const BYTE PROLOG_TOTAL[7] = { 0x44, 0x8B, 0x81, 0x4C, 0x36, 0x00, 0x00 };

#define AT(rva) (g_base + (rva))

// ---------------------------------------------------------------- 全局（固定缓冲，不用 std::）
static HMODULE   g_self = nullptr;
static WCHAR     g_workDir[MAX_PATH];
static WCHAR     g_logPath[MAX_PATH];
static WCHAR     g_iniPath[MAX_PATH];

static volatile PVOID g_controller = nullptr;
static int       g_enabled = 1;
static int       g_verbose = 1;
static volatile LONG g_calls = 0;
static volatile LONG g_overrides = 0;
static volatile LONG g_failLookup = 0;

typedef void (__fastcall *t_ctor)(void*);
typedef int  (__fastcall *t_get_total)(void*, void*, void*, void*);
static t_ctor      g_trampCtor = nullptr;
static t_get_total g_trampTotal = nullptr;

// ---------------------------------------------------------------- 纯 Win32 日志
static void LogA(const char* msg) {
    if (!g_logPath[0] || !msg) return;
    HANDLE h = CreateFileW(g_logPath, FILE_APPEND_DATA,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    SYSTEMTIME st;
    GetLocalTime(&st);
    char line[1024];
    int n = wsprintfA(line, "[%02d:%02d:%02d] ", st.wHour, st.wMinute, st.wSecond);
    // 拼上正文（手写拷贝，不用 strcat_s）
    int i = 0;
    while (msg[i] && n < (int)sizeof(line) - 2) line[n++] = msg[i++];
    line[n++] = '\r';
    line[n++] = '\n';
    DWORD wrote = 0;
    WriteFile(h, line, (DWORD)n, &wrote, nullptr);
    CloseHandle(h);
}

// 把 wchar 路径用 wsprintfW 拼好，不做 CRT 转换
static void LogW(const WCHAR* msg) {
    if (!msg) return;
    char utf8[1024];
    int n = WideCharToMultiByte(CP_UTF8, 0, msg, -1, utf8, sizeof(utf8), nullptr, nullptr);
    if (n > 0) LogA(utf8);
}

// wsprintfW 在 user32 里，已经链接；不碰 CRT
#define LOGW(fmt, ...) do { WCHAR _b[900]; wsprintfW(_b, fmt, __VA_ARGS__); LogW(_b); } while (0)

// ---------------------------------------------------------------- 路径（纯 Win32）
static void JoinPath(WCHAR* dst, int cap, const WCHAR* a, const WCHAR* b) {
    int i = 0;
    while (a[i] && i < cap - 1) { dst[i] = a[i]; i++; }
    int j = 0;
    while (b[j] && i < cap - 1) { dst[i++] = b[j++]; }
    dst[i] = 0;
}

static void InitPaths() {
    g_workDir[0] = 0;
    GetModuleFileNameW(g_self, g_workDir, MAX_PATH);
    for (int i = (int)lstrlenW(g_workDir) - 1; i >= 0; i--) {
        if (g_workDir[i] == L'\\') { g_workDir[i] = 0; break; }
    }
    WCHAR logs[MAX_PATH];
    JoinPath(logs, MAX_PATH, g_workDir, L"\\logs");
    CreateDirectoryW(logs, nullptr);
    JoinPath(g_logPath, MAX_PATH, logs, L"\\plugin.log");

    WCHAR cfg[MAX_PATH];
    JoinPath(cfg, MAX_PATH, g_workDir, L"\\config");
    CreateDirectoryW(cfg, nullptr);
    JoinPath(g_iniPath, MAX_PATH, cfg, L"\\reform_civic_points.ini");
}

// ---------------------------------------------------------------- 配置（GetPrivateProfile* 是纯 Win32）
static void ReadIni() {
    if (GetFileAttributesW(g_iniPath) == INVALID_FILE_ATTRIBUTES) {
        HANDLE h = CreateFileW(g_iniPath, GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            const char* body = "enabled=1\r\nverbose=1\r\n";
            DWORD w = 0;
            WriteFile(h, body, (DWORD)lstrlenA(body), &w, nullptr);
            CloseHandle(h);
        }
    }
    g_enabled = GetPrivateProfileIntW(L"main", L"enabled", 1, g_iniPath);
    g_verbose = GetPrivateProfileIntW(L"main", L"verbose", 1, g_iniPath);
}

// ---------------------------------------------------------------- 就近分配跳板（E9 rel32 必须 ±2GB）
static BYTE* AllocNear(void* target, size_t size) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    ULONG_PTR gran = si.dwAllocationGranularity ? si.dwAllocationGranularity : 0x10000;
    ULONG_PTR t = (ULONG_PTR)target;
    for (ULONG_PTR delta = gran; delta < 0x70000000ULL; delta += gran) {
        ULONG_PTR cands[2];
        cands[0] = (t > delta) ? (t - delta) : 0;
        cands[1] = t + delta;
        for (int i = 0; i < 2; i++) {
            ULONG_PTR c = cands[i];
            if (!c) continue;
            c = (c + gran - 1) & ~(gran - 1);
            MEMORY_BASIC_INFORMATION mbi;
            ZeroMemory(&mbi, sizeof(mbi));
            if (!VirtualQuery((LPCVOID)c, &mbi, sizeof(mbi))) continue;
            if (mbi.State != MEM_FREE) continue;
            void* p = VirtualAlloc((LPVOID)c, size, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
            if (!p) continue;
            __int64 dist = (__int64)((BYTE*)p - ((BYTE*)target + 5));
            if (dist > 0x7FFF0000LL || dist < -0x7FFF0000LL) {
                VirtualFree(p, 0, MEM_RELEASE);
                continue;
            }
            LOGW(L"    AllocNear: target=%p -> %p (对齐=%s)", target, p, (((ULONG_PTR)p & 0xFFFF) == 0) ? L"是" : L"否");
            return (BYTE*)p;
        }
    }
    return nullptr;
}

// ---------------------------------------------------------------- 装钩子
static bool InstallHook(void* target, int patchLen, const BYTE* expect,
                        void* hookFn, void** outTramp) {
    __try {
        const BYTE* got = (const BYTE*)target;
        for (int i = 0; i < patchLen; i++) {
            if (got[i] != expect[i]) return false;
        }
        // ⚠ 关键：本 DLL 可能被加载到离 exe 很远的地方（实测 0x7FFD… vs exe 0x7FF7…，相距数百 GB），
        //   所以「exe → 我的钩子」绝不能直接用 E9 rel32（铁定截断，跳到垃圾地址）。
        //   正确做法：
        //     exe 处：E9 rel32 → 就近跳板（AllocNear 保证 ±2GB）
        //     就近跳板：FF 25 [rip+0] + 8 字节绝对地址 → 我的钩子函数（任何距离都能跳）
        //     返回跳板：原函数被覆盖的指令 + FF 25 [rip+0] + 8 字节绝对地址 → target+patchLen

        BYTE* stubNear = AllocNear(target, 32);
        if (!stubNear) return false;
        stubNear[0] = 0xFF; stubNear[1] = 0x25;
        stubNear[2] = 0; stubNear[3] = 0; stubNear[4] = 0; stubNear[5] = 0;
        UINT64 pHook = (UINT64)hookFn;
        for (int i = 0; i < 8; i++) stubNear[6 + i] = (BYTE)((pHook >> (i * 8)) & 0xFF);

        // 返回跳板放到任意位置（用绝对跳回，不怕远）
        BYTE* tramp = (BYTE*)VirtualAlloc(nullptr, 64, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        if (!tramp) return false;
        for (int i = 0; i < patchLen; i++) tramp[i] = got[i];
        BYTE* back = tramp + patchLen;
        back[0] = 0xFF; back[1] = 0x25;
        back[2] = 0; back[3] = 0; back[4] = 0; back[5] = 0;
        UINT64 pBack = (UINT64)((BYTE*)target + patchLen);
        for (int i = 0; i < 8; i++) back[6 + i] = (BYTE)((pBack >> (i * 8)) & 0xFF);
        *outTramp = tramp;

        BYTE* p = (BYTE*)target;
        // 严格校验：stub 必须 64KB 对齐、可读、且距离能用 INT32 表示
        __int64 dist = (__int64)stubNear - (__int64)(p + 5);
        LOGW(L"    跳板=%p 对齐=%s 距离=%I64d (INT32 装得下=%s)",
             stubNear,
             (((ULONG_PTR)stubNear & 0xFFFF) == 0) ? L"是" : L"否",
             dist,
             (dist > -0x7FFF0000LL && dist < 0x7FFF0000LL) ? L"是" : L"否");
        if (dist <= -0x7FFF0000LL || dist >= 0x7FFF0000LL) return false;
        // 跳板内容自检：前 6 字节必须是 FF 25 00 00 00 00
        if (!(stubNear[0] == 0xFF && stubNear[1] == 0x25)) {
            LOGW(L"    跳板内容异常：%02X %02X", stubNear[0], stubNear[1]);
            return false;
        }

        INT32 rel = (INT32)dist;
        if ((__int64)(p + 5) + rel != (__int64)stubNear) { LOGW(L"    rel32 回算不一致，放弃"); return false; }

        // ⚠ v6 的致命 bug：这里曾经只写了 E9，忘了写 rel32，导致 E9 后面跟着原指令残余字节，
        //   跳转目标变成随机地址 → 崩溃。现在整块写好再用 WriteProcessMemory 一次落地。
        BYTE patch[16];
        for (int i = 0; i < 16; i++) patch[i] = 0x90;
        patch[0] = 0xE9;
        patch[1] = (BYTE)(rel & 0xFF);
        patch[2] = (BYTE)((rel >> 8) & 0xFF);
        patch[3] = (BYTE)((rel >> 16) & 0xFF);
        patch[4] = (BYTE)((rel >> 24) & 0xFF);

        // （线程挂起方案已移除：会与堆锁/加载器锁死锁，实测把游戏卡死在 100% 加载）
        DWORD old = 0;
        BOOL okP = VirtualProtect(p, patchLen, PAGE_EXECUTE_READWRITE, &old);
        SIZE_T wrote = 0;
        BOOL okW = FALSE;
        if (okP) {
            okW = WriteProcessMemory(GetCurrentProcess(), p, patch, (SIZE_T)patchLen, &wrote);
            DWORD tmp = 0;
            VirtualProtect(p, patchLen, old, &tmp);
        }
        if (!okW || wrote != (SIZE_T)patchLen) {
            LOGW(L"    写入失败 ok=%d wrote=%d", (int)okW, (int)wrote);
            return false;
        }
        FlushInstructionCache(GetCurrentProcess(), p, patchLen);

        // 写完立刻回读，确认补丁真的粘住了（并把实际跳转目标写进日志）
        BYTE chk[5];
        for (int i = 0; i < 5; i++) chk[i] = p[i];
        INT32 backRel = 0;
        for (int i = 0; i < 4; i++) backRel |= ((INT32)chk[1 + i]) << (i * 8);
        LOGW(L"    回读: %02X %02X %02X %02X %02X  实际目标=%p (期望=%p) rel=%d",
             chk[0], chk[1], chk[2], chk[3], chk[4],
             (BYTE*)(p + 5) + backRel, stubNear, (int)backRel);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

// ---------------------------------------------------------------- 核心计算
// src = 上限函数被调用时的入参对象（持有国策加成数组的对象）。
// 早先版本读 g_controller+0x258，但控制器钩子有栈对齐问题已停用；
// 实测上限函数每次都被同一个对象调用，直接从入参取即可。
static int ComputePendingLimit(void* src) {
    void* ctrl = src ? src : (void*)g_controller;
    if (!ctrl) return -1;

    BYTE* pend = (BYTE*)ctrl + OFF_PENDING;
    int cnt = 0;
    void* arr = nullptr;
    __try {
        cnt = *(int*)(pend + OFF_MOD_CNT);
        arr = *(void**)(pend + OFF_MOD_ARR);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
    if (cnt <= 0 || cnt > 8192 || !arr) return -1;

    int val = -1;
    __try {
        for (int i = 0; i + 1 < cnt; i++) {
            if (*(int*)((BYTE*)arr + (SIZE_T)i * 4) == CIVIC_POINTS_TAG) {
                val = *(int*)((BYTE*)arr + (SIZE_T)(i + 1) * 4);
                break;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return -1;
    }
    if (val < 0) return -1;

    int extra = val / 1000;
    if (extra < 0) extra = 0;
    return CIVIC_POINTS_BASE + extra;
}

// 诊断：待定容器数组前几项写进日志
static void DumpArrayOnce() {
    if (!g_verbose) return;
    void* ctrl = (void*)g_controller;
    if (!ctrl) return;
    BYTE* pend = (BYTE*)ctrl + OFF_PENDING;
    __try {
        int cnt = *(int*)(pend + OFF_MOD_CNT);
        void* arr = *(void**)(pend + OFF_MOD_ARR);
        LOGW(L"待定容器 pend=%p cnt=%d arr=%p", pend, cnt, arr);
        if (cnt > 0 && cnt <= 8192 && arr) {
            int shown = cnt < 20 ? cnt : 20;
            WCHAR buf[600];
            int pos = 0;
            buf[0] = 0;
            for (int i = 0; i < shown && pos < 560; i++) {
                int v = *(int*)((BYTE*)arr + (SIZE_T)i * 4);
                WCHAR tmp[24];
                int n = wsprintfW(tmp, L"%d,", v);
                for (int k = 0; k < n && pos < 560; k++) buf[pos++] = tmp[k];
            }
            buf[pos] = 0;
            LOGW(L"  数组前 %d 项: %s", shown, buf);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        LogW(L"  读待定容器异常（字段可能不对）");
    }
}

// ---------------------------------------------------------------- 钩子本体
static void __fastcall HookCtor(void* self) {
    g_controller = self;
    LOGW(L"控制器 = %p", self);
    DumpArrayOnce();
    if (g_trampCtor) g_trampCtor(self);
}

static volatile PVOID g_lastObj = nullptr;  // 钩子里只写这一个指针，绝不做 I/O
// 记录 getter 见过的不同对象（最多 4 个）。若改革窗口用「假国家」预览，
// 它会以另一个对象出现在这里 —— 那就带着待选国策。
static volatile PVOID g_objSeen[4] = {0};
static volatile LONG  g_objSeenCnt = 0;
static volatile LONG g_lastRet = -999;      // 原函数最后一次返回的上限值
static bool SafeRead4p(const void* p, void** out) {
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(p, &mbi, sizeof(mbi)) == 0) return false;
    if (mbi.State != MEM_COMMIT) return false;
    if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) return false;
    __try { *out = *(void* const*)p; return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

static bool SafeRead4(const void* p, int* out) {
    MEMORY_BASIC_INFORMATION mbi;
    if (VirtualQuery(p, &mbi, sizeof(mbi)) == 0) return false;
    if (mbi.State != MEM_COMMIT) return false;
    if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) return false;
    __try { *out = *(const int*)p; return true; } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}

static void ScanRegion(const WCHAR* tag, BYTE* base, int from, int to) {
    int n = 0;
    for (int off = from; off < to; off += 4) {
        int v;
        if (!SafeRead4(base + off, &v)) continue;
        if (v == 7 || v == 6 || v == 8) {
            LOGW(L"  %ls %c%03X = %d", tag, off < 0 ? '-' : '+', off < 0 ? -off : off, v);
            if (++n > 24) return;
        }
    }
}
// ================= 直接写国家修正缓存（不 hook getter） =================
#define RVA_GET_COUNTRY  0x003029C0ULL
#define RVA_COUNTRY_GLOB 0x0334C990ULL
#define OFF_CACHE_TAGS  0x3640
#define OFF_CACHE_CNT   0x364c
#define OFF_CACHE_VALS  0x3668

static void* GetPlayerCountry() {
    void* g = nullptr;
    __try { g = *(void**)AT(RVA_COUNTRY_GLOB); } __except (EXCEPTION_EXECUTE_HANDLER) { return nullptr; }
    if (!g) return nullptr;
    void* country = nullptr;
    __try { country = ((void* (*)(void*))AT(RVA_GET_COUNTRY))(g); }
    __except (EXCEPTION_EXECUTE_HANDLER) { return nullptr; }
    return country;
}

// 返回缓存的原始值（×100），找不到返回 -1
static int ReadCacheRaw(void* country) {
    if (!country) return -1;
    int raw = -1;
    __try {
        int cnt = *(int*)((BYTE*)country + OFF_CACHE_CNT);
        int* tags = *(int**)((BYTE*)country + OFF_CACHE_TAGS);
        BYTE* vals = *(BYTE**)((BYTE*)country + OFF_CACHE_VALS);
        if (cnt <= 0 || cnt > 4096 || !tags || !vals) return -1;
        for (int i = 0; i < cnt; i++) {
            if (tags[i] == CIVIC_POINTS_TAG) { raw = *(int*)(vals + (SIZE_T)i * 16); break; }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { return -1; }
    return raw;
}

static bool WriteCacheRaw(void* country, int raw) {
    if (!country) return false;
    bool ok = false;
    __try {
        int cnt = *(int*)((BYTE*)country + OFF_CACHE_CNT);
        int* tags = *(int**)((BYTE*)country + OFF_CACHE_TAGS);
        BYTE* vals = *(BYTE**)((BYTE*)country + OFF_CACHE_VALS);
        if (cnt <= 0 || cnt > 4096 || !tags || !vals) return false;
        for (int i = 0; i < cnt; i++) {
            if (tags[i] == CIVIC_POINTS_TAG) { *(int*)(vals + (SIZE_T)i * 16) = raw; ok = true; break; }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
    return ok;
}
// ================= 国策点数表（插件自己扫文件，不依赖外部工具） =================
#define CIVIC_MAX 4096
struct CivicPoint { char id[72]; int val; };
static CivicPoint* g_cp = nullptr;
static int  g_cpN = 0;
static volatile LONG g_ovLimit = 0;    // >0 时覆盖上限 getter
static volatile LONG g_baseReady = 0;
static int  g_baseLimit = 0;

static void AddCivic(const char* id, int v) {
    if (!g_cp || g_cpN >= CIVIC_MAX) return;
    for (int i = 0; i < g_cpN; i++) if (strcmp(g_cp[i].id, id) == 0) { g_cp[i].val = v; return; }
    strncpy_s(g_cp[g_cpN].id, sizeof(g_cp[0].id), id, _TRUNCATE);
    g_cp[g_cpN].val = v; g_cpN++;
}

static char g_missed[64][72]; static int g_missedN = 0;
static void LogMissing(const char* id) {
    for (int i = 0; i < g_missedN; i++) if (strcmp(g_missed[i], id) == 0) return;
    if (g_missedN < 64) { strncpy_s(g_missed[g_missedN], 72, id, _TRUNCATE); g_missedN++; }
    WCHAR w[96]; int n = 0;
    for (int i = 0; id[i] && i < 90; i++) w[n++] = (WCHAR)id[i];
    w[n] = 0;
    LOGW(L"表里没有: %ls", w);
}
static int LookupCivic(const char* id) {
    if (!id || !g_cp) return 0;
    for (int i = 0; i < g_cpN; i++) if (strcmp(g_cp[i].id, id) == 0) return g_cp[i].val;
    return 0;
}

// 逐行解析一个 civics txt
static void ParseCivicFile(const WCHAR* path) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD sz = GetFileSize(h, nullptr);
    if (sz == 0 || sz > (8u << 20)) { CloseHandle(h); return; }
    char* buf = (char*)HeapAlloc(GetProcessHeap(), 0, sz + 1);
    if (!buf) { CloseHandle(h); return; }
    DWORD rd = 0;
    ReadFile(h, buf, sz, &rd, nullptr);
    buf[rd] = 0;
    CloseHandle(h);

    char cur[72] = {0};
    char* p = buf;
    while (*p) {
        char* e = p; while (*e && *e != '\n') e++;
        char save = *e; *e = 0;
        char* line = p;
        while (*line == ' ' || *line == '\t') line++;
        if (_strnicmp(line, "civic_", 6) == 0) {
            char* q = line + 6; char* idend = q;
            while ((*idend >= 'a' && *idend <= 'z') || (*idend >= 'A' && *idend <= 'Z') ||
                   (*idend >= '0' && *idend <= '9') || *idend == '_') idend++;
            size_t len = (size_t)(idend - line);
            if (len > 0 && len < 71) { memcpy(cur, line, len); cur[len] = 0; }
        }
        if (strstr(line, "country_government_civic_points_add")) {
            char* eq = strchr(line, '=');
            if (eq) {
                int v = 0; bool neg = false; char* d = eq + 1;
                while (*d == ' ' || *d == '\t') d++;
                if (*d == '-') { neg = true; d++; }
                bool any = false;
                while (*d >= '0' && *d <= '9') { v = v * 10 + (*d - '0'); d++; any = true; }
                if (any) { if (neg) v = -v; if (cur[0]) AddCivic(cur, v); }
            }
        }
        *e = save;
        p = (*e) ? e + 1 : e;
    }
    HeapFree(GetProcessHeap(), 0, buf);
}

static void ScanCivicDir(const WCHAR* dir) {
    WCHAR pat[MAX_PATH];
    wsprintfW(pat, L"%ls\\*.txt", dir);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        WCHAR full[MAX_PATH];
        wsprintfW(full, L"%ls\\%ls", dir, fd.cFileName);
        ParseCivicFile(full);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

// 读 Documents\...\mod\*.mod 里的 path="..."，扫它的 civics 目录
static void ScanModDescriptors(const WCHAR* modDir) {
    WCHAR pat[512]; wsprintfW(pat, L"%ls\\*.mod", modDir);
    WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW(pat, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        WCHAR full[512]; wsprintfW(full, L"%ls\\%ls", modDir, fd.cFileName);
        HANDLE fh = CreateFileW(full, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (fh == INVALID_HANDLE_VALUE) continue;
        DWORD sz = GetFileSize(fh, nullptr);
        if (sz == 0 || sz > (1u << 20)) { CloseHandle(fh); continue; }
        char* b = (char*)HeapAlloc(GetProcessHeap(), 0, sz + 1);
        if (!b) { CloseHandle(fh); continue; }
        DWORD rd = 0; ReadFile(fh, b, sz, &rd, nullptr); b[rd] = 0; CloseHandle(fh);
        char* p = strstr(b, "path");
        while (p) {
            char* q = strchr(p, '=');
            if (!q) break;
            q++;
            while (*q == ' ' || *q == '\t' || *q == '"') q++;
            char* e = q;
            while (*e && *e != '"' && *e != '\r' && *e != '\n') e++;
            if (e > q) {
                char save = *e; *e = 0;
                WCHAR wp[512]; int n = 0;
                for (int i = 0; q[i] && n < 500; i++) wp[n++] = (WCHAR)q[i];
                wp[n] = 0;
                WCHAR civ[600]; wsprintfW(civ, L"%ls\\common\\governments\\civics", wp);
                ScanCivicDir(civ);
                *e = save;
            }
            p = strstr(e, "path");
        }
        HeapFree(GetProcessHeap(), 0, b);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}
// 游戏根 = exe 所在目录；由此推出工坊/本地 mod 的 civics 目录
static void LoadCivicTables() {
    if (!g_cp) {
        g_cp = (CivicPoint*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(CivicPoint) * CIVIC_MAX);
        if (!g_cp) return;
    }
    WCHAR exe[MAX_PATH]; GetModuleFileNameW(nullptr, exe, MAX_PATH);
    WCHAR* slash = wcsrchr(exe, L'\\'); if (!slash) return; *slash = 0;
    WCHAR dir[MAX_PATH];

    wsprintfW(dir, L"%ls\\common\\governments\\civics", exe);
    ScanCivicDir(dir);

    // ...\steamapps\common\Stellaris -> ...\steamapps\workshop\content\281990\*
    WCHAR ws[MAX_PATH] = {0};
    wcscpy_s(ws, exe);
    WCHAR* p = wcsstr(ws, L"\\steamapps\\common\\");
    if (p) {
        *p = 0;
        wcscat_s(ws, L"\\steamapps\\workshop\\content\\281990");
        WCHAR pat[MAX_PATH]; wsprintfW(pat, L"%ls\\*", ws);
        WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW(pat, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                if (fd.cFileName[0] == L'.') continue;
                wsprintfW(dir, L"%ls\\%ls\\common\\governments\\civics", ws, fd.cFileName);
                ScanCivicDir(dir);
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
    // 本地 mod 目录
    WCHAR doc[512]; doc[0] = 0;
    WCHAR up[512];
    if (GetEnvironmentVariableW(L"USERPROFILE", up, 512) > 0)
        wsprintfW(doc, L"%ls\\Documents\\Paradox Interactive\\Stellaris\\mod", up);
    WCHAR pat2[MAX_PATH]; wsprintfW(pat2, L"%ls\\*", doc);
    WIN32_FIND_DATAW fd2; HANDLE h2 = FindFirstFileW(pat2, &fd2);
    if (h2 != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd2.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            if (fd2.cFileName[0] == L'.') continue;
            wsprintfW(dir, L"%ls\\%ls\\common\\governments\\civics", doc, fd2.cFileName);
            ScanCivicDir(dir);
        } while (FindNextFileW(h2, &fd2));
        FindClose(h2);
    }
    if (doc[0]) ScanModDescriptors(doc);
    LOGW(L"国策点数表: %d 条", g_cpN);
}

// 待选列表 civics 的 points_add 之和
static int SumPending(BYTE* win) {
    if (!win || !g_cp) return -1;
    int sum = 0;
    __try {
        BYTE* lst = *(BYTE**)(win + 0x88);
        if (!lst) return -1;
        int cnt = *(int*)(lst + 0x26C);
        BYTE** arr = *(BYTE***)(lst + 0x260);
        if (cnt <= 0 || cnt > 64 || !arr) return cnt == 0 ? 0 : -1;
        for (int i = 0; i < cnt; i++) {
            BYTE* cv = arr[i];
            if (!cv) continue;
            const char* id = *(const char**)(cv + 0x20);   // +0x20 是字符串指针
            int pv = LookupCivic(id);
            if (pv == 0 && id && id[0]) LogMissing(id);
            sum += pv;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { return -1; }
    return sum;
}

static volatile LONG g_retChanges = 0;      // 返回值变化次数
static void TryArm254(void* self);
static int __fastcall HookGetTotal(void* obj, void* a2, void* a3, void* a4) {
    // ==== 第 3 步：还原业务逻辑，但钩子里绝不写日志文件 ====
    InterlockedIncrement(&g_calls);
    g_lastObj = obj;
    if (obj) {
        LONG n = g_objSeenCnt;
        bool dup = false;
        for (LONG i = 0; i < n && i < 4; i++) { if (g_objSeen[i] == obj) { dup = true; break; } }
        if (!dup && n < 4) { g_objSeen[n] = obj; g_objSeenCnt = n + 1; }
    }
    if (false && g_enabled && obj) {
        int v = ComputePendingLimit(obj);
        if (v >= 0) { InterlockedIncrement(&g_overrides); return v; }
        InterlockedIncrement(&g_failLookup);
    }
    if (g_trampTotal) {
        int r = g_trampTotal(obj, a2, a3, a4);
        if (r != (int)g_lastRet) { g_lastRet = r; InterlockedIncrement(&g_retChanges); }
        return r;
    }
    return CIVIC_POINTS_BASE;
}

// ---------------------------------------------------------------- 初始化
// 在 Worker 线程里扫内存，找「国策大师 +4998」那个值（4998 或其千分比 4998000）。
// 只在命中集合变化时打一行日志，避免刷爆日志。
static void ScanValues() {
    static UINT64 lastHash = 0;
    UINT64 addrs[8] = {0};
    int n = 0;
    UINT64 h = 1469598103934665603ULL;
    SIZE_T scanned = 0;
    MEMORY_BASIC_INFORMATION mbi;
    BYTE* p = (BYTE*)0x10000;
    __try {
        while (VirtualQuery(p, &mbi, sizeof(mbi)) && scanned < (SIZE_T)0x60000000) {
            BYTE* base = (BYTE*)mbi.BaseAddress;
            SIZE_T sz = mbi.RegionSize;
            if (mbi.State == MEM_COMMIT && !(mbi.Protect & PAGE_GUARD) &&
                (mbi.Protect == PAGE_READWRITE || mbi.Protect == PAGE_EXECUTE_READWRITE)) {
                for (SIZE_T off = 0; off + 4 <= sz; off += 4) {
                    UINT32 v = *(UINT32*)(base + off);
                    if (v == 4998000u || v == 4998u) {
                        if (n < 8) addrs[n++] = (UINT64)(base + off);
                        h = (h ^ (UINT64)(base + off)) * 1099511628211ULL;
                    }
                }
                scanned += sz;
            }
            BYTE* next = base + sz;
            if (next <= p) break;
            p = next;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    if (n > 0 && h != lastHash) {
        lastHash = h;
        LOGW(L"扫描 4998 命中=%d: %p %p %p %p %p %p %p %p 已扫=%dMB",
             n, (void*)addrs[0], (void*)addrs[1], (void*)addrs[2], (void*)addrs[3],
             (void*)addrs[4], (void*)addrs[5], (void*)addrs[6], (void*)addrs[7],
             (int)(scanned >> 20));
    }
}

// ---------------------------------------------------------------- 窗口刷新钩子
// 0x1416E7760：点击国策后必定调用的「重建改革窗口」函数。
// 钩子里只做纯读 + 算哈希，不写日志（日志由 Worker 打）。
// ---- 主动重算：调用引擎自己的「重建修正列表」入口 RVA 0x402C80 ----
// 该函数内部走 obj->vt[0x68]，我们直接取虚表项调用，等价且更稳。
typedef void (__fastcall *t_rebuild)(void* self, void* outList);
static volatile LONG  g_rebuilds = 0;
static volatile LONG  g_rebuildFaults = 0;
static volatile LONG  g_rebuildMismatch = 0;
static volatile ULONG_PTR g_lastRebuildTick = 0;

static void TryRebuildCivicList() {
    void* country = (void*)g_lastObj;
    if (!country) return;
    // 重要：0x402D20 里的 rbx 是 country+0x3630（修正缓存结构），不是 country 本身。
    // 数据断点实测：写的是 [rbx+0x1C]，而命中的地址是 country+0x364C ⇒ rbx = country+0x3630。
    void* o = (BYTE*)country + 0x3630;
    __try {
        void** vt = *(void***)o;
        if (!vt) return;
        void* fn = vt[0x68 / 8];
        if (!fn) return;
        // 只在确认是引擎那个「重建修正列表」虚函数时才调，否则一律不动
        void* want = (void*)((BYTE*)g_base + 0x402D20ULL);
        if (fn != want) { InterlockedIncrement(&g_rebuildMismatch); return; }
        BYTE tmp[0x60];
        for (int i = 0; i < 0x60; i++) tmp[i] = 0;
        ((t_rebuild)fn)(o, tmp);
        InterlockedIncrement(&g_rebuilds);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        InterlockedIncrement(&g_rebuildFaults);
    }
}

static volatile PVOID g_winObj = nullptr;
static volatile LONG  g_winCalls = 0;
static volatile LONG  g_winSig = 0;
// 记录每个不同的 rcx（最多 8 个），勾选国策时哪个对象变了，它就是“待选列表”所在
static volatile LONG  g_w270 = -1, g_w274 = -1, g_w278 = -1;
static volatile PVOID g_w230 = nullptr, g_w238 = nullptr;
static volatile PVOID g_winObjs[8] = {0};
static volatile LONG  g_winObjSigs[8] = {0};
static volatile LONG  g_winObjCount = 0;
static t_get_total g_winTramp = nullptr;

static int __fastcall HookWinRefresh(void* self, void* a2, void* a3, void* a4) {
    InterlockedIncrement(&g_winCalls);
    if (self) {
        g_winObj = self;
        TryArm254(self);
        if (!g_baseReady) {
            int sum = SumPending((BYTE*)self);
            void* ctry = GetPlayerCountry();
            int raw = ReadCacheRaw(ctry);
            if (sum >= 0 && raw > 0) {
                int base = raw / 100 - sum;
                if (base >= 0 && base <= 64) {
                    g_baseLimit = base; g_baseReady = 1;
                    LOGW(L"开窗基数: 缓存=%d 待选和=%d => 基数=%d", raw / 100, sum, base);
                } else {
                    g_baseLimit = -1; g_baseReady = 0;
                    LOGW(L"基数不合理(缓存=%d 待选和=%d → %d)：缓存可能已被改脏，本次不写缓存，请重启游戏",
                         raw / 100, sum, base);
                }
            }
            LONG L0 = g_lastRet;
            if (sum >= 0 && L0 > 0) { g_baseLimit = (int)L0 - sum; g_baseReady = 1;
                LOGW(L"基数(开窗)确定: 上限=%d 待选和=%d => 基数=%d", (int)L0, sum, g_baseLimit); }
        }
        __try {
            g_w270 = *(LONG*)((BYTE*)self + 0x270);
            g_w274 = *(LONG*)((BYTE*)self + 0x274);
            g_w278 = *(LONG*)((BYTE*)self + 0x278);
            g_w230 = *(PVOID*)((BYTE*)self + 0x230);
            g_w238 = *(PVOID*)((BYTE*)self + 0x238);
        } __except (EXCEPTION_EXECUTE_HANDLER) {}
        LONG h = 0;
        __try {
            for (int i = 0; i < 64; i++) {
                UINT32 v = *(UINT32*)((BYTE*)self + (SIZE_T)i * 4);
                h = (LONG)((h * 31) + (LONG)v);
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) { h = -1; }
        g_winSig = h;
        // 登记新对象（线性查重，最多 8 个）
        LONG n = g_winObjCount;
        bool found = false;
        for (LONG i = 0; i < n; i++) {
            if (g_winObjs[i] == self) { g_winObjSigs[i] = h; found = true; break; }
        }
        if (!found && n < 8) {
            g_winObjs[n] = self;
            g_winObjSigs[n] = h;
            g_winObjCount = n + 1;
        }
    }
    // ⚠ 已回滚：直接调 vt[0x68]（0x402D20）只会「清空」修正表、不会填充，
    // 会把国家的修正缓存打成 0 并卡死（实测 c: 41 → 0，日结也不再重建）。
    // 保留计数与函数体供以后改用 0x402C80 的正确路径。
    if (0) {
        ULONG_PTR now = GetTickCount64();
        if (now - g_lastRebuildTick > 250) {
            g_lastRebuildTick = now;
            TryRebuildCivicList();
        }
    }
    if (g_winTramp) return g_winTramp(self, a2, a3, a4);
    return 0;
}

static void DumpObject(void* o, int idx) {
    if (!o) return;
    LOGW(L"[对象%d] %p", idx, o);
    UINT32 v[128];
    for (int i = 0; i < 128; i++) v[i] = 0xCCCCCCCC;
    __try {
        for (int i = 0; i < 128; i++) v[i] = *(UINT32*)((BYTE*)o + (SIZE_T)i * 4);
    } __except (EXCEPTION_EXECUTE_HANDLER) { LOGW(L"  [对象%d] 读取异常", idx); return; }
    for (int i = 0; i < 128; i += 8) {
        LOGW(L"  O%02d %08X %08X %08X %08X %08X %08X %08X %08X",
             i, v[i], v[i+1], v[i+2], v[i+3], v[i+4], v[i+5], v[i+6], v[i+7]);
    }
}

static void DumpWindowOnce() {
    void* o = (void*)g_winObj;
    if (!o) return;
    LOGW(L"窗口对象 = %p 调用=%d", o, (int)g_winCalls);
    UINT32 v[64];
    for (int i = 0; i < 64; i++) v[i] = 0xCCCCCCCC;
    __try {
        for (int i = 0; i < 64; i++) v[i] = *(UINT32*)((BYTE*)o + (SIZE_T)i * 4);
    } __except (EXCEPTION_EXECUTE_HANDLER) { LOGW(L"  窗口对象读取异常"); return; }
    for (int i = 0; i < 64; i += 8) {
        LOGW(L"  W%02d %08X %08X %08X %08X %08X %08X %08X %08X",
             i, v[i], v[i+1], v[i+2], v[i+3], v[i+4], v[i+5], v[i+6], v[i+7]);
    }
}

// ---- 深扫：不只比对象自身的字节，还要跟到「指针指向的内容」 ----
// 待选国策列表很可能是 vector，vector 指针不变、内容变，所以只看裸字节发现不了。
static ULONG_PTR g_deepPrev[512] = {0};
static LONG      g_deepInited = 0;

static void DeepScanWindow(void* o) {
    if (!o) return;
    LONG changed = 0;
    for (int i = 0; i < 64; i++) {
        ULONG_PTR h = 0;
        ULONG_PTR q = 0;
        __try {
            q = *(ULONG_PTR*)((BYTE*)o + (SIZE_T)i * 8);
            if (q > 0x10000ULL && q < 0x7FFFFFFF0000ULL) {
                // 第一层：q 指向的 32 字节
                for (int k = 0; k < 4; k++) {
                    UINT32 v = *(UINT32*)((BYTE*)q + (SIZE_T)k * 4);
                    h = (h * 1099511628211ULL) ^ v;
                }
                // 第二层：q 里的指针再指向的 16 字节（名单可能在这一层）
                for (int k = 0; k < 2; k++) {
                    ULONG_PTR q2 = *(ULONG_PTR*)((BYTE*)q + (SIZE_T)k * 8);
                    if (q2 > 0x10000ULL && q2 < 0x7FFFFFFF0000ULL) {
                        for (int m = 0; m < 4; m++) {
                            UINT32 v2 = *(UINT32*)((BYTE*)q2 + (SIZE_T)m * 4);
                            h = (h * 1099511628211ULL) ^ v2;
                        }
                    }
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) { h = 0xDEADBEEF; }
        if (!g_deepInited) { g_deepPrev[i] = h; continue; }
        if (g_deepPrev[i] != h) {
            changed++;
            if (changed <= 8) {
                LOGW(L"  ★变化 w+0x%X ptr=%p  %llX -> %llX", i * 8, (void*)q, g_deepPrev[i], h);
            }
            g_deepPrev[i] = h;
        }
    }
    if (!g_deepInited) { g_deepInited = 1; LOGW(L"深扫初始化（512 个指针槽 / 0x1000 字节）"); }
    else if (changed) LOGW(L"深扫：本轮 %d 个槽变化", changed);
}

// ---- 全内存差分（三帧法）：找出「只变了一次」的内存块 ----
// 全量扫：所有 MEM_COMMIT 且可读、非 PAGE_GUARD 的区域（堆/映射/映像都可写数据段都算）。
// 判据：h(N) != h(N-1) 且 h(N-1) == h(N-2)  → 只变了一次，正是「点一下」的特征。
// 动画/计时器每帧都在变，会被这条判据自然过滤掉。
typedef struct { ULONG_PTR base; ULONG64 h; } CHUNK;
static CHUNK* g_snapA = nullptr;   // 当前
static CHUNK* g_snapB = nullptr;   // 上一帧
static CHUNK* g_snapC = nullptr;   // 上上帧
static SIZE_T g_capA = 0, g_cntA = 0;
static SIZE_T g_capB = 0, g_cntB = 0;
static SIZE_T g_capC = 0, g_cntC = 0;
static bool   g_haveB = false, g_haveC = false;

#define DIFF_MAX_CHUNKS 1600000

static ULONG64 HashChunk(BYTE* p) {
    ULONG64 h = 0xcbf29ce484222325ULL;
    for (int i = 0; i < 4096; i += 8) { h ^= *(ULONG64*)(p + i); h *= 0x100000001b3ULL; }
    return h;
}

static bool IsOurs(ULONG_PTR p) {
    if ((ULONG_PTR)g_snapA && p >= (ULONG_PTR)g_snapA &&
        p < (ULONG_PTR)g_snapA + DIFF_MAX_CHUNKS * sizeof(CHUNK)) return true;
    if ((ULONG_PTR)g_snapB && p >= (ULONG_PTR)g_snapB &&
        p < (ULONG_PTR)g_snapB + DIFF_MAX_CHUNKS * sizeof(CHUNK)) return true;
    if ((ULONG_PTR)g_snapC && p >= (ULONG_PTR)g_snapC &&
        p < (ULONG_PTR)g_snapC + DIFF_MAX_CHUNKS * sizeof(CHUNK)) return true;
    return false;
}

static CHUNK* AllocSnap(SIZE_T* capOut) {
    CHUNK* p = (CHUNK*)VirtualAlloc(nullptr, DIFF_MAX_CHUNKS * sizeof(CHUNK),
                                    MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    *capOut = p ? DIFF_MAX_CHUNKS : 0;
    return p;
}

// 扫全内存到 g_snapA
static bool CollectAll() {
    g_cntA = 0;
    ULONG_PTR addr = 0x10000ULL;
    while (addr < 0x7FFFFFFE0000ULL && g_cntA < g_capA) {
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery((LPCVOID)addr, &mbi, sizeof(mbi))) break;
        ULONG_PTR base = (ULONG_PTR)mbi.BaseAddress;
        SIZE_T size = mbi.RegionSize;
        DWORD prot = mbi.Protect & 0xFF;
        bool readable = (mbi.State == MEM_COMMIT) &&
                        !(mbi.Protect & PAGE_GUARD) &&
                        !(mbi.Protect & PAGE_NOACCESS) &&
                        prot != PAGE_NOACCESS && prot != 0 &&
                        size >= 4096 && !IsOurs(base);
        if (readable) {
            for (SIZE_T off = 0; off + 4096 <= size && g_cntA < g_capA; off += 4096) {
                BYTE* p = (BYTE*)(base + off);
                ULONG64 h = 0;
                __try { h = HashChunk(p); }
                __except (EXCEPTION_EXECUTE_HANDLER) { h = 0; }
                g_snapA[g_cntA].base = (ULONG_PTR)p;
                g_snapA[g_cntA].h = h;
                g_cntA++;
            }
        }
        ULONG_PTR next = base + size;
        if (next <= addr) break;
        addr = next;
    }
    return true;
}

// ---- 块内容落盘：每个「只变一次」的地址写 16 字节头 + 256 字节内容 ----
static ULONG_PTR g_dumpAddr[24000];
static int       g_dumpN = 0;
static int       g_passNo = 0;

static void WriteDump() {
    if (g_dumpN <= 0) return;
    WCHAR path[MAX_PATH];
    WCHAR name[64];
    wsprintfW(name, L"\\dump\\p%03d.bin", g_passNo);
    WCHAR sub[MAX_PATH];
    JoinPath(sub, MAX_PATH, g_workDir, L"\\dump");
    CreateDirectoryW(sub, nullptr);
    JoinPath(path, MAX_PATH, g_workDir, name);
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD wrote = 0;
    for (int i = 0; i < g_dumpN; i++) {
        BYTE buf[16 + 256];
        *(ULONG_PTR*)(buf) = g_dumpAddr[i];
        *(ULONG_PTR*)(buf + 8) = 0;
        __try {
            for (int k = 0; k < 256; k++) buf[16 + k] = *((BYTE*)g_dumpAddr[i] + k);
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            for (int k = 0; k < 256; k++) buf[16 + k] = 0xCC;
        }
        WriteFile(h, buf, 16 + 256, &wrote, nullptr);
    }
    CloseHandle(h);
    LOGW(L"dump 已写：p%03d.bin  共 %d 块", g_passNo, g_dumpN);
    g_dumpN = 0;
}
// 三帧比较：只报「上一帧变过、这一帧没变」的块（即只变一次）
static void ReportSingleChange() {
    SIZE_T i = 0, j = 0, k = 0;
    LONG shown = 0, total = 0;
    while (k < g_cntA) {
        ULONG_PTR cur = g_snapA[k].base;
        while (i < g_cntB && g_snapB[i].base < cur) i++;
        while (j < g_cntC && g_snapC[j].base < cur) j++;
        bool inB = (i < g_cntB && g_snapB[i].base == cur);
        bool inC = (j < g_cntC && g_snapC[j].base == cur);
        if (inB && inC) {
            ULONG64 hA = g_snapA[k].h, hB = g_snapB[i].h, hC = g_snapC[j].h;
            if (hA != hB && hB == hC) {
                total++;
                if (g_dumpN < 24000) g_dumpAddr[g_dumpN++] = cur;
                if (shown < 20000) {
                    shown++;
                    BYTE* p = (BYTE*)cur;
                    UINT32 d[8] = {0};
                    __try { for (int q = 0; q < 8; q++) d[q] = *(UINT32*)(p + q * 4); }
                    __except (EXCEPTION_EXECUTE_HANDLER) {}
                    LOGW(L"  ★只变一次 0x%p  %08X %08X %08X %08X %08X %08X %08X %08X",
                         (void*)cur, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]);
                }
            }
        }
        k++;
    }
    LOGW(L"三帧差分：只变一次 %d 块（本帧 %d 块）", (int)total, (int)g_cntA);
}

static void MemoryDiffPass() {
    if (!g_snapA) { g_snapA = AllocSnap(&g_capA); if (!g_snapA) return; }
    if (!g_snapB) { g_snapB = AllocSnap(&g_capB); if (!g_snapB) return; }
    if (!g_snapC) { g_snapC = AllocSnap(&g_capC); if (!g_snapC) return; }

    if (!CollectAll()) return;
    if (g_haveB && g_haveC) ReportSingleChange();
    // A -> C, B -> B 轮转
    memcpy(g_snapC, g_snapB, g_cntB * sizeof(CHUNK)); g_cntC = g_cntB; g_haveC = g_haveB;
    memcpy(g_snapB, g_snapA, g_cntA * sizeof(CHUNK)); g_cntB = g_cntA; g_haveB = true;
}
// ---- PAGE_GUARD 陷阱：谁写了改革窗口那块内存 ----
static ULONG_PTR g_guardBase = 0;
static SIZE_T    g_guardSize = 0;
static LONG      g_guardHits = 0;
static volatile LONG g_guardArmed = 0;

// ---- 硬件写断点：只盯 obj+0x26C 这 4 字节的写入 ----
#include <tlhelp32.h>
static volatile PVOID g_hwTarget = nullptr;
static volatile LONG g_armed254 = 0;
static volatile PVOID g_lastList = nullptr;
static volatile LONG  g_hwHits = 0;
static volatile LONG  g_hwApplied = 0;

static void ArmHwOnThread(HANDLE th) {
    CONTEXT ctx = {0};
    ctx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(th, &ctx)) return;
    ctx.Dr0 = (DWORD64)g_hwTarget;
    // L0=1, RW0=01(仅写), LEN0=11(4字节)
    ctx.Dr7 = (DWORD64)(1 | (1 << 16) | (3 << 18));
    ctx.Dr6 = 0;
    SetThreadContext(th, &ctx);
}

static void ArmHwAllThreads() {
    if (!g_hwTarget) return;
    DWORD pid = GetCurrentProcessId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    THREADENTRY32 te = {0}; te.dwSize = sizeof(te);
    int n = 0;
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid) continue;
            HANDLE th = OpenThread(THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME,
                                   FALSE, te.th32ThreadID);
            if (!th) continue;
            SuspendThread(th);
            ArmHwOnThread(th);
            ResumeThread(th);
            CloseHandle(th);
            n++;
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    InterlockedExchange(&g_hwApplied, n);
}
static LONG CALLBACK VehHandler(PEXCEPTION_POINTERS p) {
    if (p->ExceptionRecord->ExceptionCode == 0x80000004UL) {   // STATUS_SINGLE_STEP = 硬件断点
        DWORD64 dr6 = p->ContextRecord->Dr6;
        if (dr6 & 1) {
            LONG n = InterlockedIncrement(&g_hwHits);
            ULONG_PTR rip = (ULONG_PTR)p->ContextRecord->Rip;
            if (n <= 60) {
                LOGW(L"HWBP #%d  Rip=+0x%X  目标=%p", (int)n,
                     rip > g_base ? (unsigned)(rip - g_base) : 0u, (void*)g_hwTarget);
                void* frames[14] = {0};
                USHORT fcnt = RtlCaptureStackBackTrace(1, 14, frames, nullptr);
                for (USHORT fi = 0; fi < fcnt; fi++) {
                    ULONG_PTR a = (ULONG_PTR)frames[fi];
                    LOGW(L"   栈%02d +0x%X", (int)fi, a > g_base ? (unsigned)(a - g_base) : 0u);
                }
            }
        }
        p->ContextRecord->Dr6 = 0;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (p->ExceptionRecord->ExceptionCode == 0x80000001UL) {   // STATUS_GUARD_PAGE_VIOLATION
        ULONG_PTR acc = (ULONG_PTR)p->ExceptionRecord->ExceptionInformation[1];
        ULONG_PTR rip = (ULONG_PTR)p->ContextRecord->Rip;
        LONG n = InterlockedIncrement(&g_guardHits);
        if (n <= 400) {
            LOGW(L"GUARD #%d  访问=0x%p  Rip=+0x%X", (int)n, (void*)acc, (unsigned)(rip - g_base));
            void* frames[16] = {0};
            USHORT fcnt = RtlCaptureStackBackTrace(1, 16, frames, nullptr);
            for (USHORT fi = 0; fi < fcnt; fi++) {
                ULONG_PTR a = (ULONG_PTR)frames[fi];
                LOGW(L"    栈%02d +0x%X", (int)fi, a > g_base ? (unsigned)(a - g_base) : 0u);
            }
        }
        InterlockedExchange(&g_guardArmed, 0);   // 允许 worker 下轮重挂
        return EXCEPTION_CONTINUE_EXECUTION;    // 保护已自动解除，交由 worker 重新挂
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void ArmGuardOnWindow() {
    if (g_guardArmed || !g_guardBase || !g_guardSize) return;
    DWORD old = 0;
    if (VirtualProtect((LPVOID)g_guardBase, g_guardSize,
                       PAGE_READWRITE | PAGE_GUARD, &old)) {
        InterlockedExchange(&g_guardArmed, 1);
    }
}
// ---- 探针：给窗口类若干方法下执行钩子，看点击时进哪个 ----
typedef void* (__fastcall *PROBE_T)(void*, void*, void*, void*);
static PROBE_T g_probeTramp[5] = {nullptr,nullptr,nullptr,nullptr,nullptr};
static volatile LONG g_probeHits[5] = {0,0,0,0,0};
static const ULONGLONG g_probeRva[5] = {
    0x016E50B0ULL, 0x016E56C0ULL, 0x016E7090ULL, 0x016E71D0ULL, 0x016E7D90ULL
};
#define MKP(i) static void* __fastcall Probe##i(void*a,void*b,void*c,void*d){ \
    InterlockedIncrement(&g_probeHits[i]); \
    return g_probeTramp[i] ? g_probeTramp[i](a,b,c,d) : nullptr; }
MKP(0) MKP(1) MKP(2) MKP(3) MKP(4)

static void InstallProbes() {
    LPVOID thunks[5] = {(LPVOID)&Probe0,(LPVOID)&Probe1,(LPVOID)&Probe2,(LPVOID)&Probe3,(LPVOID)&Probe4};
    for (int i = 0; i < 5; i++) {
        MH_STATUS s = MH_CreateHook((LPVOID)AT(g_probeRva[i]), thunks[i], (LPVOID*)&g_probeTramp[i]);
        LOGW(L"探针 %d RVA=0x%X create=%d tramp=%p", i, (unsigned)g_probeRva[i], (int)s, (void*)g_probeTramp[i]);
        if (s == MH_OK) MH_EnableHook((LPVOID)AT(g_probeRva[i]));
    }
}
// ---- vtable 探针：给 GUI 对象类的前 16 个虚函数挂钩子 ----
static PROBE_T g_vtTramp[16] = {nullptr};
static volatile LONG g_vtHits[16] = {0};
static volatile PVOID g_vtPtr[16] = {nullptr};
static void* __fastcall VProbe0(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_vtHits[0]); return g_vtTramp[0]?g_vtTramp[0](a,b,c,d):nullptr; }
static void* __fastcall VProbe1(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_vtHits[1]); return g_vtTramp[1]?g_vtTramp[1](a,b,c,d):nullptr; }
static void* __fastcall VProbe2(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_vtHits[2]); return g_vtTramp[2]?g_vtTramp[2](a,b,c,d):nullptr; }
static void* __fastcall VProbe3(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_vtHits[3]); return g_vtTramp[3]?g_vtTramp[3](a,b,c,d):nullptr; }
static void* __fastcall VProbe4(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_vtHits[4]); return g_vtTramp[4]?g_vtTramp[4](a,b,c,d):nullptr; }
static void* __fastcall VProbe5(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_vtHits[5]); return g_vtTramp[5]?g_vtTramp[5](a,b,c,d):nullptr; }
static void* __fastcall VProbe6(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_vtHits[6]); return g_vtTramp[6]?g_vtTramp[6](a,b,c,d):nullptr; }
static void* __fastcall VProbe7(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_vtHits[7]); return g_vtTramp[7]?g_vtTramp[7](a,b,c,d):nullptr; }
static void* __fastcall VProbe8(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_vtHits[8]); return g_vtTramp[8]?g_vtTramp[8](a,b,c,d):nullptr; }
static void* __fastcall VProbe9(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_vtHits[9]); return g_vtTramp[9]?g_vtTramp[9](a,b,c,d):nullptr; }
static void* __fastcall VProbe10(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_vtHits[10]); return g_vtTramp[10]?g_vtTramp[10](a,b,c,d):nullptr; }
static void* __fastcall VProbe11(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_vtHits[11]); return g_vtTramp[11]?g_vtTramp[11](a,b,c,d):nullptr; }
static void* __fastcall VProbe12(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_vtHits[12]); return g_vtTramp[12]?g_vtTramp[12](a,b,c,d):nullptr; }
static void* __fastcall VProbe13(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_vtHits[13]); return g_vtTramp[13]?g_vtTramp[13](a,b,c,d):nullptr; }
static void* __fastcall VProbe14(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_vtHits[14]); return g_vtTramp[14]?g_vtTramp[14](a,b,c,d):nullptr; }
static void* __fastcall VProbe15(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_vtHits[15]); return g_vtTramp[15]?g_vtTramp[15](a,b,c,d):nullptr; }
static void InstallVtProbes() {
    if (!g_winObj) { LOGW(L"vtable 探针: 还没有窗口对象"); return; }
    PVOID gui = nullptr;
    __try { gui = *(PVOID*)((BYTE*)g_winObj + 0x200); } __except (EXCEPTION_EXECUTE_HANDLER) {}
    if (!gui) { LOGW(L"vtable 探针: +0x200 为空"); return; }
    PVOID* vt = nullptr;
    __try { vt = *(PVOID**)gui; } __except (EXCEPTION_EXECUTE_HANDLER) {}
    if (!vt) { LOGW(L"vtable 探针: GUI vtable 为空"); return; }
    LOGW(L"GUI 对象=%p vtable=%p", (void*)gui, (void*)vt);
    LPVOID thunks[16] = {
        (LPVOID)&VProbe0, (LPVOID)&VProbe1, (LPVOID)&VProbe2, (LPVOID)&VProbe3, (LPVOID)&VProbe4, (LPVOID)&VProbe5, (LPVOID)&VProbe6, (LPVOID)&VProbe7, (LPVOID)&VProbe8, (LPVOID)&VProbe9, (LPVOID)&VProbe10, (LPVOID)&VProbe11, (LPVOID)&VProbe12, (LPVOID)&VProbe13, (LPVOID)&VProbe14, (LPVOID)&VProbe15
    };
    for (int i = 0; i < 16; i++) {
        PVOID fn = nullptr;
        __try { fn = vt[i]; } __except (EXCEPTION_EXECUTE_HANDLER) { continue; }
        if (!fn) continue;
        g_vtPtr[i] = fn;
        MH_STATUS s = MH_CreateHook(fn, thunks[i], (LPVOID*)&g_vtTramp[i]);
        LOGW(L"vt[%d] 0x%p create=%d", i, fn, (int)s);
        if (s == MH_OK) MH_EnableHook(fn);
    }
}

// ---- 窗口类 vtable 探针：RVA 0x26534A8，前 24 项 ----
#define RVA_WIN_VTABLE 0x026534A8ULL
static PROBE_T g_wvTramp[24] = {nullptr};
static volatile LONG g_wvHits[24] = {0};
static void* __fastcall WvProbe0(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[0]); return g_wvTramp[0]?g_wvTramp[0](a,b,c,d):nullptr; }
static void* __fastcall WvProbe1(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[1]); return g_wvTramp[1]?g_wvTramp[1](a,b,c,d):nullptr; }
static void* __fastcall WvProbe2(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[2]); return g_wvTramp[2]?g_wvTramp[2](a,b,c,d):nullptr; }
static void* __fastcall WvProbe3(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[3]); return g_wvTramp[3]?g_wvTramp[3](a,b,c,d):nullptr; }
static void* __fastcall WvProbe4(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[4]); return g_wvTramp[4]?g_wvTramp[4](a,b,c,d):nullptr; }
static void* __fastcall WvProbe5(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[5]); return g_wvTramp[5]?g_wvTramp[5](a,b,c,d):nullptr; }
static void* __fastcall WvProbe6(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[6]); return g_wvTramp[6]?g_wvTramp[6](a,b,c,d):nullptr; }
static void* __fastcall WvProbe7(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[7]); return g_wvTramp[7]?g_wvTramp[7](a,b,c,d):nullptr; }
static void* __fastcall WvProbe8(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[8]); return g_wvTramp[8]?g_wvTramp[8](a,b,c,d):nullptr; }
static void* __fastcall WvProbe9(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[9]); return g_wvTramp[9]?g_wvTramp[9](a,b,c,d):nullptr; }
static void* __fastcall WvProbe10(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[10]); return g_wvTramp[10]?g_wvTramp[10](a,b,c,d):nullptr; }
static void* __fastcall WvProbe11(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[11]); return g_wvTramp[11]?g_wvTramp[11](a,b,c,d):nullptr; }
static void* __fastcall WvProbe12(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[12]); return g_wvTramp[12]?g_wvTramp[12](a,b,c,d):nullptr; }
static void* __fastcall WvProbe13(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[13]); return g_wvTramp[13]?g_wvTramp[13](a,b,c,d):nullptr; }
static void* __fastcall WvProbe14(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[14]); return g_wvTramp[14]?g_wvTramp[14](a,b,c,d):nullptr; }
static void* __fastcall WvProbe15(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[15]); return g_wvTramp[15]?g_wvTramp[15](a,b,c,d):nullptr; }
static void* __fastcall WvProbe16(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[16]); return g_wvTramp[16]?g_wvTramp[16](a,b,c,d):nullptr; }
static void* __fastcall WvProbe17(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[17]); return g_wvTramp[17]?g_wvTramp[17](a,b,c,d):nullptr; }
static void* __fastcall WvProbe18(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[18]); return g_wvTramp[18]?g_wvTramp[18](a,b,c,d):nullptr; }
static void* __fastcall WvProbe19(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[19]); return g_wvTramp[19]?g_wvTramp[19](a,b,c,d):nullptr; }
static void* __fastcall WvProbe20(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[20]); return g_wvTramp[20]?g_wvTramp[20](a,b,c,d):nullptr; }
static void* __fastcall WvProbe21(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[21]); return g_wvTramp[21]?g_wvTramp[21](a,b,c,d):nullptr; }
static void* __fastcall WvProbe22(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[22]); return g_wvTramp[22]?g_wvTramp[22](a,b,c,d):nullptr; }
static void* __fastcall WvProbe23(void*a,void*b,void*c,void*d){ InterlockedIncrement(&g_wvHits[23]); return g_wvTramp[23]?g_wvTramp[23](a,b,c,d):nullptr; }
static void InstallWindowVtProbes() {
    PVOID* vt = (PVOID*)AT(RVA_WIN_VTABLE);
    LOGW(L"窗口 vtable = %p", (void*)vt);
    LPVOID thunks[24] = {
        (LPVOID)&WvProbe0, (LPVOID)&WvProbe1, (LPVOID)&WvProbe2, (LPVOID)&WvProbe3, (LPVOID)&WvProbe4, (LPVOID)&WvProbe5, (LPVOID)&WvProbe6, (LPVOID)&WvProbe7, (LPVOID)&WvProbe8, (LPVOID)&WvProbe9, (LPVOID)&WvProbe10, (LPVOID)&WvProbe11, (LPVOID)&WvProbe12, (LPVOID)&WvProbe13, (LPVOID)&WvProbe14, (LPVOID)&WvProbe15, (LPVOID)&WvProbe16, (LPVOID)&WvProbe17, (LPVOID)&WvProbe18, (LPVOID)&WvProbe19, (LPVOID)&WvProbe20, (LPVOID)&WvProbe21, (LPVOID)&WvProbe22, (LPVOID)&WvProbe23
    };
    int ok = 0;
    for (int i = 0; i < 24; i++) {
        PVOID fn = nullptr;
        __try { fn = vt[i]; } __except (EXCEPTION_EXECUTE_HANDLER) { continue; }
        if (!fn) continue;
        MH_STATUS s = MH_CreateHook(fn, thunks[i], (LPVOID*)&g_wvTramp[i]);
        if (s == MH_OK) { MH_EnableHook(fn); ok++; }
        else { LOGW(L"vt[%d] 0x%p create=%d", i, fn, (int)s); }
    }
    LOGW(L"窗口 vtable 探针安装完成 %d/24", ok);
}

// ---- 点击回调探针：窗口方法 0x16E59A0 ----
typedef void* (__fastcall *TOGGLE_T)(void*, void*, void*, void*);
static TOGGLE_T g_tgTramp = nullptr;
static volatile LONG g_tgHits = 0;

static void DumpArg(int idx, void* p) {
    if (!p) return;
    __try {
        void* vt = *(void**)p;
        LOGW(L"   arg%d=%p vtable=%p", idx, p, vt);
        for (int off = 0; off < 0x40; off += 8) {
            void* q = *(void**)((BYTE*)p + off);
            if (!q) continue;
            char buf[64] = {0};
            SIZE_T rd = 0;
            if (ReadProcessMemory(GetCurrentProcess(), q, buf, 40, &rd) && rd > 0) {
                if (buf[0] >= 0x20 && buf[0] < 0x7F) {
                    buf[39] = 0;
                    LOGW(L"     +0x%02X -> %p  [%S]", off, q, buf);
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

static void* __fastcall HookToggle(void* a, void* b, void* c, void* d) {
    LONG n = InterlockedIncrement(&g_tgHits);
    if (n <= 0) {
        LOGW(L"TOGGLE #%d  win=%p", (int)n, a);
        __try {
            BYTE* win = (BYTE*)a;
            BYTE* lst = *(BYTE**)(win + 0x88);         // 待选列表对象
            BYTE* cur = *(BYTE**)(win + 0x90);         // 当前国策
            if (lst) {
                int cnt = *(int*)(lst + 0x26C);
                BYTE** arr = *(BYTE***)(lst + 0x260);
                LOGW(L"   列表=%p 数量=%d 数组=%p  当前=%p", (void*)lst, cnt, (void*)arr, (void*)cur);
                if (cur) LOGW(L"   当前国策 +0x80 花费=%d", *(int*)(cur + 0x80));
                if (arr) {
                    for (int i = 0; i < cnt && i < 10; i++) {
                        BYTE* cv = arr[i];
                        if (!cv) continue;
                        int cost = *(int*)(cv + 0x80);
                        LOGW(L"     [#%d] civic=%p 花费=%d", i, (void*)cv, cost);
                    }
                }
            } else LOGW(L"   列表对象为空（win+0x88=0）");
        } __except (EXCEPTION_EXECUTE_HANDLER) { LOGW(L"   读列表异常"); }
    }
    void* ret = g_tgTramp ? g_tgTramp(a, b, c, d) : nullptr;
    if (g_cp) {
        int sum = SumPending((BYTE*)a);
        if (sum >= 0) {
            // 缓存单位 = 点数 × 100000，且只存「国策贡献的小计」，基数由 getter 另加
            void* ctry = GetPlayerCountry();
            int before = ReadCacheRaw(ctry);
            int target = sum * 100000;
            bool ok = WriteCacheRaw(ctry, target);
            LOGW(L"写缓存: 待选和=%d => %d | 缓存 %d -> %d 写入=%d（getter 会再加基数）",
                 sum, target, before, target, (int)ok);
            // 同步窗口自己的显示副本（+0x270 疑似上限，+0x274 疑似已用）
            BYTE* win = (BYTE*)a;
            if (win) {
                __try {
                    int w270 = *(int*)(win + 0x270);
                    int w274 = *(int*)(win + 0x274);
                    int w278 = *(int*)(win + 0x278);
                    // 不再写 win+0x270（那是无关对象）
                    LOGW(L"窗口字段 270=%d 274=%d 278=%d | win=%p", w270, w274, w278, (void*)win);
                    BYTE* lst2 = nullptr;
                    if (SafeRead4p(win + 0x88, (void**)&lst2) && lst2) {
                        int before254 = -1;
                        if (SafeRead4(lst2 + 0x254, &before254))
                            LOGW(L"观测 lst+0x254 = %d（不写，写了会崩）", before254);
                    }
                    static volatile LONG s_dumped = 0;
                    if (InterlockedCompareExchange(&s_dumped, 1, 0) == 0) {
                        ScanRegion(L"win", win, -0x60, 0x700);
                        BYTE* lst = nullptr;
                        if (SafeRead4p(win + 0x88, (void**)&lst) && lst) ScanRegion(L"lst", lst, -0x60, 0x500);
                        void* ctry = GetPlayerCountry();
                        if (ctry) ScanRegion(L"ctry", (BYTE*)ctry, -0x40, 0x400);
                    }
                } __except (EXCEPTION_EXECUTE_HANDLER) { LOGW(L"窗口字段读写异常"); }
            }
        }
    }
    return ret;
}
static void TryArm254(void* self) {
    if (g_armed254) return;
    BYTE* l2 = nullptr;
    if (!SafeRead4p((BYTE*)self + 0x88, (void**)&l2) || !l2) return;
    int v254 = -1;
    if (!SafeRead4(l2 + 0x254, &v254) || v254 != 0) return;
    g_armed254 = 1;
    g_hwTarget = (PVOID)(l2 + 0x254);
    ArmHwAllThreads();
    LOGW(L"提前装断点: lst=%p 目标=+0x254", (void*)l2);
}
static DWORD WINAPI Worker(LPVOID) {
    LogW(L"M1 worker 开始");
    ReadIni();
    LOGW(L"M2 配置读完 enabled=%d verbose=%d", g_enabled, g_verbose);
    LOGW(L"=== reform-civic-points v5 启动 基址=%p ===", (void*)g_base);
    if (!g_enabled) { LogW(L"enabled=0，不装钩子"); return 0; }

    Sleep(4000);
    LogW(L"M3 准备装钩子");

    g_trampCtor = nullptr;
    g_trampTotal = nullptr;
    // ⛔ 控制器钩子已停用：它的第一条指令是 mov [rsp+0x10], rbx，靠 rsp 定位栈槽；
    //    跳板被「call」进来时 rsp 比原生入口低 8 字节，这条指令会写错位置、破坏调用者栈，
    //    实测导致游戏卡在 100% 加载且内存从 4.9GB 涨到 9.3GB。要恢复必须先解决栈对齐。
    bool ok1 = false;
    LOGW(L"M4 控制器钩子 = 已停用（栈对齐问题）");

    // ---- 挂钩改走 MinHook（它内含正确的寄存器上下文保存与跳板实现）----
    MH_STATUS mhInit = MH_Initialize();
    LOGW(L"MinHook 初始化 = %d", (int)mhInit);
    MH_STATUS st = MH_ERROR_NOT_INITIALIZED; if (false) MH_CreateHook((LPVOID)AT(RVA_GET_TOTAL), (LPVOID)&HookGetTotal,
                                 (LPVOID*)&g_trampTotal);
    LOGW(L"MH_CreateHook = %d  tramp=%p", (int)st, (void*)g_trampTotal);
    // if (st == MH_OK) st = MH_EnableHook((LPVOID)AT(RVA_GET_TOTAL));
    bool ok2 = (st == MH_OK);
    LOGW(L"M5 上限钩子 = %s (status=%d)", ok2 ? L"成功" : L"失败", (int)st);

    // 窗口刷新钩子：抓「待选国策列表」所在的对象
    MH_STATUS st2 = MH_CreateHook((LPVOID)AT(0x016E7760ULL), (LPVOID)&HookWinRefresh,
                                  (LPVOID*)&g_winTramp);
    LOGW(L"MH_CreateHook(窗口刷新) = %d tramp=%p", (int)st2, (void*)g_winTramp);
    if (st2 == MH_OK) st2 = MH_EnableHook((LPVOID)AT(0x016E7760ULL));
    LOGW(L"M6 窗口钩子 = %s (status=%d)", (st2 == MH_OK) ? L"成功" : L"失败", (int)st2);

    LoadCivicTables();
    // InstallProbes();  // 诊断用，已撤
    {
        MH_STATUS s3 = MH_CreateHook((LPVOID)AT(0x016E59A0ULL), (LPVOID)&HookToggle, (LPVOID*)&g_tgTramp);
        LOGW(L"点击回调钩子 0x16E59A0 create=%d tramp=%p", (int)s3, (void*)g_tgTramp);
        if (s3 == MH_OK) MH_EnableHook((LPVOID)AT(0x016E59A0ULL));
    }
    // InstallVtProbes();

    for (;;) {
        Sleep(10000);
        if (g_verbose) {
            // 【默认关闭】值扫描会在游戏反序列化存档时与游戏线程抢内存，
            // 已实测在「加载存档」瞬间崩溃（exception 0x1E416BD，存档序列化路径）。
            // 要再次诊断，必须同时满足：窗口已开(c1>=20) + 距上次扫描>=60 秒 + 调用骤增
            // 并且宁可手动改这里也不要放宽条件。
            if (0) {
                static LONG s_prevCalls = 0;
                static DWORD s_lastScan = 0;
                LONG nowC = g_calls;
                LONG delta = nowC - s_prevCalls;
                s_prevCalls = nowC;
                DWORD tick = GetTickCount();
                if (delta > 200 && (tick - s_lastScan) > 20000) {
                    s_lastScan = tick;
                    ScanValues();
                }
            }
            // 探测全部放在 Worker 线程里做（钩子里写日志已证实会导致游戏崩溃）
            void* o = (void*)g_lastObj;
            int c1 = -1, c2 = -1, tagAt = -1, val = -1;
            int tag2 = -1, val2 = -1;
            UINT32 dw1[8] = {0}, dw2[8] = {0};
            void* a1 = nullptr; void* a2p = nullptr;
            __try {
                if (o) {
                    c1 = *(int*)((BYTE*)o + 0x364c);
                    a1 = *(void**)((BYTE*)o + 0x3640);
                    void* pend = (BYTE*)o + 0x258;
                    c2 = *(int*)((BYTE*)pend + 0x364c);
                    a2p = *(void**)((BYTE*)pend + 0x3640);
                    if (c1 > 0 && c1 < 4096 && a1) {
                        for (int i = 0; i + 1 < c1; i++) {
                            if (*(int*)((BYTE*)a1 + (SIZE_T)i * 4) == CIVIC_POINTS_TAG) {
                                tagAt = i;
                                val = *(int*)((BYTE*)a1 + (SIZE_T)(i + 1) * 4);
                                break;
                            }
                        }
                    }
                    // 再打印两个数组开头 8 个 dword，看元素真实结构
                    for (int i = 0; i < 8; i++) {
                        dw1[i] = (c1 > i && a1) ? *(UINT32*)((BYTE*)a1 + (SIZE_T)i * 4) : 0;
                        dw2[i] = (c2 > i && a2p) ? *(UINT32*)((BYTE*)a2p + (SIZE_T)i * 4) : 0;
                    }
                    tag2 = -1; val2 = -1;
                    if (c2 > 0 && c2 < 8192 && a2p) {
                        for (int i = 0; i + 1 < c2; i++) {
                            if (*(int*)((BYTE*)a2p + (SIZE_T)i * 4) == CIVIC_POINTS_TAG) {
                                tag2 = i;
                                val2 = *(int*)((BYTE*)a2p + (SIZE_T)(i + 1) * 4);
                                break;
                            }
                        }
                    }
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {}
            LOGW(L"探测 obj=%p c=%d arr=%p tag@%d val=%d | 返回值=%d 变化=%d 覆盖=%d 调用=%d 重算=%d 异常=%d 不匹配=%d",
                 o, c1, a1, tagAt, val, (int)g_lastRet, (int)g_retChanges, (int)g_overrides, (int)g_calls,
                 (int)g_rebuilds, (int)g_rebuildFaults, (int)g_rebuildMismatch);
            // 把 getter 见过的每个对象都摊开：出现第二个对象就说明有「预览用假国家」
            {
                LONG nObj = g_objSeenCnt;
                for (LONG i = 0; i < nObj && i < 4; i++) {
                    void* oo = (void*)g_objSeen[i];
                    if (!oo) continue;
                    int cc = -1, tt = -1, vv = -1;
                    __try {
                        cc = *(int*)((BYTE*)oo + 0x364C);
                        void* aa = *(void**)((BYTE*)oo + 0x3640);
                        for (int k = 0; k < cc && k < 200; k++) {
                            if (*(UINT32*)((BYTE*)aa + (SIZE_T)k * 4) == CIVIC_POINTS_TAG) { tt = k; break; }
                        }
                        if (tt >= 0) {
                            void* va = *(void**)((BYTE*)oo + 0x3668);
                            vv = (int)(*(INT64*)((BYTE*)va + (SIZE_T)tt * 16) / 1000);
                        }
                    } __except (EXCEPTION_EXECUTE_HANDLER) { cc = -2; }
                    LOGW(L"  对象#%d %p  c=%d tag@%d val=%d", (int)i, oo, cc, tt, vv);
                }
            }
            {
                static UINT32 all[64];
                for (int i = 0; i < 64; i++) all[i] = 0;
                __try {
                    int n = (c1 > 0 && c1 < 64) ? c1 : 0;
                    for (int i = 0; i < n; i++) all[i] = *(UINT32*)((BYTE*)a1 + (SIZE_T)i * 4);
                    for (int i = 0; i + 11 < n; i += 12) {
                        LOGW(L"  A%02d %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X %08X",
                             i, all[i], all[i+1], all[i+2], all[i+3], all[i+4], all[i+5],
                             all[i+6], all[i+7], all[i+8], all[i+9], all[i+10], all[i+11]);
                    }
                } __except (EXCEPTION_EXECUTE_HANDLER) { LOGW(L"  读取异常"); }
            }

            // 多个对象：任何一个的哈希变了，就把全部对象整块 dump
            {
                static LONG lastSigs[8] = {0x7FFFFFFF,0x7FFFFFFF,0x7FFFFFFF,0x7FFFFFFF,
                                           0x7FFFFFFF,0x7FFFFFFF,0x7FFFFFFF,0x7FFFFFFF};
                static LONG dumped = 0;
                LONG n = g_winObjCount;
                bool changed = false;
                for (LONG i = 0; i < n; i++) {
                    if (g_winObjSigs[i] != lastSigs[i]) { lastSigs[i] = g_winObjSigs[i]; changed = true; }
                }
                if (changed) {
                    LOGW(L"==== 窗口对象集合变化（共%d个，第%d次）====", (int)n, (int)(++dumped));
                    for (LONG i = 0; i < n && i < 8; i++) DumpObject((void*)g_winObjs[i], (int)i);
                }
            }

            // 深扫：跟到指针指向的内容，抓「勾选国策时哪个列表变了」
            {
                static LONG lastDeepIdx = -1;
                LONG n = g_winObjCount;
                LONG idx = (n > 0) ? (n - 1) : -1;
                if (idx >= 0 && idx != lastDeepIdx) {
                    lastDeepIdx = idx;
                    g_deepInited = 0;
                    LOGW(L"深扫切换到对象 #%d", (int)idx);
                }
                if (idx >= 0) DeepScanWindow((void*)g_winObjs[idx]);
            }

            {
                static LONG last[5] = {0,0,0,0,0};
                for (int i = 0; i < 5; i++) {
                    LONG cur = g_probeHits[i];
                    if (cur != last[i]) {
                        LOGW(L"探针%d 调用 +%d (总 %d) RVA=0x%X", i, (int)(cur - last[i]), (int)cur, (unsigned)g_probeRva[i]);
                        last[i] = cur;
                    }
                }
            }
            {
                static LONG vtLast[16] = {0};
                for (int i = 0; i < 16; i++) {
                    LONG cur = g_vtHits[i];
                    if (cur != vtLast[i]) {
                        LOGW(L"vt%d 调用 +%d (总 %d)", i, (int)(cur - vtLast[i]), (int)cur);
                        vtLast[i] = cur;
                    }
                }
            }
            {
                static bool vtDone = false;
                if (!vtDone && g_winObj) { vtDone = true; InstallVtProbes(); }
            }
            {
                static bool wvDone = false;
                if (!wvDone && g_winObj) { wvDone = true; }
                static LONG wvLast[24] = {0};
                for (int i = 0; i < 24; i++) {
                    LONG cur = g_wvHits[i];
                    if (cur != wvLast[i]) {
                        LOGW(L"wv%d 调用 +%d (总 %d)", i, (int)(cur - wvLast[i]), (int)cur);
                        wvLast[i] = cur;
                    }
                }
            }
            {
                if (!g_hwTarget && g_winObj) {
                    {
        BYTE* w = (BYTE*)g_winObj;
        BYTE* l = nullptr;
        if (SafeRead4p(w + 0x88, (void**)&l) && l) g_hwTarget = (PVOID)(l + 0x254);
        else g_hwTarget = (PVOID)(w + 0x26C);
    }
                    LOGW(L"硬件写断点目标 = %p", (void*)g_hwTarget);
                }
                if (g_hwTarget) {
                    static LONG hwLast = -1;
                    ArmHwAllThreads();
                    if (g_hwHits != hwLast) {
                        LOGW(L"硬件断点命中累计 %d（已武装 %d 线程）", (int)g_hwHits, (int)g_hwApplied);
                        hwLast = g_hwHits;
                    }
                }
            }
            LOGW(L"窗口对象=%p 270=%d 274=%d 278=%d 230=%p 238=%p",
                 (void*)g_winObj, (int)g_w270, (int)g_w274, (int)g_w278, (void*)g_w230, (void*)g_w238);
            if (g_winObj) {
                __try {
                    BYTE* ob = (BYTE*)g_winObj;
                    LOGW(L"  W2x0 %p %p %p %p", *(void**)(ob+0x200), *(void**)(ob+0x208), *(void**)(ob+0x210), *(void**)(ob+0x218));
                    LOGW(L"  W2x2 %p %p %p %p", *(void**)(ob+0x220), *(void**)(ob+0x228), *(void**)(ob+0x230), *(void**)(ob+0x238));
                    LOGW(L"  W2x4 %p %p %p %p", *(void**)(ob+0x240), *(void**)(ob+0x248), *(void**)(ob+0x250), *(void**)(ob+0x258));
                    LOGW(L"  W2x6 %p %p %p %p", *(void**)(ob+0x260), *(void**)(ob+0x268), *(void**)(ob+0x270), *(void**)(ob+0x278));
                } __except (EXCEPTION_EXECUTE_HANDLER) {}
            }
            // 差分模式：插件目录下存在 diff.flag 时启用，每 2 秒比一次全内存
            {
                WCHAR fp[MAX_PATH];
                JoinPath(fp, MAX_PATH, g_workDir, L"\\diff.flag");
                HANDLE fh = CreateFileW(fp, GENERIC_READ,
                                        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                        OPEN_EXISTING, 0, nullptr);
                if (fh != INVALID_HANDLE_VALUE) {
                    CloseHandle(fh);
                    LOGW(L"差分模式：开始（每 2 秒一次，删掉 diff.flag 结束）");
                    while (true) {
                        if (!g_guardBase && g_winObjs[0]) {
                            MEMORY_BASIC_INFORMATION mbiG;
                            if (VirtualQuery((LPCVOID)g_winObjs[0], &mbiG, sizeof(mbiG))) {
                                g_guardBase = (ULONG_PTR)mbiG.BaseAddress;
                                g_guardSize = mbiG.RegionSize > 0x10000 ? 0x10000 : mbiG.RegionSize;
                                LOGW(L"guard 区域 = 0x%p  0x%X 字节", (void*)g_guardBase, (unsigned)g_guardSize);
                            }
                        }
                        ArmGuardOnWindow();
                        MemoryDiffPass();
                        g_passNo++;

                        WriteDump();
                        Sleep(2000);
                        HANDLE chk = CreateFileW(fp, GENERIC_READ,
                                                 FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                                 OPEN_EXISTING, 0, nullptr);
                        if (chk == INVALID_HANDLE_VALUE) break;
                        CloseHandle(chk);
                    }
                    LOGW(L"差分模式：结束");
                }
            }
        }
    }
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = hModule;
        DisableThreadLibraryCalls(hModule);
        g_base = (ULONG_PTR)GetModuleHandleW(nullptr);
        InitPaths();
        AddVectoredExceptionHandler(1, VehHandler);   // guard 页面命中记录
        HANDLE h = CreateThread(nullptr, 0, Worker, nullptr, 0, nullptr);
        if (h) CloseHandle(h);
    }
    return TRUE;
}
