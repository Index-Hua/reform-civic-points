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
#include <stdlib.h>
#include <MinHook.h>
// ---------------------------------------------------------------- 引擎地址（RVA）
static ULONG_PTR g_base = 0;
static const ULONG_PTR RVA_CTOR      = 0x016E6670ULL;
static const ULONG_PTR RVA_GET_TOTAL = 0x007F23F0ULL;
static const int OFF_PENDING = 0x258;
static const int OFF_MOD_ARR = 0x3680;
static const int OFF_MOD_CNT = 0x368c;
static const int CIVIC_POINTS_TAG = 0x11f;
static const int CIVIC_POINTS_BASE = 2;
static const int PATCH_CTOR = 5;
static const BYTE PROLOG_CTOR[5] = { 0xCC, 0xCC, 0xCC, 0xCC, 0xCC };
static const int PATCH_TOTAL = 7;
static const BYTE PROLOG_TOTAL[7] = { 0x44, 0x8B, 0x81, 0x8C, 0x36, 0x00, 0x00 };
#define AT(rva) (g_base + (rva))
// ---------------------------------------------------------------- 全局（固定缓冲，不用 std::）
static HMODULE   g_self = nullptr;
static WCHAR     g_workDir[MAX_PATH];
static WCHAR     g_logPath[MAX_PATH];
static WCHAR     g_iniPath[MAX_PATH];
static volatile PVOID g_controller = nullptr;
static int       g_enabled = 1;
static int       g_verbose = 0;
static volatile LONG g_insertTag = 0;   // ini: insert_tag=1 时允许往缓存里新增 tag 0x11F
static int       g_selftestCrash = 0;
static int       g_noToggleHook = 0;   // 4.6.2 点击回调 = 0x16ECA50（原 0x16E59A0）
static int       g_noGetterHook = 0;
static int       g_dumpOnCrash = 0;   // ini: dump_on_crash=1 → 崩溃时写一份带线程栈的 minidump（排障用）
static int       g_dumpPending = 0;   // ini: dump_pending=1 → 打印待选列表结构（排障用）   // ini: disable_getter_hook=1 → 不安装上限 getter 钩子（现场排障用）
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
// ---------------------------------------------------------------- 环形 trace（崩溃取证用）
// 目的：崩溃是偶发的，没法复现，那就让它在死前把「最近做了什么」留在磁盘上。
// 只写固定缓冲、不加锁、不调 CRT：崩在哪儿都不会因为写 trace 再炸一次。
#define TRACE_N 64
struct TraceRec { DWORD tick; DWORD tid; const char* tag; long long a; long long b; };
static TraceRec        g_trace[TRACE_N];
static volatile LONG   g_traceSeq = 0;
static void Trace(const char* tag, long long a, long long b) {
    LONG i = InterlockedIncrement(&g_traceSeq) - 1;
    TraceRec* r = &g_trace[i % TRACE_N];
    r->tick = GetTickCount();
    r->tid  = GetCurrentThreadId();
    r->tag  = tag;
    r->a    = a;
    r->b    = b;
}
// 异常处理里再炸就放弃，避免递归刷日志
static volatile LONG g_inVeHandler = 0;

// 卡死取证：钩子进入时间。非 0 表示还停在我们代码里。
// Worker 每 10 秒看一眼，超过 5 秒就写一行 [HANG]——卡死不会留 WER 报告，只能靠这个。
static volatile LONG64 g_hookEnter = 0;
static volatile PVOID  g_hookTag   = nullptr;

// ---- 崩溃现场真正的栈回溯（x64 unwind，不依赖调试器） ----
// 游戏的 minidump 不带栈内存，cdb 回溯不了；VEH 里我们能直接读栈，
// 用 RtlLookupFunctionEntry/RtlVirtualUnwind 走一遍，再按已加载模块表翻成「模块+RVA」。
struct ModEnt { ULONG_PTR base; ULONG_PTR size; WCHAR name[48]; };
#define MOD_MAX 128
static ModEnt g_mods[MOD_MAX];
static volatile LONG g_modN = 0;

static void EnumModulesOnce() {
    if (InterlockedCompareExchange(&g_modN, 1, 0) != 0) return;   // 先占位，多人调用只做一次
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, GetCurrentProcessId());
    int n = 0;
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me; me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                if (n >= MOD_MAX) break;
                if ((ULONG_PTR)me.modBaseAddr == (ULONG_PTR)g_self) continue;   // 不把自己算进去
                g_mods[n].base = (ULONG_PTR)me.modBaseAddr;
                g_mods[n].size = (ULONG_PTR)me.modBaseSize;
                int k = 0;
                for (; me.szModule[k] && k < 47; k++) g_mods[n].name[k] = me.szModule[k];
                g_mods[n].name[k] = 0;
                n++;
            } while (Module32NextW(snap, &me));
        }
        CloseHandle(snap);
    }
    g_modN = n ? n : 1;
}

// 返回模块名与模块内偏移；找不到返回 false
static bool ModuleOf(ULONG_PTR addr, const WCHAR** name, ULONG_PTR* off) {
    int n = g_modN;
    for (int i = 0; i < n; i++) {
        if (g_mods[i].base && addr >= g_mods[i].base && addr < g_mods[i].base + g_mods[i].size) {
            *name = g_mods[i].name;
            *off = addr - g_mods[i].base;
            return true;
        }
    }
    return false;
}

typedef struct _RF_S { DWORD BeginAddress, EndAddress, UnwindInfoAddress; } RF_S;
typedef RF_S* (NTAPI *t_LookupFn)(DWORD64, PDWORD64, PVOID);
typedef PEXCEPTION_ROUTINE (NTAPI *t_VirtUnwind)(DWORD, DWORD64, DWORD64, RF_S*, PCONTEXT,
                                                 PVOID*, PDWORD64, PVOID);

static void WalkStack(EXCEPTION_POINTERS* ep) {
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    t_LookupFn lookup = (t_LookupFn)GetProcAddress(k32, "RtlLookupFunctionEntry");
    t_VirtUnwind unwind = (t_VirtUnwind)GetProcAddress(k32, "RtlVirtualUnwind");
    if (!lookup || !unwind) { LOGW(L"[STACK] 取不到 unwind 函数"); return; }

    EnumModulesOnce();
    CONTEXT ctx = *ep->ContextRecord;
    const WCHAR* nm = nullptr; ULONG_PTR off = 0;
    // 第 0 帧：崩溃点
    if (ModuleOf((ULONG_PTR)ctx.Rip, &nm, &off)) LOGW(L"[STACK] #00 %s +0x%IX", nm, off);
    else LOGW(L"[STACK] #00 <unknown> 0x%IX", (ULONG_PTR)ctx.Rip);

    for (int i = 1; i < 24; i++) {
        ULONG64 imageBase = 0;
        RF_S* fn = nullptr;
        __try { fn = lookup((DWORD64)ctx.Rip, &imageBase, nullptr); }
        __except (EXCEPTION_EXECUTE_HANDLER) { LOGW(L"[STACK] lookup 异常，停止"); return; }

        if (fn) {
            PVOID handlerData = nullptr; ULONG64 establisher = 0;
            __try {
                unwind(0, imageBase, (DWORD64)ctx.Rip, fn, &ctx, &handlerData, &establisher, nullptr);
            } __except (EXCEPTION_EXECUTE_HANDLER) { LOGW(L"[STACK] unwind 异常，停止"); return; }
        } else {
            // 叶子函数：返回地址就在栈顶
            ULONG_PTR ret = 0;
            __try { ret = *(ULONG_PTR*)ctx.Rsp; } __except (EXCEPTION_EXECUTE_HANDLER) { return; }
            ctx.Rip = ret;
            ctx.Rsp += 8;
            if (!ret) break;
        }
        if (!ctx.Rip) break;
        if (ModuleOf((ULONG_PTR)ctx.Rip, &nm, &off)) LOGW(L"[STACK] #%02d %s +0x%IX", i, nm, off);
        else LOGW(L"[STACK] #%02d <unknown> 0x%IX", i, (ULONG_PTR)ctx.Rip);
    }
}

static void WriteCrashDump(EXCEPTION_POINTERS* ep);   // 定义在路径函数之后
static LONG CALLBACK CrashHandler(EXCEPTION_POINTERS* ep) {
    if (!ep || !ep->ExceptionRecord) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    // 只关心真正的崩溃类；不接管 C++ 异常 / 断点 / 单步
    if (code != 0xC0000409 && code != 0xC0000005 && code != 0xC000001D &&
        code != 0xC00000FD && code != 0xC0000094 && code != 0xC0000096)
        return EXCEPTION_CONTINUE_SEARCH;
    if (InterlockedExchange(&g_inVeHandler, 1) != 0) return EXCEPTION_CONTINUE_SEARCH;
    ULONG_PTR addr = (ULONG_PTR)ep->ExceptionRecord->ExceptionAddress;
    ULONG_PTR self = (ULONG_PTR)g_self;
    const char* where = (addr >= self && addr < self + 0x400000) ? "OURS" : "OTHER";
    ULONG_PTR rel = (addr >= self) ? (addr - self) : addr;
    ULONG_PTR p0 = ep->ExceptionRecord->NumberParameters > 0 ? ep->ExceptionRecord->ExceptionInformation[0] : 0;
    ULONG_PTR p1 = ep->ExceptionRecord->NumberParameters > 1 ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
    LOGW(L"[CRASH] code=%08X in %S +%IX  params=%IX,%IX  tid=%u",
         code, where, rel, p0, p1, GetCurrentThreadId());
    // 倒着打最近 16 条 trace（最新在前）
    LONG seq = g_traceSeq;
    for (int k = 0; k < 16; k++) {
        LONG i = seq - 1 - k;
        if (i < 0) break;
        TraceRec* r = &g_trace[i % TRACE_N];
        if (!r->tag) continue;
        LOGW(L"[CRASH]   -%02d t=%ums tid=%u %S a=%I64d b=%I64d",
             k + 1, (unsigned)(GetTickCount() - r->tick), r->tid, r->tag, r->a, r->b);
    }
    WalkStack(ep);
    WriteCrashDump(ep);
    InterlockedExchange(&g_inVeHandler, 0);
    return EXCEPTION_CONTINUE_SEARCH;   // 照常让游戏崩，只负责留证据
}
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
// 崩溃现场写 minidump。
// 踩坑（2026-12-06 实测）：**不能在 VEH 里直接调 MiniDumpWriteDump**——异常还在分发中，
// dbghelp 会返回 ERROR_HANDLE_EOF(0x26)，得到的文件是 0 字节。同一函数在普通线程里调用
// 则正常（探针实测 28KB）。所以这里起一个子线程去转储，VEH 等它写完再放行。
typedef BOOL (WINAPI *t_MiniDumpWriteDump)(HANDLE, DWORD, HANDLE, DWORD, void*, void*, void*);
struct DumpJob { EXCEPTION_POINTERS* ep; WCHAR path[MAX_PATH]; volatile LONG done; BOOL ok; DWORD err; };

static DWORD WINAPI DumpThread(LPVOID param) {
    DumpJob* j = (DumpJob*)param;
    HMODULE dbg = LoadLibraryW(L"dbghelp.dll");
    if (!dbg) { j->err = GetLastError(); InterlockedExchange(&j->done, 1); return 1; }
    t_MiniDumpWriteDump fn = (t_MiniDumpWriteDump)GetProcAddress(dbg, "MiniDumpWriteDump");
    if (!fn) { j->err = 0xFFFFFFFF; FreeLibrary(dbg); InterlockedExchange(&j->done, 1); return 1; }

    HANDLE h = CreateFileW(j->path, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        j->err = GetLastError(); FreeLibrary(dbg); InterlockedExchange(&j->done, 1); return 1;
    }
    struct MDI { DWORD ThreadId; EXCEPTION_POINTERS* ExceptionPointers; BOOL ClientPointers; } mdi;
    mdi.ThreadId = GetCurrentProcessId() ? GetCurrentThreadId() : GetCurrentThreadId();
    mdi.ExceptionPointers = j->ep;
    mdi.ClientPointers = FALSE;
    const DWORD type = 0x00000000 /*MiniDumpNormal*/ | 0x00001000 /*WithThreadInfo*/;
    j->ok = fn(GetCurrentProcess(), GetCurrentProcessId(), h, type, &mdi, nullptr, nullptr);
    j->err = GetLastError();
    CloseHandle(h);
    FreeLibrary(dbg);
    InterlockedExchange(&j->done, 1);
    return 0;
}

static void WriteCrashDump(EXCEPTION_POINTERS* ep) {
    if (!g_dumpOnCrash) return;
    __try {
        DumpJob* job = (DumpJob*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(DumpJob));
        if (!job) { LOGW(L"[CRASH] dump job 分配失败"); return; }
        job->ep = ep;
        WCHAR dir[MAX_PATH];
        JoinPath(dir, MAX_PATH, g_workDir, L"\\logs");
        CreateDirectoryW(dir, nullptr);
        wsprintfW(job->path, L"%s\\crash-%u-%u.dmp", dir, (unsigned)GetCurrentProcessId(), (unsigned)GetTickCount());

        HANDLE th = CreateThread(nullptr, 0, DumpThread, job, 0, nullptr);
        if (!th) { LOGW(L"[CRASH] dump 线程创建失败 %u", GetLastError()); HeapFree(GetProcessHeap(), 0, job); return; }
        // 等它写完（转储只带线程栈，通常 < 2 秒）；最多等 20 秒
        for (int i = 0; i < 200 && !job->done; i++) Sleep(100);
        if (!job->done) {
            LOGW(L"[CRASH] dump 超时未完成");
        } else if (job->ok) {
            LOGW(L"[CRASH] dump 已写: %s", job->path);
        } else {
            LOGW(L"[CRASH] dump 写入失败 %u", job->err);
        }
        if (job->done) CloseHandle(th);   // 线程若还活着就不关句柄，避免影响它
        HeapFree(GetProcessHeap(), 0, job);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        LOGW(L"[CRASH] dump 过程自身异常，放弃");
    }
}

// ---------------------------------------------------------------- 配置（GetPrivateProfile* 是纯 Win32）
// 实测踩坑：启动器生成的 ini 段名是 [plugin]，本插件以前只读 [main]，
// 结果 ini 里写 enabled=0 完全不起作用（日志里仍然是 enabled=1）。
// 现在两个段都读：[plugin] 优先，缺失再退回 [main]。
static int IniInt(const WCHAR* key, int def) {
    int v = GetPrivateProfileIntW(L"plugin", key, -1, g_iniPath);
    if (v < 0) v = GetPrivateProfileIntW(L"main", key, def, g_iniPath);
    return v;
}
static void ReadIni() {
    if (GetFileAttributesW(g_iniPath) == INVALID_FILE_ATTRIBUTES) {
        HANDLE h = CreateFileW(g_iniPath, GENERIC_WRITE, 0, nullptr,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            const char* body = "[plugin]\r\nenabled=1\r\nverbose=0\r\ninsert_tag=0\r\n";
            DWORD w = 0;
            WriteFile(h, body, (DWORD)lstrlenA(body), &w, nullptr);
            CloseHandle(h);
        }
    }
    g_enabled   = IniInt(L"enabled", 1);
    g_verbose   = IniInt(L"verbose", 0);
    g_insertTag = IniInt(L"insert_tag", 0);
    g_selftestCrash = IniInt(L"selftest_crash", 0);
    g_noToggleHook = IniInt(L"disable_toggle_hook", 0);
    g_noGetterHook = IniInt(L"disable_getter_hook", 0);
    g_dumpPending = IniInt(L"dump_pending", 0);
    g_dumpOnCrash = IniInt(L"dump_on_crash", 0);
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
#define RVA_GET_COUNTRY  0x00303740ULL
#define RVA_COUNTRY_GLOB 0x03359B98ULL
#define OFF_CACHE_TAGS  0x3680
#define OFF_CACHE_CNT   0x368c
#define OFF_CACHE_VALS  0x36a8
#define OFF_CACHE_SLOT1 0x3688   // 待确认：可能的 end 指针 / 容量字段
#define OFF_CACHE_SLOT2 0x3690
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
static void NoteRedefine(const char* id, int a, int b);
static void AddCivic(const char* id, int v) {
    if (!g_cp || !id || g_cpN < 0 || g_cpN >= CIVIC_MAX) return;
    for (int i = 0; i < g_cpN; i++) if (strcmp(g_cp[i].id, id) == 0) {
        if (g_cp[i].val != v) NoteRedefine(id, g_cp[i].val, v);
        g_cp[i].val = v; return;
    }
    // 手写有界拷贝：不用 strncpy_s（它会做参数校验，违规直接 fastfail 掉整个游戏）
    int n = 0;
    while (id[n] && n < (int)sizeof(g_cp[0].id) - 1) { g_cp[g_cpN].id[n] = id[n]; n++; }
    g_cp[g_cpN].id[n] = 0;
    g_cp[g_cpN].val = v; g_cpN++;
}
// 把游戏对象里的字符串指针变成「安全的本地 buffer」。
// 为什么必须这么做（2026-12-06 另一台机器实测）：政府页面点一下会卡死。
// 根因是游戏给的 civic 名字指针**不是 NULL 但指向没有终止符的数据**，
// 我们直接 strcmp 就会一路往后读、一直读到映射边界，表现为「点一下卡死几十秒/永久」。
// 这里先 VirtualQuery 确认可读，再最多读 cap-1 字节，并要求全是可打印 ASCII。
static bool SafeId(const char* p, char* out, int cap) {
    if (!p || !out || cap < 2) return false;
    MEMORY_BASIC_INFORMATION mbi;
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return false;
    if (mbi.State != MEM_COMMIT) return false;
    if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) return false;
    SIZE_T avail = (SIZE_T)((BYTE*)mbi.BaseAddress + mbi.RegionSize - (const BYTE*)p);
    int max = cap - 1;
    if ((SIZE_T)max > avail) max = (int)avail;
    if (max <= 0) return false;
    int n = 0;
    for (; n < max; n++) {
        char c = p[n];
        if (c == 0) break;
        if (c < 0x20 || c > 0x7E) return false;   // 不是正常 id 字符，直接放弃
        out[n] = c;
    }
    if (n == 0 || n >= max) return false;         // 空串，或 63 字节还没结束 → 不像 id
    out[n] = 0;
    return true;
}

static char g_missed[64][72]; static int g_missedN = 0;
static void LogMissing(const char* id) {
    if (!id) return;
    for (int i = 0; i < g_missedN; i++) if (strcmp(g_missed[i], id) == 0) return;
    if (g_missedN < 64) {
        int n = 0;
        while (id[n] && n < 71) { g_missed[g_missedN][n] = id[n]; n++; }
        g_missed[g_missedN][n] = 0;
        g_missedN++;
    }
    WCHAR w[96]; int n = 0;
    for (int i = 0; id[i] && i < 90; i++) w[n++] = (WCHAR)id[i];
    w[n] = 0;
    LOGW(L"表里没有: %ls", w);
}
static int  g_cpSorted = 0;
// 手写堆排序：**不再用 qsort**。
// 原因（2026-12-06 查实）：/MT 静态 CRT 的 qsort 会校验 count×elemSize，一旦计数被写坏
// （负数被当成巨大 size_t），它直接 _invalid_parameter → __fastfail(5)，整个游戏秒退，
// 而且因为不走我们的代码，日志里什么都留不下。自己排就完全没有这条路径。
static void SiftDown(int i, int n) {
    for (;;) {
        int l = i * 2 + 1, r = l + 1, m = i;
        if (l < n && strcmp(g_cp[l].id, g_cp[m].id) > 0) m = l;
        if (r < n && strcmp(g_cp[r].id, g_cp[m].id) > 0) m = r;
        if (m == i) return;
        CivicPoint t = g_cp[i]; g_cp[i] = g_cp[m]; g_cp[m] = t;
        i = m;
    }
}
static void SortCivicTable() {
    int n = g_cpN;
    if (!g_cp || n < 2) return;
    if (n > CIVIC_MAX) {                       // 计数被写坏时不越界，按上限截断并记录
        Trace("cpN_clamp", g_cpN, n);
        LOGW(L"g_cpN 异常(%d)，按 %d 截断", g_cpN, n);
        n = CIVIC_MAX;
    }
    Trace("sort_begin", n, 0);
    for (int i = n / 2 - 1; i >= 0; i--) SiftDown(i, n);
    for (int end = n - 1; end > 0; end--) {
        CivicPoint t = g_cp[0]; g_cp[0] = g_cp[end]; g_cp[end] = t;
        SiftDown(0, end);
    }
    g_cpSorted = 1;
    Trace("sort_done", n, 0);
}
// 诊断：tag 0x11F 不存在时，把 +0x3648 / +0x3650 两个未知槽打出来，用来确认容量字段
static void DumpCacheSlotsOnce(void* country) {
    static volatile LONG s_done = 0;
    if (InterlockedCompareExchange(&s_done, 1, 0) != 0) return;
    __try {
        BYTE* b = (BYTE*)country;
        int cnt = *(int*)(b + OFF_CACHE_CNT);
        UINT64 s1 = *(UINT64*)(b + OFF_CACHE_SLOT1);
        int s2 = *(int*)(b + OFF_CACHE_SLOT2);
        void* tags = *(void**)(b + OFF_CACHE_TAGS);
        void* vals = *(void**)(b + OFF_CACHE_VALS);
        LOGW(L"[probe] tag 0x11F 缺失 | cnt=%d  tags=%p vals=%p  +3648=%I64X  +3650=%d",
             cnt, tags, vals, s1, s2);
    } __except (EXCEPTION_EXECUTE_HANDLER) { LOGW(L"[probe] 读缓存槽异常"); }
}
// 尝试在缓存里「新增」tag 0x11F。默认关闭（ini: insert_tag=1 才启用）。
// 只有确认容量有余量时才写，绝不在容量未知时盲写。
static bool InsertCacheRaw(void* country, int raw) {
    if (!country || !g_insertTag) return false;
    __try {
        BYTE* b = (BYTE*)country;
        int cnt = *(int*)(b + OFF_CACHE_CNT);
        int cap = *(int*)(b + OFF_CACHE_SLOT1);   // 实测：+0x3648 = 容量（cnt+2），+0x3650 不是
        int* tags = *(int**)(b + OFF_CACHE_TAGS);
        BYTE* vals = *(BYTE**)(b + OFF_CACHE_VALS);
        if (!tags || !vals) return false;
        if (cnt <= 0 || cnt >= 4096) return false;
        if (cap < cnt || cap > 8192) return false;        // 容量必须 >= 已用
        if (cap - cnt > 256) return false;                // 余量异常大 → 字段不可信，放弃
        tags[cnt] = CIVIC_POINTS_TAG;
        *(int*)(vals + (SIZE_T)cnt * 16) = raw;
        *(int*)(b + OFF_CACHE_CNT) = cnt + 1;
        if (g_verbose) LOGW(L"[insert] 新增 tag 0x11F = %d（cnt %d -> %d, cap %d）", raw, cnt, cnt + 1, cap);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
}
// 只在表里没有这个 id 时插入 0 点；已存在的不动（否则后一个文件重定义会把点数清掉）
static void AddCivicIfNew(const char* id) {
    if (!id || !id[0]) return;
    for (int i = 0; i < g_cpN; ++i) if (strcmp(g_cp[i].id, id) == 0) return;
    AddCivic(id, 0);
}

static void NoteRedefine(const char* id, int a, int b) {
    static int s_n = 0;
    if (s_n >= 16) return;
    s_n++;
    LOGW(L"同名国策覆盖: %S  %d -> %d（以后加载的那份为准）", id, a, b);
}

static int LookupCivic(const char* id) {
    if (!id || !g_cp) return 0;
    if (g_cpSorted) {
        int lo = 0, hi = g_cpN - 1;
        while (lo <= hi) {
            int mid = lo + ((hi - lo) >> 1);
            int c = strcmp(g_cp[mid].id, id);
            if (c == 0) return g_cp[mid].val;
            if (c < 0) lo = mid + 1; else hi = mid - 1;
        }
        return 0;
    }
    for (int i = 0; i < g_cpN; i++) if (strcmp(g_cp[i].id, id) == 0) return g_cp[i].val;
    return 0;
}
// 表里到底有没有这个国策（有点 / 0 点都算「有」）
static bool IsKnownCivic(const char* id) {
    if (!id || !g_cp) return false;
    if (g_cpSorted) {
        int lo = 0, hi = g_cpN - 1;
        while (lo <= hi) {
            int mid = lo + ((hi - lo) >> 1);
            int c = strcmp(g_cp[mid].id, id);
            if (c == 0) return true;
            if (c < 0) lo = mid + 1; else hi = mid - 1;
        }
        return false;
    }
    for (int i = 0; i < g_cpN; i++) if (strcmp(g_cp[i].id, id) == 0) return true;
    return false;
}
// 逐行解析一个 civics txt
// ---- 文件内 @变量 表（mod 常把点数写成 @xxx，必须能解析） ----
struct VarEnt { char name[40]; int val; };
static VarEnt g_vars[256];
static int    g_varN = 0;
static void CollectVars(const char* buf) {
    g_varN = 0;
    const char* p = buf;
    while (*p) {
        const char* e = p; while (*e && *e != '\n') e++;
        const char* line = p;
        while (*line == ' ' || *line == '\t') line++;
        if (*line == '@') {
            const char* n = line + 1; const char* ne = n;
            while ((*ne >= 'a' && *ne <= 'z') || (*ne >= 'A' && *ne <= 'Z') ||
                   (*ne >= '0' && *ne <= '9') || *ne == '_') ne++;
            const char* eq = ne;
            while (*eq == ' ' || *eq == '\t') eq++;
            if (*eq == '=') {
                eq++;
                while (*eq == ' ' || *eq == '\t') eq++;
                bool neg = false;
                if (*eq == '-') { neg = true; eq++; }
                int v = 0; bool any = false;
                while (*eq >= '0' && *eq <= '9') { v = v * 10 + (*eq - '0'); eq++; any = true; }
                size_t len = (size_t)(ne - n);
                if (any && len > 0 && len < 39 && g_varN < 256) {
                    memcpy(g_vars[g_varN].name, n, len);
                    g_vars[g_varN].name[len] = 0;
                    g_vars[g_varN].val = neg ? -v : v;
                    g_varN++;
                }
            }
        }
        p = (*e) ? e + 1 : e;
    }
}
// 解析 '= 数值' 或 '= @变量'
static bool ParseValToken(const char* d, int* out) {
    while (*d == ' ' || *d == '\t') d++;
    if (*d == '@') {
        const char* n = d + 1; const char* ne = n;
        while ((*ne >= 'a' && *ne <= 'z') || (*ne >= 'A' && *ne <= 'Z') ||
               (*ne >= '0' && *ne <= '9') || *ne == '_') ne++;
        for (int i = 0; i < g_varN; i++) {
            if (strlen(g_vars[i].name) == (size_t)(ne - n) &&
                _strnicmp(g_vars[i].name, n, (size_t)(ne - n)) == 0) { *out = g_vars[i].val; return true; }
        }
        return false;
    }
    bool neg = false;
    if (*d == '-') { neg = true; d++; }
    int v = 0; bool any = false;
    while (*d >= '0' && *d <= '9') { v = v * 10 + (*d - '0'); d++; any = true; }
    if (!any) return false;
    *out = neg ? -v : v;
    return true;
}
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
    CollectVars(buf);
    char cur[72] = {0};
    char* p = buf;
    while (*p) {
        char* e = p; while (*e && *e != '\n') e++;
        char save = *e; *e = 0;
        char* line = p;
        while (*line == ' ' || *line == '\t') line++;
        // 跳过 UTF-8 BOM（带 BOM 的文件第一行国策否则会漏）
        if ((unsigned char)line[0] == 0xEF && (unsigned char)line[1] == 0xBB &&
            (unsigned char)line[2] == 0xBF) line += 3;
        if (_strnicmp(line, "civic_", 6) == 0) {
            char* q = line + 6; char* idend = q;
            while ((*idend >= 'a' && *idend <= 'z') || (*idend >= 'A' && *idend <= 'Z') ||
                   (*idend >= '0' && *idend <= '9') || *idend == '_') idend++;
            size_t len = (size_t)(idend - line);
            if (len > 0 && len < 71) {
                memcpy(cur, line, len); cur[len] = 0;
                // 每个国策都进表（默认 0 点）：绝大多数国策本来就不加国策点数，
                // 这样查表时能区分「知道这个国策、它 0 点」和「表里真没有」。
                // 只在没出现过时插入：mod 常在另一个文件里重定义同名国策，
                // 直接 AddCivic(cur,0) 会把前面读到的点数清零。
                AddCivic(cur, 0);   // 与游戏一致：重定义=整份替换
            }
        }
        if (strstr(line, "country_government_civic_points_add")) {
            char* eq = strchr(line, '=');
            int v = 0;
            if (eq && cur[0] && ParseValToken(eq + 1, &v)) AddCivic(cur, v);
        }
        *e = save;
        p = (*e) ? e + 1 : e;
    }
    HeapFree(GetProcessHeap(), 0, buf);
}
static void ScanCivicDirImpl(const WCHAR* dir, int depth);
static void ScanCivicDir(const WCHAR* dir) { ScanCivicDirImpl(dir, 0); }
// 递归：国策目录下常有子目录，mod 更常见；只往下 3 层，防止扫飞
static void ScanCivicDirImpl(const WCHAR* dir, int depth) {
    WCHAR pat[MAX_PATH];
    wsprintfW(pat, L"%ls\\*.txt", dir);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            WCHAR full[MAX_PATH];
            wsprintfW(full, L"%ls\\%ls", dir, fd.cFileName);
            ParseCivicFile(full);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (depth >= 3) return;
    WCHAR patd[MAX_PATH];
    wsprintfW(patd, L"%ls\\*", dir);
    HANDLE hd = FindFirstFileW(patd, &fd);
    if (hd == INVALID_HANDLE_VALUE) return;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (fd.cFileName[0] == L'.') continue;
        WCHAR sub[MAX_PATH];
        wsprintfW(sub, L"%ls\\%ls", dir, fd.cFileName);
        ScanCivicDirImpl(sub, depth + 1);
    } while (FindNextFileW(hd, &fd));
    FindClose(hd);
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
// ===== 建表规则（2026-12-10 主人拍定：文件名优先，同名才比加载顺序）=====
// 做法：先把「原版 + dlc_load.json 里启用的 mod」下所有 civics 的 .txt 收集成清单，
//   每条记 (文件名, 所属 mod 的加载序号)；按「文件名 UTF-8 字节序 → 加载序号」排序；
//   再按顺序解析，同名国策后解析者覆盖（与游戏整份替换语义一致）。
struct CivicFile { WCHAR path[MAX_PATH]; char name[96]; int rank; };
static CivicFile* g_files = nullptr;
static int g_fileN = 0, g_fileCap = 0;
static bool ReadWholeFile(const WCHAR* path, char** out, DWORD* outSize) {
    *out = nullptr; *outSize = 0;
    HANDLE fh = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (fh == INVALID_HANDLE_VALUE) return false;
    DWORD sz = GetFileSize(fh, nullptr);
    if (sz == 0 || sz > (4u << 20)) { CloseHandle(fh); return false; }
    char* b = (char*)HeapAlloc(GetProcessHeap(), 0, sz + 1);
    if (!b) { CloseHandle(fh); return false; }
    DWORD rd = 0; ReadFile(fh, b, sz, &rd, nullptr); b[rd] = 0; CloseHandle(fh);
    *out = b; *outSize = rd; return true;
}
static void AddCivicFile(const WCHAR* full, const WCHAR* fname, int rank) {
    if (g_fileN >= g_fileCap) {
        int ncap = g_fileCap ? g_fileCap * 2 : 1024;
        if (ncap > 32768) return;
        CivicFile* nb = (CivicFile*)HeapAlloc(GetProcessHeap(), 0, sizeof(CivicFile) * ncap);
        if (!nb) return;
        if (g_files) {
            memcpy(nb, g_files, sizeof(CivicFile) * g_fileN);
            HeapFree(GetProcessHeap(), 0, g_files);
        }
        g_files = nb; g_fileCap = ncap;
    }
    CivicFile* f = &g_files[g_fileN];
    wcscpy_s(f->path, MAX_PATH, full);
    int n = 0;
    for (int i = 0; fname[i] && n < 95; i++) f->name[n++] = (char)fname[i];
    f->name[n] = 0;
    f->rank = rank;
    g_fileN++;
}
static void CollectCivicFiles(const WCHAR* dir, int rank, int depth) {
    WCHAR pat[MAX_PATH];
    wsprintfW(pat, L"%ls\\*.txt", dir);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(pat, &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            WCHAR full[MAX_PATH];
            wsprintfW(full, L"%ls\\%ls", dir, fd.cFileName);
            AddCivicFile(full, fd.cFileName, rank);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (depth >= 3) return;
    WCHAR patd[MAX_PATH];
    wsprintfW(patd, L"%ls\\*", dir);
    HANDLE hd = FindFirstFileW(patd, &fd);
    if (hd == INVALID_HANDLE_VALUE) return;
    do {
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (fd.cFileName[0] == L'.') continue;
        WCHAR sub[MAX_PATH];
        wsprintfW(sub, L"%ls\\%ls", dir, fd.cFileName);
        CollectCivicFiles(sub, rank, depth + 1);
    } while (FindNextFileW(hd, &fd));
    FindClose(hd);
}
static int CmpCivicFile(const CivicFile* x, const CivicFile* y) {
    int c = strcmp(x->name, y->name);
    if (c) return c;
    return x->rank - y->rank;
}
// 手写归并排序（不用 qsort：/MT CRT 的 qsort 会做参数校验，计数被写坏会 fastfail）
static void SortCivicFiles() {
    if (g_fileN < 2) return;
    CivicFile* tmp = (CivicFile*)HeapAlloc(GetProcessHeap(), 0, sizeof(CivicFile) * g_fileN);
    if (!tmp) return;
    for (int width = 1; width < g_fileN; width *= 2) {
        for (int i = 0; i < g_fileN; i += width * 2) {
            int l = i, m = i + width, r = i + width * 2;
            if (m > g_fileN) m = g_fileN;
            if (r > g_fileN) r = g_fileN;
            int li = l, ri = m, k = l;
            while (li < m && ri < r) {
                if (CmpCivicFile(&g_files[li], &g_files[ri]) <= 0) tmp[k++] = g_files[li++];
                else tmp[k++] = g_files[ri++];
            }
            while (li < m) tmp[k++] = g_files[li++];
            while (ri < r) tmp[k++] = g_files[ri++];
        }
        memcpy(g_files, tmp, sizeof(CivicFile) * g_fileN);
    }
    HeapFree(GetProcessHeap(), 0, tmp);
}
static WCHAR g_userDir[512] = { 0 };
static void ScanOneModPath(const char* utf8Path, int rank) {
    WCHAR wp[1024]; int n = 0;
    for (int i = 0; utf8Path[i] && n < 1000; i++) wp[n++] = (WCHAR)utf8Path[i];
    wp[n] = 0;
    // 本地 mod 的 path="mod/xxx" 是相对「用户数据目录」的，必须补全
    WCHAR full[1600];
    if (wp[0] && wp[1] != L':' && wp[0] != L'\\' && g_userDir[0])
        wsprintfW(full, L"%ls\\%ls", g_userDir, wp);
    else
        wcscpy_s(full, 1600, wp);
    WCHAR civ[1700]; wsprintfW(civ, L"%ls\\common\\governments\\civics", full);
    CollectCivicFiles(civ, rank, 0);
}
static void ScanLocalModFile(const WCHAR* modDir, const char* modFileName, int rank) {
    WCHAR full[1024]; int n = 0;
    for (int i = 0; modFileName[i] && n < 900; i++) full[n++] = (WCHAR)modFileName[i];
    full[n] = 0;
    WCHAR path[1200]; wsprintfW(path, L"%ls\\%ls", modDir, full);
    char* b = nullptr; DWORD sz = 0;
    if (!ReadWholeFile(path, &b, &sz)) return;
    char* p = strstr(b, "path");
    while (p) {
        char* q = strchr(p, '='); if (!q) break;
        q++;
        while (*q == ' ' || *q == '\t' || *q == '"') q++;
        char* e = q;
        while (*e && *e != '"' && *e != '\r' && *e != '\n') e++;
        if (e > q) { char sv = *e; *e = 0; ScanOneModPath(q, rank); *e = sv; }
        p = strstr(e, "path");
    }
    HeapFree(GetProcessHeap(), 0, b);
}
static void LoadCivicTables() {
    if (!g_cp) {
        g_cp = (CivicPoint*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(CivicPoint) * CIVIC_MAX);
        if (!g_cp) return;
    }
    WCHAR exe[MAX_PATH]; GetModuleFileNameW(nullptr, exe, MAX_PATH);
    WCHAR* slash = wcsrchr(exe, L'\\'); if (!slash) return; *slash = 0;
    WCHAR dir[MAX_PATH];
    wsprintfW(dir, L"%ls\\common\\governments\\civics", exe);
    CollectCivicFiles(dir, 0, 0);          // 原版 rank=0

    WCHAR wsRoot[MAX_PATH] = {0};
    {
        WCHAR ws[MAX_PATH] = {0};
        wcscpy_s(ws, exe);
        WCHAR* pp = wcsstr(ws, L"\\steamapps\\common\\");
        if (pp) { *pp = 0; wcscat_s(ws, L"\\steamapps\\workshop\\content\\281990"); wcscpy_s(wsRoot, ws); }
    }
    WCHAR doc[512] = {0};
    {
        WCHAR up[512];
        if (GetEnvironmentVariableW(L"USERPROFILE", up, 512) > 0) {
            wsprintfW(doc, L"%ls\\Documents\\Paradox Interactive\\Stellaris\\mod", up);
            wsprintfW(g_userDir, L"%ls\\Documents\\Paradox Interactive\\Stellaris", up);
        }
    }
    WCHAR dlc[1024] = {0};
    {
        WCHAR up[512];
        if (GetEnvironmentVariableW(L"USERPROFILE", up, 512) > 0)
            wsprintfW(dlc, L"%ls\\Documents\\Paradox Interactive\\Stellaris\\dlc_load.json", up);
    }
    char* j = nullptr; DWORD jsz = 0; int mods = 0;
    if (dlc[0] && ReadWholeFile(dlc, &j, &jsz)) {
        char* arr = strstr(j, "\"enabled_mods\"");
        char* end = arr ? strchr(arr, ']') : nullptr;
        if (arr && end) {
            char* p = arr;
            while ((p = strchr(p, '"')) != nullptr && p < end) {
                char* q = strchr(p + 1, '"');
                if (!q || q > end) break;
                char name[512]; int n = 0;
                for (char* t = p + 1; t < q && n < 500; t++) name[n++] = *t;
                name[n] = 0;
                char* entry = name;
                if (strncmp(entry, "mod/", 4) == 0 || strncmp(entry, "mod\\", 4) == 0) entry += 4;
                mods++;
                if (strncmp(entry, "ugc_", 4) == 0) {
                    char id[32]; int m = 0;
                    for (int i = 4; entry[i] && entry[i] != '.' && m < 30; i++) id[m++] = entry[i];
                    id[m] = 0;
                    if (wsRoot[0] && id[0]) {
                        WCHAR wid[64]; int k = 0;
                        for (int i = 0; id[i] && k < 60; i++) wid[k++] = (WCHAR)id[i];
                        wid[k] = 0;
                        WCHAR civ[MAX_PATH];
                        wsprintfW(civ, L"%ls\\%ls\\common\\governments\\civics", wsRoot, wid);
                        CollectCivicFiles(civ, mods, 0);
                    }
                } else if (doc[0] && entry[0]) {
                    ScanLocalModFile(doc, entry, mods);
                }
                p = q + 1;
            }
        }
        HeapFree(GetProcessHeap(), 0, j);
    }
    if (mods == 0) {
        // 兜底：读不到 dlc_load.json 就全量扫（rank 都给 0，退化成按文件名排序）
        if (wsRoot[0]) {
            WCHAR pat[MAX_PATH]; wsprintfW(pat, L"%ls\\*", wsRoot);
            WIN32_FIND_DATAW fd; HANDLE h = FindFirstFileW(pat, &fd);
            if (h != INVALID_HANDLE_VALUE) {
                do {
                    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
                    if (fd.cFileName[0] == L'.') continue;
                    WCHAR civ[MAX_PATH];
                    wsprintfW(civ, L"%ls\\%ls\\common\\governments\\civics", wsRoot, fd.cFileName);
                    CollectCivicFiles(civ, 0, 0);
                } while (FindNextFileW(h, &fd));
                FindClose(h);
            }
        }
        LOGW(L"国策表顺序: dlc_load.json 不可用，退回全量扫描");
    }
    SortCivicFiles();
    LOGW(L"国策表顺序: 收集到 %d 个 civics 文件（原版 + %d 个启用 mod），按文件名排序后解析", g_fileN, mods);
    for (int i = 0; i < g_fileN; i++) ParseCivicFile(g_files[i].path);
    if (g_files) { HeapFree(GetProcessHeap(), 0, g_files); g_files = nullptr; g_fileN = g_fileCap = 0; }
    SortCivicTable();

    {
        int pos = 0;
        for (int i = 0; i < g_cpN; i++) if (g_cp[i].val != 0) pos++;
        LOGW(L"国策点数表: %d 条（有点数的 %d 条）", g_cpN, pos);
    }
}
// 待选列表 civics 的 points_add 之和
// v1.0.13：记住「真正的待选列表对象」。
// 之前用 a == g_winObj 判定失败（sameWin=0）——点击回调拿到的对象和刷新回调的 self 不是同一个指针，
// 所以改成让列表自己说话：见过它 cnt>0，之后 cnt=0 才算「真的清空」。
static volatile PVOID g_knownLst = nullptr;
// 运行时值 vs 文件表值 不一致时记一条（最多 20 条），用来核对方案 B 是否生效
static void LogValDiff(const char* id, int rt, int ft) {
    static int s_n = 0;
    if (s_n >= 20) return;
    s_n++;
    LOGW(L"点数取值不一致: %S 运行时=%d 文件表=%d（以运行时为准）", id, rt, ft);
}

static int g_probeN = 0;
static void LogCvAddr(const char* id, void* cv) {
    static int n = 0;
    if (n >= 6) return;
    n++;
    LOGW(L"对象地址: %S cv=%p (cv+0x5B8=%p)", id, cv, (void*)((BYTE*)cv + 0x5B8));
}
static int SumPending(BYTE* win) {
    if (!win || !g_cp) return -1;
    int sum = 0;
    __try {
        // 4.6.2 数据源（由点击处理 0x16EF080 反汇编证实）：
        //   win+0x88 = 待选列表对象；+0x260 = 指针数组；+0x26C = 条数
        BYTE* lst = *(BYTE**)(win + 0x88);
        if (!lst) return -1;
        BYTE** arr = *(BYTE***)(lst + 0x260);
        int cnt = *(int*)(lst + 0x26C);
        // v1.0.12：cnt==0 是「一个都没选」的合法状态（取消掉最后一个国策时会走到这里），
        // 必须返回 0 而不是 -1，否则「取消后上限回落」永远不触发。
        // 但空列表也可能是点到了别的控件：调用方还会用 a==g_winObj 再判一次，双保险。
        if (cnt == 0) return (lst == (BYTE*)g_knownLst && g_knownLst) ? 0 : -1;
        if (cnt < 0 || cnt > 64 || !arr) return -1;
        g_knownLst = lst;                      // 见过「有内容」的列表，记下来
        for (int i = 0; i < cnt; i++) {
            BYTE* cv = arr[i];
            if (!cv) continue;
            const char* idp = *(const char**)(cv + 0x20);   // +0x20 是字符串指针
            char id[72];
            // ★ 不再直接拿游戏指针去 strcmp：无限长的垃圾串会让点击线程卡死
            if (!SafeId(idp, id, sizeof(id))) {
                Trace("bad_id", (long long)cv, (long long)idp);
                continue;
            }
            // 2026-12-10：先沿用文件表（可用），同时采样探针，找运行时点数字段的真实偏移。
            // arr[i] 疑似是「包装对象」，真正的 civic 指针可能在 [cv+0]。
            int pv = LookupCivic(id);
            if (pv == 0 && !IsKnownCivic(id)) LogMissing(id);
            // ★ 顺着指针往下找（只读，全部 VirtualQuery 校验 + SEH 兜底）
            if (pv > 0 && g_probeN < 2) {
                int nPtr = 0, nHit = 0;
                __try {
                    for (int po = 0; po <= 0x80; po += 8) {
                        unsigned long long q = *(unsigned long long*)(cv + po);
                        if (q < 0x10000ULL || q > 0x7FFFFFFFFFFFULL) continue;
                        MEMORY_BASIC_INFORMATION mbi;
                        if (!VirtualQuery((LPCVOID)(uintptr_t)q, &mbi, sizeof(mbi))) continue;
                        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))) continue;
                        BYTE* sub = (BYTE*)(uintptr_t)q;
                        nPtr++;
                        // 第一层：0x1000
                        for (int so = 0; so <= 0x1000 && nHit < 6; so += 4) {
                            int v = *(int*)(sub + so);
                            float f = *(float*)(sub + so);
                            if (v == pv || (long long)v == (long long)pv * 100000LL ||
                                (f > (float)pv - 0.001f && f < (float)pv + 0.001f)) {
                                LOGW(L"跟随命中: %S cv+0x%X -> %p +0x%X = %d (表=%d)", id, po, (void*)sub, so, v, pv);
                                nHit++;
                            }
                        }
                        // 第二层：从 sub 里的指针再进去 0x400
                        for (int qo = 0; qo <= 0x80 && nHit < 6; qo += 8) {
                            unsigned long long q2 = *(unsigned long long*)(sub + qo);
                            if (q2 < 0x10000ULL || q2 > 0x7FFFFFFFFFFFULL) continue;
                            MEMORY_BASIC_INFORMATION m2;
                            if (!VirtualQuery((LPCVOID)(uintptr_t)q2, &m2, sizeof(m2))) continue;
                            if (m2.State != MEM_COMMIT || (m2.Protect & (PAGE_NOACCESS | PAGE_GUARD))) continue;
                            BYTE* sub2 = (BYTE*)(uintptr_t)q2;
                            for (int so2 = 0; so2 <= 0x400 && nHit < 6; so2 += 4) {
                                int v = *(int*)(sub2 + so2);
                                float f = *(float*)(sub2 + so2);
                                if (v == pv || (long long)v == (long long)pv * 100000LL ||
                                    (f > (float)pv - 0.001f && f < (float)pv + 0.001f)) {
                                    LOGW(L"跟随二层: %S cv+0x%X -> %p +0x%X -> %p +0x%X = %d (表=%d)",
                                         id, po, (void*)sub, qo, (void*)sub2, so2, v, pv);
                                    nHit++;
                                }
                            }
                        }
                    }
                } __except (EXCEPTION_EXECUTE_HANDLER) {
                    LOGW(L"跟随探针: %S 读取异常已吞掉（已查 %d 根指针）", id, nPtr);
                }
                LOGW(L"跟随探针: %S 表=%d 查了 %d 根指针，命中 %d 处", id, pv, nPtr, nHit);
                g_probeN++;
            }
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
        // ⛔ v1.0.7 起不再调 TryArm254：它会给所有线程写调试寄存器（SetThreadContext），
        //    在 UI 刷新回调里做这件事本身就是死锁/卡死的来源，而且它只服务反向工程，不影响功能。
        // ⛔ 也不再在这里调 GetPlayerCountry()：刷新回调可能持有 UI 锁，重入会卡死。
        if (0 && !g_baseReady && g_winCalls <= 8) {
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
    // ⛔ v1.0.9：整套「硬件断点 / guard 页」诊断已停用。
    //    2026-12-06 另一台机器的日志证据：同一秒内 60 次 HWBP 命中、每条写 15 行日志，
    //    游戏卡死在 UI 线程上。这段代码只服务反向工程，与功能无关，永久关闭。
    if (p) { /* 只做一件事：什么都不做，交给后面的处理器 */ }
    if (0 && p->ExceptionRecord->ExceptionCode == 0x80000004UL) {   // STATUS_SINGLE_STEP = 硬件断点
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
// ================= 上限 getter 内联钩子（手写，不依赖 MinHook、不写缓存） =================
// 目标：0x7EE990  mov r8d,[rcx+0x364c] / xor r10d,r10d / mov eax,r10d / test r8d,r8d
//   0..6   41 8B 81 4C 36 00 00   (7B)
//   7..9   45 33 D2               (3B)
//   10..12 44 89 D0               (3B)
//   13..15 45 85 C0               (3B)  ← 共 16B，正好是完整指令边界
// 用 14 字节绝对 jmp（FF 25 00000000 + 8B 地址）覆盖入口，跳板 = 原 16B + 跳回 +0x10。
// 这样「显示值」由我们直接决定，完全不需要缓存里存在 tag 0x11F，也就不存在容量问题。
static BYTE* g_getStub = nullptr;          // 跳板（可执行）
static int* g_getBase = nullptr;           // getter 里的全局基数（add edx,[rip+0x2b5efde]）
static volatile LONG64 g_getTick = 0;      // 最近一次点击的时间
static volatile LONG   g_getSum  = -1;     // 要覆盖成的点数小计（-1 = 不干预）
static void*           g_getCtry = nullptr;
// v1.0.8：国家指针从 getter 的第一参数顺手记下来。
// 以前点击钩子里调 GetPlayerCountry() 去问引擎，在 UI 回调里重入引擎会死锁（点「改革政府」卡死）。
static volatile PVOID  g_seenCountry = nullptr;
static int __fastcall GetterOverride(void* country) {
    if (country) g_seenCountry = country;
    __try {
        LONG sum = g_getSum;
        LONG64 t = g_getTick;
        if (sum >= 0 && sum <= 20000 && g_getBase && country && country == g_getCtry && t) {   // v1.0.15：不再用 10 秒窗口——窗口开着就一直生效，只有 sum==0（清空）才归还
            int baseV = *g_getBase;
            // 基数必须像正常值（0..1000）；不像就完全不干预，交回原函数
            if (baseV >= 0 && baseV <= 1000) {
                Trace("getter_hit", (long long)country, baseV + (int)sum);
                return baseV + (int)sum;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
    return g_getStub ? ((int(__fastcall*)(void*))(void*)g_getStub)(country) : 0;
}
static bool InstallGetterHook() {
    BYTE* fn = (BYTE*)AT(RVA_GET_TOTAL);
    if (!fn) return false;
    g_getBase = (int*)AT(0x335ABD8ULL);   // 4.6.2: add edx,[rip+0x2b6878a]
    g_getStub = (BYTE*)VirtualAlloc(nullptr, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!g_getStub) return false;
    memcpy(g_getStub, fn, 16);                       // 原 16 字节（完整指令边界）
    g_getStub[16] = 0xFF; g_getStub[17] = 0x25;      // jmp qword ptr [rip+0]
    g_getStub[18] = 0; g_getStub[19] = 0; g_getStub[20] = 0; g_getStub[21] = 0;
    *(void**)(g_getStub + 22) = fn + 16;             // 回到原函数 +0x10
    DWORD old = 0;
    if (!VirtualProtect(fn, 16, PAGE_EXECUTE_READWRITE, &old)) return false;
    fn[0] = 0xFF; fn[1] = 0x25;                      // 入口：jmp qword ptr [rip+0]
    fn[2] = 0; fn[3] = 0; fn[4] = 0; fn[5] = 0;
    *(void**)(fn + 6) = (void*)&GetterOverride;
    VirtualProtect(fn, 16, old, &old);
    FlushInstructionCache(GetCurrentProcess(), fn, 16);
    return true;
}
// ---- 点击回调探针：窗口方法 0x0 ----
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
    Trace("toggle_in", (long long)a, n);
    g_hookEnter = (LONG64)GetTickCount64();
    g_hookTag   = (PVOID)"toggle";
    if (g_verbose && n <= 3) {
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
    Trace("toggle_out", (long long)ret, 0);
    if (g_cp) {
        int sum = SumPending((BYTE*)a);
        if (g_dumpPending) {
            static LONG s_n = 0;
            LONG dn = InterlockedIncrement(&s_n);
            if (dn <= 40) {
                __try {
                    BYTE* L = *(BYTE**)((BYTE*)a + 0x88);
                    if (!L) { LOGW(L"[dump %d] lst=null", (int)dn); }
                    else {
                        int c26C = *(int*)(L + 0x26C);
                        void* p260 = *(void**)(L + 0x260);
                        int w254 = *(int*)(L + 0x254), w258 = *(int*)(L + 0x258);
                        int w264 = *(int*)(L + 0x264), w270 = *(int*)(L + 0x270);
                        int w274 = *(int*)(L + 0x274), w278 = *(int*)(L + 0x278), w27C = *(int*)(L + 0x27C);
                        LOGW(L"[dump %d] lst=%p cnt26C=%d arr260=%p | 254=%d 258=%d 264=%d 270=%d 274=%d 278=%d 27C=%d sum=%d",
                             (int)dn, (void*)L, c26C, p260, w254, w258, w264, w270, w274, w278, w27C, sum);
                        BYTE** arr = (BYTE**)p260;
                        if (arr && c26C > 0 && c26C <= 200) {
                            for (int i = 0; i < c26C && i < 12; i++) {
                                BYTE* cv = arr[i];
                                if (!cv) continue;
                                char id[72]; const char* ip = *(const char**)(cv + 0x20);
                                bool ok = SafeId(ip, id, sizeof(id));
                                LOGW(L"[dump %d]  #%d %p id=%S cost80=%d  d0=%08X d4=%08X d8=%08X dC=%08X",
                                     (int)dn, i, (void*)cv, ok ? id : "?", *(int*)(cv + 0x80),
                                     *(UINT32*)(cv + 0x00), *(UINT32*)(cv + 0x04),
                                     *(UINT32*)(cv + 0x08), *(UINT32*)(cv + 0x0C));
                            }
                        }
                    }
                } __except (EXCEPTION_EXECUTE_HANDLER) { LOGW(L"[dump %d] 读列表异常", (int)dn); }
            }
        }
        // ★ v1.0.11：sum>=0 就要覆盖（取消勾选会把它降回 0，必须立刻反映到上限）。
        //   安全性靠两点：
        //   ① sum==0 时只在「点的是刷新钩子记下的那个改革政府窗口」才覆盖，
        //      避免在政府页面点别的控件时把数字打成基数；
        //   ② 已经不在点击线程上调 GetPlayerCountry()（v1.0.8 起改用 getter 里缓存的国家指针），
        //      所以在 UI 回调里重入引擎导致卡死的那条路已经不存在。
        // SumPending 已经做完判定：>0 = 窗口里选了东西；==0 = 是真清空（同一个已知列表）；-1 = 不是这个窗口
        if (sum >= 0) {
            // ★ v1.0.3：不再写「缓存」——改成把值交给 getter 钩子直接返回。
            //   写缓存要求 tag 0x11F 已存在或还有空位，天生不具备绝对稳定性；
            //   getter 钩子在返回值上覆盖，跟缓存有没有项、有没有容量完全无关。
            void* ctry = (void*)g_seenCountry;   // v1.0.8：不再在点击线程上重入引擎
            g_getCtry = ctry;
            g_getSum = sum;
            g_getTick = GetTickCount64();
            Trace("sum_set", sum, (long long)ctry);
            LOGW(L"getter 覆盖: 待选和=%d ⇒ 显示 %d（基数另加）", sum, sum);
            // 同步窗口自己的显示副本（+0x270 疑似上限，+0x274 疑似已用）
            BYTE* win = g_verbose ? (BYTE*)a : nullptr;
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
                        void* ctry = (void*)g_seenCountry;
                        if (ctry) ScanRegion(L"ctry", (BYTE*)ctry, -0x40, 0x400);
                    }
                } __except (EXCEPTION_EXECUTE_HANDLER) { LOGW(L"窗口字段读写异常"); }
            }
        }
    }
    g_hookEnter = 0;
    g_hookTag = nullptr;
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
    // 崩溃取证：先挂 VEH 再装任何钩子。偶发崩溃没法复现，就让它死前把 trace 落到盘上。
    if (!AddVectoredExceptionHandler(1, CrashHandler)) LogW(L"[CRASH] VEH 挂载失败");
    else LogW(L"[CRASH] VEH 已挂载（崩溃时会写 [CRASH] 段到本日志）");
    if (g_selftestCrash) {
        Trace("selftest_before", 1, 2);
        LogW(L"[CRASH] 自测：即将主动抛出 0xC0000409");
        ULONG_PTR info[1] = { 5 };
        RaiseException(0xC0000409, 0, 1, info);
    }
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
    // ★ v1.0.3：上限 getter 改用手写内联钩子（不再走 MinHook、不再写缓存）
    if (g_noGetterHook) { LOGW(L"M5 上限 getter 钩子 = 已按 ini 关闭（disable_getter_hook=1，功能不可用，仅排障）"); }
    bool ok2 = g_noGetterHook ? false : InstallGetterHook();
    int baseV = -12345;
    __try { if (g_getBase) baseV = *g_getBase; } __except (EXCEPTION_EXECUTE_HANDLER) {}
    LOGW(L"M5 上限 getter 内联钩子 = %s  跳板=%p 基数槽=%p 基数=%d",
         ok2 ? L"成功" : L"失败", (void*)g_getStub, (void*)g_getBase, baseV);
    // 窗口刷新钩子：抓「待选国策列表」所在的对象
    MH_STATUS st2 = MH_CreateHook((LPVOID)AT(0x016EE1C0ULL), (LPVOID)&HookWinRefresh,
                                  (LPVOID*)&g_winTramp);
    LOGW(L"MH_CreateHook(窗口刷新) = %d tramp=%p", (int)st2, (void*)g_winTramp);
    if (st2 == MH_OK) st2 = MH_EnableHook((LPVOID)AT(0x016EE1C0ULL));
    LOGW(L"M6 窗口钩子 = %s (status=%d)", (st2 == MH_OK) ? L"成功" : L"失败", (int)st2);
    LoadCivicTables();
    // InstallProbes();  // 诊断用，已撤
    if (g_noToggleHook) {
        LOGW(L"点击回调钩子 = 已按 ini 关闭（disable_toggle_hook=1，仅排障）");
    } else {
        MH_STATUS s3 = MH_CreateHook((LPVOID)AT(0x016ECA50ULL), (LPVOID)&HookToggle, (LPVOID*)&g_tgTramp);
        LOGW(L"点击回调钩子 0x16ECA50 create=%d tramp=%p", (int)s3, (void*)g_tgTramp);
        if (s3 == MH_OK) MH_EnableHook((LPVOID)AT(0x016ECA50ULL));
    }
    // InstallVtProbes();
    for (;;) {
        Sleep(10000);
        // 卡死取证：卡死不会产生 WER 报告，只能靠钩子自报。
        {
            LONG64 t0 = g_hookEnter;
            if (t0) {
                ULONGLONG el = GetTickCount64() - (ULONGLONG)t0;
                if (el > 5000) {
                    static volatile ULONGLONG s_lastWarn = 0;
                    ULONGLONG now = GetTickCount64();
                    if (now - s_lastWarn > 30000) {
                        s_lastWarn = now;
                        LOGW(L"[HANG] 已在钩子 %S 内停留 %llu ms（点击线程可能死在这里）",
                             g_hookTag ? (const char*)g_hookTag : "?", el);
                    }
                }
            }
        }
        if (0) {   // 诊断循环已停用：每 10s 的 dump/深扫会和游戏线程抢时间、拖慢国策页面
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
                        if (0) ArmGuardOnWindow();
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
        // AddVectoredExceptionHandler(1, VehHandler);   // v1.0.9 起停用：硬件断点/guard 诊断会卡死游戏
        HANDLE h = CreateThread(nullptr, 0, Worker, nullptr, 0, nullptr);
        if (h) CloseHandle(h);
    }
    return TRUE;
}
