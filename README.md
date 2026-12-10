# Reform civic points (live) — 群星改革政府·国策点数即时刷新

Stellaris **4.6.1** 的 stl 原生插件（Win32 DLL + MinHook）。

## 它解决什么

原版「改革政府」窗口里勾选/取消国策时，**点数上限不会重算**——界面上的「国民理念选择剩余」
和游戏自己的选择校验，用的都是**打开窗口那一刻**的旧值。要么先点「确认改革」，要么等一天 tick。

本插件让**每次点击国策就立刻重算上限**，和新建国家界面一致：

- 取消「国策大师」 → 剩余立刻变成 **2**
- 再选回来 → 立刻回到 **5000**

## 原理（不用 hook 上限函数）

钩住点击回调 `RVA 0x16E59A0`，读待选国策列表，把每个 civic 的
`country_government_civic_points_add` 加起来，然后把国家修正缓存里 tag `0x11F` 的值
写成 `sum × 100000`。

**基数由游戏自己的 getter 加**，插件不碰——所以界面显示和游戏校验天然一致。

关键结构（4.6.1，详见 `设计说明.md`）：

| 名称 | 位置 |
|---|---|
| 窗口 W | `0x16E7760` 的 rcx |
| 待选列表 L | `[W+0x88]` |
| 数组 / 数量 / 界面总数 | `L+0x260` / `L+0x26C` / `L+0x254`（最后一个只读） |
| civic id | `*(char**)(civic+0x20)` |
| 国家对象 | `*(void**)0x334C990` → `call 0x3029C0` |
| 修正缓存 | `country+0x3640/0x364C/0x3668`，单位 **×100000** |

## 安装

1. 装 [stl 启动器](https://github.com/Yidhar/stellaris-plugins)（本插件只能通过它加载）。
2. `stl plugin install reform-civic-points`（或在启动器「浏览」页里找）。
3. 进游戏 → 帝国 → 政府 → 改革，点任意国策看数字是否随动。

手动安装：把 `stl-plugin.json` + `reform_civic_points.dll` + `defaults/` 解到
`文档\Paradox Interactive\Stellaris\plugins\reform-civic-points\`。

## 配置

`reform_civic_points.ini`

```ini
[main]
enabled=1    ; 0 = 只记日志，不写缓存
```

## 兼容性

- 只认 PE 时间戳 `0x6B07CC2B`（4.6.1）。游戏更新后需要按 `设计说明.md` 第 7 节重新定位 RVA，
  并把这个时间戳加进 manifest。
- 插件自己扫描游戏/工坊/本地 mod 的 `common\governments\civics\*.txt` 建表，
  所以任何给 `country_government_civic_points_add` 的国策都能被正确计入。

## 已知边界

- 只处理「改革政府」窗口；新建国家界面原版本来就会算。
- 关窗不确认时，缓存会保持「待选组合」的值，直到下次确认改革或重开窗口重算（有意为之：保证界面与数据一致）。

## 构建

需要 VS 命令行环境（`vcvars64`）+ MinHook（`third_party/minhook`，MIT）。
`build.bat` 输出 `reform_civic_points.dll`。
**DLL 里不能链接 CRT**（详见手册「群星插件开发实战手册」）。

## 许可

MIT

## v1.0.4 实现机制（2026-12-06 重写）

前一版做法是「往国家修正缓存里写 tag 0x11F」。它有两个无法根治的问题：

1. **tag 不存在时无处可写**：本局没有任何国策提供国策点数时，缓存里根本没有 `0x11F` 这一项；
2. **插入新项不安全**：缓存的容量字段（`+0x3648`）无文档，且「空位」不保证是干净格子，
   实测写进去会把其它修正项写脏（界面出现 `343599` 之类离谱数字）。

现在改成 **直接接管上限 getter（`0x7EE990`）的返回值**：

- 手写 14 字节绝对跳（`FF 25`）覆盖入口，跳板 = 原 16 字节 + 跳回 `+0x10`；
- 插件自己的函数按「最近 10 秒内点过国策 + 国家是玩家 + 数值在合理域」决定是否覆盖；
- 其它情况一律 `return 原函数(country)`，行为与不装插件完全一致；
- **不写任何游戏数据**（除那 14 字节代码补丁与私有跳板），因此：
  - 不需要缓存里有 `0x11F`
  - 不需要容量、不存在写脏别人槽位
  - 与国策来自哪个 MOD、叫什么名字都无关（按 civic 定义里的 `country_government_civic_points_add` 求和）

配置（`config/reform_civic_points.ini`，段名 `[plugin]`）：

```ini
[plugin]
enabled=1        ; 0 = 装钩子但完全不干预
verbose=0        ; 1 = 每次点击打一行日志
```

日志里成功标志：

```
M5 上限 getter 内联钩子 = 成功  跳板=... 基数槽=... 基数=N
getter 覆盖: 待选和=3 ⇒ 显示 3（基数另加）
```
## v1.0.6 —— 崩溃取证 + 去掉 CRT 的 fastfail 路径

背景：2026-12-04 有两次崩溃（WER 报告指名本插件）异常码 `C0000409` / 参数 `5`，
即 `__fastfail(FAST_FAIL_INVALID_ARGUMENT)`，落在静态 CRT 的参数校验里。
cdb 的 `!analyze` 给出 `BUCKET_ID: FAIL_FAST_INVALID_ARG_reform_civic_points+8e7c`。

这一版做了三件事：

1. **不再调用 `qsort` / `strncpy_s`**：改成手写堆排序与有界拷贝。
   `/MT` 静态 CRT 的 `qsort` 会校验 `count × elemSize`，计数一旦被写坏（负数当巨大 size_t）
   就 `_invalid_parameter → __fastfail(5)`，整个游戏秒退且日志空白。自己排没有这条路径。
   验证：反汇编扫描全 `.text`，对 `qsort` / `strncpy_s` 的调用点 = **0**。
2. **崩溃取证通道**：`AddVectoredExceptionHandler` + 64 条环形 trace。
   崩在 `C0000409/0005/001D/00FD/0094/0096` 时，把 `code / 命中模块 / RVA / 参数 / 线程` 与
   最近 16 条操作标记写进 `logs\plugin.log` 的 `[CRASH]` 段，然后照常放行（不掩盖崩溃）。
3. **自检开关**：ini `selftest_crash=1` 会在挂好 VEH 后主动抛一次 `0xC0000409`，
   用来验证取证通道本身（实测日志见下）。平时保持 `0`。

实测（2026-12-06 02:29）：

```
[02:29:12] [CRASH] VEH 已挂载（崩溃时会写 [CRASH] 段到本日志）
[02:29:12] [CRASH] 自测：即将主动抛出 0xC0000409
[02:29:12] [CRASH] code=C0000409 in OTHER +37785369  params=5,0  tid=2352
[02:29:12] [CRASH]   -01 t=0ms tid=2352 selftest_before a=1 b=2
```

（`in OTHER` 是因为异常是 `RaiseException` 从 ntdll 抛出；真崩溃时这里会是 `OURS +RVA`。）

构建产物现在同时归档到 `dist\builds\v1.0.6-<时间戳>\`（dll + pdb + map + stl-plugin.json），
以后再崩可以对着 pdb 直接查到行号——上一版就是因为没留 pdb，两个偏移只能停在函数级。

### 单独复现：`test\harness.exe`（不启动游戏，几秒出结果）

`test\harness.cpp` 把插件里那两条路径（排序 / 字符串）原样抠出来，用同一套 `/MT /O2` 编译，
每个用例单独起进程（崩了不污染其他用例）。`build-harness.bat` 编译，跑法 `harness.exe old|new <case>`。

实测矩阵（2026-12-06）：

| case | 含义 | old（qsort+strncpy_s） | new（v1.0.6） |
|---|---|---|---|
| 0 | `g_cpN = -1` | OK | OK |
| 1 | `g_cpN = INT_MIN` | OK | OK |
| 2 | `g_cpN = 0x7FFFFFFF` | **0xC0000005 越界读** | OK |
| 3 | `g_cpN = 4096` | OK | OK |
| 4 | `g_cpN = 100` | OK | OK |
| 5 | `strncpy_s(dst, 0, src)` | **0xC0000409** | OK |
| 6 | `strncpy_s(dst,72,NULL)` | **0xC0000409 / fastfail(5)** | OK |

**case 6 就是真凶签名**：插件 `AddCivic()` 直接 `strncpy_s(g_cp[g_cpN].id, 72, id, _TRUNCATE)`，
`id` 没查空；一旦游戏给的 civic 名字指针是 NULL（坏数据 / mod 缺 loc / 加载中途），
静态 CRT 判参数非法 → `__fastfail(5)` → 游戏秒退，WER 里正是
`c0000409 / param 5 / 模块 = reform_civic_points.dll`。这解释了“偶发”：取决于数据，不是时间。
`g_cpN` 被写坏时则是 case 2 那条 0xC0000005。

v1.0.6 两条路径都换了（手写堆排序 + 判空的有界拷贝），矩阵里 7 个用例全 OK。

## 1.0.9 → 1.0.13：卡死、以及「取消勾选后上限不回落」

这三件事是连着查出来的，记在这里免得以后再踩。

### 1.0.9 卡死：硬件断点诊断（已永久删除）

另一台机器的日志出现了这个：

```
[03:00:44] M5 上限 getter 内联钩子 = 成功  基数=2
[03:04:50] HWBP #1  Rip=+0x1EE0631  目标=0000000000000000
[03:04:50]    栈00 … 栈13 …          ← 每条命中写 15 行日志
...（同一秒 60 次）
[03:04:50] HWBP #60 …                ← 日志到此结束，游戏卡死
```

原因：反向工程阶段留下的 `TryArm254` 会给所有线程写调试寄存器（`DR7`）监视 `lst+0x254`；
那个字段每帧被写 → 每帧一次单步异常 → 我们的 VEH 里开文件写 15 行 → UI 线程被磁盘 I/O 拖死。
**这段代码与功能无关，1.0.9 起整段移除**（`VehHandler` 短路、不再注册、`ArmGuardOnWindow` 关闭）。

为什么我们本机不复现：武装条件是「`lst+0x254 == 0`」，取决于存档/政体状态，不是机器配置。
我们这边该字段是 9，从来没武装过 —— 日志里一条 `HWBP` 都没有。

### 1.0.11 ~ 1.0.13 取消勾选不回落：三连修

显示公式必须是「基数 + 窗口里当前选中的国策点数之和」。
窗口里取消掉一个已选国策时，它直接从列表里消失（`cnt26C` 2→1），所以：

| 版本 | 错在哪 | 结果 |
|---|---|---|
| 1.0.7~1.0.10 | `if (sum > 0)` 才覆盖，取消到 0 时跳过 | 数字停在旧值 |
| 1.0.12 | `cnt == 0` 被当成「结构不对」返回 -1 | 取消到一个不剩时仍不回落 |
| 1.0.13 | 用 `a == g_winObj` 判断窗口，但点击回调与刷新回调拿到的**不是同一个对象**（日志 `sameWin=0`） | 判定永远为假 |

1.0.13 最终写法：不再依赖窗口指针，改成让**列表自己**证明身份

```cpp
static volatile PVOID g_knownLst;      // 见过「有内容」的列表就记住

if (cnt == 0) return (lst == g_knownLst && g_knownLst) ? 0 : -1;  // 真清空 → 0
if (cnt < 0 || cnt > 64 || !arr) return -1;                       // 结构不对 → 不干预
g_knownLst = lst;                                                 // cnt>0 时记住
```

判定表：

| `SumPending` | 含义 | 动作 |
|---|---|---|
| `> 0` | 窗口里选了东西 | 显示 = 基数 + 该和 |
| `0` | 是那个已知列表、被清空 | 显示 = 基数 + 0（回落） |
| `-1` | 不是这个列表 / 结构不对 | 完全不干预 |

实测日志（1.0.13）：

```
[04:05:57] getter 覆盖: 待选和=0    ⇒ 显示 0
[04:06:03] getter 覆盖: 待选和=4998 ⇒ 显示 4998
[04:06:05] getter 覆盖: 待选和=0    ⇒ 显示 0      ← 取消，立刻回落
```

### 排障开关（默认全 0）

```ini
disable_toggle_hook=1   ; 不挂点击回调 0x16E59A0
disable_getter_hook=1   ; 不装上 getter 钩子（插件等于全关）
dump_pending=1          ; 每次点击打印待选列表结构（最多 40 次）
```

## 注意事项（v1.0.15 起，改动前先读）

- **点数表只认 `dlc_load.json` 里启用的 mod**。没启用却装了 mod 的，游戏里不生效，插件也不该算它。
- **同名国策取"最后解析"的那份**：排序键是 `(文件名 UTF-8 字节序, mod 加载序号)`。想验证覆盖关系，文件名比加载顺序更优先。
- 游戏侧 `country_government_civic_points_add` **只在 `modifier = { }` 内生效**；写在 civic 顶层时插件扫得到、游戏不认。
- 本地 mod 的 `path="mod/xxx"` 是相对 `Documents/Paradox Interactive/Stellaris` 的；插件已按此解析。
- **显示值不要用时间窗口**。v1.0.14 及之前 `GetterOverride` 有 `(GetTickCount64()-t) < 10000`，10 秒后回落成基数 2，已删除。语义应是：窗口里有待选就覆盖，待选清空（sum==0）才归还。
- 不要为了"修显示"去写 `country+0x3440`（真实上限），也不要绕开 reform 窗口路径去覆盖 getter——两者都会污染非改革界面。
- 自测用的临时诊断（`待选逐条`、自检行）**不进发布版**。

## 下次游戏更新时的适配指引

1. `stl status` 看 `exe build`（例如 `0x6B12A621`）。**变了就必须重新对地址**，别指望旧 RVA 还能用。
2. 重找四处（顺序按性价比）：
   - 上限 getter：特征码 `44 8B 81 8C 36 00 00`（`r8d = [country+0x368C]` 开头），改 `RVA_GET_TOTAL`；
   - 基数全局：getter 里 `add edx, [rip+disp]` 指向的那个 int（值为 2），改 `0x335ABD8` 对应的槽；
   - 改革窗口刷新：4.6.2 是 `0x16ED8F0`，钩子装在 `0x16EE1C0`（窗口计算+SetText）；
   - 点击回调：壳 `0x16ECA50` → 本体 `0x16EF080`（用 `.pdata` 对齐函数边界）。
3. 结构偏移（4.6.2 实测，改版后需重新核对）：
   - `win+0x88` 待选列表对象；`+0x260` 指针数组；`+0x26C` 条数；
   - civic 运行对象：`+0x00` vtable、`+0x20` id 字符串指针；
   - country 软定义缓存：`+0x3680` tag 数组、`+0x368C` 条数、`+0x36A8` 值数组（每项 16 字节，单位 ×100000）。
4. 改完**必须自测到"游戏里点了就变、且不会自己回落"**；日志里要有 getter 覆盖行，不接受"应该没问题"。
5. 版本号 + `game.exe_timestamps` 一起加新 build，否则浏览页会把它标成"不兼容"。
