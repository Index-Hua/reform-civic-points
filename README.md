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
