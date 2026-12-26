# Open AG Patcher · 自适应鉴权 Gate 补丁

适配 **Antigravity 2.43.1** 的 Windows 本地补丁工具：修补 `language_server.exe` 中的本地地区资格检查（auth / eligibility gate），解决登录或启动时提示“当前地区不可用 / 账号不符合资格（not currently available in your location）”的问题。

[![Release](https://img.shields.io/github/v/release/Florargent/AvenCores-open-antigravity-patcher?style=flat-square)](https://github.com/Florargent/AvenCores-open-antigravity-patcher/releases/latest)
[![Platform](https://img.shields.io/badge/platform-Windows-1f6feb?style=flat-square)](#下载与使用)
[![License](https://img.shields.io/badge/license-GPL--3.0-d29922?style=flat-square)](LICENSE)

> **作用边界**：本工具只修改本地 `language_server.exe` 的资格判断分支，不修改账号资料或订阅信息。如果 Google 服务端直接对账号返回 HTTP 403/400/500 等权限错误，本地补丁不能替代账号或服务端权限条件。

## 下载与使用

### 方式一：下载成品 EXE（推荐，无需 Python）

1. 前往本仓库的 **[Releases 最新页面](https://github.com/Florargent/AvenCores-open-antigravity-patcher/releases/latest)**。
2. 下载 `Open_AG_Patcher_Windows_x64.exe`。
3. 双击运行，程序会自动探测 Antigravity 安装目录下的 `resources\bin\language_server.exe` 并显示当前版本与补丁状态：

```text
1  打补丁 (Patch)
2  还原备份 (Restore)
3  查看状态 (Status)
4  自定义目标路径 (Custom path)
0  退出 (Exit)
```

- 检测到 Antigravity 正在运行时，菜单会询问是否自动关闭并在完成后重启（直接回车默认确认）。
- 若写入权限不足，右键 EXE 选择“以管理员身份运行”。
- **Antigravity 自动更新会覆盖补丁**：升级后如果再次提示地区不可用，重新运行本工具选择 `1` 打补丁即可。

### 方式二：命令行调用

EXE 与 `my_patch.py` 均支持相同参数：

```bash
# 查看状态
Open_AG_Patcher_Windows_x64.exe auto check

# 打补丁（必要时自动关闭反重力，完成后重启）
Open_AG_Patcher_Windows_x64.exe auto patch --close-app --restart

# 从备份还原
Open_AG_Patcher_Windows_x64.exe auto restore --close-app --restart

# 指定路径（也可传安装目录）
Open_AG_Patcher_Windows_x64.exe "C:\path\to\language_server.exe" patch --close-app --restart
```

使用源码运行时，把命令开头的 `Open_AG_Patcher_Windows_x64.exe` 换成 `python my_patch.py` 即可（核心脚本只用 Python 标准库）。

退出码：`0` 成功（含已处于目标状态），`2` 签名不匹配/不唯一/无有效备份，`3` 写入校验失败（已尝试回滚），`4` 文件被占用且未允许关闭进程。

## 为什么旧版补丁在 2.43.1 上失效

2.41.1 的补丁把鉴权 gate 里的栈槽硬编码为 `[rsp+0x88]`；升级到 **2.43.1** 后编译器重新分配了栈帧，栈槽变为 **`[rsp+0x98]`**（`48 8b 94 24 98 00 00 00`），固定字节签名随之失配。

本版改为**机器码指令结构匹配**，不再为每个小版本追固定偏移：

- 匹配 `cmp byte [rax+8], 0` (`80 78 08 00`) + `je rel8` (`74 ??`) 入口特征；
- 严格校验相邻栈槽写回链：`[rsp+D] → [rax+0x60]`、`[rsp+D+8] → [rax+0x68]`，以及第三槽 `[rsp+D-8] → [rax+0x58]` 的 Go 写屏障序列；
- 只在 PE 可执行节 `.text` 中搜索，排除数据段误命中；
- 同时兼容 `disp32`（2.40+）与短偏移 `disp8`（≤2.39 同族布局）；未补丁与已补丁候选**合计必须恰好命中 1 处**，否则拒绝写入；
- 补丁内容：把前 6 字节 `80 78 08 00 74 ??` 改写为 `c6 40 08 01 90 90`（`mov byte [rax+8], 1` + `nop nop`）。

## 安全与备份机制

- **升级不毁版本**：发现旧 `.agybak` 与当前未补丁二进制不一致时，先把旧备份改名为 `.agybak.stale-<hash>` 归档，再为当前版本生成干净的 `.agybak`（避免升级后“还原”退回旧版二进制）。
- **备份可信才还原**：还原前会校验 `.agybak` 本身确实处于未补丁状态。
- **写入后全量复核**：写入后重新读取文件核对 SHA-256 与字节差异，失败自动回写原始字节。
- **不误判目标**：修复了旧菜单版把 `main.js` 列入候选的问题；版本号直接从 `app.asar` 内的 `package.json` 读取。
- **纯本地运行**：无联网上传、无密钥、无遥测。

## 支持情况与 2.43.1 实测记录

支持目标：**Windows 版 Antigravity 桌面应用的 `language_server.exe`**（PE x86-64）。macOS/Linux 的 Mach-O/ELF 二进制不在本脚本处理范围内。

| Antigravity 版本 | gate 栈槽形式 | 偏移值 | 状态 |
|---|---|---|---|
| ≤ 2.39（同族布局） | `disp8` | 如 `0x58` | 结构兼容（合成测试通过） |
| 2.40.x | `disp32` | `0x90` | 结构兼容（合成测试通过） |
| 2.41.1 / 2.42.x | `disp32` | `0x88` | 结构兼容（合成测试通过） |
| **2.43.1** | `disp32` | **`0x98`** | **本机真实二进制 + 运行日志实测通过** |

2.43.1 实测数据：

| 项 | 值 |
|---|---|
| `language_server.exe` 大小 | `256,059,616` 字节 |
| Gate 文件偏移 | `0x2588002` |
| 原始字节 → 补丁字节 | `80 78 08 00 74 47` → `c6 40 08 01 90 90`（仅 5 字节差异） |
| 原始 SHA-256 | `4983d9bda866057ad119e6635f268eeb1f0a6fa26d7155a703d3ca7b58152674` |
| 补丁后 SHA-256 | `28a9810e69ab25de2b902af3b270c6f7b277fb2acc723a5176a74ef963f8fd66` |

补丁并重启后，运行日志正常出现 `has_token=true`、`Auth succeeded`、`rpc=get_auth_status valid=true`，原先的 `not currently available in your location` 地区资格报错不再出现。

## 从源码运行 / 自行打包

```bash
# 运行离线测试
python test_my_patch.py

# 可选：对真实 language_server.exe 副本跑全量补丁/还原测试（不会修改原文件）
# Windows PowerShell:
# $env:AG_TEST_BINARY="C:\path\to\language_server.exe"; python test_my_patch.py

# 打包单文件 EXE
python -m pip install pyinstaller
python -m PyInstaller --onefile --console --clean --noupx --hidden-import my_patch --name "Open_AG_Patcher_Windows_x64" patcher_app.py
```

推送 `v*` 或纯数字版本号标签（如 `2.43.1`）会触发 `.github/workflows/release.yml`，自动跑测试、打包 EXE 并发布 GitHub Release。

## 目录说明与注意事项

- `my_patch.py`：自适应补丁核心 + 命令行工具
- `patcher_app.py`：双击交互菜单入口（同时兼容 CLI 参数）
- `test_my_patch.py`：离线回归测试
- `.github/workflows/release.yml`：自动测试、打包与发布配置

注意：
- 修改 `language_server.exe` 后，文件原有的 Google Authenticode 数字签名会失效，属于二进制补丁的正常现象。
- 杀毒软件或 SmartScreen 可能对修改后的二进制或 PyInstaller 单文件程序进行提示，请自行审阅源码确认行为。

## 致谢与许可证

- 项目沿用 AvenCores / Open AG Patcher 的本地资格检查补丁思路，核心适配基于 `larva2333/AvenCores-open-antigravity-patcher` 的开源实现改造。
- 本仓库以 [GNU GPL-3.0](LICENSE) 开源。
