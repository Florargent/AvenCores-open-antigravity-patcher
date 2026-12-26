#!/usr/bin/env python3
"""交互式补丁工具（Windows 双击运行；PyInstaller 入口）。

自动探测 Antigravity 的 language_server.exe，菜单提供：
  1 打补丁 / 2 还原 / 3 查状态 / 4 自定义路径 / 0 退出
命令行带参数时直接转交 my_patch.py CLI：
  Open_AG_Patcher_Windows_x64.exe auto check
  Open_AG_Patcher_Windows_x64.exe auto patch --close-app --restart
"""
from __future__ import annotations

import os
import sys

# 兼容源码运行与 PyInstaller 打包
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import my_patch  # noqa: E402


def pause() -> None:
    try:
        input("\n  按回车退出...")
    except (EOFError, KeyboardInterrupt):
        pass


def ask_yes_no(prompt: str, default: bool = True) -> bool:
    suffix = " [Y/n] " if default else " [y/N] "
    try:
        raw = input(prompt + suffix).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return default
    if not raw:
        return default
    return raw in ("y", "yes", "1", "是")


def run_action(action: str, target: str) -> None:
    procs = my_patch.find_app_processes(target)
    locked = my_patch.is_file_locked(target)
    close_app = False
    restart = False

    if procs or locked:
        print(f"\n  [!] 检测到 Antigravity / language_server 正在运行（{len(procs)} 个相关进程），写入前必须关闭。")
        close_app = ask_yes_no("  自动关闭 Antigravity，完成后重新启动？", default=True)
        if not close_app:
            print("  已取消本次操作。你也可以手动完全退出 Antigravity 后重试。")
            return
        restart = True

    try:
        if action == "patch":
            my_patch.patch(target, close_app=close_app, restart=restart)
        else:
            my_patch.restore(target, close_app=close_app, restart=restart)
    except my_patch.PatchError as e:
        print(f"\n  [!] 操作未完成: {e}")
    except PermissionError as e:
        print(f"\n  [!] 权限不足: {e}\n      请右键“以管理员身份运行”本程序后重试。")
    except Exception as e:
        print(f"\n  [!] 未预期错误: {type(e).__name__}: {e}")


def main() -> int:
    # 若带命令行参数，作为 CLI 运行并返回退出码，不进入交互菜单
    if len(sys.argv) > 1:
        return my_patch.main(sys.argv[1:])

    print("=" * 64)
    print("  Open AG Patcher · 自适应鉴权 gate 版")
    print("  基于 larva2333 版本适配改造 · 已验证 Antigravity 2.43.1")
    print("  自适应 disp32 栈偏移（不写死 0x88）+ PE .text 段唯一性校验")
    print("=" * 64)

    target = my_patch.detect_target()

    while True:
        if not target or not os.path.isfile(target):
            print("\n  [!] 未自动找到 Antigravity 的 language_server.exe")
            print("      可输入 4 手动指定 language_server.exe 路径或安装目录。")
            target = ""
        else:
            ver = my_patch.app_version(target)
            st = my_patch.check(target, quiet=True)
            print(f"\n  目标: {target}")
            print(f"  版本: {ver or '未知'}    状态: {st}")

        print("\n  ---- MENU ----")
        print("  1  打补丁 (Patch)")
        print("  2  还原备份 (Restore)")
        print("  3  查看状态 (Status)")
        print("  4  自定义目标路径 (Custom path)")
        print("  0  退出 (Exit)")

        try:
            c = input("\n  选择 > ").strip()
        except (EOFError, KeyboardInterrupt):
            break

        if c == "0":
            break
        elif c in ("1", "2"):
            if not target:
                print("  [!] 请先用选项 4 指定有效的 language_server.exe 路径。")
                continue
            run_action("patch" if c == "1" else "restore", target)
        elif c == "3":
            if target and os.path.isfile(target):
                my_patch.check(target)
            else:
                print("  [!] 目标文件不存在，请先用选项 4 设置路径。")
        elif c == "4":
            try:
                raw = input("  请输入 language_server.exe 完整路径或 Antigravity 安装目录（留空重新自动探测）> ").strip().strip('"').strip("'")
            except (EOFError, KeyboardInterrupt):
                continue
            if not raw:
                target = my_patch.detect_target()
                continue
            cand = raw
            if os.path.isdir(raw):
                cand = os.path.join(raw, "resources", "bin", "language_server.exe")
            if os.path.isfile(cand) and os.path.basename(cand).lower() == "language_server.exe":
                target = os.path.abspath(cand)
                print(f"  [+] 目标已更新: {target}")
            else:
                print(f"  [!] 路径无效或不是 language_server.exe: {cand}")
        else:
            print("  无效选择")

    return 0


if __name__ == "__main__":
    try:
        code = main()
    except Exception as e:
        print(f"\n[!] 程序异常退出: {type(e).__name__}: {e}")
        code = 1
    # 仅交互式运行时暂停，避免带参数 CLI 调用挂起等待输入
    if len(sys.argv) <= 1:
        pause()
    sys.exit(code)
