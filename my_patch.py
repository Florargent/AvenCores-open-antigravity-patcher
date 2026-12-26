#!/usr/bin/env python3
"""Antigravity language_server 鉴权 gate 自适应补丁（支持 2.43.1 及旧版同族布局）。

原理：定位 auth validator 中 token 装载 gate：
  cmp byte [rax+8], 0        ; 80 78 08 00
  je  <skip>                 ; 74 rel8  （跳过 token 字段写回）
  mov rdx, [rsp+D]           ; 48 8b 94 24 <disp32>   （旧版短偏移为 48 8b 54 24 <disp8>）
  mov [rax+0x60], rdx        ; 48 89 50 60
  mov rdx, [rsp+D+8]         ; ... <D+8>
  mov [rax+0x68], rdx        ; 48 89 50 68

补丁将前 6 字节改为：
  mov byte [rax+8], 1        ; c6 40 08 01
  nop ; nop                  ; 90 90

匹配不写死 D（已验证 2.40 的 0x90、2.41.1/2.42 的 0x88、2.43.1 的 0x98），
而是校验指令边界、相邻栈槽 D / D+8、第三栈槽 D-8 写回关系、je 前向跳转，
并限定候选必须位于 PE 可执行节（.text）内；全文件必须恰好命中一处，否则拒绝写入。

用法:
  python my_patch.py <language_server.exe|auto> check   [--close-app]
  python my_patch.py <language_server.exe|auto> patch   [--close-app] [--restart]
  python my_patch.py <language_server.exe|auto> restore [--close-app] [--restart]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import time
from dataclasses import dataclass

# Windows 管道重定向（如 GitHub Actions）默认可能使用 cp1252，中文输出需显式按 UTF-8 编码
if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        if _stream is not None and hasattr(_stream, "reconfigure"):
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

BAK_EXT = ".agybak"
FIX = b"\xc6\x40\x08\x01\x90\x90"  # 6 bytes: mov byte [rax+8],1 ; nop ; nop
ORIG_HEAD = b"\x80\x78\x08\x00"     # cmp byte [rax+8],0
JE_SHORT = 0x74                      # je rel8


@dataclass(frozen=True)
class GateMatch:
    offset: int
    state: str      # "unpatched" | "patched"
    form: str       # "disp32" | "disp8"
    disp: int       # 栈槽 D

    def start(self) -> int:
        """兼容旧版 find_gate 返回对象的 .start() 调用方式。"""
        return self.offset

    @property
    def label(self) -> str:
        kind = "disp32" if self.form == "disp32" else "short disp8"
        return f"{kind} [rsp+{hex(self.disp)}] @ {hex(self.offset)}"


class PatchError(RuntimeError):
    """可向用户直接展示的补丁/还原错误。"""

    def __init__(self, message: str, code: int = 2):
        super().__init__(message)
        self.code = code


def sha(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def sha_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def executable_ranges(data: bytes) -> list[tuple[int, int, str]]:
    """返回 PE 可执行节的文件偏移区间 [(raw_start, raw_end, name)]。"""
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise PatchError("目标不是有效的 Windows PE 文件（缺少 MZ 头）")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off:pe_off + 4] != b"PE\0\0":
        raise PatchError("目标 PE 头损坏")
    nsec = struct.unpack_from("<H", data, pe_off + 6)[0]
    opt_size = struct.unpack_from("<H", data, pe_off + 20)[0]
    sec_off = pe_off + 24 + opt_size
    ranges: list[tuple[int, int, str]] = []
    for i in range(nsec):
        base = sec_off + i * 40
        if base + 40 > len(data):
            break
        name = data[base:base + 8].rstrip(b"\0").decode("ascii", "ignore")
        _vs, _va, rs, rp = struct.unpack_from("<IIII", data, base + 8)
        chars = struct.unpack_from("<I", data, base + 36)[0]
        if chars & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
            start, end = max(0, rp), min(len(data), rp + rs)
            if end > start:
                ranges.append((start, end, name))
    if not ranges:
        raise PatchError("PE 文件中未找到可执行节，拒绝扫描非代码数据")
    return ranges


def _u32(buf, pos: int) -> int:
    return struct.unpack_from("<I", buf, pos)[0]


def _parse_tail(buf, p: int, limit: int, strict: bool = True) -> tuple[str, int] | None:
    """从 p（第一条 mov rdx,[rsp+D] 的起始位置）解析 token 写回序列。"""
    # disp32 编码：48 8b 94 24 <4B> ; 48 89 50 60 ; 48 8b 94 24 <4B> ; 48 89 50 68
    if p + 24 <= limit and buf[p:p + 4] == b"\x48\x8b\x94\x24":
        d0 = _u32(buf, p + 4)
        if not (8 <= d0 <= 0x10000 and d0 % 8 == 0):
            return None
        if buf[p + 8:p + 12] != b"\x48\x89\x50\x60":
            return None
        second_store = (
            buf[p + 12:p + 16] == b"\x48\x8b\x94\x24"
            and _u32(buf, p + 16) == d0 + 8
            and buf[p + 20:p + 24] == b"\x48\x89\x50\x68"
        )
        if second_store:
            # 再确认同一 24 字节结构的第三个槽 D-8（写入 [rax+0x58]）就在后面
            needle = b"\x48\x8b\xb4\x24" + struct.pack("<I", d0 - 8)
            t = buf.find(needle, p + 24, min(limit, p + 72))
            third_ok = t >= 0 and buf.find(b"\x48\x89\x70\x58", t + 8, min(limit, t + 48)) >= 0
            if third_ok:
                return ("disp32", d0)
        if not strict and 0x20 <= d0 <= 0x2000:
            # 宽松兜底：保留上游原有首条 token 装载特征 + 对齐栈槽范围，仍受唯一性约束
            return ("disp32", d0)
        return None

    # 旧版短栈偏移编码：48 8b 54 24 <d0> ; 48 89 50 60 ; 48 8b 54 24 <d0+8> ; 48 89 50 68
    if p + 18 <= limit and buf[p:p + 4] == b"\x48\x8b\x54\x24":
        d0 = buf[p + 4]
        if d0 < 8 or d0 + 8 >= 256:
            return None
        if (
            buf[p + 5:p + 9] == b"\x48\x89\x50\x60"
            and buf[p + 9:p + 13] == b"\x48\x8b\x54\x24"
            and buf[p + 13] == d0 + 8
            and buf[p + 14:p + 18] == b"\x48\x89\x50\x68"
        ):
            return ("disp8", d0)
    return None


def _scan_gates(data: bytes) -> tuple[list[GateMatch], list[GateMatch]]:
    ranges = executable_ranges(data)
    unpatched: list[GateMatch] = []
    patched: list[GateMatch] = []

    for start, end, _name in ranges:
        pos = start
        while True:
            o = data.find(ORIG_HEAD, pos, end)
            if o < 0 or o + 6 >= end:
                break
            pos = o + 1
            if data[o + 4] != JE_SHORT:
                continue
            rel8 = data[o + 5] if data[o + 5] < 0x80 else data[o + 5] - 256
            if rel8 < 8 or o + 6 + rel8 >= end:
                continue
            parsed = _parse_tail(data, o + 6, end, strict=True)
            if parsed:
                unpatched.append(GateMatch(o, "unpatched", parsed[0], parsed[1]))

        pos = start
        while True:
            o = data.find(FIX, pos, end)
            if o < 0 or o + 6 >= end:
                break
            pos = o + 1
            parsed = _parse_tail(data, o + 6, end, strict=True)
            if parsed:
                patched.append(GateMatch(o, "patched", parsed[0], parsed[1]))

    # 严格三字段匹配不到时，对未补丁候选启用与上游一致的 disp32 单存储兜底
    if not unpatched and not patched:
        for start, end, _name in ranges:
            pos = start
            while True:
                o = data.find(ORIG_HEAD, pos, end)
                if o < 0 or o + 6 >= end:
                    break
                pos = o + 1
                if data[o + 4] != JE_SHORT:
                    continue
                rel8 = data[o + 5] if data[o + 5] < 0x80 else data[o + 5] - 256
                if rel8 < 8 or o + 6 + rel8 >= end:
                    continue
                parsed = _parse_tail(data, o + 6, end, strict=False)
                if parsed:
                    unpatched.append(GateMatch(o, "unpatched", parsed[0], parsed[1]))

    # 按偏移去重
    unpatched = list({m.offset: m for m in sorted(unpatched, key=lambda x: x.offset)}.values())
    patched = list({m.offset: m for m in sorted(patched, key=lambda x: x.offset)}.values())
    return unpatched, patched


def find_gate(data) -> tuple[list[GateMatch], list[GateMatch]]:
    """兼容原项目接口：返回 (未补丁匹配列表, 已补丁匹配列表)。"""
    return _scan_gates(data)


def inspect_bytes(data: bytes) -> dict:
    try:
        sig, pat = _scan_gates(data)
        error = ""
    except PatchError as e:
        sig, pat, error = [], [], str(e)

    if len(sig) == 1 and not pat:
        state = "unpatched"
    elif len(pat) == 1 and not sig:
        state = "patched"
    else:
        state = "unknown"
    return {
        "state": state,
        "unpatched": sig,
        "patched": pat,
        "size": len(data),
        "sha256": sha_bytes(data),
        "error": error,
    }


def check(path: str, quiet: bool = False) -> str:
    try:
        with open(path, "rb") as f:
            data = f.read()
        info = inspect_bytes(data)
    except OSError as e:
        if not quiet:
            print(f"[!] 读取失败: {e}")
        return "unknown"

    sig, pat = info["unpatched"], info["patched"]
    if not quiet:
        ver = app_version(path)
        print(f"[*] 目标: {path}")
        if ver:
            print(f"[*] Antigravity 版本: {ver}")
        print(f"[*] 大小: {info['size']}")
        print(f"[*] sha256: {info['sha256']}")
        print(f"[*] 未补丁 gate 匹配数: {len(sig)}" + (f"  [{sig[0].label}]" if sig else ""))
        print(f"[*] 已补丁 gate 匹配数: {len(pat)}" + (f"  [{pat[0].label}]" if pat else ""))
        if info["error"]:
            print(f"[!] {info['error']}")
        if info["state"] == "unpatched":
            print("[+] 状态: 未补丁，可打")
        elif info["state"] == "patched":
            print("[+] 状态: 已补丁")
        else:
            print("[!] 状态: 签名不唯一/不匹配或已被其他工具改写，拒绝操作")
    return info["state"]


# ---------------------------------------------------------------------------
# 目标发现与版本读取
# ---------------------------------------------------------------------------

def detect_target() -> str:
    """自动探测已安装的 language_server.exe（仅返回真实的二进制路径）。"""
    exe_name = "language_server.exe" if os.name == "nt" else "language_server"
    rel = os.path.join("resources", "bin", exe_name)
    cands: list[str] = []

    la = os.environ.get("LOCALAPPDATA", "")
    if la:
        cands += [
            os.path.join(la, "Programs", "antigravity", rel),
            os.path.join(la, "Programs", "Antigravity IDE", rel),
        ]
    for pf in ("PROGRAMFILES", "PROGRAMFILES(X86)"):
        v = os.environ.get(pf, "")
        if v:
            cands.append(os.path.join(v, "Antigravity", rel))
    which = shutil.which(exe_name)
    if which:
        cands.insert(0, which)

    # 通配常见安装目录名
    import glob
    for root in (la and os.path.join(la, "Programs"), os.environ.get("PROGRAMFILES", "")):
        if root and os.path.isdir(root):
            cands.extend(glob.glob(os.path.join(root, "*ntigravity*", rel)))

    # 运行中的进程路径（最准确，兼容自定义目录安装）
    if os.name == "nt":
        try:
            out = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "(Get-Process language_server -ErrorAction SilentlyContinue).Path"],
                capture_output=True, text=True, timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            ).stdout
            for line in out.splitlines():
                line = line.strip()
                if line and os.path.basename(line).lower() == exe_name.lower():
                    cands.insert(0, line)
        except Exception:
            pass

    # 注册表卸载项中的 InstallLocation
    if os.name == "nt":
        try:
            import winreg
            for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                for sub in (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                            r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"):
                    try:
                        with winreg.OpenKey(hive, sub) as key:
                            count = winreg.QueryInfoKey(key)[0]
                            for i in range(count):
                                try:
                                    with winreg.OpenKey(key, winreg.EnumKey(key, i)) as sk:
                                        disp = str(winreg.QueryValueEx(sk, "DisplayName")[0])
                                        if "antigravity" in disp.lower():
                                            try:
                                                loc = str(winreg.QueryValueEx(sk, "InstallLocation")[0])
                                                if loc:
                                                    cands.append(os.path.join(loc.rstrip("\\/"), rel))
                                            except OSError:
                                                pass
                                except OSError:
                                    continue
                    except OSError:
                        continue
        except Exception:
            pass

    existing = {os.path.normcase(os.path.realpath(p)): os.path.realpath(p)
                for p in cands if p and os.path.isfile(p)}
    ordered = sorted(existing.values(), key=lambda p: os.path.getmtime(p), reverse=True)
    return ordered[0] if ordered else ""


def _read_asar_package_json(asar_path: str) -> dict | None:
    try:
        with open(asar_path, "rb") as f:
            header = f.read(16)
            if len(header) != 16:
                return None
            _pickle_size, header_size, _header_str_size, json_size = struct.unpack("<IIII", header)
            json_bytes = f.read(json_size)
            hdr = json.loads(json_bytes.decode("utf-8"))
            entry = hdr.get("files", {}).get("package.json")
            if not entry or "offset" not in entry or "size" not in entry:
                return None
            payload_offset = 8 + header_size
            f.seek(payload_offset + int(entry["offset"]))
            raw = f.read(int(entry["size"]))
            return json.loads(raw.decode("utf-8"))
    except Exception:
        return None


def app_version(target: str) -> str:
    """读取 language_server 同级 app.asar 内的真实版本号（兼容 ASAR 4 字节对齐）。"""
    if not target or not os.path.isfile(target):
        return ""
    exe_dir = os.path.dirname(os.path.abspath(target))
    res_dir = os.path.dirname(exe_dir)
    install_dir = os.path.dirname(res_dir)

    candidates = [
        os.path.join(res_dir, "app.asar"),
        os.path.join(install_dir, "Contents", "Resources", "app.asar"),
    ]
    for asar in candidates:
        if os.path.isfile(asar):
            pkg = _read_asar_package_json(asar)
            if pkg and pkg.get("version"):
                return str(pkg["version"])

    for pj in (
        os.path.join(res_dir, "app", "package.json"),
        os.path.join(install_dir, "resources", "app", "package.json"),
    ):
        try:
            with open(pj, "r", encoding="utf-8") as f:
                v = json.load(f).get("version")
                if v:
                    return str(v)
        except Exception:
            pass

    if os.name == "nt":
        try:
            import ctypes
            exe_path = os.path.join(install_dir, "Antigravity.exe")
            if not os.path.isfile(exe_path):
                return ""
            size = ctypes.windll.version.GetFileVersionInfoSizeW(exe_path, None)
            if size:
                buf = ctypes.create_string_buffer(size)
                if ctypes.windll.version.GetFileVersionInfoW(exe_path, 0, size, buf):
                    # 通过 PowerShell 读取更稳妥，避免手工解析 VS_FIXEDFILEINFO 语言代码页
                    out = subprocess.run(
                        ["powershell", "-NoProfile", "-Command",
                         f"(Get-Item -LiteralPath '{exe_path}').VersionInfo.ProductVersion"],
                        capture_output=True, text=True, timeout=8,
                        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                    ).stdout.strip()
                    if out:
                        return out.split()[0]
        except Exception:
            pass
    return ""


# ---------------------------------------------------------------------------
# 进程与写锁处理
# ---------------------------------------------------------------------------

def _install_root(target: str) -> str:
    # ...\resources\bin\language_server.exe -> ...\
    bin_dir = os.path.dirname(os.path.abspath(target))
    res_dir = os.path.dirname(bin_dir)
    return os.path.dirname(res_dir)


def find_app_processes(target: str) -> list[dict]:
    """查找属于当前安装目录的 Antigravity / language_server 进程。"""
    if os.name != "nt":
        return []
    root = _install_root(target).rstrip("\\/").lower()
    ps = (
        "Get-CimInstance Win32_Process -Filter \"Name='Antigravity.exe' OR Name='language_server.exe'\" "
        "| Select-Object ProcessId,ExecutablePath | ConvertTo-Json -Compress"
    )
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps],
            capture_output=True, text=True, timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        ).stdout.strip()
        if not out:
            return []
        items = json.loads(out)
        if isinstance(items, dict):
            items = [items]
        res = []
        for it in items:
            ep = str(it.get("ExecutablePath") or "")
            if ep and ep.lower().startswith(root + os.sep):
                res.append({"pid": int(it["ProcessId"]), "path": ep})
        return res
    except Exception:
        # 兜底：若无法读取路径，尝试直接打开文件测试是否被占用
        return []


def is_file_locked(path: str) -> bool:
    if os.name != "nt":
        return False
    try:
        with open(path, "r+b"):
            return False
    except OSError:
        return True


def close_app_processes(target: str) -> bool:
    """优雅关闭当前安装目录下的 Antigravity，再清理残留子进程。"""
    if os.name != "nt":
        return False
    procs = find_app_processes(target)
    main_pids = [p["pid"] for p in procs if os.path.basename(p["path"]).lower() == "antigravity.exe"]
    for pid in main_pids:
        try:
            subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 f"(Get-Process -Id {pid} -ErrorAction SilentlyContinue).CloseMainWindow() | Out-Null"],
                capture_output=True, timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception:
            pass

    deadline = time.time() + 8.0
    while time.time() < deadline:
        procs = find_app_processes(target)
        if not procs and not is_file_locked(target):
            return True
        time.sleep(0.4)

    # 超时仍未退出：按精确 PID 结束属于本安装目录的进程
    procs = find_app_processes(target)
    for p in procs:
        try:
            subprocess.run(
                ["taskkill", "/PID", str(p["pid"]), "/T", "/F"],
                capture_output=True, timeout=5,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception:
            pass
    time.sleep(1.0)
    return not is_file_locked(target)


def relaunch_app(target: str) -> bool:
    if os.name != "nt":
        return False
    install_dir = _install_root(target)
    exe = os.path.join(install_dir, "Antigravity.exe")
    if not os.path.isfile(exe):
        return False
    try:
        subprocess.Popen(
            [exe],
            cwd=install_dir,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "DETACHED_PROCESS", 0x8)
            | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x200),
            close_fds=True,
        )
        return True
    except Exception as e:
        print(f"[!] 自动重启 Antigravity 失败，请手动启动: {e}")
        return False


def _ensure_writable(path: str, close_app: bool) -> tuple[bool, bool]:
    """返回 (是否可写, 是否由我们关闭了进程)。有运行进程时要求 close_app=True 才自动关闭。"""
    procs = find_app_processes(target=path)
    locked = is_file_locked(path)
    if not locked and not procs:
        return True, False
    if not close_app:
        raise PatchError(
            "文件被运行中的 Antigravity / language_server 占用。"
            "请先完全退出 Antigravity，或加 --close-app 参数由工具自动关闭。",
            code=4,
        )
    print("[*] 正在关闭运行中的 Antigravity 进程以解锁文件…")
    if not close_app_processes(path) or is_file_locked(path):
        raise PatchError("关闭 Antigravity 后文件仍被占用，请手动退出后重试。", code=4)
    return True, True


# ---------------------------------------------------------------------------
# 备份、补丁、还原
# ---------------------------------------------------------------------------

def _atomic_write_bytes(dst: str, data: bytes) -> None:
    tmp = f"{dst}.tmp.{os.getpid()}"
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if os.path.isfile(dst):
            try:
                shutil.copystat(dst, tmp)
            except OSError:
                pass
        os.replace(tmp, dst)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def _prepare_backup(path: str, current_data: bytes) -> str:
    bak = path + BAK_EXT
    cur_sha = sha_bytes(current_data)
    if os.path.isfile(bak):
        bak_sha = sha(bak)
        if bak_sha == cur_sha:
            print(f"[i] 当前版本备份已存在且一致: {bak}")
            return bak
        # 应用升级后旧 .agybak 属于旧版二进制，不能覆盖新备份也不能直接留给用户误还原
        stale = f"{bak}.stale-{bak_sha[:12]}"
        idx = 1
        while os.path.exists(stale):
            idx += 1
            stale = f"{bak}.stale-{bak_sha[:12]}.{idx}"
        shutil.move(bak, stale)
        print(f"[i] 检测到旧备份与当前未补丁文件不同，旧备份已归档为: {os.path.basename(stale)}")
    _atomic_write_bytes(bak, current_data)
    print(f"[+] 已备份当前原始文件: {bak} (sha256={cur_sha[:16]}…)")
    return bak


def patch(path: str, close_app: bool = False, restart: bool = False) -> bool:
    if not os.path.isfile(path):
        raise PatchError(f"文件不存在: {path}")

    with open(path, "rb") as f:
        pre = inspect_bytes(f.read())
    if pre["state"] == "patched":
        m = pre["patched"][0]
        print(f"[i] 已补丁，无需重复操作: {m.label}")
        return True
    if pre["state"] != "unpatched":
        raise PatchError(
            f"gate 匹配异常（未补丁={len(pre['unpatched'])}，已补丁={len(pre['patched'])}）。"
            "签名不唯一或不属于已识别的鉴权 gate，拒绝写入。",
            code=2,
        )

    _ensure_writable(path, close_app=close_app)
    with open(path, "rb") as f:
        data = f.read()
    info = inspect_bytes(data)
    if info["state"] != "unpatched" or len(info["unpatched"]) != 1:
        raise PatchError("写入前复核签名状态发生变化，已中止。", code=2)
    m = info["unpatched"][0]
    off = m.offset
    orig6 = bytes(data[off:off + 6])
    if len(orig6) != 6 or orig6[:5] != b"\x80\x78\x08\x00\x74":
        raise PatchError("gate 前 6 字节校验失败，拒绝写入")

    _prepare_backup(path, data)

    modified = bytearray(data)
    modified[off:off + 6] = FIX
    expected_sha = sha_bytes(bytes(modified))
    del modified, data

    # 直接原位覆写 6 字节（保留文件 ACL 与文件关系），失败立即回写原始 6 字节
    with open(path, "r+b") as f:
        f.seek(off)
        if f.read(6) != orig6:
            raise PatchError("写入瞬间目标字节已变化，已中止")
        f.seek(off)
        f.write(FIX)
        f.flush()
        os.fsync(f.fileno())

    with open(path, "rb") as f:
        after = inspect_bytes(f.read())
    if after["state"] != "patched" or after["sha256"] != expected_sha or after["size"] != info["size"]:
        with open(path, "r+b") as f:
            f.seek(off)
            f.write(orig6)
            f.flush()
            os.fsync(f.fileno())
        rollback_ok = sha(path) == info["sha256"]
        raise PatchError(f"写入后校验失败，已自动回滚（回滚校验={'通过' if rollback_ok else '失败，请用 restore'}）。", code=3)

    print(f"[+] 补丁成功 @ {hex(off)}  ({m.label})")
    print(f"    写入字节: {orig6.hex(' ')} -> {FIX.hex(' ')}")
    print(f"    before sha256: {info['sha256']}")
    print(f"    after  sha256: {after['sha256']}")
    print("[i] 说明：修改后文件原有的 Google 数字签名会失效，属正常现象；本补丁只绕过本地鉴权 gate，不改变服务端账号/地区权限。")
    if restart:
        print("[*] 正在启动 Antigravity…")
        relaunch_app(path)
    return True


def restore(path: str, close_app: bool = False, restart: bool = False) -> bool:
    if not os.path.isfile(path):
        raise PatchError(f"文件不存在: {path}")
    bak = path + BAK_EXT
    if not os.path.isfile(bak):
        raise PatchError(f"没有当前版本的备份 ({bak})，无法还原", code=2)

    # 先验证备份本身确实是未补丁文件，防止误把打过补丁的副本还原回去
    with open(bak, "rb") as f:
        bak_info = inspect_bytes(f.read())
    if bak_info["state"] != "unpatched":
        raise PatchError("备份文件不是干净的未补丁状态，拒绝用其覆盖当前文件。", code=2)

    _ensure_writable(path, close_app=close_app)
    with open(bak, "rb") as f:
        bak_data = f.read()
    if sha(path) == sha_bytes(bak_data):
        print("[i] 当前文件与备份一致，无需还原。")
    else:
        _atomic_write_bytes(path, bak_data)
        if sha(path) != sha_bytes(bak_data):
            raise PatchError("还原后 SHA-256 校验不一致，请检查磁盘或杀毒软件拦截。", code=3)
        print(f"[+] 已从 {bak} 还原，SHA-256 校验一致")
        print(f"    sha256: {sha(path)}")
    if restart:
        relaunch_app(path)
    return True


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Antigravity language_server 鉴权 gate 自适应补丁工具（支持 2.43.1）",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", nargs="?", default="auto", help="language_server.exe 路径、所在安装目录，或 auto（默认自动探测）")
    p.add_argument("action", nargs="?", default="check", choices=("check", "patch", "restore"), help="操作类型")
    p.add_argument("--close-app", action="store_true", help="目标被占用时自动关闭本安装目录的 Antigravity 进程")
    p.add_argument("--restart", action="store_true", help="完成后自动启动 Antigravity")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    raw_target = args.target.strip().strip('"').strip("'")
    if raw_target.lower() in ("auto", ""):
        target = detect_target()
    elif os.path.isdir(os.path.abspath(raw_target)):
        cand = os.path.join(os.path.abspath(raw_target), "resources", "bin", "language_server.exe")
        target = cand if os.path.isfile(cand) else detect_target()
    else:
        target = raw_target

    if not target or not os.path.isfile(target):
        print("[!] 未找到 language_server.exe，请把路径作为第一个参数传入，或确认已安装 Antigravity。")
        return 2

    try:
        if args.action == "check":
            st = check(target)
            return 0 if st in ("unpatched", "patched") else 2
        elif args.action == "patch":
            patch(target, close_app=args.close_app, restart=args.restart)
            return 0
        else:
            restore(target, close_app=args.close_app, restart=args.restart)
            return 0
    except PatchError as e:
        print(f"[!] {e}")
        return e.code
    except PermissionError as e:
        print(f"[!] 权限不足: {e}\n    可尝试右键以管理员身份运行，或确认文件未被其他进程占用。")
        return 4
    except Exception as e:
        print(f"[!] 未预期错误: {type(e).__name__}: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
