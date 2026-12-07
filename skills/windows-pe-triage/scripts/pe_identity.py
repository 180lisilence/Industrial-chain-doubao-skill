#!/usr/bin/env python3
"""只读 PE/EXE 身份识别：PE 头 + 版本资源 + 哈希 + .NET 托管判定。

用法:
    python pe_identity.py <exe-or-dll> [--out <file>] [--json]
    python pe_identity.py --list-tools

后端优先级：
    1. 纯标准库手动解析（DOS/PE/COFF/Optional 头 + 目录表 + 宽松版本资源串）；
    2. pefile（可选第三方库）叠加版本资源 FileInfo；
    3. rabin2 外部进程回退（经 _toolfind 自动定位）；
    三者均失败返回缺口报告。只读，不修改目标；--out 缺省打到 stdout。
"""
import argparse
import hashlib
import json
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _toolfind  # noqa: E402

MACHINE = {
    0x014C: "x86 (I386)",
    0x8664: "x64 (AMD64)",
    0x01C0: "ARM",
    0x01C4: "ARMNT (ARMv7)",
    0xAA64: "ARM64",
    0x0200: "IA64",
}

SUBSYSTEM = {
    1: "NATIVE",
    2: "WINDOWS_GUI",
    3: "WINDOWS_CUI (Console)",
    5: "OS2_CUI",
    7: "POSIX_CUI",
    9: "WINDOWS_CE_GUI",
    10: "EFI_APPLICATION",
    11: "EFI_BOOT_SERVICE_DRIVER",
    12: "EFI_RUNTIME_DRIVER",
    13: "EFI_ROM",
    14: "XBOX",
}

# 版本资源键（UTF-16LE 串）-> 输出字段
VERSION_KEYS = [
    ("ProductName", "product_name"),
    ("FileDescription", "file_description"),
    ("CompanyName", "company_name"),
    ("FileVersion", "file_version"),
    ("ProductVersion", "product_version"),
    ("OriginalFilename", "original_filename"),
    ("InternalName", "internal_name"),
]


def _hashes(buf: bytes) -> dict:
    return {"sha256": hashlib.sha256(buf).hexdigest(), "md5": hashlib.md5(buf).hexdigest()}


def _scan_version_strings(buf: bytes) -> dict:
    """纯标准库宽松提取版本资源 UTF-16LE 键值；取不到返回空。

    版本资源中键名与值均为 UTF-16LE，且成对紧邻排列；此处解码后按
    "键名后跟可打印值"宽松匹配，命中仅作补充线索，字段精度以 pefile/资源
    结构解析为准。
    """
    text = buf.decode("utf-16-le", errors="replace")
    out: dict[str, str] = {}
    for key, field in VERSION_KEYS:
        idx = text.find(key)
        if idx < 0:
            continue
        tail = text[idx + len(key): idx + len(key) + 80]
        # 跳过空字节/控制字符，取首个可打印片段
        run = "".join(ch if (ch.isprintable() and ch != "\x00") else " " for ch in tail).strip()
        run = run.split()[0] if run.split() else ""
        if run and len(run) >= 2:
            out[field] = run[:120]
    return out


def parse_pe_stdlib(path: Path) -> dict:
    """纯标准库解析 PE 头；结构不符抛异常。"""
    buf = path.read_bytes()
    if buf[:2] != b"MZ":
        raise ValueError("不是 PE：缺少 MZ 签名")
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    if e_lfanew + 24 > len(buf) or buf[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("PE 签名缺失或损坏")

    coff = e_lfanew + 4
    machine, nsec, tstamp, _pst, _nsym, size_opt, _chars = struct.unpack_from(
        "<HHIIIHH", buf, coff
    )
    opt = coff + 20
    magic = struct.unpack_from("<H", buf, opt)[0]
    if magic == 0x10B:
        bits = 32
        image_base = struct.unpack_from("<I", buf, opt + 28)[0]
        dir_off = opt + 96
    elif magic == 0x20B:
        bits = 64
        image_base = struct.unpack_from("<Q", buf, opt + 24)[0]
        dir_off = opt + 112
    else:
        raise ValueError(f"Optional Header Magic 非 PE: 0x{magic:x}")

    entry = struct.unpack_from("<I", buf, opt + 16)[0]
    image_size = struct.unpack_from("<I", buf, opt + 56)[0]
    checksum = struct.unpack_from("<I", buf, opt + 64)[0]
    subsystem = struct.unpack_from("<H", buf, opt + 68)[0]

    # 目录表第 14 项 = CLI Header（.NET 程序集）
    is_dotnet = False
    cli_rva = cli_size = 0
    if dir_off + 14 * 8 + 8 <= len(buf):
        cli_rva, cli_size = struct.unpack_from("<II", buf, dir_off + 14 * 8)
        is_dotnet = cli_rva != 0 and cli_size != 0

    info: dict = {
        "backend": "stdlib",
        "machine": MACHINE.get(machine, f"0x{machine:04x}"),
        "bits": bits,
        "subsystem": SUBSYSTEM.get(subsystem, str(subsystem)),
        "entry_point": hex(entry),
        "image_base": hex(image_base),
        "image_size": image_size,
        "checksum": hex(checksum),
        "time_date_stamp": tstamp,
        "sections": nsec,
        "is_dotnet": is_dotnet,
    }
    info.update(_scan_version_strings(buf))
    return info


def via_pefile(path: Path) -> dict:
    """pefile 增强后端：取版本资源 FileInfo；缺库抛 ImportError。"""
    import pefile  # type: ignore

    pe = pefile.PE(str(path), fast_load=True)
    pe.parse_data_directories(directories=[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
    ])
    out: dict = {"backend": "pefile"}
    try:
        for fi in pe.FileInfo:
            for entry in fi:
                key = entry.Key.rstrip("\x00")
                val = entry.Value.rstrip("\x00")
                mapping = dict(VERSION_KEYS)
                if key in mapping and val:
                    out[mapping[key]] = val[:120]
    except Exception:
        pass
    machine = getattr(pe.FILE_HEADER, "Machine", None)
    if machine is not None:
        out["machine"] = MACHINE.get(machine, f"0x{machine:04x}")
    out["bits"] = 64 if pe.PE_TYPE == pefile.OPTIONAL_HEADER_MAGIC_PE_PLUS else 32
    out["sections"] = getattr(pe.FILE_HEADER, "NumberOfSections", None)
    pe.close()
    return out


def via_rabin2(path: Path) -> dict:
    rabin2 = _toolfind.resolve("rabin2")
    if not rabin2:
        raise RuntimeError("pefile 缺失且 rabin2 未找到（环境变量/PATH/根目录 glob 均未命中）")
    proc = subprocess.run(
        [rabin2, "-I", str(path)], capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=60,
    )
    out: dict = {"backend": "rabin2"}
    for line in (proc.stdout or "").splitlines():
        k, _, v = line.partition(":")
        k, v = k.strip(), v.strip()
        if k == "arch":
            out["machine"] = v
        elif k == "bits":
            out["bits"] = int(v) if v.isdigit() else v
        elif k == "type":
            out["type"] = v
        elif k == "entrypoint":
            out["entry_point"] = v
        elif k == "compile_time":
            out["compile_time"] = v
    if not out.get("machine"):
        raise RuntimeError("rabin2 未解析出有效身份字段")
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="只读 PE/EXE 身份识别")
    ap.add_argument("target", nargs="?", help="EXE / DLL 路径")
    ap.add_argument("--out", help="结果输出文件（缺省 stdout）")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    ap.add_argument("--list-tools", action="store_true", help="自检：输出各外部工具定位结果")
    args = ap.parse_args()

    if args.list_tools:
        for key, path in _toolfind.diagnostics().items():
            print(f"{key}: {path or '[缺口] 未找到'}")
        return 0

    if not args.target:
        ap.error("缺少目标路径（或使用 --list-tools）")
    path = Path(args.target)
    if not path.is_file():
        print(f"[缺口] 文件不存在: {path}", file=sys.stderr)
        return 2

    info: dict = {"source": str(path), "size_bytes": path.stat().st_size}
    try:
        info.update(_hashes(path.read_bytes()))
    except Exception as e:  # 读不到仍继续尝试头解析
        info["hash_gap"] = str(e)

    gaps: list[str] = []
    try:
        info.update(parse_pe_stdlib(path))
    except Exception as e1:
        gaps.append(f"stdlib: {e1}")
        try:
            info.update(via_rabin2(path))
        except Exception as e2:
            info["backend"] = None
            info["gap"] = f"stdlib: {e1}; rabin2: {e2}"
            gaps.append(str(e2))
        info.pop("backend", None) if info.get("backend") is None else None

    # pefile 叠加版本资源（不覆盖 stdlib 已确认的头字段）
    try:
        extra = via_pefile(path)
        for k, v in extra.items():
            if k == "backend":
                continue
            info.setdefault(k, v)
        if info.get("backend") in ("stdlib",):
            info["backend"] = "stdlib+pefile"
    except Exception as e:
        gaps.append(f"pefile: {e}")

    if args.json:
        body = json.dumps(info, ensure_ascii=False, indent=2)
    else:
        lines = [f"# 身份卡 · {path.name}", f"source={path}", f"size_bytes={info['size_bytes']}"]
        for k in ("sha256", "md5"):
            if info.get(k):
                lines.append(f"{k}={info[k]}")
        for k in ("machine", "bits", "subsystem", "entry_point", "image_base",
                  "image_size", "checksum", "time_date_stamp", "sections", "is_dotnet"):
            if info.get(k) is not None:
                lines.append(f"{k}={info[k]}")
        for k, _ in VERSION_KEYS:
            field = dict(VERSION_KEYS)[k]
            if info.get(field):
                lines.append(f"{field}={info[field]}")
        lines.append(f"backend={info.get('backend') or '未确认'}")
        if info.get("gap"):
            lines.append(f"[缺口] {info['gap']}")
        elif gaps:
            lines.append(f"[缺口] 辅助后端: {'; '.join(gaps)}")
        body = "\n".join(lines)

    if args.out:
        Path(args.out).write_text(body, encoding="utf-8")
        print(f"[事实] 身份卡已写入: {args.out}")
    else:
        print(body)
    return 0


if __name__ == "__main__":
    sys.exit(main())
