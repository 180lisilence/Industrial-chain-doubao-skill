#!/usr/bin/env python3
"""只读 PE 结构初筛：节表 / 导入表 / 导出表 / 目录表 / 签名目录存在性。

用法:
    python pe_triage.py <exe-or-dll>
    python pe_triage.py --list-tools

后端优先级：纯标准库手动解析（节表 + 导入 DLL/函数计数 + 目录表）；
pefile（可选）补导入/导出函数名；rabin2 外部进程回退。缺库记【缺口】，不崩溃。
只读，不修改目标。
"""
import argparse
import struct
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import _toolfind  # noqa: E402

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

# 数据目录索引 -> 字段名
DIR_NAMES = {
    0: "export", 1: "import", 2: "resource", 3: "exception",
    4: "security", 5: "relocation", 6: "debug", 7: "architecture",
    8: "global_ptr", 9: "tls", 10: "load_config", 11: "bound_import",
    12: "iat", 13: "delay_import", 14: "cli", 15: "reserved",
}


def _rva_to_offset(sections: list[dict], rva: int) -> int | None:
    for s in sections:
        if s["vaddr"] <= rva < s["vaddr"] + max(s["vsize"], s["rawsize"]):
            return s["rawptr"] + (rva - s["vaddr"])
    return None


def _cstr(buf: bytes, off: int, limit: int = 256) -> str:
    if off is None or off < 0 or off >= len(buf):
        return ""
    end = buf.find(b"\x00", off, off + limit)
    if end < 0:
        end = off + limit
    return buf[off:end].decode("ascii", errors="replace").rstrip("\x00")


def parse_sections(buf: bytes, coff: int, opt: int, size_opt: int) -> list[dict]:
    nsec = struct.unpack_from("<H", buf, coff + 2)[0]
    sec_off = opt + size_opt
    sections: list[dict] = []
    for i in range(nsec):
        base = sec_off + i * 40
        if base + 40 > len(buf):
            break
        name = buf[base:base + 8].split(b"\x00")[0].decode("ascii", errors="replace")
        vsize, vaddr, rawsize, rawptr = struct.unpack_from("<IIII", buf, base + 8)
        chars = struct.unpack_from("<I", buf, base + 36)[0]
        sections.append({
            "name": name, "vaddr": vaddr, "vsize": vsize,
            "rawsize": rawsize, "rawptr": rawptr, "chars": chars,
            "executable": bool(chars & IMAGE_SCN_MEM_EXECUTE),
            "writable": bool(chars & IMAGE_SCN_MEM_WRITE),
        })
    return sections


def parse_imports(buf: bytes, sections: list[dict], pe32plus: bool, dir_rva: int) -> list[dict]:
    if dir_rva == 0:
        return []
    imp_off = _rva_to_offset(sections, dir_rva)
    if imp_off is None:
        return []
    imports: list[dict] = []
    ptr = imp_off
    thunk_fmt = "<Q" if pe32plus else "<I"
    ord_mask = 0x8000000000000000 if pe32plus else 0x80000000
    name_mask = 0x7FFFFFFFFFFFFFFF if pe32plus else 0x7FFFFFFF
    for _ in range(256):
        if ptr + 20 > len(buf):
            break
        # IMAGE_IMPORT_DESCRIPTOR: @0 OriginalFirstThunk, @4 TimeDateStamp,
        # @8 ForwarderChain, @12 Name, @16 FirstThunk
        ilt, _ts, _fc, name_rva, ft = struct.unpack_from("<IIIII", buf, ptr)
        if name_rva == 0 and ilt == 0 and ft == 0:
            break
        dll = _cstr(buf, _rva_to_offset(sections, name_rva))
        funcs: list[str] = []
        thunk_rva = ilt or ft
        if thunk_rva:
            t_off = _rva_to_offset(sections, thunk_rva)
            if t_off is not None:
                for ti in range(1024):
                    t_cur = t_off + ti * struct.calcsize(thunk_fmt)
                    if t_cur + struct.calcsize(thunk_fmt) > len(buf):
                        break
                    thunk = struct.unpack_from(thunk_fmt, buf, t_cur)[0]
                    if thunk == 0:
                        break
                    if not (thunk & ord_mask):
                        hint_rva = thunk & name_mask
                        hint_off = _rva_to_offset(sections, hint_rva)
                        if hint_off is not None:
                            fn = _cstr(buf, hint_off + 2, 128)
                            if fn:
                                funcs.append(fn)
        if dll:
            imports.append({"dll": dll, "count": len(funcs), "functions": funcs[:64]})
        ptr += 20
    return imports


def parse_directories(buf: bytes, dir_off: int) -> dict[str, dict]:
    dirs: dict[str, dict] = {}
    for idx, field in DIR_NAMES.items():
        off = dir_off + idx * 8
        if off + 8 > len(buf):
            break
        rva, size = struct.unpack_from("<II", buf, off)
        dirs[field] = {"rva": rva, "size": size, "present": rva != 0}
    return dirs


def via_stdlib(path: Path) -> dict:
    buf = path.read_bytes()
    if buf[:2] != b"MZ":
        raise ValueError("不是 PE：缺少 MZ 签名")
    e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
    if buf[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("PE 签名缺失")
    coff = e_lfanew + 4
    size_opt = struct.unpack_from("<H", buf, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", buf, opt)[0]
    pe32plus = magic == 0x20B
    dir_off = opt + (112 if pe32plus else 96)

    sections = parse_sections(buf, coff, opt, size_opt)
    dirs = parse_directories(buf, dir_off)
    imports = parse_imports(buf, sections, pe32plus, dirs.get("import", {}).get("rva", 0))

    return {
        "backend": "stdlib",
        "sections": sections,
        "imports": imports,
        "directories": dirs,
        "has_signature_dir": dirs.get("security", {}).get("present", False),
        "exports": [],
    }


def via_pefile(path: Path) -> dict:
    import pefile  # type: ignore

    pe = pefile.PE(str(path), fast_load=True)
    pe.parse_data_directories()
    out: dict = {"backend": "pefile", "imports": [], "exports": []}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = (entry.dll or b"").decode("ascii", errors="replace")
            funcs = [(imp.name or f"#{imp.ordinal}") for imp in entry.imports if imp.name]
            out["imports"].append({"dll": dll, "count": len(entry.imports),
                                   "functions": [f.decode("ascii", errors="replace") if isinstance(f, bytes) else str(f) for f in funcs[:64]]})
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        out["exports"] = [
            (e.name or f"#{e.ordinal}").decode("ascii", errors="replace") if isinstance(e.name, bytes) else str(e.name or e.ordinal)
            for e in pe.DIRECTORY_ENTRY_EXPORT.symbols
        ][:200]
    out["has_signature_dir"] = bool(
        getattr(pe.OPTIONAL_HEADER, "DATA_DIRECTORY", None)
        and pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].VirtualAddress
    )
    pe.close()
    return out


def via_rabin2(path: Path) -> dict:
    rabin2 = _toolfind.resolve("rabin2")
    if not rabin2:
        raise RuntimeError("pefile 缺失且 rabin2 未找到")
    imp = subprocess.run([rabin2, "-i", str(path)], capture_output=True, text=True,
                         encoding="utf-8", errors="replace", timeout=60).stdout
    exp = subprocess.run([rabin2, "-E", str(path)], capture_output=True, text=True,
                         encoding="utf-8", errors="replace", timeout=60).stdout
    out: dict = {"backend": "rabin2", "imports": [], "exports": []}
    current: dict | None = None
    for line in imp.splitlines():
        if "DLL" in line or line.lower().startswith("dll"):
            dll = line.split()[-1]
            current = {"dll": dll, "count": 0, "functions": []}
            out["imports"].append(current)
        elif line.strip() and current is not None:
            current["count"] += 1
            current["functions"].append(line.strip())
    out["exports"] = [l for l in exp.splitlines() if l and not l.startswith("[")][:200]
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="只读 PE 结构初筛")
    ap.add_argument("target", nargs="?", help="EXE / DLL 路径")
    ap.add_argument("--list-tools", action="store_true", help="自检：外部工具定位结果")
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

    info: dict = {}
    gaps: list[str] = []
    try:
        info.update(via_stdlib(path))
    except Exception as e1:
        gaps.append(f"stdlib: {e1}")
        try:
            info.update(via_rabin2(path))
        except Exception as e2:
            print(f"[缺口] 两种解析路径均失败: stdlib={e1}; rabin2={e2}", file=sys.stderr)
            return 3

    try:
        extra = via_pefile(path)
        if extra.get("exports"):
            info["exports"] = extra["exports"]
        if extra.get("imports") and not info.get("imports"):
            info["imports"] = extra["imports"]
        info.setdefault("has_signature_dir", extra.get("has_signature_dir"))
        if info.get("backend") == "stdlib":
            info["backend"] = "stdlib+pefile"
    except Exception as e:
        gaps.append(f"pefile: {e}")

    print(f"# PE 结构初筛 · {path.name} ({path.stat().st_size} B)")
    print(f"backend={info.get('backend', '未确认')}")
    print(f"sections={len(info.get('sections', []))} imports={len(info.get('imports', []))} "
          f"exports={len(info.get('exports', []))} signature_dir={info.get('has_signature_dir')}")

    secs = info.get("sections", [])
    if secs:
        print("\n## 节表")
        for s in secs:
            flag = "X" if s["executable"] else "-"
            print(f"  [{flag}] {s['name']:<10} vaddr=0x{s['vaddr']:x} vsize=0x{s['vsize']:x} "
                  f"raw=0x{s['rawsize']:x} chars=0x{s['chars']:x}")

    imps = info.get("imports", [])
    if imps:
        print("\n## 导入表")
        for i in imps:
            print(f"  - {i['dll']} ({i['count']} 函数)")
            for fn in i.get("functions", [])[:12]:
                print(f"      · {fn}")

    exps = info.get("exports", [])
    if exps:
        print(f"\n## 导出表 ({len(exps)})")
        for fn in exps[:40]:
            print(f"  - {fn}")

    dirs = info.get("directories", {})
    if dirs:
        present = [k for k, v in dirs.items() if v.get("present")]
        print(f"\n## 数据目录（在位）: {', '.join(present) or '无'}")

    if gaps:
        print(f"\n[缺口] 辅助后端: {'; '.join(gaps)}")
    print("\n## 结论口径")
    print("以上为静态结构层线索；函数体未指令对照，签名目录在位不等于签名一致性核对通过，是否受保护/可运行未确认。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
