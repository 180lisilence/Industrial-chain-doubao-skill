# PE 工具链基线（P0 只读静态）

> 版本为基线参考；脚本运行时不依赖写死路径：外部工具由 `scripts/_toolfind.py` 自动定位（规则见 §6）。Python 第三方库需随专用解释器一并准备。
> 本表只记录工具、参考版本、定位方式与已知坑；机器专属绝对路径不写进仓库，换环境后按环境变量 / PATH / 版本通配重新定位。

## 1. 运行环境

| 项 | 基线参考版本 | 定位方式 | 备注坑 |
|---|---|---|---|
| Python（静态分析专用） | 3.13.x | 环境变量 / PATH | 可选含 pefile / LIEF / capstone；核心身份与节表解析纯标准库可跑 |
| Git / 7-Zip | 2.55 / 26.x | PATH | `7z` 解安装包 / 自解压容器；目录可能嵌套版本子目录 |
| 十六进制查看器 | 010 / HxD | PATH | 十六进制核对头与节数据 |

## 2. PE 静态分析 CLI

| 工具 | 版本 | 定位方式 | 调用命令 / 备注 |
|---|---|---|---|
| radare2 套件 | 6.2.x | PATH / `RABIN2` 环境变量 | `rabin2 -I/-S/-i/-E/-zz <target>`；`r2 -A -q -c 's entry0;afl;iz;ii;q' -- <target>`；`rahash2 -a sha256 <file>` |
| DIE | 4.0.x | PATH / `DIE`(或 `DIEC`) 环境变量 | `diec <target>` CLI 封装层/编译器识别；GUI 另存 |
| UPX | 5.3.x | PATH / `UPX` 环境变量 | `upx -l <exe>` 列压缩；`upx -t` 测试；`upx -d` 解封装（写回，后续技能） |
| 7-Zip | 26.x | PATH / `SEVENZIP`(或 `7Z`) | 解 NSIS/Inno/InstallShield 自解压包与内嵌载荷 |
| sigcheck（可选） | 2.x | PATH / `SIGCHECK` 环境变量 | Authenticode 签名状态/证书核对；缺省不依赖 |
| openssl（可选） | 3.x | PATH | 证书链/摘要辅助核对；不联网拉 CRL/OCSP |

## 3. Python 库（可选，无独立 CLI）

| 库 | 参考版本 | 用途 | 缺库回退 |
|---|---|---|---|
| pefile | 2024.8 | PE 头/节/导入导出/资源/目录表细解析，版本 FileInfo | 纯标准库手动解析头与节表；rabin2 外部回退 |
| LIEF | 1.0.x | PE/ELF/ Mach-O 通用结构遍历 | 记【缺口】，不崩溃 |
| capstone | 5.0.x | 指令对照（阶段 4 深度结构重建用） | 静态阶段不强制；缺库不跑指令对照 |

## 4. 结构还原 / 指令对照（后续阶段，本技能不执行）

- **原生 C/C++**：Ghidra 12.2（headless 批处理，要求较新 JDK）、IDA Pro 7.x（idat64 批处理；Hex-Rays 未加载无伪代码）。
- **.NET 托管程序集**：dnSpy / ILSpy / dotPeek；读 IL 与托管元数据。CLI 头目录在位仅提示托管形态，具体方法体还原属阶段 4。
- **Go 二进制**：go buildinfo、符号表与 C++ 解析不同；符号恢复另行处理。

## 5. 已知缺失件

资源查看器、PE 编辑器、依赖遍历工具等按需补齐；缺件在台账记【缺口】，不视为可用。

## 6. 工具自动发现规则（脚本侧，换电脑/挪目录适用）

脚本调用的外部工具不在源码里写死唯一路径，统一走 `scripts/_toolfind.py`，定位顺序（高 → 低）：

1. **环境变量显式指定**：`RABIN2` / `DIE`(或 `DIEC`) / `UPX` / `SEVENZIP`(或 `7Z`) / `SIGCHECK`，值指向可执行文件；
2. **PATH 查找**：`shutil.which(工具名)`；
3. **常见根目录 glob 版本通配搜索**：根目录取自环境变量 `TOOL_ROOTS`（`;` 分隔多个）、`TOOL_ROOT`，以及用户主目录下通用候选；模式按版本号 `*` 通配（如 `radare2-*/bin/rabin2.exe`、`die*/diec.exe`、`upx-*/**/upx.exe`）；
4. **内置兜底候选**：缺省为空。

- 自检：任一脚本加 `--list-tools`，输出每个工具命中的路径或 `[缺口] 未找到`。
- 新增工具：在 `_toolfind.py` 的 `TOOL_SPECS` 登记名称/环境变量/glob 模式/兜底候选即可。
- **换电脑迁移要点**：把工具装进 PATH，或放进环境变量指出的根目录版本子目录；不在默认位置时设对应环境变量指向可执行文件。Python 第三方库（pefile/LIEF/capstone）需随专用解释器一并迁移，脚本只定位外部 CLI，不负责安装 Python 依赖。
- 工具全部找不到时：脚本回退纯标准库/Python 库路径或记【缺口】，不崩溃、不编造路径与结果。

## 7. Skill 库自动发现与意图路由（2.0，脚本侧）

跨领域诉求先跑 `scripts/_skillfind.py --query "<用户意图>"` 在本地 skill 库召回对口 skill，读其 SKILL.md 后再执行。库根由环境变量 `SKILL_ROOTS`（`;` 分隔）指定；索引缓存 `skill_index.json`，`--reindex` 重建、`--diagnostics` 自检、`--list` 全量浏览。规则与安卓侧一致，详见安卓技能 `references/toolchain.md` §8。
