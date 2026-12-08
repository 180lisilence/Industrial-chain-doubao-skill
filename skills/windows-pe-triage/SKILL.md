---
name: windows-pe-triage
description: Windows PE/EXE/DLL 目标程序只读静态构成评估与初步分级建档：PE 头与版本资源识别、节表/导入导出表/目录表初筛、ASCII 与 UTF-16LE 字符串分组、压缩封装/保护层特征判定、Authenticode 签名目录在位核对、改动点 A/B/C/D 分级台账。当用户拿到新 Windows 可执行程序需要静态分析、建档、出静态报告、枚举改动点，或提到 exe、dll、pe、pe 头、节表、导入表、导出表、子系统、机器架构、封装层识别、UPX、商业保护层、调试感知、.NET 程序集、安装包解包、签名状态时使用。本技能仅覆盖只读静态阶段；指令级代码重建、动态调试、封装层运行时转储、字节级修订写回不在范围内。
---

# Windows PE Recon & Static Triage

## Overview

对 Windows PE 目标程序（EXE/DLL）做**只读**静态构成评估：从 PE 头、版本资源、节表、导入导出表、字符串线索、封装层特征中提取身份与技术栈，按固定台账模板落盘，产出分级改动点骨架。每条结论带证据标签；不联网请求后端，不修改原始程序。

## 适用范围

**能做**
- 程序身份识别：机器/位宽/子系统/入口/镜像基址/时间戳/校验和/.NET 托管判定/版本资源/体积/哈希
- 结构初筛：节表（名/地址/大小/可执行标志）、导入 DLL 与函数、导出符号、数据目录在位项、签名目录存在性
- 静态线索扫描：ASCII + UTF-16LE 宽串分组（许可凭证/URL/调试感知/WinAPI/路径/引擎）、压缩封装与保护层特征
- 台账建档：7 套模板落位，改动点按 A/B/C/D 分级登记

**不做（留给后续技能）**
- 字节级修订写回、PE 校验和重算、镜像重封装、重签（repack-sign）
- 调试器/沙箱运行、运行时挂载观测、封装层运行时转储、动态观测（dynamic-verify）
- 原生函数级指令对照与代码重建、.NET IL 方法还原（native-reconstruct）
- 访问/请求目标程序后端域名、IP、许可凭证端点；受限对象结构重建

## 前置环境检查

开始前先读 `references/toolchain.md`，核对工具版本与路径；缺失项在台账中记为缺口，不臆造命令结果。

- 静态分析专用 Python：核心身份/节表解析纯标准库可跑；可选第三方库 pefile/LIEF/capstone；调用脚本时优先用 PATH 中可用的 `python`，缺库按环境变量指定解释器。
- 外部工具（rabin2/diec/upx/7z/sigcheck）由 `scripts/_toolfind.py` 自动定位，不依赖写死路径；定位顺序：环境变量 > PATH > 常见根目录版本通配搜索 > 内置兜底候选。自检：任一脚本加 `--list-tools` 输出各工具在位/缺失。
- **Skill 库路由（2.0）**：本技能只覆盖 Windows PE 静态 triage；遇到其他领域诉求（安卓/native/JS/Web/固件/游戏内存/协议/dotnet 程序分析等），先用 `scripts/_skillfind.py --query "<用户意图>"` 在本地 skill 库召回候选 skill，再读对应 SKILL.md 执行。库根由环境变量 `SKILL_ROOTS`（`;` 分隔）指定，未设置时不扫描本机默认根；索引缓存 `skill_index.json`，`--reindex` 重建、`--diagnostics` 自检、`--list` 全量浏览。
- 本技能脚本只读，不写目标目录；产物落在程序工作区（`work/` 或用户指定目录）。

## 工作流总览

**前置 · 意图路由（2.0）**：接到任务先判断是否落在本技能范围；跨领域诉求先跑 `_skillfind.py --query "<意图>"` 召回对口 skill，读其 SKILL.md 后再执行，不在本技能内强行承接。

单程序生命周期四阶段（完整七阶段见 `references/sop.md`，阶段 4–7 属后续技能）：

1. **阶段 0 立项与处置边界登记** — 建档、登记受限对象、原始程序只读基线
2. **阶段 1 解包与身份识别** — 解容器/解析 PE 头，补全身份区
3. **阶段 2 静态穷举** — 串扫描、结构初筛、封装层判定、规则/配置归集
4. **阶段 3 分级清单** — 改动点按 A/B/C/D 登记入台账

### 阶段 0 · 立项与处置边界

- 建程序工作目录；从 `assets/ledger-templates/` 拷贝 `identity.txt`、`方向.txt` 建档。
- 记录原始 EXE/DLL 大小/mtime/哈希（脚本内 hashlib 或 `rahash2 -a sha256`）；原始文件与既有解包目录只读。
- 运行 `scripts/pe_identity.py <exe>` 取身份字段，回填 identity.txt（字段口径见 `references/ledger-conventions.md`）。
- 登记处置边界：后端域名/IP 不访问；指定受限对象只做结构归档；凭证只登记存在不转写。

### 阶段 1 · 解包与身份识别

- NSIS/Inno/InstallShield/自解压包用 `7z` 解到工作区，枚举内嵌 DLL/载荷/资源；统计解包规模。
- `pe_identity.py` 补机器/位宽/子系统/入口/时间戳/.NET 判定/版本资源；`pe_triage.py` 补节表、导入导出、目录表。
- 坑：导入表稀疏、入口节异常或高熵时，先怀疑压缩封装/保护层（见 `references/protection-map.md`），不要误判为程序很小。

### 阶段 2 · 静态穷举

- `scripts/strings_scan.py` 遍历程序/解包目录，提取 ASCII 与 UTF-16LE 宽串并按关键词分组（许可凭证/URL/调试感知/WinAPI/路径/引擎）。
- `scripts/pe_triage.py` 输出节表、导入 DLL 与函数、导出符号、目录表、签名目录在位状态。
- `scripts/packer_detect.py` 调 DIE CLI + UPX 测试 + 关键词特征，判定压缩封装/保护层/安装包类型。
- 网络线索只登记静态可见的 scheme/域名/网络库，**不主动请求**；逐条证据落 `work/`。
- 产物目录（解压缓存/依赖目录/构建输出）不全量递归；扫描片段复用前通读全文。

### 阶段 3 · 分级清单

- 把静态可落地改动点逐条登记到 `可修改点清单.md`，按 A/B/C/D 分级（定义见 `references/ledger-conventions.md`）。
- 每条记：定位（文件:偏移/节/导出符号/资源路径）、现状（实读）、可改法或阻塞原因、影响面与风险。
- C/D 级只记阻塞原因与前置条件，不编造改法；未指令对照的原生条目进 D 级。

## 挂载脚本

均为只读；缺省结果打到 stdout，`--out` 指定时写文件。外部工具由 `_toolfind.py` 自动定位；任一脚本带 `--list-tools` 可自检工具在位情况。

| 脚本 | 输入 | 输出 | 说明 |
|---|---|---|---|
| `scripts/_toolfind.py` | （模块） | 工具路径或 None | 共享工具发现：环境变量 > PATH > 根目录 glob > 兜底候选；`diagnostics()` 供自检 |
| `scripts/_skillfind.py` | 意图文本 | 候选 skill（分数/路径/描述/触发词） | 2.0 skill 库发现与路由：扫 SKILL.md 建索引、分词+中英同义词打分召回；`--list/--query/--reindex/--diagnostics` |
| `scripts/pe_identity.py` | EXE/DLL 路径 | 身份字段（机器/位宽/子系统/入口/时间戳/校验和/.NET/版本资源/哈希） | 纯标准库头解析为主，pefile 叠加版本资源，rabin2 外部回退 |
| `scripts/pe_triage.py` | EXE/DLL 路径 | 节表/导入 DLL+函数/导出表/目录表/签名目录在位 | 纯标准库解析节表与导入，pefile 补函数名，rabin2 回退 |
| `scripts/strings_scan.py` | 文件或目录 | 命中串清单（文件/偏移/关键词分组） | 纯标准库 ASCII + UTF-16LE 宽串提取 + 分组正则 |
| `scripts/packer_detect.py` | 文件路径 | 封装层/压缩/保护/安装包判定 + 证据 | DIE CLI + `upx -t` + 特征关键词；证据标签随结果 |

## 台账模板落点

`assets/ledger-templates/` 七套空白模板，字段与真实台账对齐：

`identity.txt`、`方向.txt`、`analysis.md`、`待办进度.md`、`可修改点清单.md`、`项目记忆.md`、`交接.md`。

模板字段、两套骨架变体、证据标签口径、四种 A/B/C/D 语义辨析，见 `references/ledger-conventions.md`。

## 证据口径与处置边界

- 证据标签包内统一一套：**【事实】** 文件/命令实读；**【推断】** 交叉推断待确认；**【缺口】** 未取得证据。不得两套混用。
- 版本/包名/计数/体积/路径/哈希/偏移必须来自实读；读不到写"未确认"，禁止编造。
- 不访问/扫描/请求任何目标程序后端域名/IP/许可凭证端点；被标记为受限的后端域名及其子域禁止任何扫描探测动作。
- 被标记为受限的对象仅做结构归档，不做结构重建与连通联调。
- 凭证（token、私钥、签名库口令）只登记存在，不读取、不转写、不进对外摘要。
- 原始 EXE/DLL/目标程序/历史产物只读；未装机/未运行/未解封装/未做字节级修订的结论如实标注"未动态验证"。
- 签名目录在位 ≠ 签名一致性核对通过；证书指纹/可信链状态未本地复核前，不写成签名有效。

## 失败与缺口处理

- 工具或第三方库缺失：脚本返回缺口报告（缺什么、前置条件、可复现命令），不崩溃、不跳过编造结果。
- 静态层只见封装 stub/加密容器：业务函数体记【缺口】，阻塞原因与前置条件写入待办 ③。
- 静态通过 ≠ 运行通过；解析/结构还原/指令对照成功不代表功能生效。

## References

- `references/toolchain.md` — 工具版本/路径/调用命令/已知坑
- `references/sop.md` — 七阶段 SOP 细则与各阶段台账落点
- `references/protection-map.md` — 已见封装/保护/运行时形态地图与识别要点
- `references/ledger-conventions.md` — 台账字段、分级口径、变体兼容、处置边界纪律
