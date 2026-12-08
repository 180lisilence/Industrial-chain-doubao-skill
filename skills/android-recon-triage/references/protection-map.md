# 已见封装 / 保护类型地图

> 来自 21 个主线程序静态复盘；识别要点为字符串/符号/配置层线索，不等于已解封装或已旁路可达。未指令对照的实现细节标【缺口】。

## 一、Java 层 / DEX 封装与混淆

| 类型 | 目标线索 | 静态识别要点 | 典型阻塞 |
|---|---|---|---|
| 内存封装 / 抽取 dex | APKGuard 内存封装、InMemoryDexClassLoader 加载；assets 下加密 dex 载荷 | 主 dex 仅封装 stub；jadx 产出极少；assets 有加密载荷；类名/方法体不在磁盘 dex | 需内存解密后运行时转储（阶段 4/5）；本轮只登记桩类与载荷位置 |
| 代码混淆 | StringFog 字符串加密；ProGuard/R8 短名 | 字符串表高熵/不可读；类名短包名；解密调用桩 | 字符串需运行时解密；静态只记加密桩名 |
| 容器 / 多开沙箱 | VirtualApp 自研宿主；AndVM gVisor runsc + AOSP GSI；proot Ubuntu 根文件系统 | 独立 Guest 安装/运行链；assets 内含镜像/rootfs；客户机 dex/镜像需单独枚举 | 业务在 Guest 内，宿主侧只读看不到方法体 |
| 自研封包改写 | 自研封包改写 so 引擎；engine.lkp NTRP1/gzip 条目表 | 资产被封包改写；so 内规则/脚本；条目表可离线对照 | 解包规则未还原前，assets 内容不可直接编辑 |

## 二、Native / 保护层 so

| 类型 | 目标线索 | 静态识别要点 | 典型阻塞 |
|---|---|---|---|
| 保护层 / VMP | 娜迦 Naga + VMP；业务 dex 抽 native 执行 | 保护 so 体积异常；无业务符号；VMP 桩；调试感知/挂载检测串 | 函数体需指令对照/动态附加；D 级 |
| 完整性 / 签名一致性核对 | 配置/公告 native 验签；so 区间哈希清单；Manifest 节点校验 | rsa.pub/rsa.sig/manifest.mf 线索；哈希清单；校验 native 实现 | 改动镜像重封装是否触发拒绝加载，未指令对照处写"未确认" |
| 调试感知 / 挂载检测 / root / 模拟器检测 | 保护 so 特征串；ptrace；检测 root/模拟器/调试器 API | 字符串关键词：ptrace、TracerPid、su、magisk、emulator、qemu 等 | 旁路可达属动态阶段；静态只登记检测点 |
| 上报 SDK 混淆名 | 数美、腾讯 cubehawk/gsdk、阿里 Guard、乐变、subao 等 | 按包名/so 名/串标识归类；区分安全 SDK 与业务逻辑 | 上报链路协议需动态观察；本地不生成回执 |

## 三、引擎 / 运行时形态

| 引擎形态 | 目标线索 | 静态识别要点 | 备注 |
|---|---|---|---|
| Unity IL2CPP + HybridCLR | libil2cpp.so + global-metadata.dat；HotUpdate 程序集 | Data 目录 Managed/Metadata；MonoScript；非标准 metadata 头 | 需 Il2CppDumper（缺失，记缺口）；metadata 加密先判头 |
| Cocos2d-x | libcocos2dcpp.so；JET/VISPACK 自定义容器；CMPH 哈希索引 | 无后缀大文件；自定义 magic；明文目录名样例；配置类清单 | 容器格式还原在阶段 4 |
| libGDX | assets 资源包；native 渲染库 | 工程结构与资源包命名 | 偏离线游戏逻辑 |
| Flutter | libflutter.so；Dart 快照 | 引擎 so + 快照文件 | 本轮程序未深入 |
| WebView 封装层 | 主 Activity 为 WebView；payload.bin 加密载荷；离线 URL 门 | 封装层代码薄；业务在远程页或加密载荷；AES 密钥派生线索 | 离线载荷先判加密算法与密钥来源；在线内容属 C 级 |
| Go 内核 | libclash 类大体积 Go so | Go buildinfo、mihomo/clash 标识、协议栈关键词 | 符号表处理与 C++ 不同 |
| 原生 Android / Kotlin | 普通 dex + 标准 SDK | 包结构常规 | 静态可读度最高 |

## 四、许可 / 网络保护形态

| 形态 | 识别要点 | 分级 |
|---|---|---|
| 服务端许可 / 凭证核验 | 本地无硬编码校验规则；verify/激活/有效期由后端返回；远程公告/门控 JSON | C 级：本地改 URL/UI 不能伪造许可状态 |
| 服务端下发内容 | 素材/规则/配置远程下发；本地仅缓存 | C 级；本地缓存可展示但不可信任 |
| 远程更新 / 远程载荷加载 | 远程 URL 拉取 dex/jar/so/公告；签名一致性链 | C/D 级；记录下载链路与验签位置，不联调 |
| 在线模式 / 结算 | 数值、匹配、付费、结算服务端校验 | 本地改动只影响客户端表现/本地离线模式/界面 |

## 五、识别顺序建议

1. 先看主 dex 可读度与 jadx 产出量 → 判是否内存封装/抽取 dex。
2. 列 `lib/<abi>/` so 体积与符号 → 判保护层/VMP/业务 native 归属。
3. 扫 assets 容器 magic 与大文件 → 判引擎形态与自定义封包。
4. 关键词分组扫串 → 归类许可/网络/调试感知/SDK 线索。
5. 所有"校验/验签/完整性"点先记证据位置，是否触发拒绝加载标【未确认】，留待动态阶段核对。
