<h1 align="center">Surfing v8.1 (Rust Core + Native Compose App)</h1>

<p align="center">
  <strong>Android 13 ~ 17 透明代理内核守护与原生极简控制面板（稳定版）</strong><br>
  支持 KernelSU · Magisk · APatch | 静态 Rust 守护进程 <code>surfd</code> + Jetpack Compose 原生应用一体化刷机包
</p>

<p align="center">
  <a href="./README.md">English</a> · <strong>简体中文</strong> · <a href="./docs/control-commands.md">CLI 控制与排障手册</a>
</p>

---

## 项目简介

**Surfing v8.1** 是基于 [GitMetaio/Surfing](https://github.com/GitMetaio/Surfing)（GPL-3.0）与 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 深度重构的新一代 Android Root 透明代理方案，已在 **Android 17（澎湃 OS 4 / GKI 6.1 / KernelSU 3.0）** 全链路实测通过：

- **单体静态 Rust 守护核心（`surfd` / `surfctl`）**：以单个 `aarch64-unknown-linux-musl` 全静态二进制（约 1.4 MB，全程 `#![forbid(unsafe_code)]`）替代旧版 Shell 脚本与多路 `inotifyd`，内置内核 `flock` 锁、定长日志轮转（2 MB × 3）、进程监督器与单连接 6 路并发测速转发。
- **全模式透明代理与毫秒级门控**：完整支持 **TPROXY（TCP+UDP）**、**REDIRECT（TCP）**、**TUN** 与 **MIXED** 透明代理及 IPv4/IPv6 双栈接管；采用 `RulePlan` IR 管道直喂 `iptables-restore --noflush --wait`，支持 `SURF_GATE` 瞬时放行直连 / 恢复接管（`disarm` / `arm`）且核心零重启，异常失败自动原子回滚并复原 `tether_offload`。
- **一体化原生交互 APK（零 WebView、无后台常驻）**：刷机包内置个人签名原生 **Kotlin + Jetpack Compose + Material 3** 控制面板（约 2.4 MB，刷入自动安装并自动绑定免 Root 白名单），适配 Android 17 Edge-to-Edge 动态系统栏、Predictive Back 预测性返回与下拉控制中心 `TileService` 快捷磁贴；退后台 5 秒自动释放 IPC 连接，零后台常驻进程。
- **生产级安全收敛与免 Root UDS 鉴权**：
  - `mihomo` 控制面收敛至私有 UDS（`/dev/.surfing/mihomo.sock`，`0660 root:net_admin`），杜绝 `0.0.0.0:9090` 无鉴权暴露；`/data/adb/box_bll/clash/config.yaml` 与 `surfd.toml` 固化 `0640`、`run/` 目录固化 `0750`（`root:net_admin`）；
  - APK 经专属 SELinux `mlstrustedobject` 类型 `surfd_socket` 直连 `/dev/.surfing/surfd.sock`，由 `surfd` 通过内核 **`SO_PEERCRED` + 纯 Rust APK Signature Scheme v2/v3 证书 SHA-256** 双因子鉴权放行，全程免 Root 使用；
  - 配置更新严格走 **通用策略组自动兼容转换 → 强类型 / `mihomo -t` 预检 → 最多 5 份快照 → `fsync` + 原子 `rename` → 探活失败自动回滚** 事务闭环。

---

## 仓库架构

```text
Surfing/
├── rust/                         # Rust Workspace（unsafe_code = "forbid"）
│   ├── crates/
│   │   ├── surf-proto/           # 4B 长度前缀 JSON IPC 协议（v1）与错误码定义
│   │   ├── surf-config/          # surfd.toml 模型、通用 url-test 双层包壳、动态规则引擎、原子事务与 5 快照
│   │   ├── surf-net/             # RulePlan IR、iptables-restore 引擎、门控、巡检自愈、邻居表与多用户 UID
│   │   ├── surf-proc/            # mihomo 进程监督、-t 预检、私有 UDS HTTP/WS 客户端、flock、日志轮转
│   │   ├── surf-watch/           # Netlink/inotify 单进程事件防抖监听与 Wi-Fi SSID/BSSID 旁路策略
│   │   └── surfd/                # multi-call 主程序（surfd 守护 + surfctl CLI + APK v2/v3 验签）
│   └── scripts/build-musl.sh     # aarch64-unknown-linux-musl 静态交叉编译脚本
├── module/                       # 极薄 Root 模块壳（KernelSU / Magisk / APatch）
│   ├── customize.sh              # 安装/无损升级壳（自动安装内置 APK、绑定白名单并固化目录权限）
│   ├── Surfing_service.sh        # 开机延迟引导 surfd daemon --boot（< 800 B）
│   ├── uninstall.sh              # 卸载前执行 emergency-clean 复位规则与 tether_offload 防断网
│   ├── sepolicy.rule             # 最小权限 SELinux 规则（定义 surfd_socket 专属类型）
│   └── build-zip.sh              # 一体化刷机 ZIP 打包脚本（自动附加时分秒时间戳）
├── android/                      # 原生控制面板 APK（Kotlin + Jetpack Compose）
│   └── app/                      # targetSdk 37 / minSdk 33 / arm64-v8a / R8 Release ~2.4 MB
├── box_bll/                      # 默认配置模板骨架（block.list、config.yaml、ASN.mmdb、默认规则集）
└── docs/control-commands.md      # surfctl 命令行运维与排障手册
```

---

## 核心功能清单

| 模块 | 核心能力 |
| :--- | :--- |
| **总览** | 主开关启停、`SURF_GATE` 瞬时暂停直连 / 恢复代理、核心重启、当前出口节点与实时延迟（点击原地重测）、**Huawei / Google / Cloudflare** 三路统一延迟动态连通性探测（仅前台停留总览页刷新，切后台立即停止）、透明代理方式与 Clash 分流模式快切、内存 RSS / Wi-Fi / IPv6 监控与开关 |
| **节点与测速** | 可展开策略组卡片（支持「自动优选」与「自定义锁定」+ `store-selected` 重启记忆）、6 级历史稳定性徽标、最小覆盖去重一键并发测速、带时间戳的持久化延迟缓存（重启不清空且自动吸收 Mihomo 后台健康检查新延迟）、节点超时静默标记、澎湃风轻量胶囊提示条与机场订阅刷新 |
| **连接与分流** | **当前连接**：实时流量统计、热点设备 IP+MAC 邻居表识别、未知来源独立统计与筛选、单条连接一键「代理 ↔ 直连」（独立写入 `dynamic_direct.list` / `dynamic_proxy.list` 热重载 + 精准断旧连，不污染自定义规则）与修改记录抽屉（单条撤销 + 一键恢复）；<br>**应用分流**：黑名单绕过 / 白名单代理 / 纯 Core、小米双开空间 `999` 支持、澎湃 OS `MIUIOP(10022)` 权限引导与 `SURF_BLOCK` UID 断网；<br>**网络与规则集**：Wi-Fi SSID/BSSID 自动旁路、热点共享策略、Mihomo 规则检索与规则集热更新 |
| **诊断与配置** | 10ms 级防火墙巡检与一键自愈、安全基线与端口审计、IPC 安全白名单绑定、四大核心文件（`config.yaml` / `surfd.toml` / `block.list` / `hosts`）原子事务编辑、本地文件零权限导入（Android SAF）、通用订阅 `url-test` 自动包壳兼容、5 份快照一键回滚、分频道日志、Fake-IP 清理、DNS 探测与紧急逃生清理 |
| **系统快捷磁贴** | 下拉控制中心 `TileService` 快捷开关，支持锁屏 `unlockAndRun` 安全校验，按需短连、零后台常驻 |

---

## 安装与升级

1. **刷入一体化 Root 模块**：
   - 从 [Releases](https://github.com/Xcge/Surfing/releases/latest) 下载最新的 `Surfing_v8.1.0_release_<时间戳>.zip`。
   - 在 **KernelSU / Magisk / APatch** 管理器中直接刷入并重启手机。
   - 刷入脚本会自动完成：安装/更新内置签名版 `Surfing` 控制面板 APK、写入免 Root UDS 证书白名单、无损保留既有 `config.yaml` / `surfd.toml` / 个人自定义规则，并固化核心文件权限。
2. **导入订阅 / 个人配置**：
   - 打开 **Surfing** → 切换至 **诊断 → 配置事务编辑与历史快照** → 选择 **Clash** → 点击 **导入本地文件**（或「仅编辑订阅区块」填入订阅链接）→ 先点 **仅预检 (Dry-Run)** 确认通过 → 点击 **保存并生效**。
   - 第三方机场订阅中的纯 `url-test` 地区组会在保存时自动无损升级为「外层 `select` + 内层 `url-test`」双层结构，立即支持节点页的自定义锁定与动态直连/代理。
3. **日常使用**：
   - 在系统下拉控制中心添加 **Surfing** 快捷磁贴即可一键启停；完整 CLI 排障命令见 [docs/control-commands.md](./docs/control-commands.md)。

---

## 本地从源码构建

### 环境要求
- Rust 工具链（`aarch64-unknown-linux-musl` target + `zig` 或对应 musl 交叉链接器）
- JDK 17 + Android SDK（`compileSdk 37`、`build-tools 37.0.0`）+ Gradle 9.x

### 一体化构建正式刷机包

```bash
# 运行 Rust fmt/clippy/test、静态交叉编译 surfd、编译签名 Release APK 并打包刷机 ZIP
./build.sh --release

# 或注入本地 mihomo ARM64 二进制离线打包
./build.sh --mihomo-bin /path/to/mihomo-android-arm64 --release
```

产物自动输出至 `dist/Surfing_v8.1.0_release_<YYYYMMDD_HHMMSS>.zip` 与 `dist/Surfing_8.1.0_<YYYYMMDD_HHMMSS>.apk`。

### 单独运行 Android 测试与 Lint

```bash
cd android
gradle testDebugUnitTest lintDebug
```

---

## 免责声明与开源许可

- 本项目仅供网络技术学习、研究与个人合规环境测试使用，请严格遵守所在地区法律法规及服务条款，使用本工具产生的一切风险与后果由使用者自行承担。
- 在修改系统配置或刷入 Root 模块前，请务必提前备份个人重要数据。
- 本项目遵循 **GNU General Public License v3.0 ([LICENSE](./LICENSE))** 开源发布，致谢上游 [GitMetaio/Surfing](https://github.com/GitMetaio/Surfing) 与 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 社区。
