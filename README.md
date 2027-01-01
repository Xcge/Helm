<div align="center">

<h1>Helm 透明代理控制面板</h1>

<p><strong>Rust 原生重构 · 双核秒级热插拔 · 极致轻快与零妥协安全</strong></p>

<p>
  <img src="https://img.shields.io/badge/Helm-v8.3.0-2563EB?style=flat-square" alt="Helm v8.3.0" />
  <img src="https://img.shields.io/badge/Core-Rust%20Static%20Daemon-EA580C?style=flat-square" alt="Rust Static Daemon" />
  <img src="https://img.shields.io/badge/Dual--Core-Mihomo%20%E2%86%94%20Meow--RS-0EA5E9?style=flat-square" alt="Dual-Core" />
  <img src="https://img.shields.io/badge/Android-17%20%C2%B7%20HyperOS%204-10B981?style=flat-square" alt="Android 17 HyperOS 4" />
  <img src="https://img.shields.io/badge/Root-KernelSU%20%C2%B7%20Magisk%20%C2%B7%20APatch-6366F1?style=flat-square" alt="Root Support" />
</p>

<p>
  <strong>简体中文</strong> · <a href="./README_EN.md">English</a> · <a href="./docs/control-commands.md">CLI 控制与排障手册</a> · <a href="https://github.com/Xcge/Helm/releases/latest">下载最新版</a>
</p>

</div>

> 彻底告别旧版 Shell 脚本与多路 `inotifyd` 常驻进程！Helm 以约 **1.5 MB** 全静态 Rust 守护核心（`helmd`，`#![forbid(unsafe_code)]`）统一编排 Netfilter 双栈防火墙、配置事务与私有 UDS 鉴权，并首创 **Mihomo (Go) ⇄ Meow-RS (Rust)** 双核热插拔架构：同一时刻仅运行一颗核心，闲置零开销，切换约 **2.7 s** 不掉线，异常自动回滚。

| `2.7 MB` | `-70%` | `-72%` | `2.7 s` |
| :---: | :---: | :---: | :---: |
| Rust 守护进程常驻内存<br>（`helmd`，精简至 1 进程） | 核心物理内存最高降幅<br>（176.6 → 52.1 MB） | Rust 内核二进制体积缩小<br>（61.0 → 17.1 MB） | 双核无感热切换耗时<br>（失败自动回滚） |

---

## 真机实测性能跃升

> 实测环境：**小米 14 Ultra · Android 17（HyperOS 4）· 内核 6.1.157 · KernelSU 3.0**

### 核心稳态物理内存（VmRSS）

| 方案 | 稳态内存 | 对比说明 |
| :--- | :---: | :--- |
| Mihomo 标准常驻 | `176.6 MB` | 基准 |
| Mihomo 调优轻量化后 | `86.7 MB` | 内存优化（`GOMEMLIMIT` / GC 调优） |
| **Meow-RS (Rust) 稳态** | **`52.1 MB`** | **最高节省 70%** |

### 代理内核二进制体积（ARM64）

| 内核 | 文件体积 | 对比说明 |
| :--- | :---: | :--- |
| Mihomo (`Go`) | `61.0 MB`（64,007,896 B） | 基准 |
| **Meow-RS (`Rust musl`)** | **`17.1 MB`（17,948,200 B）** | **缩小 72%** |

### 控制面常驻监听进程数

| 方案 | 常驻进程数 | 说明 |
| :--- | :---: | :--- |
| 旧版 Shell + `inotifyd` | `4 个进程` | 多路脚本监听、易引发 fork/exec 风暴 |
| **Helm `helmd`（Rust）** | **`1 个进程`** | **精简 75%**，单进程防抖监听 |

---

## 双核热插拔引擎

平时仅运行一颗代理核心，闲置核心 **0 MB 内存 / 0% CPU**；切换时通过配置事务与健康探测热插拔，约 **2.7~3.8 s** 无感完成，探测失败自动回滚。

| 对比维度 | Mihomo（主力核心 · Go） | Meow-RS（性能核 · Rust） |
| :--- | :--- | :--- |
| **定位** | 稳健通用，全协议兼容 | 极致省内存，轻量常驻 |
| **二进制体积** | `61.0 MB` | `17.1 MB` |
| **稳态物理内存** | `~86.7 MB`（含 `GOMEMLIMIT` 调优） | `52~57 MB`（内置 mimalloc v2） |
| **协议覆盖 / GC** | `100%` 基准 | `0 ms` GC 停顿 |

---

## 系统数据流架构

```mermaid
flowchart LR
  APP["Kotlin Compose APK<br/>com.helm.app · 2.6 MB"]
  DAEMON["helmd 守护进程<br/>Rust · 1.5 MB / 2.7 MB RSS · UDS 鉴权"]
  CORE["Mihomo / Meow-RS<br/>双核热插拔 · 单核运行"]
  NET["Linux Netfilter<br/>TPROXY · 双栈 · 毫秒门控"]

  APP <-->|"SO_PEERCRED + APK 验签"| DAEMON
  DAEMON <-->|"core.sock (0600)"| CORE
  DAEMON -->|"RulePlan IR"| NET
  CORE <--> NET
```

- **全模式透明代理与毫秒门控**：支持 **TPROXY（TCP+UDP）**、**REDIRECT（TCP）**、**TUN**、**MIXED** 与 IPv4/IPv6 双栈接管；通过 `HELM_GATE` 瞬时放行/恢复且核心零重启，异常自动回滚并复原 `tether_offload`。
- **生产级安全收敛**：`core.sock`（`0600 root:net_admin`）、`config.yaml` / `helmd.toml`（`0640`）、`run/`（`0750`），杜绝 `0.0.0.0:9090` 无鉴权暴露；APK 通过 SELinux `helmd_socket` 直连 `/dev/.helm/helmd.sock`，内核 **`SO_PEERCRED` + 纯 Rust APK v2/v3 证书 SHA-256** 双因子鉴权，日常免 Root 使用。
- **原子配置事务**：**通用策略组兼容包壳 → 强类型 / `-t` 预检 → 最多 5 份快照 → `fsync` + 原子 `rename` → 探活失败自动回滚**。

---

## 项目架构与刷机包文件树

### 源码仓库结构（Helm v8.3.0）

```text
Helm/
├── build.sh                      # 一体化构建脚本（ZIP + 签名 APK）
├── module/                       # 极薄 Root 模块壳（KernelSU / Magisk / APatch）
│   ├── customize.sh              # 安装/无损升级（装 APK、绑白名单、固权限）
│   ├── Helm_service.sh           # 开机引导 helmd daemon --boot（< 800 B）
│   ├── uninstall.sh              # 卸载前 emergency-clean 与恢复 tether_offload
│   ├── module.prop / sepolicy.rule
│   └── build-zip.sh              # 时间戳刷机包打包脚本
├── rust/crates/                  # Rust Workspace（unsafe_code = "forbid"）
│   ├── helm-proto/               # UDS 协议与错误码 RPC 定义
│   ├── helm-config/              # 强类型配置、双层包壳、动态规则、5 快照事务
│   ├── helm-net/                 # RulePlan IR、iptables-restore、邻居表与 UID
│   ├── helm-proc/                # mihomo/meow 双核监督、-t 预检、锁与日志轮转
│   ├── helm-watch/               # Netlink/inotify 防抖监听与 Wi-Fi 旁路策略
│   └── helmd/                    # 守护主程序 + helmctl CLI + APK v2/v3 验签
├── android/app/src/main/         # 原生 Compose APK（com.helm.app）
│   └── kotlin/com/helm/app/
│       ├── core/designsystem/    # 设计规范与组件
│       ├── core/ipc/ & proto/    # UDS 客户端与协议映射
│       ├── data/                 # 状态与配置数据层
│       ├── feature/              # overview / nodes / rules / config / diagnostics
│       └── tile/                 # 控制中心 TileService 快捷磁贴
├── helm/                         # 默认模板骨架（block.list、config.yaml、rules）
└── docs/control-commands.md      # helmctl 命令行运维与排障手册
```

### 一体化刷机包产物（`Helm_v8.3.0_release_*.zip` · 39 MB）

```text
Helm_v8.3.0_release.zip
├── META-INF/                     # 刷机引导元数据
├── Helm_service.sh               # 742 B
├── customize.sh                  # 7.7 KB
├── uninstall.sh                  # 1.8 KB
├── module.prop / sepolicy.rule
├── app/
│   └── Helm.apk                  # 2.6 MB（签名 Release，零后台常驻）
└── helm/
    ├── block.list                # 断网黑名单
    ├── bin/
    │   ├── helmd                 # 1.5 MB（静态 musl，含 helmctl）
    │   ├── clash                 # 61.0 MB（Mihomo ARM64 主核）
    │   └── meow                  # 17.4 MB（Meow-RS ARM64 性能核）
    └── clash/
        ├── config.yaml           # 默认配置模板
        ├── ASN.mmdb              # 9.9 MB（IP 归属数据库）
        ├── etc/                  # dynamic_direct / dynamic_proxy / hosts / 自定义规则
        └── rules/                # 32 个内置规则集（mrs / list）
```

---

## 原生界面预览（4 大核心页面）

| 页面 | 核心能力 |
| :--- | :--- |
| **1. 总览** | 主开关启停、瞬时暂停代理/重启核心、当前出口节点与实时延迟（点击原地重测）、**Huawei / Google / Cloudflare** 三路前台动态连通性探测、代理方式（`TPROXY` / `REDIRECT` / `MIXED`）与分流模式（规则/全局/直连）快切、内存 RSS / IPv6 / Wi-Fi 开关 |
| **2. 节点** | 可展开策略组卡片，支持「自动优选（`url-test`）」与「自定义锁定（`select` + `store-selected`）」切换、历史稳定性徽标、最小覆盖去重并发测速、持久化延迟缓存、超时静默标记与订阅刷新 |
| **3. 规则** | **当前连接 / 应用分流 / 规则与网络** 三 Tab；热点设备 IP+MAC 识别、未知来源独立统计、单条连接一键「代理 ↔ 直连」（独立写入动态规则表，不污染自定义规则）与撤销抽屉；支持小米双开空间 `999` 与 `HELM_BLOCK` UID 断网 |
| **4. 诊断** | 一键巡检与自愈、**Mihomo / Meow-RS 双核热切换卡片**、查 DNS / 删缓存 / 看日志快捷操作、四大核心文件原子事务编辑与本地导入（SAF）、5 快照一键回滚、安全基线审计、规则集管理与紧急恢复网络 |

---

## 安装与升级

1. **刷入一体化 Root 模块**：
   - 从 [GitHub Releases](https://github.com/Xcge/Helm/releases/latest) 下载 `Helm_v8.3.0_release_<时间戳>.zip`。
   - 在 **KernelSU / Magisk / APatch** 管理器中刷入并重启。
   - 安装脚本会自动安装/更新内置签名 `Helm.apk`、写入免 Root UDS 证书白名单、无损保留已有配置与个人自定义规则，并固化目录权限。
2. **导入订阅 / 配置**：
   - 打开 **Helm** → **诊断 → 配置事务编辑与历史快照** → 选择 **Clash** → 点击 **导入本地文件**（或编辑订阅区块）→ **Dry-Run 预检** → **保存并生效**。
3. **日常使用**：
   - 可在系统下拉控制中心添加 **Helm** 快捷磁贴一键启停；完整命令行说明见 [docs/control-commands.md](./docs/control-commands.md)。

---

## 本地从源码构建

### 环境要求
- Rust 工具链（`aarch64-unknown-linux-musl` + `zig` 或兼容交叉链接器）
- JDK 17 + Android SDK（`compileSdk 37`、`build-tools 37.0.0`）+ Gradle 9.x

```bash
# 运行 Rust fmt/clippy/test、静态交叉编译 helmd、编译签名 Release APK 并打包 ZIP
./build.sh --release

# 或注入本地 mihomo ARM64 二进制离线打包
./build.sh --mihomo-bin /path/to/mihomo-android-arm64 --release

# 单独运行 Android 单元测试与 Lint
cd android && gradle testDebugUnitTest lintDebug
```

产物输出至 `dist/Helm_v8.3.0_release_<YYYYMMDD_HHMMSS>.zip` 与 `dist/Helm_8.3.0_<YYYYMMDD_HHMMSS>.apk`。

---

## 免责声明与开源许可

- 本项目仅供网络技术学习、研究与个人合规环境测试使用，请严格遵守所在地区法律法规及服务条款，相关风险由使用者自行承担。
- 刷入 Root 模块或修改系统网络规则前，请务必备份重要数据。
- 基于 **GNU General Public License v3.0 ([LICENSE](./LICENSE))** 开源发布，致谢上游 [GitMetaio/Surfing](https://github.com/GitMetaio/Surfing)、[MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 与 [meow-rs](https://github.com/meow-rs/meow-rs) 生态。
