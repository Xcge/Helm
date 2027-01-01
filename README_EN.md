<div align="center">

<h1>Helm Transparent Proxy Control Panel</h1>

<p><strong>Ground-Up Rust Rewrite · Dual-Core Hot-Swap · Ultra-Light &amp; Hardened Security</strong></p>

<p>
  <img src="https://img.shields.io/badge/Helm-v8.3.0-2563EB?style=flat-square" alt="Helm v8.3.0" />
  <img src="https://img.shields.io/badge/Core-Rust%20Static%20Daemon-EA580C?style=flat-square" alt="Rust Static Daemon" />
  <img src="https://img.shields.io/badge/Dual--Core-Mihomo%20%E2%86%94%20Meow--RS-0EA5E9?style=flat-square" alt="Dual-Core" />
  <img src="https://img.shields.io/badge/Android-17%20%C2%B7%20HyperOS%204-10B981?style=flat-square" alt="Android 17 HyperOS 4" />
  <img src="https://img.shields.io/badge/Root-KernelSU%20%C2%B7%20Magisk%20%C2%B7%20APatch-6366F1?style=flat-square" alt="Root Support" />
</p>

<p>
  <a href="./README.md">简体中文</a> · <strong>English</strong> · <a href="./docs/control-commands.md">CLI Control Manual (CN)</a> · <a href="https://github.com/Xcge/Helm/releases/latest">Latest Release</a>
</p>

</div>

> Goodbye legacy shell scripts and multi-process `inotifyd` watchers. Helm orchestrates dual-stack Netfilter rules, transactional config commits, and private UDS authentication inside a single **~1.5 MB** static Rust daemon (`helmd`, `#![forbid(unsafe_code)]`), featuring a **Mihomo (Go) ⇄ Meow-RS (Rust)** dual-core hot-swap engine: only one core runs at a time, zero idle overhead, **~2.7 s** seamless switching with automatic rollback on failure.

| `2.7 MB` | `-70%` | `-72%` | `2.7 s` |
| :---: | :---: | :---: | :---: |
| Rust daemon resident RSS<br>(`helmd`, 1 process) | Peak core RSS reduction<br>(176.6 → 52.1 MB) | Rust core binary reduction<br>(61.0 → 17.1 MB) | Dual-core hot-swap time<br>(auto-rollback on error) |

---

## Benchmark Highlights (On-Device)

> Measured on: **Xiaomi 14 Ultra · Android 17 (HyperOS 4) · Linux 6.1.157 · KernelSU 3.0**

### Steady-State Physical Memory (VmRSS)

| Setup | Resident RSS | Notes |
| :--- | :---: | :--- |
| Mihomo (default) | `176.6 MB` | Baseline |
| Mihomo (tuned lightweight) | `86.7 MB` | `GOMEMLIMIT` / GC tuning |
| **Meow-RS (`Rust`) steady** | **`52.1 MB`** | **Up to 70% lower RSS** |

### Proxy Core Binary Size (ARM64)

| Core | Binary Size | Notes |
| :--- | :---: | :--- |
| Mihomo (`Go`) | `61.0 MB` (64,007,896 B) | Baseline |
| **Meow-RS (`Rust musl`)** | **`17.1 MB` (17,948,200 B)** | **72% smaller** |

### Resident Control-Plane Processes

| Setup | Processes | Notes |
| :--- | :---: | :--- |
| Legacy Shell + `inotifyd` | `4 processes` | Multiple script watchers, fork/exec spikes |
| **Helm `helmd` (`Rust`)** | **`1 process`** | **75% fewer**, single debounced watcher |

---

## Dual-Core Hot-Swap Engine

Only one proxy core runs at a time (idle core consumes **0 MB / 0% CPU**). Switching executes via transactional validation and health probing in **~2.7–3.8 s** with automatic rollback on failure.

| Metric | Mihomo (Primary · Go) | Meow-RS (Performance · Rust) |
| :--- | :--- | :--- |
| **Role** | Reliable default, full compatibility | Ultra-low memory, lean standby |
| **Binary Size** | `61.0 MB` | `17.1 MB` |
| **Steady RSS** | `~86.7 MB` (with `GOMEMLIMIT` tuning) | `52–57 MB` (bundled mimalloc v2) |
| **Coverage / GC** | `100%` baseline | `0 ms` GC pauses |

---

## Architecture & Data Flow

```mermaid
flowchart LR
  APP["Kotlin Compose APK<br/>com.helm.app · 2.6 MB"]
  DAEMON["helmd Daemon<br/>Rust · 1.5 MB / 2.7 MB RSS · UDS Auth"]
  CORE["Mihomo / Meow-RS<br/>Dual-Core Hot-Swap · Single Active"]
  NET["Linux Netfilter<br/>TPROXY · Dual-Stack · Fast Gate"]

  APP <-->|"SO_PEERCRED + APK Sig Pin"| DAEMON
  DAEMON <-->|"core.sock (0600)"| CORE
  DAEMON -->|"RulePlan IR"| NET
  CORE <--> NET
```

- **Full-Mode Transparent Proxy & Instant Gate**: Supports **TPROXY (TCP+UDP)**, **REDIRECT (TCP)**, **TUN**, and **MIXED** modes over dual-stack IPv4/IPv6. `HELM_GATE` pauses/resumes proxying without restarting the core, with automatic rollback and `tether_offload` restoration on failure.
- **Hardened Control Plane & Rootless UDS Auth**: `core.sock` (`0600 root:net_admin`), `config.yaml` / `helmd.toml` (`0640`), and `run/` (`0750`) eliminate unauthenticated `0.0.0.0:9090` exposure. The companion APK connects over SELinux `helmd_socket` (`/dev/.helm/helmd.sock`) using **`SO_PEERCRED` + pure-Rust APK Signature Scheme v2/v3 SHA-256 pinning**.
- **Atomic Config Transactions**: **Proxy-group compat wrapping → typed / `-t` dry-run → 5 rolling snapshots → `fsync` + atomic `rename` → health-probe rollback**.

---

## Repository & Release ZIP Layout

### Source Repository (`Helm v8.3.0`)

```text
Helm/
├── build.sh                      # All-in-one build script (ZIP + signed APK)
├── module/                       # Thin Root module shell (KernelSU / Magisk / APatch)
│   ├── customize.sh              # Installer / lossless upgrader (APK, whitelist, perms)
│   ├── Helm_service.sh           # Minimal boot launcher (< 800 B)
│   ├── uninstall.sh              # Runs emergency-clean & restores tether_offload
│   ├── module.prop / sepolicy.rule
│   └── build-zip.sh              # Timestamped ZIP packager
├── rust/crates/                  # Rust Workspace (unsafe_code = "forbid")
│   ├── helm-proto/               # UDS protocol & RPC error codes
│   ├── helm-config/              # Typed config, group compat wrapper, dynamic rules, 5 snapshots
│   ├── helm-net/                 # RulePlan IR, iptables-restore, neighbors & UIDs
│   ├── helm-proc/                # mihomo/meow supervisor, -t validator, flock, log rotation
│   ├── helm-watch/               # Netlink/inotify debounced watcher & Wi-Fi bypass
│   └── helmd/                    # Daemon + helmctl CLI + APK v2/v3 verifier
├── android/app/src/main/         # Native Compose APK (com.helm.app)
│   └── kotlin/com/helm/app/
│       ├── core/designsystem/    # Theme & UI primitives
│       ├── core/ipc/ & proto/    # UDS client & protocol bindings
│       ├── data/                 # State & config repositories
│       ├── feature/              # overview / nodes / rules / config / diagnostics
│       └── tile/                 # Quick Settings TileService
├── helm/                         # Clean default templates (block.list, config.yaml, rules)
└── docs/control-commands.md      # helmctl CLI reference (CN)
```

### Flashable Release Archive (`Helm_v8.3.0_release_*.zip` · 39 MB)

```text
Helm_v8.3.0_release.zip
├── META-INF/                     # Flash installer metadata
├── Helm_service.sh               # 742 B
├── customize.sh                  # 7.7 KB
├── uninstall.sh                  # 1.8 KB
├── module.prop / sepolicy.rule
├── app/
│   └── Helm.apk                  # 2.6 MB (signed Release, zero background service)
└── helm/
    ├── block.list                # Per-UID blocklist
    ├── bin/
    │   ├── helmd                 # 1.5 MB (static musl, includes helmctl)
    │   ├── clash                 # 61.0 MB (Mihomo ARM64 primary core)
    │   └── meow                  # 17.4 MB (Meow-RS ARM64 performance core)
    └── clash/
        ├── config.yaml           # Default config template
        ├── ASN.mmdb              # 9.9 MB (ASN database)
        ├── etc/                  # dynamic_direct / dynamic_proxy / hosts / custom rules
        └── rules/                # 32 bundled rule sets (mrs / list)
```

---

## Native UI Overview (4 Core Tabs)

| Tab | Highlights |
| :--- | :--- |
| **1. Overview** | Master switch, instant pause/core restart, active outbound node with tap-to-retest latency, foreground-only **Huawei / Google / Cloudflare** connectivity probes, `TPROXY` / `REDIRECT` / `MIXED` and routing mode switchers, RSS / IPv6 / Wi-Fi controls |
| **2. Nodes** | Expandable group cards with **Auto Optimal (`url-test`)** vs **Custom Lock (`select` + `store-selected`)**, stability badges, deduplicated concurrent delay tests, persistent timestamped cache, silent timeout handling, and provider updates |
| **3. Rules** | **Connections / Per-App / Rules & Network** tabs; hotspot IP+MAC neighbor identification, unknown-source filter, one-tap **Proxy ↔ Direct** switching (isolated dynamic rule files) with undo drawer, dual-app space `999`, and `HELM_BLOCK` UID isolation |
| **4. Diagnostics** | One-tap inspect & repair, **Mihomo / Meow-RS dual-core hot-swap card**, DNS check / cache flush / logs shortcuts, transactional editor & SAF local import, 5-snapshot rollback, security baseline audit, rule providers, and emergency network recovery |

---

## Installation & Upgrade

1. Download `Helm_v8.3.0_release_<timestamp>.zip` from [GitHub Releases](https://github.com/Xcge/Helm/releases/latest).
2. Flash in **KernelSU / Magisk / APatch** Manager and reboot. The installer automatically installs/updates the signed `Helm.apk`, enrolls its rootless UDS whitelist, preserves existing configs and custom rules, and hardens permissions.
3. Open **Helm** → **Diagnostics → Config Transactions & Snapshots** → **Clash** → **Import Local File** (or edit subscription block) → **Dry-Run** → **Save & Apply**.
4. Add the **Helm** Quick Settings tile for one-tap toggling. CLI reference: [docs/control-commands.md](./docs/control-commands.md).

---

## Building from Source

- Rust toolchain (`aarch64-unknown-linux-musl` + `zig` or compatible musl linker)
- JDK 17 + Android SDK (`compileSdk 37`, `build-tools 37.0.0`) + Gradle 9.x

```bash
# Runs Rust fmt/clippy/test, static musl build, signed Release APK build, and ZIP packaging
./build.sh --release

# Or bundle a local mihomo ARM64 binary offline
./build.sh --mihomo-bin /path/to/mihomo-android-arm64 --release

# Run Android unit tests & lint
cd android && gradle testDebugUnitTest lintDebug
```

Outputs: `dist/Helm_v8.3.0_release_<YYYYMMDD_HHMMSS>.zip` and `dist/Helm_8.3.0_<YYYYMMDD_HHMMSS>.apk`.

---

## Disclaimer & License

- Provided strictly for educational, research, and lawful personal networking use. Users are responsible for complying with local laws and service agreements.
- Back up your device data before modifying Root modules or network rules.
- Licensed under **GNU General Public License v3.0 ([LICENSE](./LICENSE))**. Credits to [GitMetaio/Surfing](https://github.com/GitMetaio/Surfing), [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo), and [meow-rs](https://github.com/meow-rs/meow-rs).
