<h1 align="center">Surfing v8.1 (Rust Core + Native Compose App)</h1>

<p align="center">
  <strong>Modern Android (13 ~ 17) Transparent Proxy Daemon & Native Minimalist Control Panel (Stable)</strong><br>
  KernelSU · Magisk · APatch | Static Rust Daemon <code>surfd</code> + Bundled Jetpack Compose Native App
</p>

<p align="center">
  <strong>English</strong> · <a href="./README_CN.md">简体中文</a> · <a href="./docs/control-commands.md">CLI Control Manual (CN)</a>
</p>

---

## Overview

**Surfing v8.1** is a ground-up Rust + Jetpack Compose transparent proxy suite inspired by [GitMetaio/Surfing](https://github.com/GitMetaio/Surfing) (GPL-3.0) and powered by [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo). Field-verified on **Android 17 (HyperOS 4, GKI 6.1, KernelSU 3.0)**, it delivers clean architecture, zero WebView bloat, and production-grade safety:

- **Single Static Rust Daemon (`surfd` / `surfctl`)**: A ~1.4 MB statically linked `aarch64-unknown-linux-musl` multi-call binary (`#![forbid(unsafe_code)]`) replacing legacy shell scripts and multiple `inotifyd` watchers, complete with kernel `flock` locking, fixed-size rotating logs (2 MB × 3), process supervision, and 6-way concurrent single-connection HTTP proxying for fast group delay testing.
- **Full-Mode Transparent Proxy & Instant Gate Fast-Path**: Supports **TPROXY (TCP+UDP)**, **REDIRECT (TCP)**, **TUN**, and **MIXED** modes with IPv4/IPv6 dual-stack routing. Firewall rules are compiled via a typed `RulePlan` IR and fed atomically to `iptables-restore --noflush --wait`, featuring instant `SURF_GATE` pause/resume (`disarm` / `arm`) without restarting `mihomo`, plus automatic rollback and `tether_offload` restoration on failure.
- **All-in-One Flashable ZIP with Zero-Background Native App**: Bundles the signed **Kotlin + Jetpack Compose + Material 3** companion app (~2.4 MB R8 release APK) directly inside the module ZIP. Flashing automatically installs/updates the app and enrolls its rootless UDS certificate whitelist. Supports Android 17 Edge-to-Edge bars, Predictive Back, and a Quick Settings `TileService`, releasing its IPC socket 5 seconds after backgrounding with zero resident services.
- **Hardened Control Plane & Rootless UDS Auth**:
  - `mihomo` control API is confined to a private Unix socket (`/dev/.surfing/mihomo.sock`, `0660 root:net_admin`); `config.yaml` and `surfd.toml` are locked to `0640` and `run/` to `0750` (`root:net_admin`).
  - The companion APK connects directly to `/dev/.surfing/surfd.sock` (SELinux `mlstrustedobject` type `surfd_socket`) and is authenticated via kernel **`SO_PEERCRED` + pure-Rust APK Signature Scheme v2/v3 certificate SHA-256 pinning**, requiring zero Root permission during daily use.
  - Configuration commits execute inside an atomic transaction pipeline: **generic proxy-group compatibility wrapping → typed / `mihomo -t` dry-run validation → 5 rolling snapshots → `fsync` + atomic `rename` → hot-reload with automatic rollback**.

---

## Repository Layout

```text
Surfing/
├── rust/                         # Rust Workspace (unsafe_code = "forbid")
│   ├── crates/
│   │   ├── surf-proto/           # 4-byte length-prefixed JSON IPC protocol (v1) & error codes
│   │   ├── surf-config/          # Typed surfd.toml, url-test group compat wrapper, dynamic rules, 5-snapshot Tx
│   │   ├── surf-net/             # RulePlan IR, iptables-restore backend, gate, repair, ARP neighbors, multi-user UIDs
│   │   ├── surf-proc/            # mihomo supervisor, -t validator, private UDS HTTP/WS client, flock, logs
│   │   ├── surf-watch/           # Netlink/inotify debounced watcher & Wi-Fi SSID/BSSID bypass engine
│   │   └── surfd/                # Multi-call entry (surfd daemon + surfctl CLI + APK v2/v3 cert verifier)
│   └── scripts/build-musl.sh     # Static aarch64-unknown-linux-musl cross-build pipeline
├── module/                       # Thin Root Module Shell (KernelSU / Magisk / APatch)
│   ├── customize.sh              # Installer / lossless upgrader (auto-installs APK, enrolls cert, hardens perms)
│   ├── Surfing_service.sh        # Minimal boot launcher (< 800 B)
│   ├── uninstall.sh              # Runs surfctl emergency-clean & restores tether_offload before removal
│   ├── sepolicy.rule             # Least-privilege SELinux policy defining dedicated surfd_socket type
│   └── build-zip.sh              # Timestamped all-in-one flashable ZIP packager (delegated by root build.sh)
├── android/                      # Native Companion App (Kotlin + Jetpack Compose)
│   └── app/                      # targetSdk 37 / minSdk 33 / arm64-v8a / ~2.4 MB R8 Release APK
├── box_bll/                      # Clean initial default templates (block.list, config.yaml, ASN.mmdb, rules)
└── docs/control-commands.md      # CLI operations & troubleshooting reference
```

---

## Feature Highlights

| Area | Capabilities |
| :--- | :--- |
| **Overview** | Master start/stop switch, instant `SURF_GATE` pause/resume, core restart, active outbound node with live latency (tap to retest), foreground-only **Huawei / Google / Cloudflare** unified-delay connectivity probes (auto-refreshes every 15s only while viewing Overview, stops immediately on background), proxy & Clash mode switchers, RSS memory, Wi-Fi & IPv6 controls |
| **Nodes & Latency** | Expandable proxy-group cards supporting **Auto Optimal** vs. **Custom Lock** (persisted across reboots via `store-selected: true`), 6-level stability badges, deduplicated minimal-cover one-tap delay testing, timestamp-aware persistent delay cache, silent timeout handling, HyperOS-style floating capsule toasts, and provider updates |
| **Connections & Rules** | **Active Connections**: live traffic counters, hotspot device IP+MAC identification via neighbor table, standalone unknown-source counter/filter, one-tap **Proxy ↔ Direct** rule switching (persisted to isolated `dynamic_direct.list` / `dynamic_proxy.list` with hot-reload & selective connection close) plus an audit drawer with single-item undo and one-tap reset;<br>**Per-App Routing**: blacklist / whitelist / core modes, MIUI dual-app space `999` support, HyperOS `MIUIOP(10022)` permission banner, and `SURF_BLOCK` UID isolation;<br>**Network & Rule Providers**: Wi-Fi SSID/BSSID auto-bypass, hotspot policies, rule search & provider updates |
| **Diagnostics & Config** | Sub-second firewall inspection & self-repair, security baseline & port audit, one-tap IPC certificate whitelist enrollment, transactional editor for `config.yaml` / `surfd.toml` / `block.list` / `hosts`, zero-permission local config import (Android SAF), automatic `url-test` dual-layer wrapping for third-party subscriptions, 5-snapshot rollback, multi-channel logs, Fake-IP flush, DNS query & emergency clean |
| **Quick Settings Tile** | System control-center `TileService` toggle with lock-screen `unlockAndRun` protection, on-demand IPC, zero background footprint |

---

## Installation & Upgrade

1. **Flash the All-in-One Root Module**:
   - Download the latest `Surfing_v8.1.0_release_<timestamp>.zip` from [Releases](https://github.com/Xcge/Surfing/releases/latest).
   - Flash directly in **KernelSU / Magisk / APatch** Manager and reboot.
   - The installer automatically installs/updates the bundled signed `Surfing` companion APK, enrolls its rootless UDS whitelist, preserves your existing `config.yaml` / `surfd.toml` / custom rules, and hardens directory/file permissions.
2. **Import Your Configuration**:
   - Open **Surfing** → **Diagnostics → Config Transactions & Snapshots** → select **Clash** → tap **Import Local File** (or open the subscription block editor) → run **Dry-Run** (`mihomo -t`) → tap **Save & Apply**.
   - Third-party `url-test` region groups are automatically and idempotently wrapped into outer `select` + inner `url-test` layers upon save, enabling per-node custom lock and dynamic direct/proxy rules.
3. **Daily Operation**:
   - Add the **Surfing** Quick Settings tile from the notification shade for instant toggling.

---

## Building from Source

### Prerequisites
- Rust toolchain with `aarch64-unknown-linux-musl` target and `zig` (or compatible musl cross-linker)
- JDK 17 + Android SDK (`compileSdk 37`, `build-tools 37.0.0`) + Gradle 9.x

### Build the All-in-One Release ZIP

```bash
# Runs cargo fmt/clippy/test, static cross-build, signed Release APK build, and packages ZIP
./build.sh --release

# Or bundle a local mihomo ARM64 binary offline
./build.sh --mihomo-bin /path/to/mihomo-android-arm64 --release
```

Outputs are written with timestamps to `dist/Surfing_v8.1.0_release_<YYYYMMDD_HHMMSS>.zip` and `dist/Surfing_8.1.0_<YYYYMMDD_HHMMSS>.apk`.

### Run Android Unit Tests & Lint

```bash
cd android
gradle testDebugUnitTest lintDebug
```

---

## Disclaimer & License

- This project is provided strictly for educational, research, and lawful personal networking use. Users bear full responsibility for complying with applicable local laws, regulations, and service agreements.
- Always back up your device data and configurations before modifying Root modules or network rules.
- Licensed under the **GNU General Public License v3.0 ([LICENSE](./LICENSE))**. Credits to upstream [GitMetaio/Surfing](https://github.com/GitMetaio/Surfing) and [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo).
