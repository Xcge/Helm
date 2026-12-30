# Surfing v8 命令行控制与排障手册（`surfctl`）

> 适用版本：Surfing v8（Rust Core `surfd` / `surfctl`）  
> 二进制路径：`/data/adb/box_bll/bin/surfctl`（指向 `surfd` 的 multi-call 软链）  
> 控制套接字：`/dev/.surfing/surfd.sock`（`SO_PEERCRED` + APK v2/v3 证书 SHA-256 鉴权）

---

## 1. 常用指令速查

| 场景 | 执行命令（Root Shell） | 说明 |
| :--- | :--- | :--- |
| 查看版本与协议能力 | `/data/adb/box_bll/bin/surfctl version --json` | 显示 `surfd` 版本、协议号与能力位 |
| 查看实时运行状态 | `/data/adb/box_bll/bin/surfctl status` | 输出核心 PID/RSS、防火墙阶段、门控、模式与 Wi-Fi 旁路状态 |
| 瞬时暂停直连（保留链） | `/data/adb/box_bll/bin/surfctl firewall disarm` | 切换 `SURF_GATE_OFF`，核心零重启 |
| 瞬时恢复代理接管 | `/data/adb/box_bll/bin/surfctl firewall arm` | 切换 `SURF_GATE_ON`，毫秒恢复 |
| 巡检防火墙规则 | `/data/adb/box_bll/bin/surfctl firewall check` | 扫描 `iptables` / `ip6tables` / 策略路由表 2024 |
| 一键巡检并自愈 | `/data/adb/box_bll/bin/surfctl firewall repair` | 若规则完整则跳过，缺失时自动原子重建 |
| 重建全部代理规则 | `/data/adb/box_bll/bin/surfctl firewall renew` | 完整重载并应用当前 `surfd.toml` 防火墙规则 |
| 同步本机防回环 IP | `/data/adb/box_bll/bin/surfctl firewall sync-local-ips` | 刷新 `LOCAL_IP_V4` / `LOCAL_IP_V6` 链 |
| 紧急逃生清理（防断网） | `/data/adb/box_bll/bin/surfctl emergency-clean` | 卸载全部 Surfing 规则、清理 `ip rule` 并恢复 `tether_offload=1` |
| 初始化默认配置 | `/data/adb/box_bll/bin/surfctl config init /data/adb/box_bll/surfd.toml` | 全新部署生成默认 `surfd.toml`（加 `--force` 强制覆盖） |
| 校验配置与端口一致性 | `/data/adb/box_bll/bin/surfctl config validate /data/adb/box_bll/surfd.toml --clash /data/adb/box_bll/clash/config.yaml` | 校验 `surfd.toml` 强类型约束、端口对齐与安全基线 |

---

## 2. 模块开关与手动接管标记

- **模块禁用总开关**：`/data/adb/modules/Surfing/disable`
  - 创建该文件（或在 KernelSU/Magisk 管理器关闭模块开关）：`surfd` 事件监听线程自动停止核心并卸载防火墙规则。
  - 删除该文件（或重新打开模块开关）：`surfd` 自动拉起核心并重建规则。
- **禁止自动控制标记**：`/data/adb/box_bll/manual`
  - 存在时跳过开机自动启动与自动网络触发，仅响应手工 RPC / CLI 指令。

---

## 3. 核心服务与原始 RPC 调用

```sh
# 启停或重启 mihomo 核心（通过 surfd 守护统一管理）
su -c '/data/adb/box_bll/bin/surfctl rpc service.start'
su -c '/data/adb/box_bll/bin/surfctl rpc service.stop'
su -c '/data/adb/box_bll/bin/surfctl rpc service.restart'

# 查看安全基线审计结果
su -c '/data/adb/box_bll/bin/surfctl rpc config.audit'

# 查看当前 Wi-Fi SSID/BSSID 探测结果
su -c '/data/adb/box_bll/bin/surfctl rpc network.wifi_status'

# 列出最近 5 份配置快照并回滚
su -c '/data/adb/box_bll/bin/surfctl rpc config.snapshots "{\"target\":\"clash\"}"'
su -c '/data/adb/box_bll/bin/surfctl rpc config.rollback "{\"target\":\"clash\"}"'

# 查看定长轮转日志（surfd / mihomo / mihomo_error）
su -c '/data/adb/box_bll/bin/surfctl rpc logs.tail "{\"channel\":\"surfd\",\"max_lines\":80}"'
```

---

## 4. 关键运行目录与套接字说明

| 路径 | 权限 / 标签 | 用途 |
| :--- | :--- | :--- |
| `/data/adb/box_bll/surfd.toml` | `0644 root:net_admin` | Surfing v8 强类型主配置文件 |
| `/data/adb/box_bll/clash/config.yaml` | `0644 root:net_admin` | Mihomo 核心配置文件 |
| `/data/adb/box_bll/.snapshots/` | `root:net_admin` | 配置原子事务历史快照（每目标最多保留 5 份） |
| `/data/adb/box_bll/run/surfd.log` | 定长 2 MB × 3 | `surfd` 守护进程轮转日志 |
| `/dev/.surfing/surfd.sock` | `0666` / `u:object_r:surfd_socket:s0` | APK 与 `surfctl` 控制面 UDS（内核 `SO_PEERCRED` + 证书双鉴权） |
| `/dev/.surfing/mihomo.sock` | `0660 root:net_admin` | `mihomo` 内部控制 UDS（仅 `surfd` 可访问，禁止第三方 App 直连） |
