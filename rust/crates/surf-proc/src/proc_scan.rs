//! `/proc` 进程扫描、`user:group` 无 `eval` 解析与安全端口占用校验。
//!
//! 严守安全红线：**严禁盲杀占用端口的未知进程**——仅允许终止 `/proc/<pid>/comm`
//! 明确属于代理核心白名单（`clash` / `mihomo`）的残留进程，否则拒绝清理并报错。

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::process::Command;

/// 允许被自动清理的残留核心进程名白名单（严格校验 `/proc/<pid>/comm`）。
pub const ALLOWED_CORE_COMMS: &[&str] = &["clash", "mihomo", "meow"];

/// 单个运行中进程的 `/proc` 诊断快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcInfo {
    pub pid: u32,
    pub comm: String,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub rss_kb: Option<u64>,
    pub has_socket_fd: bool,
}

/// 通过 `ss -tulnp` 识别到的端口占用条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortOccupier {
    pub port: u16,
    pub pid: u32,
    pub ss_process_name: Option<String>,
}

/// 端口占用安全处置决策。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortAction {
    /// `/proc/<pid>/comm` 属于受管代理核心，允许优雅终止。
    SafeToTerminate,
    /// 非受管进程，严禁盲杀。
    RefuseUnknownProcess,
}

/// 根据 `/proc/<pid>/comm` 判定该占用进程是否允许被自动终止。
pub fn classify_port_occupier(comm: &str, allowed_comms: &[&str]) -> PortAction {
    let trimmed = comm.trim();
    if !trimmed.is_empty() && allowed_comms.contains(&trimmed) {
        PortAction::SafeToTerminate
    } else {
        PortAction::RefuseUnknownProcess
    }
}

/// 扫描 `/proc` 查找进程名（`/proc/<pid>/comm`）匹配 `bin_name` 的全部 PID。
pub fn find_core_pids(proc_root: &Path, bin_name: &str) -> Vec<u32> {
    let Ok(entries) = fs::read_dir(proc_root) else {
        return Vec::new();
    };
    let mut pids = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = pid_str.parse::<u32>() else {
            continue;
        };
        if let Ok(comm) = fs::read_to_string(entry.path().join("comm")) {
            if comm.trim() == bin_name {
                if let Ok(status) = fs::read_to_string(entry.path().join("status")) {
                    if is_proc_zombie(&status) {
                        continue;
                    }
                }
                pids.push(pid);
            }
        }
    }
    pids.sort_unstable();
    pids
}

/// 读取指定 PID 的 `/proc/<pid>` 信息（comm、uid/gid、VmRSS、是否已打开 socket fd）。
pub fn read_proc_info(proc_root: &Path, pid: u32) -> Option<ProcInfo> {
    let pid_dir = proc_root.join(pid.to_string());
    if !pid_dir.is_dir() {
        return None;
    }
    let comm = fs::read_to_string(pid_dir.join("comm"))
        .ok()?
        .trim()
        .to_string();
    let status = fs::read_to_string(pid_dir.join("status")).unwrap_or_default();
    if is_proc_zombie(&status) {
        return None;
    }
    let (uid, gid) = parse_proc_uid_gid(&status)
        .map(|(u, g)| (Some(u), Some(g)))
        .unwrap_or((None, None));
    let rss_kb = parse_proc_status_rss_kb(&status);
    let has_socket_fd = process_has_socket_fd(proc_root, pid);

    Some(ProcInfo {
        pid,
        comm,
        uid,
        gid,
        rss_kb,
        has_socket_fd,
    })
}

/// 检查 `/proc/<pid>/fd/*` 中是否已有 `socket:[...]` 句柄（替代 `ls -l | awk`）。
pub fn process_has_socket_fd(proc_root: &Path, pid: u32) -> bool {
    let fd_dir = proc_root.join(pid.to_string()).join("fd");
    let Ok(entries) = fs::read_dir(fd_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        if let Ok(target) = fs::read_link(entry.path()) {
            if target.to_string_lossy().starts_with("socket:[") {
                return true;
            }
        }
    }
    false
}

/// 读取指定 PID 的 `/proc/<pid>/comm`（若 `/proc/<pid>/status` 存在且处于僵尸/死亡态则返回 `None`）。
pub fn read_proc_comm(proc_root: &Path, pid: u32) -> Option<String> {
    let pid_dir = proc_root.join(pid.to_string());
    if let Ok(status) = fs::read_to_string(pid_dir.join("status")) {
        if is_proc_zombie(&status) {
            return None;
        }
    }
    fs::read_to_string(pid_dir.join("comm"))
        .ok()
        .map(|s| s.trim().to_string())
}

/// 判断 `/proc/<pid>/status` 是否表明进程处于僵尸（`Z`）或死亡（`X`/`x`）状态。
pub fn is_proc_zombie(status_text: &str) -> bool {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("State:") {
            return matches!(
                rest.trim().as_bytes().first().copied(),
                Some(b'Z' | b'X' | b'x')
            );
        }
    }
    false
}

/// 从 `/proc/<pid>/status` 解析物理内存 `VmRSS`（单位 KiB）。
pub fn parse_proc_status_rss_kb(status_text: &str) -> Option<u64> {
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    None
}

/// 从 `/proc/<pid>/status` 解析有效 UID / GID（`Uid:` 与 `Gid:` 第 2 列或第 1 列）。
pub fn parse_proc_uid_gid(status_text: &str) -> Option<(u32, u32)> {
    let mut uid = None;
    let mut gid = None;
    for line in status_text.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut cols = rest.split_whitespace();
            let real = cols.next().and_then(|s| s.parse::<u32>().ok());
            let eff = cols.next().and_then(|s| s.parse::<u32>().ok());
            uid = eff.or(real);
        } else if let Some(rest) = line.strip_prefix("Gid:") {
            let mut cols = rest.split_whitespace();
            let real = cols.next().and_then(|s| s.parse::<u32>().ok());
            let eff = cols.next().and_then(|s| s.parse::<u32>().ok());
            gid = eff.or(real);
        }
    }
    Some((uid?, gid?))
}

/// 调用 `/system/bin/ss -tulnp` 扫描占用指定端口的监听进程列表。
pub fn scan_port_occupiers(target_ports: &[u16]) -> Vec<PortOccupier> {
    let output = Command::new("/system/bin/ss")
        .args(["-tulnp"])
        .output()
        .or_else(|_| Command::new("ss").args(["-tulnp"]).output());
    let Ok(out) = output else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    parse_ss_port_occupiers(&text, target_ports)
}

/// 解析 `ss -tulnp` 输出，精准匹配目标端口监听项并提取 PID（不依赖脆弱空格正则）。
pub fn parse_ss_port_occupiers(ss_output: &str, target_ports: &[u16]) -> Vec<PortOccupier> {
    let port_set: BTreeSet<u16> = target_ports.iter().copied().collect();
    let mut seen: BTreeSet<(u16, u32)> = BTreeSet::new();
    let mut results = Vec::new();

    for line in ss_output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("Netid") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        // 标准 ss -tulnp 列：Netid State Recv-Q Send-Q Local_Addr:Port Peer_Addr:Port [Process]
        let local_addr = cols[4];
        let Some(port_str) = local_addr.rsplit(':').next() else {
            continue;
        };
        let Ok(port) = port_str.parse::<u16>() else {
            continue;
        };
        if !port_set.contains(&port) {
            continue;
        }

        // 解析 users:(("clash",pid=11801,fd=12)) 中可能出现的多个 pid=
        let mut cursor = trimmed;
        while let Some(pos) = cursor.find("pid=") {
            let after = &cursor[pos + 4..];
            let digits: String = after.chars().take_while(|c| c.is_ascii_digit()).collect();
            if let Ok(pid) = digits.parse::<u32>() {
                if seen.insert((port, pid)) {
                    let proc_name = extract_ss_comm_before(&cursor[..pos]);
                    results.push(PortOccupier {
                        port,
                        pid,
                        ss_process_name: proc_name,
                    });
                }
            }
            cursor = after;
        }
    }

    results
}

fn extract_ss_comm_before(prefix: &str) -> Option<String> {
    let end_quote = prefix.rfind('"')?;
    let start_quote = prefix[..end_quote].rfind('"')?;
    let name = &prefix[start_quote + 1..end_quote];
    (!name.is_empty()).then(|| name.to_string())
}

/// 将 `"root:net_admin"` 或 `"0:3005"` 解析为数值 `(uid, gid)`（纯 Rust，零 `eval`）。
pub fn resolve_user_group(spec: &str) -> Result<(u32, u32), String> {
    let Some((user_part, group_part)) = spec.split_once(':') else {
        return Err(format!("非法 user:group 格式：`{spec}`"));
    };
    let uid =
        resolve_android_uid(user_part).ok_or_else(|| format!("无法解析用户标识：`{user_part}`"))?;
    let gid = resolve_android_gid(group_part)
        .ok_or_else(|| format!("无法解析用户组标识：`{group_part}`"))?;
    Ok((uid, gid))
}

fn resolve_android_uid(name: &str) -> Option<u32> {
    if let Ok(id) = name.parse::<u32>() {
        return Some(id);
    }
    match name {
        "root" => Some(0),
        "system" => Some(1000),
        "radio" => Some(1001),
        "wifi" => Some(1010),
        "vpn" => Some(1016),
        "shell" => Some(2000),
        "inet" => Some(3003),
        "net_raw" => Some(3004),
        "net_admin" => Some(3005),
        _ => lookup_etc_id(Path::new("/etc/passwd"), name),
    }
}

fn resolve_android_gid(name: &str) -> Option<u32> {
    if let Ok(id) = name.parse::<u32>() {
        return Some(id);
    }
    match name {
        "root" => Some(0),
        "system" => Some(1000),
        "radio" => Some(1001),
        "wifi" => Some(1010),
        "vpn" => Some(1016),
        "shell" => Some(2000),
        "inet" => Some(3003),
        "net_raw" => Some(3004),
        "net_admin" => Some(3005),
        _ => lookup_etc_id(Path::new("/etc/group"), name),
    }
}

fn lookup_etc_id(path: &Path, name: &str) -> Option<u32> {
    let text = fs::read_to_string(path).ok()?;
    for line in text.lines() {
        let mut cols = line.split(':');
        if cols.next() == Some(name) {
            let _pw = cols.next();
            return cols.next()?.parse::<u32>().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ss_output_and_distinguishes_allowed_vs_unknown_process() {
        let sample_ss = "\
Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
tcp   LISTEN 0      128    0.0.0.0:7891        0.0.0.0:*         users:((\"clash\",pid=11801,fd=9))
udp   UNCONN 0      0      [::]:1536           [::]:*            users:((\"mihomo\",pid=11802,fd=10))
tcp   LISTEN 0      128    127.0.0.1:7890      0.0.0.0:*         users:((\"python3\",pid=22345,fd=4))
tcp   LISTEN 0      128    127.0.0.1:17890     0.0.0.0:*         users:((\"other\",pid=99999,fd=5))
";
        let found = parse_ss_port_occupiers(sample_ss, &[7891, 1536, 1053, 7890]);
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].port, 7891);
        assert_eq!(found[0].pid, 11801);
        assert_eq!(found[0].ss_process_name.as_deref(), Some("clash"));
        assert_eq!(
            classify_port_occupier("clash", ALLOWED_CORE_COMMS),
            PortAction::SafeToTerminate
        );
        assert_eq!(
            classify_port_occupier("meow", ALLOWED_CORE_COMMS),
            PortAction::SafeToTerminate
        );
        assert_eq!(
            classify_port_occupier("python3", ALLOWED_CORE_COMMS),
            PortAction::RefuseUnknownProcess
        );
    }

    #[test]
    fn parses_proc_status_and_android_user_group() {
        let status = "\
Name:\tclash
Uid:\t0\t0\t0\t0
Gid:\t3005\t3005\t3005\t3005
VmRSS:\t   45120 kB
";
        assert_eq!(parse_proc_uid_gid(status), Some((0, 3005)));
        assert_eq!(parse_proc_status_rss_kb(status), Some(45120));
        assert_eq!(resolve_user_group("root:net_admin").unwrap(), (0, 3005));
        assert_eq!(resolve_user_group("0:3005").unwrap(), (0, 3005));
        assert!(resolve_user_group("root:net_admin;id").is_err());
    }
}
