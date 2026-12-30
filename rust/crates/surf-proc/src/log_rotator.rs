//! 定长轮转日志器（默认单文件 2 MiB × 3 份），根治长期运行日志无限膨胀。

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

/// 日志读写与轮转错误。
#[derive(Debug, Error)]
pub enum LogError {
    #[error("日志 I/O 错误：{0}")]
    Io(#[from] std::io::Error),
}

/// 具备严格体积上限与自动滚动轮转的文件日志器。
#[derive(Debug)]
pub struct RotatingLog {
    path: PathBuf,
    max_file_bytes: u64,
    max_files: usize,
    file: File,
    current_size: u64,
}

impl RotatingLog {
    /// 打开或创建轮转日志文件；`max_files` 含当前活跃文件（例如 `3` 表示 `run.log` + `.1` + `.2`）。
    pub fn open(
        path: impl Into<PathBuf>,
        max_file_bytes: u64,
        max_files: usize,
    ) -> Result<Self, LogError> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        surf_config::harden_file_permissions(&path, 0o640, Some(surf_config::NET_ADMIN_GID));
        let current_size = file.metadata()?.len();
        Ok(Self {
            path,
            max_file_bytes: max_file_bytes.max(1024),
            max_files: max_files.max(1),
            file,
            current_size,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 写入一条带 Unix 毫秒时间戳与频道标签的日志行，超限时自动滚动轮转。
    pub fn write_entry(
        &mut self,
        level: &str,
        channel: &str,
        message: &str,
    ) -> Result<(), LogError> {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let line = format!("[{ts}] [{level}] [{channel}] {message}\n");
        self.write_raw(line.as_bytes())
    }

    /// 写入原始日志字节流并在超限时自动触发轮转。
    pub fn write_raw(&mut self, bytes: &[u8]) -> Result<(), LogError> {
        if self.current_size > 0 && self.current_size + (bytes.len() as u64) > self.max_file_bytes {
            self.rotate()?;
        }
        self.file.write_all(bytes)?;
        self.file.flush()?;
        self.current_size += bytes.len() as u64;
        Ok(())
    }

    /// 强制执行一次滚动轮转：丢弃最旧份，将 `.1 -> .2`、`active -> .1`，并新建活跃文件。
    pub fn rotate(&mut self) -> Result<(), LogError> {
        self.file.flush()?;

        if self.max_files == 1 {
            self.file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&self.path)?;
            surf_config::harden_file_permissions(
                &self.path,
                0o640,
                Some(surf_config::NET_ADMIN_GID),
            );
            self.current_size = 0;
            return Ok(());
        }

        let max_backup_idx = self.max_files - 1;
        let oldest = self.backup_path(max_backup_idx);
        if oldest.exists() {
            let _ = fs::remove_file(&oldest);
        }

        for idx in (1..max_backup_idx).rev() {
            let from = self.backup_path(idx);
            let to = self.backup_path(idx + 1);
            if from.exists() {
                fs::rename(from, to)?;
            }
        }

        if self.path.exists() {
            fs::rename(&self.path, self.backup_path(1))?;
        }

        self.file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&self.path)?;
        surf_config::harden_file_permissions(&self.path, 0o640, Some(surf_config::NET_ADMIN_GID));
        self.current_size = 0;
        Ok(())
    }

    /// 读取末尾 `max_lines` 行日志（若当前活跃文件不足，自动向前跨 `.1`.. 备份文件补齐）。
    pub fn tail_lines(&self, max_lines: usize) -> Result<Vec<String>, LogError> {
        if max_lines == 0 {
            return Ok(Vec::new());
        }
        let mut collected_rev: Vec<String> = Vec::with_capacity(max_lines);
        let mut candidates = vec![self.path.clone()];
        for idx in 1..self.max_files {
            candidates.push(self.backup_path(idx));
        }

        const MAX_TAIL_READ_BYTES: u64 = 512 * 1024;
        for path in candidates {
            if !path.exists() {
                continue;
            }
            let text = read_tail_utf8_lossy(&path, MAX_TAIL_READ_BYTES)?;
            for line in text.lines().rev() {
                collected_rev.push(line.to_string());
                if collected_rev.len() >= max_lines {
                    break;
                }
            }
            if collected_rev.len() >= max_lines {
                break;
            }
        }

        collected_rev.reverse();
        Ok(collected_rev)
    }

    fn backup_path(&self, index: usize) -> PathBuf {
        let mut os = self.path.as_os_str().to_os_string();
        os.push(format!(".{index}"));
        PathBuf::from(os)
    }
}

fn read_tail_utf8_lossy(path: &Path, max_bytes: u64) -> Result<String, std::io::Error> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let truncated = len > max_bytes;
    if truncated {
        file.seek(SeekFrom::End(-(max_bytes as i64)))?;
    }
    let mut buf = Vec::with_capacity(len.min(max_bytes) as usize);
    file.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    if truncated {
        if let Some(pos) = text.find('\n') {
            return Ok(text[pos + 1..].to_string());
        }
    }
    Ok(text.into_owned())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn rotates_and_enforces_max_file_count() {
        let dir = tempdir().expect("创建临时目录应成功");
        let log_path = dir.path().join("surfd.log");
        let mut log = RotatingLog::open(&log_path, 1024, 3).expect("打开日志应成功");

        let payload = "X".repeat(300);
        for i in 0..16 {
            log.write_entry("INFO", "surfd", &format!("seq={i} {payload}"))
                .expect("写入日志应成功");
        }

        assert!(log_path.exists());
        assert_eq!(
            fs::metadata(&log_path)
                .expect("读取日志权限应成功")
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
        assert!(dir.path().join("surfd.log.1").exists());
        assert!(dir.path().join("surfd.log.2").exists());
        assert!(
            !dir.path().join("surfd.log.3").exists(),
            "超过 max_files=3 的历史备份必须被清理"
        );

        let tail = log.tail_lines(2).expect("读取末尾日志应成功");
        assert_eq!(tail.len(), 2);
        assert!(tail[1].contains("seq=15"));
    }
}
