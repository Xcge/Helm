//! 基于 Linux/Unix 内核 `flock(2)` 的 RAII 独占锁。
//!
//! 彻底替代旧版 `mkdir` + `sleep 1` 自旋锁：无 TOCTOU 窗口，进程异常被杀时由内核自动释放。

use std::fs::{self, File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use rustix::fs::{flock, FlockOperation};
use thiserror::Error;

/// 文件锁错误类型。
#[derive(Debug, Error)]
pub enum LockError {
    #[error("无法在 {timeout_ms}ms 内获取独占锁 `{path}`（已被其他实例占用）")]
    Timeout { path: PathBuf, timeout_ms: u64 },

    #[error("独占锁 `{path}` 当前已被占用")]
    Busy { path: PathBuf },

    #[error("锁文件 I/O 错误：{0}")]
    Io(#[from] std::io::Error),
}

/// 持有内核 `flock` 独占锁的 RAII 句柄；离开作用域自动释放。
#[derive(Debug)]
pub struct FileLock {
    file: File,
    path: PathBuf,
}

impl FileLock {
    /// 非阻塞尝试获取独占锁；若已被占用立即返回 [`LockError::Busy`]。
    pub fn try_acquire(path: impl Into<PathBuf>) -> Result<Self, LockError> {
        let path = path.into();
        let mut file = open_lock_file(&path)?;
        match flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => {
                write_owner_pid(&mut file);
                Ok(Self { file, path })
            }
            Err(e) if e == rustix::io::Errno::WOULDBLOCK || e == rustix::io::Errno::AGAIN => {
                Err(LockError::Busy { path })
            }
            Err(e) => Err(LockError::Io(std::io::Error::from(e))),
        }
    }

    /// 在 `timeout` 内以 25ms 间隔重试获取独占锁（复用同一文件句柄避免循环 open/close）。
    pub fn acquire_with_timeout(
        path: impl Into<PathBuf>,
        timeout: Duration,
    ) -> Result<Self, LockError> {
        let path = path.into();
        let mut file = open_lock_file(&path)?;
        let deadline = Instant::now() + timeout;
        loop {
            match flock(&file, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => {
                    write_owner_pid(&mut file);
                    return Ok(Self { file, path });
                }
                Err(e) if e == rustix::io::Errno::WOULDBLOCK || e == rustix::io::Errno::AGAIN => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(LockError::Timeout {
                            path,
                            timeout_ms: timeout.as_millis() as u64,
                        });
                    }
                    let remain = deadline.saturating_duration_since(now);
                    thread::sleep(remain.min(Duration::from_millis(25)));
                }
                Err(e) => return Err(LockError::Io(std::io::Error::from(e))),
            }
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = flock(&self.file, FlockOperation::Unlock);
    }
}

fn open_lock_file(path: &Path) -> Result<File, std::io::Error> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(path)?;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    Ok(file)
}

fn write_owner_pid(file: &mut File) {
    if file.set_len(0).is_ok() && file.seek(SeekFrom::Start(0)).is_ok() {
        let _ = writeln!(file, "{}", std::process::id());
        let _ = file.flush();
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn exclusive_flock_blocks_second_holder_until_drop() {
        let dir = tempdir().expect("创建临时目录应成功");
        let lock_path = dir.path().join("surfd.lock");

        let guard = FileLock::try_acquire(&lock_path).expect("首次获锁应成功");
        assert!(matches!(
            FileLock::try_acquire(&lock_path),
            Err(LockError::Busy { .. })
        ));
        assert!(matches!(
            FileLock::acquire_with_timeout(&lock_path, Duration::from_millis(60)),
            Err(LockError::Timeout { .. })
        ));

        drop(guard);

        let guard2 = FileLock::try_acquire(&lock_path).expect("释放后应可立即重新获锁");
        assert_eq!(guard2.path(), lock_path.as_path());
    }
}
