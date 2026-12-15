use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;

struct LoggerState {
    dir: PathBuf,
    console: bool,
}

static LOGGER: OnceLock<Mutex<LoggerState>> = OnceLock::new();

pub fn init(log_dir: &str, console: bool) {
    let dir = PathBuf::from(log_dir);
    let _ = fs::create_dir_all(&dir);
    if let Some(lock) = LOGGER.get() {
        if let Ok(mut state) = lock.lock() {
            state.dir = dir;
            state.console = console;
        }
    } else {
        let _ = LOGGER.set(Mutex::new(LoggerState { dir, console }));
    }
}

/// Converts UNIX epoch milliseconds into an ISO-8601 UTC timestamp string.
pub fn format_utc_timestamp_ms(epoch_ms: u128) -> String {
    let total_secs = (epoch_ms / 1000) as i64;
    let millis = (epoch_ms % 1000) as u32;
    let days = total_secs.div_euclid(86_400);
    let sod = total_secs.rem_euclid(86_400);
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;

    // Howard Hinnant civil-from-days algorithm (proleptic Gregorian calendar)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

fn now_timestamp() -> String {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    format_utc_timestamp_ms(ms)
}

pub fn append_log_line(dir: &Path, line: &str, max_bytes: u64) {
    let log_path = dir.join("rsshd.log");
    if let Ok(meta) = fs::metadata(&log_path) {
        if meta.len() >= max_bytes {
            let rotated = dir.join("rsshd.log.1");
            let _ = fs::remove_file(&rotated);
            let _ = fs::rename(&log_path, &rotated);
        }
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_path) {
        let _ = f.write_all(line.as_bytes());
    }
}

pub fn write_line(level: &str, msg: &str) {
    let line = format!("{} [{}] {}\n", now_timestamp(), level, msg);
    if let Some(lock) = LOGGER.get() {
        if let Ok(state) = lock.lock() {
            if state.console {
                let _ = std::io::stderr().write_all(line.as_bytes());
            }
            append_log_line(&state.dir, &line, MAX_LOG_BYTES);
            return;
        }
    }
    let _ = std::io::stderr().write_all(line.as_bytes());
}

#[macro_export]
macro_rules! log_info {
    ($($arg:tt)*) => {
        $crate::log::write_line("INFO", &format!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_warn {
    ($($arg:tt)*) => {
        $crate::log::write_line("WARN", &format!($($arg)*))
    };
}

#[macro_export]
macro_rules! log_err {
    ($($arg:tt)*) => {
        $crate::log::write_line("ERROR", &format!($($arg)*))
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn formats_known_utc_timestamps() {
        assert_eq!(format_utc_timestamp_ms(0), "1970-01-01T00:00:00.000Z");
        // 2024-02-29T12:34:56.789Z (leap day)
        assert_eq!(
            format_utc_timestamp_ms(1_709_210_096_789),
            "2024-02-29T12:34:56.789Z"
        );
    }

    #[test]
    fn rotates_log_when_threshold_exceeded() {
        let dir = tempdir().unwrap();
        append_log_line(dir.path(), "line-one-payload\n", 10);
        assert!(dir.path().join("rsshd.log").exists());
        assert!(!dir.path().join("rsshd.log.1").exists());

        append_log_line(dir.path(), "line-two\n", 10);
        assert!(dir.path().join("rsshd.log.1").exists());
        let old = fs::read_to_string(dir.path().join("rsshd.log.1")).unwrap();
        let cur = fs::read_to_string(dir.path().join("rsshd.log")).unwrap();
        assert_eq!(old, "line-one-payload\n");
        assert_eq!(cur, "line-two\n");
    }

    #[test]
    fn init_and_write_line_persists_to_log_file() {
        let dir = tempdir().unwrap();
        init(dir.path().to_str().unwrap(), false);
        write_line("INFO", "logger smoke check");
        let content = fs::read_to_string(dir.path().join("rsshd.log")).unwrap();
        assert!(content.contains("[INFO] logger smoke check"));
    }
}
