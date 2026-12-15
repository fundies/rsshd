use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Serialize, Deserialize)]
struct PersistedLockout {
    /// Map of Windows SID string -> UNIX epoch seconds of recent password failures.
    failures: HashMap<String, Vec<u64>>,
}

pub struct LockoutGuard {
    state_path: PathBuf,
    max_failures: usize,
    window_secs: u64,
    inner: Mutex<PersistedLockout>,
}

impl LockoutGuard {
    pub fn load(state_dir: &str, max_failures: usize, window_secs: u64) -> Self {
        let dir = PathBuf::from(state_dir);
        let _ = fs::create_dir_all(&dir);
        let state_path = dir.join("lockout.json");
        let data = match fs::read_to_string(&state_path) {
            Ok(raw) => serde_json::from_str::<PersistedLockout>(&raw).unwrap_or_default(),
            Err(_) => PersistedLockout::default(),
        };
        Self {
            state_path,
            max_failures,
            window_secs,
            inner: Mutex::new(data),
        }
    }

    fn now_secs() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn prune(list: &mut Vec<u64>, now: u64, window_secs: u64) {
        let cutoff = now.saturating_sub(window_secs);
        list.retain(|&ts| ts >= cutoff);
    }

    fn save_locked(&self, state: &PersistedLockout) {
        if let Ok(json) = serde_json::to_string_pretty(state) {
            let tmp = self.state_path.with_extension("json.tmp");
            if fs::write(&tmp, json).is_ok() {
                let _ = fs::remove_file(&self.state_path);
                let _ = fs::rename(&tmp, &self.state_path);
            }
        }
    }

    /// Returns Ok(()) if password auth is permitted for this SID,
    /// or Err(retry_after_secs) if the SID has hit our pre-AD lockout budget.
    pub fn check_allowed(&self, sid: &str) -> Result<(), u64> {
        self.check_allowed_at(sid, Self::now_secs())
    }

    pub fn check_allowed_at(&self, sid: &str, now: u64) -> Result<(), u64> {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(list) = state.failures.get_mut(sid) {
            Self::prune(list, now, self.window_secs);
            if list.len() >= self.max_failures {
                let oldest = list.first().copied().unwrap_or(now);
                let retry = oldest.saturating_add(self.window_secs).saturating_sub(now);
                return Err(retry.max(1));
            }
        }
        Ok(())
    }

    /// Records a failed password authentication attempt for this SID and persists to disk.
    pub fn record_failure(&self, sid: &str) -> usize {
        self.record_failure_at(sid, Self::now_secs())
    }

    pub fn record_failure_at(&self, sid: &str, now: u64) -> usize {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let list = state.failures.entry(sid.to_string()).or_default();
        Self::prune(list, now, self.window_secs);
        list.push(now);
        let count = list.len();
        self.save_locked(&state);
        count
    }

    /// Clears failure history for a SID after a successful password authentication.
    pub fn record_success(&self, sid: &str) {
        let mut state = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if state.failures.remove(sid).is_some() {
            self.save_locked(&state);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn enforces_budget_and_persists_across_restarts() {
        let dir = tempdir().unwrap();
        let dir_s = dir.path().to_str().unwrap();
        let sid = "S-1-5-21-100-200-300-1001";

        let g1 = LockoutGuard::load(dir_s, 2, 1800);
        assert!(g1.check_allowed_at(sid, 10_000).is_ok());
        assert_eq!(g1.record_failure_at(sid, 10_000), 1);
        assert!(g1.check_allowed_at(sid, 10_010).is_ok());
        assert_eq!(g1.record_failure_at(sid, 10_010), 2);

        let err = g1.check_allowed_at(sid, 10_100).unwrap_err();
        assert_eq!(err, 1700);

        // Reload from disk (simulates service restart) — lockout must still hold
        let g2 = LockoutGuard::load(dir_s, 2, 1800);
        assert!(g2.check_allowed_at(sid, 10_500).is_err());

        // After window expires past oldest failure, budget opens up again
        assert!(g2.check_allowed_at(sid, 11_801).is_ok());
    }

    #[test]
    fn success_clears_lockout_and_other_sids_are_isolated() {
        let dir = tempdir().unwrap();
        let dir_s = dir.path().to_str().unwrap();
        let sid_a = "S-1-5-21-1-2-3-1001";
        let sid_b = "S-1-5-21-1-2-3-1002";

        let guard = LockoutGuard::load(dir_s, 2, 600);
        guard.record_failure_at(sid_a, 1000);
        guard.record_failure_at(sid_a, 1005);
        assert!(guard.check_allowed_at(sid_a, 1010).is_err());
        assert!(guard.check_allowed_at(sid_b, 1010).is_ok());

        guard.record_success(sid_a);
        assert!(guard.check_allowed_at(sid_a, 1015).is_ok());
    }

    #[test]
    fn corrupt_state_file_recovers_gracefully() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("lockout.json"), "{not-valid-json").unwrap();
        let guard = LockoutGuard::load(dir.path().to_str().unwrap(), 2, 600);
        assert!(guard.check_allowed("S-1-5-21-1-2-3-1001").is_ok());
    }
}
