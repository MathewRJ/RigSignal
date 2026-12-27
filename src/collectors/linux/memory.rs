/// Memory collector — mirrors collector/rigsignal/collectors/memory.py, except that
/// the page faults are not swapped.
///
/// Reads /proc/meminfo (system memory) and optionally /proc/<pid>/status and
/// /proc/<pid>/stat for game-process memory and page fault metrics.
///
/// Output fields (rigsignal.memory.*):
///   total_mb          u64  — MemTotal in MB
///   system_used_mb    u64  — MemTotal - MemAvailable in MB
///   page_cache_mb     u64  — Cached in MB
///   shared_mb         u64  — Shmem in MB
///   swap_used_mb      u64  — SwapTotal - SwapFree in MB
///   game_rss_mb       u64  — VmRSS from /proc/<pid>/status in MB (when game running)
///   virtual_mb        u64  — VmSize from /proc/<pid>/status in MB (when game running)
///   page_faults_major u64  — majflt from /proc/<pid>/stat, since the process began
///   page_faults_minor u64  — minflt from /proc/<pid>/stat, since the process began
use crate::collectors::Collector;
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::HashMap;

// ── /proc/meminfo ────────────────────────────────────────────────────────────

fn read_meminfo() -> HashMap<String, u64> {
    let mut result = HashMap::new();
    if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            let mut parts = line.split_ascii_whitespace();
            let key = match parts.next() {
                Some(k) => k.trim_end_matches(':').to_string(),
                None => continue,
            };
            if let Some(v) = parts.next().and_then(|s| s.parse::<u64>().ok()) {
                result.insert(key, v);
            }
        }
    }
    result
}

// ── /proc/<pid>/status ───────────────────────────────────────────────────────

fn game_rss_mb(pid: u32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in text.lines() {
        if line.starts_with("VmRSS:") {
            let kb: u64 = line.split_ascii_whitespace().nth(1)?.parse().ok()?;
            return Some(kb / 1024);
        }
    }
    None
}

fn game_virtual_mb(pid: u32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in text.lines() {
        if line.starts_with("VmSize:") {
            let kb: u64 = line.split_ascii_whitespace().nth(1)?.parse().ok()?;
            return Some(kb / 1024);
        }
    }
    None
}

// ── /proc/<pid>/stat ─────────────────────────────────────────────────────────

/// Returns the (major, minor) page faults from /proc/<pid>/stat.
fn page_faults(pid: u32) -> Option<(u64, u64)> {
    parse_page_faults(&std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

fn parse_page_faults(text: &str) -> Option<(u64, u64)> {
    // The process name stands in brackets and may hold spaces and brackets.
    let (_, after_name) = text.rsplit_once(')')?;
    let mut fields = after_name.split_ascii_whitespace().skip(7);
    let minor = fields.next()?.parse().ok()?;
    let major = fields.nth(1)?.parse().ok()?;
    Some((major, minor))
}

// ── Collector ────────────────────────────────────────────────────────────────

pub struct MemoryCollector {
    game_pid: Option<u32>,
}

impl MemoryCollector {
    pub fn new(game_pid: Option<u32>) -> Self {
        MemoryCollector { game_pid }
    }

    pub fn set_game_pid(&mut self, pid: Option<u32>) {
        self.game_pid = pid;
    }
}

impl Collector for MemoryCollector {
    fn dataset(&self) -> &'static str {
        "rigsignal.memory"
    }

    fn set_game_pid(&mut self, pid: Option<u32>) {
        self.game_pid = pid;
    }

    fn collect(&mut self) -> Result<Option<Value>> {
        let info = read_meminfo();

        let mem_total_kb = info.get("MemTotal").copied().unwrap_or(0);
        let mem_available_kb = info.get("MemAvailable").copied().unwrap_or(0);
        let mem_used_kb = mem_total_kb.saturating_sub(mem_available_kb);
        let page_cache_kb = info.get("Cached").copied().unwrap_or(0);
        let shared_kb = info.get("Shmem").copied().unwrap_or(0);
        let swap_total_kb = info.get("SwapTotal").copied().unwrap_or(0);
        let swap_free_kb = info.get("SwapFree").copied().unwrap_or(0);

        let total_mb = mem_total_kb / 1024;
        let system_used_mb = mem_used_kb / 1024;
        let page_cache_mb = page_cache_kb / 1024;
        let shared_mb = shared_kb / 1024;
        let swap_used_mb = swap_total_kb.saturating_sub(swap_free_kb) / 1024;

        let mut mem = json!({
            "total_mb": total_mb,
            "system_used_mb": system_used_mb,
            "page_cache_mb": page_cache_mb,
            "shared_mb": shared_mb,
            "swap_used_mb": swap_used_mb,
        });

        if let Some(pid) = self.game_pid {
            let obj = mem.as_object_mut().unwrap();
            if let Some(rss) = game_rss_mb(pid) {
                obj.insert("game_rss_mb".to_string(), Value::from(rss));
            }
            if let Some(virt) = game_virtual_mb(pid) {
                obj.insert("virtual_mb".to_string(), Value::from(virt));
            }
            if let Some((major, minor)) = page_faults(pid) {
                obj.insert("page_faults_major".to_string(), Value::from(major));
                obj.insert("page_faults_minor".to_string(), Value::from(minor));
            }
        }

        Ok(Some(json!({ "rigsignal": { "memory": mem } })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_emits_total_mb_from_memtotal() {
        let expected_total_mb = read_meminfo()
            .get("MemTotal")
            .copied()
            .expect("MemTotal should be present in /proc/meminfo")
            / 1024;

        let mut collector = MemoryCollector::new(None);
        let doc = collector
            .collect()
            .expect("memory collection should succeed")
            .expect("memory collection should return a document");

        let total_mb = doc["rigsignal"]["memory"]["total_mb"]
            .as_u64()
            .expect("rigsignal.memory.total_mb should be a u64");

        assert!(total_mb > 0);
        assert_eq!(total_mb, expected_total_mb);
    }

    #[test]
    fn page_faults_are_major_then_minor_whatever_the_process_is_called() {
        for name in ["game", "Hollow Knight.e", "a) R 5 (b", ""] {
            let stat = format!("7 ({name}) R 1 7 7 0 -1 4194304 1349 20 3 40 5 6 0 0 20 0\n");
            assert_eq!(parse_page_faults(&stat), Some((3, 1349)), "{name:?}");
        }
        assert_eq!(
            parse_page_faults("7 (game) R 1 7 7 0 -1 4194304 1349"),
            None
        );
        assert_eq!(parse_page_faults(""), None);
    }

    #[test]
    fn collect_reports_the_page_faults_the_kernel_counts() {
        let counted = || {
            let mut usage = unsafe { std::mem::zeroed::<libc::rusage>() };
            assert_eq!(unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut usage) }, 0);
            (usage.ru_majflt as u64, usage.ru_minflt as u64)
        };
        let before = counted();
        let doc = MemoryCollector::new(Some(std::process::id()))
            .collect()
            .unwrap()
            .unwrap();
        let after = counted();
        let memory = &doc["rigsignal"]["memory"];
        let major = memory["page_faults_major"].as_u64().unwrap();
        let minor = memory["page_faults_minor"].as_u64().unwrap();
        assert!((before.0..=after.0).contains(&major), "major {major}");
        assert!((before.1..=after.1).contains(&minor), "minor {minor}");
    }
}
