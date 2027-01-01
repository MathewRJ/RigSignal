/// MangoHud CSV frame timing collector.
///
/// Watches the most recently modified CSV in ~/.local/share/rigsignal/mangohud,
/// where `rigsignal run` has MangoHud log, and in ~/.local/share/MangoHud (or
/// /tmp/MangoHud fallback). Reads new lines incrementally on every tick
/// using a stored file offset. Re-checks for a newer CSV file every 5 s.
///
/// Returns None when no log is present, no new lines since last tick,
/// or no valid fps rows in the new data. Rows that stood in a log before the
/// agent began to look are never read.
///
/// Output fields (rigsignal.fps.*):
///   current            i64  — fps of last frame in window (int(fps_values[-1]))
///   avg_1s             f64  — frames divided by their own time, 1 dp; the mean of
///                             the rows' fps if they can't be told to be single frames
///   low_1pct           i64  — 1% low fps (sorted bottom percentile)
///   low_01pct          i64  — 0.1% low fps
///   frametime_ms       f64  — mean frametime in ms, 3 dp (when ft data available)
///   frametime_variance f64  — frametime variance, 3 dp (when ft data available)
///   stutter_count      i64  — eligible samples over twice their unfiltered tick mean
///
/// The following per-tick observations use finite, positive logged frametimes
/// from rows with finite FPS >= 1, and freezes: frames over 1000 ms that fit the log's
/// clock. No other figure has those. They cannot account for stalls with no row.
///   frametime_sample_count        i64 — eligible samples; absent when none
///   frametime_cutoff_ms           f64 — threshold used for this tick
///   frametime_over_cutoff_count    i64 — eligible samples strictly above 200 ms
///   frametime_over_cutoff_max_ms   f64 — largest such sample; absent when none
use crate::collectors::frame_clock::{FrameClock, FrameRow, FRAMETIME_CUTOFF_MS, FREEZE_MS};
use crate::collectors::Collector;
use anyhow::Result;
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::PathBuf;
use std::time::{Instant, SystemTime};

const LOG_DIR_PRIMARY: &str = ".local/share/MangoHud";
const LOG_DIR_FALLBACK: &str = "/tmp/MangoHud";
/// The logs that the launcher asks for. It removes old ones there.
const LOG_DIR_OWN: &str = ".local/share/rigsignal/mangohud";
const CHECK_INTERVAL_SECS: f64 = 5.0;
const STALE_SECS: u64 = 10;

// ── Log file discovery ────────────────────────────────────────────────────────

fn find_log_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
    let primary = PathBuf::from(format!("{home}/{LOG_DIR_PRIMARY}"));
    let fallback = PathBuf::from(LOG_DIR_FALLBACK);
    if primary.is_dir() {
        primary
    } else if fallback.is_dir() {
        fallback
    } else {
        primary // may not exist yet; collect() handles gracefully
    }
}

fn own_log_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
    PathBuf::from(format!("{home}/{LOG_DIR_OWN}"))
}

fn latest_log(dirs: &[PathBuf]) -> Option<PathBuf> {
    dirs.iter()
        .flat_map(std::fs::read_dir)
        .flatten()
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        // Never select a special file as a MangoHud log. In particular, a
        // FIFO named *.csv would otherwise make a blocking reader open hang
        // collection indefinitely.
        .filter(|p| {
            p.extension().and_then(|e| e.to_str()) == Some("csv")
                && std::fs::symlink_metadata(p)
                    .map(|metadata| metadata.file_type().is_file())
                    .unwrap_or(false)
        })
        .max_by_key(|p| {
            p.metadata()
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH)
        })
}

// ── Statistics ────────────────────────────────────────────────────────────────

/// Return value at the given percentile (0–100) of a sorted ascending slice.
/// Matches Python: sorted_v[max(0, int(len * pct / 100.0) - 1)]
fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let raw = (sorted.len() as f64 * pct / 100.0) as i64 - 1;
    let idx = raw.max(0) as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// The number in this column of a row, if there is one.
fn number(row: &[String], col: Option<usize>) -> Option<f64> {
    row.get(col?)?.parse().ok()
}

// ── Collector ─────────────────────────────────────────────────────────────────

pub struct MangoHudCollector {
    pub game_pid: Option<u32>,
    log_dirs: Vec<PathBuf>,
    log_path: Option<PathBuf>,
    /// Identity of the files that were there when reading began, or were left
    /// for a newer one, and how far each of them is not to be read again.
    stood: HashMap<PathBuf, ((u64, u64), u64)>,
    file_pos: u64,
    tail: Vec<u8>,
    fps_col: Option<usize>,
    ft_col: Option<usize>,
    elapsed_col: Option<usize>,
    clock: FrameClock,
    covered_s: Option<(f64, f64)>,
    header_done: bool,
    last_check: Option<Instant>,
    file_id: Option<(u64, u64)>,
    observed_size: u64,
    last_growth: Instant,
    skip_flushed_suffix: bool,
}

impl MangoHudCollector {
    pub fn new(game_pid: Option<u32>) -> Self {
        let mut collector = Self::at_agent_start(game_pid, find_log_dir());
        collector.read_too(own_log_dir());
        collector
    }

    /// Look for logs in this folder as well, from now on.
    fn read_too(&mut self, log_dir: PathBuf) {
        self.log_dirs.push(log_dir);
        self.begin_here();
    }

    /// The collector as the agent starts it, beside whatever logs are there.
    pub(crate) fn at_agent_start(game_pid: Option<u32>, log_dir: PathBuf) -> Self {
        let mut collector = Self::with_log_dir(game_pid, log_dir);
        collector.begin_here();
        collector
    }

    /// Read only what is logged from now on: older rows are no reading of now.
    pub(crate) fn begin_here(&mut self) {
        self.stood = self
            .log_dirs
            .iter()
            .flat_map(std::fs::read_dir)
            .flatten()
            .flatten()
            .filter_map(|entry| {
                let metadata = entry.metadata().ok()?;
                let file_id = (metadata.dev(), metadata.ino());
                Some((entry.path(), (file_id, metadata.len())))
            })
            .collect();
        self.reset_reader();
        self.log_path = None;
        self.last_check = None;
    }

    pub(crate) fn with_log_dir(game_pid: Option<u32>, log_dir: PathBuf) -> Self {
        MangoHudCollector {
            game_pid,
            log_dirs: vec![log_dir],
            log_path: None,
            stood: HashMap::new(),
            file_pos: 0,
            tail: Vec::new(),
            fps_col: None,
            ft_col: None,
            elapsed_col: None,
            clock: FrameClock::default(),
            covered_s: None,
            header_done: false,
            last_check: None,
            file_id: None,
            observed_size: 0,
            last_growth: Instant::now(),
            skip_flushed_suffix: false,
        }
    }

    pub fn set_game_pid(&mut self, pid: Option<u32>) {
        self.game_pid = pid;
    }

    fn reset_reader(&mut self) {
        self.file_id = None;
        self.observed_size = 0;
        self.file_pos = 0;
        self.tail.clear();
        self.fps_col = None;
        self.ft_col = None;
        self.elapsed_col = None;
        self.clock = FrameClock::default();
        self.header_done = false;
        self.last_growth = Instant::now();
        self.skip_flushed_suffix = false;
    }

    /// Go to where the log stood, with the column layout from before that point.
    /// If the header wasn't complete there, no row was either, and the log is
    /// read from its first byte.
    fn pass_over(&mut self, file: &File, stood: u64) -> std::io::Result<()> {
        let mut before = BufReader::new(file).take(stood);
        let mut line = Vec::new();
        while !self.header_done {
            line.clear();
            before.read_until(b'\n', &mut line)?;
            if line.last() != Some(&b'\n') {
                return Ok(());
            }
            self.parse_rows(&line);
        }
        // The rest of a row that was half written then is no row of its own.
        let mut last = [0_u8];
        file.read_exact_at(&mut last, stood - 1)?;
        self.skip_flushed_suffix = last[0] != b'\n';
        self.file_pos = stood;
        Ok(())
    }

    /// Consume complete lines plus, when requested, the final unterminated row.
    /// The cursor tracks consumed bytes. Partial bytes remain available across
    /// polls even when the producer renames, unlinks or truncates the file.
    fn consume_chunk(&mut self, mut added: Vec<u8>, finalize: bool) -> Vec<u8> {
        let end = if finalize {
            added.len()
        } else if let Some(i) = added.iter().rposition(|&b| b == b'\n') {
            i + 1
        } else {
            self.tail.append(&mut added);
            return vec![];
        };
        let next_tail = added.split_off(end);
        let mut complete = std::mem::replace(&mut self.tail, next_tail);
        complete.append(&mut added);
        self.file_pos += complete.len() as u64;

        if !complete.is_empty() {
            // A writer may append more bytes after the stale flush. Discard its
            // suffix through the newline so it cannot produce a second sample.
            let skipping = self.skip_flushed_suffix;
            self.skip_flushed_suffix = complete.last() != Some(&b'\n');
            if skipping {
                let start = complete
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(complete.len(), |i| i + 1);
                complete.drain(..start);
            }
        }
        complete
    }

    fn read_chunk(&mut self, rotating: bool) -> Vec<u8> {
        let Some(path) = &self.log_path else {
            return vec![];
        };
        // Open first and validate the descriptor. Discovery metadata only ranks
        // candidates. A replacement symlink or FIFO is never followed or read.
        let opened = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(path);
        let Some((mut f, metadata)) = opened.ok().and_then(|f| {
            let metadata = f.metadata().ok()?;
            (metadata.file_type().is_file() && metadata.uid() == unsafe { libc::geteuid() })
                .then_some((f, metadata))
        }) else {
            return if rotating {
                self.consume_chunk(Vec::new(), true)
            } else {
                vec![]
            };
        };
        let file_id = (metadata.dev(), metadata.ino());
        let size = metadata.len();
        let stood = self
            .stood
            .get(path)
            .filter(|(id, stood)| *id == file_id && *stood <= size)
            .map(|(_, stood)| *stood);
        if self.file_id != Some(file_id) || size < self.observed_size {
            if self.file_id.is_some() && (rotating || !self.tail.is_empty()) {
                // Score the held bytes under their old column layout. Mark the
                // next read for reset even if a truncated file regrows meanwhile.
                self.file_id = None;
                return self.consume_chunk(Vec::new(), true);
            }
            self.reset_reader();
            if stood.is_some_and(|stood| self.pass_over(&f, stood).is_err()) {
                return vec![];
            }
            self.file_id = Some(file_id);
        }
        if size != self.observed_size {
            self.last_growth = Instant::now();
            self.observed_size = size;
        }
        let offset = self.file_pos + self.tail.len() as u64;
        let mut added = Vec::new();
        if offset < size
            && (f.seek(SeekFrom::Start(offset)).is_err()
                || f.take(size - offset).read_to_end(&mut added).is_err())
        {
            return vec![];
        }
        // Only the observed snapshot belongs to this tick. Look for its last
        // newline in the newly read bytes, never by rescanning the held prefix.
        let finalize = rotating || self.last_growth.elapsed().as_secs() >= STALE_SECS;
        self.consume_chunk(added, finalize)
    }

    fn read_new_rows(&mut self, rotating: bool) -> Vec<Vec<String>> {
        let chunk = self.read_chunk(rotating);
        self.parse_rows(&chunk)
    }

    /// Take the column layout from the header, and return the rows after it.
    fn parse_rows(&mut self, chunk: &[u8]) -> Vec<Vec<String>> {
        let mut rows: Vec<Vec<String>> = Vec::new();

        for line in chunk
            .split(|&b| b == b'\n')
            .filter_map(|line| std::str::from_utf8(line).ok())
        {
            // Parse CSV row (MangoHud uses plain commas, no quoting needed).
            let row: Vec<String> = line.split(',').map(|s| s.trim().to_string()).collect();
            if row.is_empty() || row.iter().all(|s| s.is_empty()) {
                continue;
            }

            if !self.header_done {
                // MangoHud 3-line preamble:
                //   Line 1: os,cpu,gpu,...    ← system info header
                //   Line 2: CachyOS,...       ← system info values
                //   Line 3: fps,frametime,... ← data column header (first col = "fps")
                if row[0].to_lowercase() == "fps" {
                    let header: Vec<String> = row.iter().map(|s| s.to_lowercase()).collect();
                    self.fps_col = header.iter().position(|s| s == "fps");
                    self.ft_col = header.iter().position(|s| s == "frametime");
                    self.elapsed_col = header.iter().position(|s| s == "elapsed");
                    self.header_done = true;
                }
                continue; // skip all preamble lines including the header row
            }

            rows.push(row);
        }

        rows
    }

    fn collect_log(&mut self, rotating: bool) -> Result<Option<Value>> {
        let rows = self.read_new_rows(rotating);
        let fps_col = match self.fps_col {
            Some(c) => c,
            None => return Ok(None),
        };
        if rows.is_empty() {
            return Ok(None);
        }

        let frames: Vec<FrameRow> = rows
            .iter()
            .map(|row| FrameRow {
                frametime_ms: number(row, self.ft_col).unwrap_or(f64::NAN),
                // MangoHud writes nanoseconds.
                clock_ms: number(row, self.elapsed_col).map_or(f64::NAN, |ns| ns / 1e6),
                stream: Some(String::new()), // a log holds one
            })
            .collect();
        let look = self.clock.look(&frames);
        self.covered_s = look.covered_s;

        let mut fps_values: Vec<f64> = Vec::new();
        let mut ft_values: Vec<f64> = Vec::new();
        let mut eligible_times = Vec::new();
        let mut over_cutoff_count = 0_i64;
        let mut over_cutoff_max = 0.0_f64;

        for (row, frame) in rows.iter().zip(&frames).skip(look.first) {
            // Over one second it is a freeze or no frame, whatever FPS the row tells.
            if frame.frametime_ms.is_finite() && frame.frametime_ms > FREEZE_MS {
                continue;
            }
            let fps_v = match row.get(fps_col).and_then(|s| s.parse::<f64>().ok()) {
                Some(v) => v,
                None => continue,
            };
            // Exclude sub-1fps frames (hard freezes, loading transitions).
            if fps_v < 1.0 {
                continue;
            }
            fps_values.push(fps_v);

            let ft_v = frame.frametime_ms;
            if !ft_v.is_finite() || ft_v <= 0.0 {
                continue;
            }

            // Keep the historical cutoff for the displayed mean and variance.
            if ft_v <= FRAMETIME_CUTOFF_MS {
                ft_values.push(ft_v);
            }
            if fps_v.is_finite() {
                eligible_times.push(ft_v);
                if ft_v > FRAMETIME_CUTOFF_MS {
                    over_cutoff_count += 1;
                    over_cutoff_max = over_cutoff_max.max(ft_v);
                }
            }
        }

        if fps_values.is_empty() && look.freezes.is_empty() {
            return Ok(None);
        }

        let mut fps_map = serde_json::Map::new();
        if let Some(&last) = fps_values.last() {
            let avg_fps = look.average().unwrap_or_else(|| {
                (fps_values.iter().sum::<f64>() / fps_values.len() as f64 * 10.0).round() / 10.0
            });
            let current_fps = last as i64;

            let mut fps_sorted = fps_values.clone();
            fps_sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let low_1pct = percentile(&fps_sorted, 1.0) as i64;
            let low_01pct = percentile(&fps_sorted, 0.1) as i64;

            fps_map.insert("current".to_string(), Value::from(current_fps));
            fps_map.insert("avg_1s".to_string(), Value::from(avg_fps));
            fps_map.insert("low_1pct".to_string(), Value::from(low_1pct));
            fps_map.insert("low_01pct".to_string(), Value::from(low_01pct));
        }

        let sample_count = eligible_times.len() + look.freezes.len();
        for &freeze in &look.freezes {
            over_cutoff_count += 1;
            over_cutoff_max = over_cutoff_max.max(freeze);
        }
        if sample_count > 0 {
            fps_map.insert(
                "frametime_cutoff_ms".into(),
                Value::from(FRAMETIME_CUTOFF_MS),
            );
            fps_map.insert("frametime_sample_count".into(), Value::from(sample_count));
            fps_map.insert(
                "frametime_over_cutoff_count".into(),
                Value::from(over_cutoff_count),
            );
        }
        if over_cutoff_count > 0 {
            fps_map.insert(
                "frametime_over_cutoff_max_ms".into(),
                Value::from(over_cutoff_max),
            );
        }

        if !ft_values.is_empty() {
            let avg_ft =
                (ft_values.iter().sum::<f64>() / ft_values.len() as f64 * 1000.0).round() / 1000.0;
            let variance = ft_values.iter().map(|&x| (x - avg_ft).powi(2)).sum::<f64>()
                / ft_values.len() as f64;
            let variance = (variance * 1000.0).round() / 1000.0;
            fps_map.insert("frametime_ms".to_string(), Value::from(avg_ft));
            fps_map.insert("frametime_variance".to_string(), Value::from(variance));
        }
        let stutter_count = if eligible_times.is_empty() {
            0
        } else {
            let mean = eligible_times.iter().sum::<f64>() / eligible_times.len() as f64;
            eligible_times.iter().filter(|&&ft| ft > 2.0 * mean).count()
        };
        if !fps_values.is_empty() {
            fps_map.insert("stutter_count".to_string(), Value::from(stutter_count));
        }

        Ok(Some(serde_json::json!({
            "rigsignal": {
                "session": { "capture_source": "mangohud" },
                "fps": fps_map,
            }
        })))
    }
}

impl Collector for MangoHudCollector {
    fn dataset(&self) -> &'static str {
        "rigsignal.frame"
    }

    fn set_game_pid(&mut self, pid: Option<u32>) {
        self.game_pid = pid;
    }

    fn covered_s(&mut self) -> Option<(f64, f64)> {
        self.covered_s.take()
    }

    fn collect(&mut self) -> Result<Option<Value>> {
        let now = Instant::now();
        if self
            .last_check
            .is_none_or(|last| now.duration_since(last).as_secs_f64() >= CHECK_INTERVAL_SECS)
        {
            self.last_check = Some(now);
            let latest = latest_log(&self.log_dirs);
            if latest != self.log_path {
                // Report the old log's final tick under its own column layout.
                let next_id = latest
                    .as_ref()
                    .and_then(|path| std::fs::symlink_metadata(path).ok())
                    .map(|m| (m.dev(), m.ino()));
                if self.file_id.is_some() && next_id == self.file_id {
                    // Renaming the same file does not create a new generation.
                    self.log_path = latest;
                    return self.collect_log(false);
                }
                let last_tick = self.collect_log(true)?;
                if let (Some(path), Some(file_id)) = (self.log_path.take(), self.file_id) {
                    self.stood.insert(path, (file_id, self.file_pos));
                }
                self.reset_reader();
                self.log_path = latest;
                if last_tick.is_some() {
                    return Ok(last_tick);
                }
            }
        }
        self.collect_log(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    fn make_fifo(path: &std::path::Path) {
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    }

    fn temp_log_dir() -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let nonce = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rigsignal-mangohud-{}-{nonce}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn frametime_observations_count_logged_rows_per_tick() {
        let dir = temp_log_dir();
        let mut log = std::fs::File::create(dir.join("frame.csv")).unwrap();
        log.write_all(
            b"os,cpu\nLinux,test\nfps,frametime\n60,16\n1,200\n2,350\n60,800\n2,300\n0.5,1200\n",
        )
        .unwrap();
        let mut collector = MangoHudCollector::with_log_dir(None, dir.clone());
        let tick = collector.collect().unwrap().unwrap();
        assert_eq!(
            tick["rigsignal"]["session"]["capture_source"].as_str(),
            Some("mangohud")
        );
        assert_eq!(
            tick["rigsignal"]["fps"],
            serde_json::json!({
                "current": 2, "avg_1s": 25.0, "low_1pct": 1, "low_01pct": 1,
                "frametime_ms": 108.0, "frametime_variance": 8464.0, "stutter_count": 1,
                "frametime_cutoff_ms": 200.0, "frametime_sample_count": 5, "frametime_over_cutoff_count": 3,
                "frametime_over_cutoff_max_ms": 800.0
            })
        );
        assert!(collector.collect().unwrap().is_none());

        // Entire tick above the cutoff: keep FPS, omit legacy mean/variance.
        log.write_all(b"1,300.125\n2,250\n").unwrap();
        let tick = collector.collect().unwrap().unwrap();
        assert_eq!(
            tick["rigsignal"]["fps"],
            serde_json::json!({
                "current": 2, "avg_1s": 1.5, "low_1pct": 1, "low_01pct": 1,
                "stutter_count": 0, "frametime_cutoff_ms": 200.0, "frametime_sample_count": 2,
                "frametime_over_cutoff_count": 2, "frametime_over_cutoff_max_ms": 300.125
            })
        );

        // Exactly 200 ms is eligible and remains in the legacy aggregates.
        log.write_all(b"5,200\n").unwrap();
        let tick = collector.collect().unwrap().unwrap();
        assert_eq!(
            tick["rigsignal"]["fps"],
            serde_json::json!({
                "current": 5, "avg_1s": 5.0, "low_1pct": 5, "low_01pct": 5,
                "frametime_ms": 200.0, "frametime_variance": 0.0, "stutter_count": 0,
                "frametime_cutoff_ms": 200.0, "frametime_sample_count": 1, "frametime_over_cutoff_count": 0
            })
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// The number of rows in a reading, and the FPS of the last one.
    fn rows_and_last_fps(reading: Option<Value>) -> Option<(u64, i64)> {
        reading.map(|doc| {
            let fps = &doc["rigsignal"]["fps"];
            (
                fps["frametime_sample_count"].as_u64().unwrap_or(0),
                fps["current"].as_i64().expect("an FPS value"),
            )
        })
    }

    #[test]
    fn logs_from_before_the_start_give_no_reading_and_a_new_one_gives_all() {
        let dir = temp_log_dir();
        let write = |name: &str, contents: &str, age_s: u64| {
            let path = dir.join(name);
            std::fs::write(&path, contents).unwrap();
            let log = OpenOptions::new().append(true).open(&path).unwrap();
            log.set_modified(SystemTime::now() - Duration::from_secs(age_s))
                .unwrap();
            path
        };
        // The last row of a killed game often has no newline.
        let old = format!(
            "os,cpu\nLinux,test\nfps,frametime\n{}4,250",
            "60,16\n".repeat(600)
        );
        write("older.csv", &old, 172_800);
        let yesterday = write("yesterday.csv", &old, 86_400);
        let mut c = MangoHudCollector::at_agent_start(None, dir.clone());
        assert_eq!(rows_and_last_fps(c.collect().unwrap()), None);
        // Nor when that row would count as finished, and nor from the log that
        // is the newest one after yesterday's is gone.
        c.last_growth -= Duration::from_secs(STALE_SECS);
        assert_eq!(rows_and_last_fps(c.collect().unwrap()), None);
        std::fs::remove_file(yesterday).unwrap();
        c.last_check = None;
        assert_eq!(rows_and_last_fps(c.collect().unwrap()), None);

        write("today.csv", "fps,gpu,frametime\n90,0,11\n80,0,12\n", 0);
        c.last_check = None;
        assert_eq!(rows_and_last_fps(c.collect().unwrap()), Some((2, 80)));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn newest_log_of_both_folders_is_read() {
        let players = temp_log_dir();
        let own = temp_log_dir();
        std::fs::write(own.join("before.csv"), "fps,frametime\n50,20\n").unwrap();
        let mut c = MangoHudCollector::at_agent_start(None, players.clone());
        c.read_too(own.clone());
        assert_eq!(rows_and_last_fps(c.collect().unwrap()), None);
        // One game after the other, now in this folder and now in that.
        for (dir, fps) in [(&own, 60), (&players, 70), (&own, 80)] {
            std::thread::sleep(Duration::from_millis(20));
            let log = format!("fps,frametime\n{fps},16\n");
            std::fs::write(dir.join(format!("{fps}.csv")), log).unwrap();
            c.last_check = None;
            assert_eq!(rows_and_last_fps(c.collect().unwrap()), Some((1, fps)));
        }
        std::fs::remove_dir_all(players).unwrap();
        std::fs::remove_dir_all(own).unwrap();
    }

    #[test]
    fn launcher_logs_into_the_folder_that_is_read() {
        let launcher = include_str!("../../../packaging/rigsignal-launcher.sh");
        assert!(launcher.contains(&format!("_mh_dir=\"$HOME/{LOG_DIR_OWN}\"\n")));
    }

    #[test]
    fn log_that_grows_after_the_start_is_read_from_where_it_stood() {
        let dir = temp_log_dir();
        let path = dir.join("frame.csv");
        let preamble = "os,cpu\nLinux,test\nfps,gpu,frametime\n";
        let log = format!("{preamble}10,0,100\n20,0,50\n30,0,33\n40,0,25\n");
        // The agent may start at any byte of the log. A row that was half there
        // belongs to neither side.
        for stood in 0..=log.len() {
            std::fs::write(&path, &log[..stood]).unwrap();
            let mut c = MangoHudCollector::at_agent_start(None, dir.clone());
            OpenOptions::new()
                .append(true)
                .open(&path)
                .unwrap()
                .write_all(&log.as_bytes()[stood..])
                .unwrap();
            let rows = (preamble.len()..log.len())
                .filter(|&at| log.as_bytes()[at - 1] == b'\n' && at >= stood)
                .count() as u64;
            let expected = (rows > 0).then_some((rows, 40));
            let reading = rows_and_last_fps(c.collect().unwrap());
            assert_eq!(reading, expected, "started at byte {stood}");
            assert_eq!(rows_and_last_fps(c.collect().unwrap()), None);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn log_that_was_left_for_a_newer_one_is_read_on_from_there() {
        let dir = temp_log_dir();
        let create = |name: &str| std::fs::File::create(dir.join(name)).unwrap();
        let age = |log: &std::fs::File| {
            let before = SystemTime::now() - Duration::from_secs(60);
            log.set_modified(before).unwrap();
        };
        let mut c = MangoHudCollector::with_log_dir(None, dir.clone());
        let mut game = create("game.csv");
        game.write_all(b"fps,gpu,frametime\n60,0,16\n50,0,20\n")
            .unwrap();
        assert_eq!(rows_and_last_fps(c.collect().unwrap()), Some((2, 50)));

        // The shop's client logs beside the game, and each is the newest in turn.
        age(&game);
        let mut shop = create("shop.csv");
        shop.write_all(b"fps,frametime\n40,25\n").unwrap();
        c.last_check = None;
        assert_eq!(rows_and_last_fps(c.collect().unwrap()), Some((1, 40)));

        age(&shop);
        game.write_all(b"70,0,14\n").unwrap();
        c.last_check = None;
        assert_eq!(rows_and_last_fps(c.collect().unwrap()), Some((1, 70)));

        age(&game);
        shop.write_all(b"30,33\n").unwrap();
        c.last_check = None;
        assert_eq!(rows_and_last_fps(c.collect().unwrap()), Some((1, 30)));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn frametime_observations_require_positive_finite_time_and_finite_eligible_fps() {
        let dir = temp_log_dir();
        let mut log = std::fs::File::create(dir.join("frame.csv")).unwrap();
        log.write_all(b"fps,frametime\n0.5,1000\ninvalid,900\n")
            .unwrap();
        let mut collector = MangoHudCollector::with_log_dir(None, dir.clone());
        assert!(collector.collect().unwrap().is_none());

        log.write_all(b"60,0\n60,-5\n60,inf\n60,NaN\n60,invalid\n60\n")
            .unwrap();
        let tick = collector.collect().unwrap().unwrap();
        assert_eq!(
            tick["rigsignal"]["fps"],
            serde_json::json!({
                "current": 60, "avg_1s": 60.0, "low_1pct": 60, "low_01pct": 60,
                "stutter_count": 0
            })
        );

        // Legacy FPS parsing admits NaN and +inf. The new observations exclude both.
        log.write_all(b"NaN,16\ninf,800\n-inf,900\n60,32\n")
            .unwrap();
        let tick = collector.collect().unwrap().unwrap();
        let fps = &tick["rigsignal"]["fps"];
        assert_eq!(fps["frametime_ms"], 24.0);
        assert_eq!(fps["frametime_sample_count"], 1);
        assert_eq!(fps["frametime_over_cutoff_count"], 0);
        assert!(fps.get("frametime_over_cutoff_max_ms").is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn split_header_and_rows_wait_for_newline_and_are_counted_once() {
        let dir = temp_log_dir();
        let mut log = std::fs::File::create(dir.join("frame.csv")).unwrap();
        let mut c = MangoHudCollector::with_log_dir(None, dir.clone());
        log.write_all(b"fps,frame").unwrap();
        assert!(c.collect().unwrap().is_none());
        log.write_all(b"time\r\n60,16\n4,2").unwrap();
        let first = c.collect().unwrap().unwrap();
        assert_eq!(first["rigsignal"]["fps"]["frametime_sample_count"], 1);
        assert!(c.collect().unwrap().is_none());

        // Both R1 examples: split inside frametime, then inside FPS.
        log.write_all(b"50\n6").unwrap();
        let second = c.collect().unwrap().unwrap();
        let fps = &second["rigsignal"]["fps"];
        assert_eq!(fps["current"], 4);
        assert_eq!(fps["frametime_sample_count"], 1);
        assert_eq!(fps["frametime_over_cutoff_max_ms"], 250.0);
        assert_eq!(fps["stutter_count"], 0);
        log.write_all(b"0,250\n").unwrap();
        let third = c.collect().unwrap().unwrap();
        assert_eq!(third["rigsignal"]["fps"]["current"], 60);
        assert_eq!(third["rigsignal"]["fps"]["frametime_sample_count"], 1);
        assert_eq!(third["rigsignal"]["fps"]["frametime_over_cutoff_count"], 1);
        assert!(c.collect().unwrap().is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stale_tail_is_finalized_once_and_a_late_suffix_is_ignored() {
        let dir = temp_log_dir();
        let mut log = std::fs::File::create(dir.join("frame.csv")).unwrap();
        let mut c = MangoHudCollector::with_log_dir(None, dir.clone());
        log.write_all(b"fps,frametime\n4,250").unwrap();
        assert!(c.collect().unwrap().is_none());
        c.last_growth -= Duration::from_secs(STALE_SECS);
        let last = c.collect().unwrap().unwrap();
        assert_eq!(
            last["rigsignal"]["fps"]["frametime_over_cutoff_max_ms"],
            250.0
        );
        assert!(c.collect().unwrap().is_none());
        log.write_all(b"50\n60,16\n").unwrap();
        let next = c.collect().unwrap().unwrap();
        assert_eq!(next["rigsignal"]["fps"]["avg_1s"], 60.0);
        assert_eq!(next["rigsignal"]["fps"]["frametime_sample_count"], 1);
        assert_eq!(next["rigsignal"]["fps"]["stutter_count"], 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rotation_reports_the_old_tail_separately_and_resets_header() {
        let dir = temp_log_dir();
        let old_path = dir.join("old.csv");
        std::fs::write(&old_path, b"fps,frametime\n4,250").unwrap();
        let mut c = MangoHudCollector::with_log_dir(None, dir.clone());
        assert!(c.collect().unwrap().is_none());
        // The observed bytes must survive losing the old pathname.
        std::fs::rename(&old_path, dir.join("old.done")).unwrap();
        std::fs::write(dir.join("new.csv"), b"fps,gpu,frametime\n30,0,31\n").unwrap();
        c.last_check = None;
        let old = c.collect().unwrap().unwrap();
        assert_eq!(old["rigsignal"]["fps"]["current"], 4);
        assert_eq!(old["rigsignal"]["fps"]["frametime_over_cutoff_count"], 1);
        let new = c.collect().unwrap().unwrap();
        assert_eq!(new["rigsignal"]["fps"]["current"], 30);
        assert_eq!(new["rigsignal"]["fps"]["frametime_ms"], 31.0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn renaming_the_same_file_preserves_its_incomplete_row() {
        let dir = temp_log_dir();
        let path = dir.join("old.csv");
        let mut log = std::fs::File::create(&path).unwrap();
        let mut c = MangoHudCollector::with_log_dir(None, dir.clone());
        log.write_all(b"fps,frametime\n60,16\n4,2").unwrap();
        assert_eq!(
            c.collect().unwrap().unwrap()["rigsignal"]["fps"]["current"],
            60
        );
        std::fs::rename(path, dir.join("renamed.csv")).unwrap();
        c.last_check = None;
        assert!(c.collect().unwrap().is_none());
        log.write_all(b"50\n").unwrap();
        let final_row = c.collect().unwrap().unwrap();
        assert_eq!(
            final_row["rigsignal"]["fps"]["frametime_over_cutoff_max_ms"],
            250.0
        );
        assert_eq!(final_row["rigsignal"]["fps"]["frametime_sample_count"], 1);
        assert!(c.collect().unwrap().is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn truncation_and_same_path_replacement_reset_the_cursor_and_headers() {
        let dir = temp_log_dir();
        let path = dir.join("frame.csv");
        std::fs::write(&path, b"fps,gpu,frametime\n4,0,250\n4,25").unwrap();
        let mut c = MangoHudCollector::with_log_dir(None, dir.clone());
        assert_eq!(
            c.collect().unwrap().unwrap()["rigsignal"]["fps"]["current"],
            4
        );
        std::fs::write(&path, b"fps,frametime\n60,16\n4,250").unwrap();
        // The old tail has FPS 4 and its old layout lacks the third column.
        let tail = c.collect().unwrap().unwrap();
        assert_eq!(tail["rigsignal"]["fps"]["current"], 4);
        assert!(tail["rigsignal"]["fps"].get("frametime_ms").is_none());
        // The truncation was observed. Regrowth before the next poll must
        // still read the new header and layout from the start.
        OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b".0000000000000000")
            .unwrap();
        assert_eq!(
            c.collect().unwrap().unwrap()["rigsignal"]["fps"]["frametime_ms"],
            16.0
        );
        let replacement = dir.join("replacement.tmp");
        std::fs::write(&replacement, b"fps,gpu,frametime\n30,0,31\n").unwrap();
        std::fs::rename(replacement, &path).unwrap();
        let tail = c.collect().unwrap().unwrap();
        assert_eq!(
            tail["rigsignal"]["fps"]["frametime_over_cutoff_max_ms"],
            250.0
        );
        assert_eq!(
            c.collect().unwrap().unwrap()["rigsignal"]["fps"]["frametime_ms"],
            31.0
        );
        assert!(c.collect().unwrap().is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn relative_stutters_use_all_eligible_times_and_strict_thresholds() {
        let dir = temp_log_dir();
        let mut log = std::fs::File::create(dir.join("frame.csv")).unwrap();
        let mut c = MangoHudCollector::with_log_dir(None, dir.clone());
        // Mean 25, so 70 counts once via the relative rule.
        log.write_all(b"fps,frametime\n60,10\n60,10\n60,10\n60,70\n")
            .unwrap();
        assert_eq!(
            c.collect().unwrap().unwrap()["rigsignal"]["fps"]["stutter_count"],
            1
        );
        // Mean 20. Equality with twice the mean does not count.
        log.write_all(b"60,10\n60,10\n60,40\n").unwrap();
        assert_eq!(
            c.collect().unwrap().unwrap()["rigsignal"]["fps"]["stutter_count"],
            0
        );
        // A time over one second is no stutter, and doesn't hide one in the mean.
        log.write_all(b"60,1e308\n60,1e308\n60,1\n60,1\n60,1\n60,9\n")
            .unwrap();
        assert_eq!(
            c.collect().unwrap().unwrap()["rigsignal"]["fps"]["stutter_count"],
            1
        );
        // A steady low FPS is slow but has no spikes relative to this tick.
        log.write_all(b"4,250\n4,250\n4,250\n4,250\n").unwrap();
        let slow = c.collect().unwrap().unwrap();
        assert_eq!(slow["rigsignal"]["fps"]["stutter_count"], 0);
        assert_eq!(slow["rigsignal"]["fps"]["frametime_over_cutoff_count"], 4);
        log.write_all(b"60,16.67\n60,16.67\n60,16.67\n4,250\n")
            .unwrap();
        assert_eq!(
            c.collect().unwrap().unwrap()["rigsignal"]["fps"]["stutter_count"],
            1
        );
        // Including 400 in the mean prevents a false relative stutter at 70;
        // the 400 ms pause exceeds twice the unfiltered mean.
        log.write_all(b"60,10\n60,10\n60,10\n60,70\n60,400\n")
            .unwrap();
        assert_eq!(
            c.collect().unwrap().unwrap()["rigsignal"]["fps"]["stutter_count"],
            1
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fifo_named_csv_is_skipped_without_parking_collection() {
        let dir = temp_log_dir();
        let log = dir.join("mangohud.csv");
        std::fs::File::create(&log)
            .unwrap()
            .write_all(b"os,cpu\nLinux,test\nfps,frametime\n60,16.0\n")
            .unwrap();
        // Ensure the FIFO would win the old mtime-only selection.
        std::thread::sleep(Duration::from_millis(20));
        make_fifo(&dir.join("newest.csv"));

        let (done, result) = mpsc::channel();
        let log_dir = dir.clone();
        std::thread::spawn(move || {
            let mut collector = MangoHudCollector::with_log_dir(None, log_dir);
            done.send(collector.collect()).unwrap();
        });

        let document = result
            .recv_timeout(Duration::from_millis(500))
            .expect("a FIFO named *.csv must not park MangoHud collection")
            .unwrap()
            .expect("the regular CSV should still be selected");
        assert_eq!(document["rigsignal"]["fps"]["current"], 60);
        assert_eq!(latest_log(std::slice::from_ref(&dir)), Some(log.clone()));

        // Exercise the discovery-to-open race: selection saw a regular CSV,
        // then the path was replaced by a symlink to another regular file
        // before open. O_NOFOLLOW must reject it rather than trusting either
        // the discovery metadata or the destination file.
        let mut collector = MangoHudCollector::with_log_dir(None, dir);
        collector.log_path = latest_log(&collector.log_dirs);
        std::fs::remove_file(&log).unwrap();
        let replacement = temp_log_dir().join("replacement.csv");
        std::fs::File::create(&replacement)
            .unwrap()
            .write_all(b"os,cpu\nLinux,test\nfps,frametime\n99,10.0\n")
            .unwrap();
        symlink(&replacement, &log).unwrap();
        let (done, result) = mpsc::channel();
        std::thread::spawn(move || done.send(collector.read_new_rows(false)).unwrap());
        assert!(result
            .recv_timeout(Duration::from_millis(500))
            .expect("a selected CSV replaced by a symlink must not be followed")
            .is_empty());
    }

    /// What a look tells: the average, the stutters, the 1% low, the samples, those
    /// over 0.2 s and the longest of them. Then the ms and frames handed on.
    type Told = ([Option<f64>; 6], Option<(f64, f64)>);

    const FIGURES: [&str; 6] = [
        "avg_1s",
        "stutter_count",
        "low_1pct",
        "frametime_sample_count",
        "frametime_over_cutoff_count",
        "frametime_over_cutoff_max_ms",
    ];

    const COLUMNS: &str = "fps,frametime,elapsed\n";

    /// A game with its log and the reader of it.
    struct Game {
        log: File,
        clock_ms: f64,
        reader: MangoHudCollector,
    }

    impl Game {
        fn with_header(header: &str) -> Self {
            let dir = temp_log_dir();
            let mut log = File::create(dir.join("game.csv")).unwrap();
            log.write_all(header.as_bytes()).unwrap();
            Game {
                log,
                clock_ms: 0.0,
                reader: MangoHudCollector::with_log_dir(None, dir),
            }
        }

        /// A game whose first row was read and has set the clock to 5000 ms.
        fn running() -> Self {
            let mut game = Self::with_header(COLUMNS);
            game.write(&[(1, 10.0, 5000.0)]);
            // Nothing but that row: read as before, so that no second goes blank.
            assert_eq!(game.short_look(), (Some(100.0), Some(0.0), None, None));
            game
        }

        /// So many rows of this frame time, each such a step of the clock after the last.
        fn write(&mut self, runs: &[(usize, f64, f64)]) {
            let mut text = String::new();
            for &(count, frametime, step) in runs {
                for _ in 0..count {
                    self.clock_ms += step;
                    let elapsed = (self.clock_ms * 1e6).round();
                    text += &format!("{},{frametime},{elapsed}\n", 1000.0 / frametime);
                }
            }
            self.log.write_all(text.as_bytes()).unwrap();
        }

        fn look(&mut self) -> Told {
            let reading = self.reader.collect().unwrap().expect("a reading");
            let told = FIGURES.map(|name| reading["rigsignal"]["fps"][name].as_f64());
            let covered = self.reader.covered_s();
            let ms = |seconds: f64| (seconds * 10_000.0).round() / 10.0;
            (told, covered.map(|(s, frames)| (ms(s), frames)))
        }

        /// The average, the frames over 0.2 s, the longest, the ms and frames.
        fn short_look(&mut self) -> ShortTold {
            let ([average, _, _, _, over, longest], covered) = self.look();
            (average, over, longest, covered)
        }
    }

    type ShortTold = (Option<f64>, Option<f64>, Option<f64>, Option<(f64, f64)>);

    fn one_look(runs: &[(usize, f64, f64)]) -> Told {
        let mut game = Game::running();
        game.write(runs);
        game.look()
    }

    fn one_short_look(runs: &[(usize, f64, f64)]) -> ShortTold {
        let mut game = Game::running();
        game.write(runs);
        game.short_look()
    }

    /// The first look at a log whose clock stands so before its first row.
    fn first_look(clock_ms: f64, runs: &[(usize, f64, f64)]) -> ShortTold {
        let mut game = Game::with_header(COLUMNS);
        game.clock_ms = clock_ms;
        game.write(runs);
        game.short_look()
    }

    #[test]
    fn l1_uneven_second() {
        let (told, covered) = one_look(&[(9, 12.0, 12.0), (1, 60.0, 60.0)]);
        let right = [59.5, 1.0, 16.0, 10.0, 0.0].map(Some);
        assert_eq!((&told[..5], told[5]), (&right[..], None));
        assert_eq!(covered, Some((168.0, 10.0)));
    }

    #[test]
    fn l2_10_and_30_ms_in_turn() {
        let (short, long) = ((1, 10.0, 10.0), (1, 30.0, 30.0));
        let (told, covered) = one_look(&[short, long, short, long]);
        let right = [50.0, 0.0, 33.0, 4.0, 0.0].map(Some);
        assert_eq!((&told[..5], told[5]), (&right[..], None));
        assert_eq!(covered, Some((80.0, 4.0)));
    }

    #[test]
    fn l3_freeze_of_1500_ms() {
        let (told, covered) = one_look(&[(50, 10.0, 10.0), (1, 1500.0, 1500.0)]);
        assert_eq!(told, [100.0, 0.0, 100.0, 51.0, 1.0, 1500.0].map(Some));
        assert_eq!(covered, Some((500.0, 50.0)));
    }

    #[test]
    fn l4_frame_of_900_ms_is_play() {
        let (told, covered) = one_look(&[(10, 10.0, 10.0), (1, 900.0, 900.0)]);
        assert_eq!(told, [11.0, 1.0, 1.0, 11.0, 1.0, 900.0].map(Some));
        assert_eq!(covered, Some((1000.0, 11.0)));
    }

    #[test]
    fn l5_exactly_one_second_is_play() {
        let (told, covered) = one_look(&[(10, 10.0, 10.0), (1, 1000.0, 1000.0)]);
        assert_eq!(told, [10.0, 1.0, 1.0, 11.0, 1.0, 1000.0].map(Some));
        assert_eq!(covered, Some((1100.0, 11.0)));
    }

    #[test]
    fn l6_just_over_one_second_is_a_freeze() {
        let (told, covered) = one_look(&[(10, 10.0, 10.0), (1, 1000.5, 1000.5)]);
        assert_eq!(told, [100.0, 0.0, 100.0, 11.0, 1.0, 1000.5].map(Some));
        assert_eq!(covered, Some((100.0, 10.0)));
    }

    #[test]
    fn l7_exactly_200_ms_is_not_over_200() {
        let (told, covered) = one_look(&[(4, 200.0, 200.0), (1, 201.0, 201.0)]);
        assert_eq!(told, [5.0, 0.0, 4.0, 5.0, 1.0, 201.0].map(Some));
        assert_eq!(covered, Some((1001.0, 5.0)));
    }

    #[test]
    fn l8_look_with_nothing_but_a_freeze() {
        let (told, covered) = one_look(&[(1, 5000.0, 5000.0)]);
        let right = [None, None, None, Some(1.0), Some(1.0), Some(5000.0)];
        assert_eq!(told, right);
        assert_eq!(covered, Some((0.0, 0.0)));
    }

    #[test]
    fn l9_stutter_beside_a_freeze() {
        let runs = [(9, 10.0, 10.0), (1, 50.0, 50.0), (1, 1500.0, 1500.0)];
        let (told, covered) = one_look(&runs);
        assert_eq!(told, [71.4, 1.0, 20.0, 11.0, 1.0, 1500.0].map(Some));
        assert_eq!(covered, Some((140.0, 10.0)));
    }

    #[test]
    fn f1_log_without_frame_times_is_read_as_before() {
        let mut game = Game::with_header("fps\n60\n30\n");
        assert_eq!(game.short_look(), (Some(45.0), None, None, None));
    }

    #[test]
    fn f2_log_without_a_clock_is_read_as_before() {
        let mut game = Game::with_header("fps,frametime\n");
        game.write(&[(1, 10.0, 10.0), (1, 30.0, 30.0)]);
        assert_eq!(game.short_look(), (Some(66.7), Some(0.0), None, None));
    }

    #[test]
    fn f3_log_with_a_row_each_100_ms() {
        let look = one_short_look(&[(5, 10.0, 100.0), (5, 50.0, 100.0)]);
        assert_eq!(look, (Some(60.0), Some(0.0), None, None));
    }

    #[test]
    fn f4_old_log_of_an_hour() {
        let look = first_look(0.0, &[(180_000, 20.0, 20.0)]);
        assert_eq!(look, (Some(50.0), Some(0.0), None, None));
    }

    #[test]
    fn f6_one_short_row_after_100_ms() {
        let look = one_short_look(&[(1, 2.5, 100.0)]);
        assert_eq!(look, (Some(400.0), Some(0.0), None, None));
    }

    #[test]
    fn t1_steady_30_fps() {
        let look = one_short_look(&[(31, 100.0 / 3.0, 100.0 / 3.0)]);
        assert_eq!(look, (Some(30.0), Some(0.0), None, Some((1033.3, 31.0))));
    }

    #[test]
    fn t2_400_fps() {
        let look = one_short_look(&[(400, 2.5, 2.5)]);
        let covered = Some((1000.0, 400.0));
        assert_eq!(look, (Some(400.0), Some(0.0), None, covered));
    }

    #[test]
    fn t3_freeze_over_several_looks() {
        let mut game = Game::running();
        for _ in 0..3 {
            assert!(game.reader.collect().unwrap().is_none());
        }
        game.write(&[(1, 3500.0, 3500.0), (10, 10.0, 10.0)]);
        let right = (Some(100.0), Some(1.0), Some(3500.0), Some((100.0, 10.0)));
        assert_eq!(game.short_look(), right);
    }

    #[test]
    fn t4_first_row_of_a_log_only_sets_the_clock() {
        let frame = 50.0 / 3.0;
        let look = first_look(3.0 - frame, &[(61, frame, frame)]);
        assert_eq!(look, (Some(60.0), Some(0.0), None, Some((1000.0, 60.0))));
    }

    #[test]
    fn t5_writer_that_is_3_ms_late() {
        let look = one_short_look(&[(1, 10.0, 13.0)]);
        assert_eq!(look, (Some(100.0), Some(0.0), None, Some((10.0, 1.0))));
    }

    #[test]
    fn t6_impossible_first_row_does_no_harm() {
        let look = first_look(0.0, &[(1, 500_000_000.0, 1.0), (50, 10.0, 10.0)]);
        assert_eq!(look, (Some(100.0), Some(0.0), None, Some((500.0, 50.0))));
    }

    #[test]
    fn z1_freeze_after_missing_rows_counts() {
        let runs = [(1, 10.0, 100.0), (49, 10.0, 10.0), (1, 3500.0, 3500.0)];
        let look = one_short_look(&runs);
        assert_eq!(look, (Some(100.0), Some(1.0), Some(3500.0), None));
    }

    #[test]
    fn freeze_right_after_missing_rows_counts() {
        // Nine rows of 10 ms are missing between the last frame and the freeze.
        let look = one_short_look(&[(50, 10.0, 10.0), (1, 3500.0, 3590.0)]);
        assert_eq!(look, (Some(100.0), Some(1.0), Some(3500.0), None));
    }

    #[test]
    fn z2_long_row_that_does_not_fit_the_clock_is_no_freeze() {
        let look = one_short_look(&[(50, 10.0, 10.0), (1, 3500.0, 100.0)]);
        assert_eq!(look, (Some(100.0), Some(0.0), None, None));
    }

    #[test]
    fn n1_freeze_does_not_widen_the_room() {
        let runs = [(1, 1500.0, 1500.0), (1, 10.0, 20.0), (1, 20.0, 20.0)];
        let look = one_short_look(&runs);
        assert_eq!(look, (Some(75.0), Some(1.0), Some(1500.0), None));
    }

    #[test]
    fn n2_missing_row_without_a_freeze() {
        let look = one_short_look(&[(1, 10.0, 20.0), (1, 20.0, 20.0)]);
        assert_eq!(look, (Some(75.0), Some(0.0), None, None));
    }

    #[test]
    fn n3_equal_sums_of_unequal_rows() {
        let half = [(2, 140.0, 100.0), (1, 20.0, 100.0), (2, 100.0, 100.0)];
        let look = one_short_look(&[half, half].concat());
        assert_eq!(look, (Some(16.9), Some(0.0), None, None));
    }

    #[test]
    fn n4_known_limit_one_very_short_frame_missing_is_not_noticed() {
        // 375.0 would be right.
        let look = one_short_look(&[(1, 2.0, 4.0), (1, 4.0, 4.0)]);
        assert_eq!(look, (Some(333.3), Some(0.0), None, Some((6.0, 2.0))));
    }

    #[test]
    fn n5_long_row_that_says_1_fps_is_in_no_figure() {
        let rows = "100,10\n".repeat(10);
        let mut game = Game::with_header(&format!("fps,frametime\n{rows}1,1500\n"));
        assert_eq!(game.short_look(), (Some(100.0), Some(0.0), None, None));
    }

    #[test]
    fn n6_first_look_of_exactly_ten_seconds() {
        let look = first_look(0.0, &[(1, 10.0, 10.0), (500, 20.0, 20.0)]);
        let covered = Some((10_000.0, 500.0));
        assert_eq!(look, (Some(50.0), Some(0.0), None, covered));
    }

    #[test]
    fn n7_missing_rows_spoil_only_their_own_look() {
        let mut game = Game::running();
        game.write(&[(1, 10.0, 110.0), (9, 10.0, 10.0), (1, 40.0, 40.0)]);
        assert_eq!(game.short_look(), (Some(93.2), Some(0.0), None, None));
        game.write(&[(9, 10.0, 10.0), (1, 40.0, 40.0)]);
        let right = (Some(76.9), Some(0.0), None, Some((130.0, 10.0)));
        assert_eq!(game.short_look(), right);
    }

    #[test]
    fn n8_clock_that_is_no_number() {
        let right = (Some(76.9), Some(0.0), None, Some((130.0, 10.0)));
        // In the middle of a look, whose next row sets the clock.
        let mut game = Game::running();
        game.write(&[(5, 10.0, 10.0)]);
        game.log.write_all(b"100,10,?\n").unwrap();
        game.write(&[(4, 10.0, 10.0), (1, 40.0, 40.0)]);
        assert_eq!(game.short_look(), (Some(93.2), Some(0.0), None, None));
        game.write(&[(9, 10.0, 10.0), (1, 40.0, 40.0)]);
        assert_eq!(game.short_look(), right);

        // At the end of a look: the first row of the next one sets it.
        game.write(&[(9, 10.0, 10.0), (1, 40.0, 40.0)]);
        game.log.write_all(b"100,10,?\n").unwrap();
        assert_eq!(game.short_look(), (Some(93.2), Some(0.0), None, None));
        game.write(&[(10, 10.0, 10.0), (1, 40.0, 40.0)]);
        assert_eq!(game.short_look(), right);
    }

    #[test]
    fn n9_each_log_has_its_own_clock() {
        let mut game = Game::running();
        game.write(&[(9, 10.0, 10.0), (1, 40.0, 40.0)]);
        let now = SystemTime::now();
        let before = now - Duration::from_secs(60);
        game.log.set_modified(before).unwrap();
        let newer = game.reader.log_dirs[0].join("newer.csv");
        game.log = File::create(newer).unwrap();
        game.log.write_all(COLUMNS.as_bytes()).unwrap();
        game.clock_ms = 0.0;
        game.write(&[(5, 10.0, 10.0), (1, 60.0, 60.0)]);
        game.log.set_modified(now).unwrap();
        game.reader.last_check = None;
        let old_log = (Some(76.9), Some(0.0), None, Some((130.0, 10.0)));
        assert_eq!(game.short_look(), old_log);
        let new_log = (Some(50.0), Some(0.0), None, Some((100.0, 5.0)));
        assert_eq!(game.short_look(), new_log);
    }

    #[test]
    fn long_first_look_that_begins_with_an_unreadable_row() {
        // 11.4 seconds, of which the rows after the first span only 1.5.
        let mut game = Game::with_header("fps,frametime,elapsed\n100,?,0\n");
        game.write(&[(1, 10.0, 9900.0), (1, 1500.0, 1500.0)]);
        assert_eq!(game.short_look(), (Some(100.0), Some(0.0), None, None));
    }

    #[test]
    fn look_after_an_unreadable_clock_is_not_a_first_look() {
        let mut game = Game::running();
        game.write(&[(9, 10.0, 10.0)]);
        game.log.write_all(b"100,10,?\n").unwrap();
        assert_eq!(game.short_look(), (Some(100.0), Some(0.0), None, None));
        game.write(&[(1, 10.0, 10.0), (1, 12000.0, 12000.0)]);
        game.write(&[(10, 10.0, 10.0)]);
        let right = (Some(100.0), Some(1.0), Some(12000.0), Some((100.0, 10.0)));
        assert_eq!(game.short_look(), right);
    }
}
