//! PresentMon frame-timing collector — Windows equivalent of
//! `src/collectors/linux/mangohud.rs`.
//!
//! `FrameSource` is the extension point for frame-timing backends.
//! `PresentMonSource` (below) spawns `PresentMon.exe` as a subprocess and
//! parses its CSV — the same pattern as the Linux MangoHud collector
//! (`src/collectors/linux/mangohud.rs`: spawn pw-run-script / read CSV).
//! To swap backends without changing `FrameCollector` or `main.rs`,
//! implement `FrameSource` on a new type and replace the
//! `Box<dyn FrameSource>` in `FrameCollector::new()`. The ETW-direct path
//! (Microsoft PresentMon SDK, github.com/GameTechDev/PresentMon) would
//! eliminate the external binary dependency and is the recommended
//! long-term upgrade.
//!
//! PresentMon 2.x changed several column names from 1.x. Parsing the
//! header to find column indices by name (rather than hardcoding offsets)
//! means only this header-parsing step needs updating if a future version
//! renames columns. If `MsBetweenPresents` is absent from the header, we
//! log a one-time warning and the reader thread exits — `next_sample()`
//! returns `None` permanently for this session. We do not attempt
//! fallback column guessing.
//!
//! Field-path note: this collector emits under `rigsignal.fps.*` (not
//! `rigsignal.frame.*`) to match the Linux collector and the
//! `SessionAccumulators` reader in `src/main.rs`. The dataset name is
//! still `rigsignal.frame`.

use crate::collectors::frame_clock::{FrameClock, FrameRow, FRAMETIME_CUTOFF_MS};
use crate::collectors::Collector;
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

const RING_CAP: usize = 120; // ~2 s at 60 FPS
const CHANNEL_CAP: usize = 4096; // Rows that wait before the reader blocks.
const COL_MS_BETWEEN_PRESENTS: &str = "MsBetweenPresents";
const COL_TIME_IN_MS: &str = "TimeInMs";
const COL_SWAP_CHAIN: &str = "SwapChainAddress";

// ── FrameSource trait ─────────────────────────────────────────────────────────

pub(crate) trait FrameSource: Send {
    fn capture_source(&self) -> &'static str;
    fn next_sample(&mut self) -> Option<FrameReading>;
    fn attach(&mut self, pid: u32);
    fn detach(&mut self);
}

/// What the frames of one tick tell.
#[derive(Debug)]
pub(crate) struct FrameReading {
    /// None if the tick holds nothing but a freeze.
    sample: Option<FrameSample>,
    /// Seconds and the frames in them, if the average goes by these.
    covered_s: Option<(f64, f64)>,
    /// Frames of the tick, with its freezes, if the average goes by them.
    sample_count: Option<usize>,
    /// The frames over the cutoff in ms. Without a sample count only the freezes.
    long_ms: Vec<f64>,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct FrameSample {
    /// Average FPS (1 dp): the tick's frames by their time, else across the ring.
    fps: f64,
    /// Mean frametime in ms over rows received this tick (3 dp).
    frametime_ms: f64,
    /// Most recent frame's instantaneous FPS.
    current_fps: i64,
    /// 1% low FPS computed from the ring.
    low_1pct: i64,
    /// 0.1% low FPS computed from the ring.
    low_01pct: i64,
    /// Variance of frametimes received this tick (3 dp).
    frametime_variance: f64,
    /// Frames in this tick whose frametime exceeded 2× the tick mean.
    stutter_count: i64,
}

// ── PresentMon discovery ──────────────────────────────────────────────────────

fn find_presentmon() -> Option<PathBuf> {
    if let Ok(env_path) = std::env::var("RIGSIGNAL_PRESENTMON") {
        let p = PathBuf::from(env_path);
        if p.is_file() {
            return Some(p);
        }
    }

    if let Some(parent) = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|q| q.to_path_buf()))
    {
        let candidate = parent.join("PresentMon.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }

    let out = Command::new("where").arg("PresentMon.exe").output().ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let first = stdout.lines().next()?.trim();
    if first.is_empty() {
        None
    } else {
        Some(PathBuf::from(first))
    }
}

// ── Statistics helper ─────────────────────────────────────────────────────────

/// Percentile from a sorted-ascending slice. Mirrors
/// `src/collectors/linux/mangohud.rs::percentile`.
fn percentile(sorted: &[f64], pct: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let raw = (sorted.len() as f64 * pct / 100.0) as i64 - 1;
    let idx = raw.max(0) as usize;
    sorted[idx.min(sorted.len() - 1)]
}

/// A row of the CSV as it stands. The clock needs the ones that are no frame, too.
fn frame_row(
    line: &str,
    frametime_col: usize,
    clock_col: Option<usize>,
    stream_col: Option<usize>,
) -> FrameRow {
    let fields: Vec<&str> = line.split(',').map(str::trim).collect();
    let field = |col: Option<usize>| fields.get(col?).copied();
    let number = |text: Option<&str>| text.and_then(|text| text.parse().ok());
    FrameRow {
        frametime_ms: number(field(Some(frametime_col))).unwrap_or(f64::NAN),
        clock_ms: number(field(clock_col)).unwrap_or(f64::NAN),
        stream: field(stream_col)
            .filter(|name| !name.is_empty())
            .map(str::to_owned),
    }
}

// ── PresentMonSource ──────────────────────────────────────────────────────────

struct PresentMonSource {
    child: Option<Child>,
    rx: Option<Receiver<FrameRow>>,
    ring: VecDeque<f64>,
    clock: FrameClock,
    presentmon_path: Option<PathBuf>,
    presentmon_missing_logged: bool,
}

impl PresentMonSource {
    fn new() -> Self {
        let path = find_presentmon();
        Self {
            child: None,
            rx: None,
            ring: VecDeque::with_capacity(RING_CAP),
            clock: FrameClock::after_the_first_frame(),
            presentmon_path: path,
            presentmon_missing_logged: false,
        }
    }
}

impl Drop for PresentMonSource {
    fn drop(&mut self) {
        self.detach();
    }
}

impl FrameSource for PresentMonSource {
    fn capture_source(&self) -> &'static str {
        "presentmon"
    }

    fn attach(&mut self, pid: u32) {
        // Always tear down a prior instance first.
        self.detach();

        let path = match &self.presentmon_path {
            Some(p) => p.clone(),
            None => {
                if !self.presentmon_missing_logged {
                    tracing::warn!(
                        "PresentMon.exe not found. Frame timing unavailable. \
                         Set RIGSIGNAL_PRESENTMON=/path/to/PresentMon.exe or \
                         place PresentMon.exe alongside the agent binary."
                    );
                    self.presentmon_missing_logged = true;
                }
                return;
            }
        };

        let mut cmd = Command::new(&path);
        cmd.arg("--process_id")
            .arg(pid.to_string())
            .arg("--output_stdout")
            .arg("--stop_existing_session")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("PresentMon spawn failed: {}", e);
                return;
            }
        };

        let stdout = match child.stdout.take() {
            Some(s) => s,
            None => {
                tracing::warn!("PresentMon stdout unavailable");
                let _ = child.kill();
                let _ = child.wait();
                return;
            }
        };

        let (tx, rx) = mpsc::sync_channel::<FrameRow>(CHANNEL_CAP);

        thread::spawn(move || {
            let mut reader = BufReader::new(stdout);

            // Header line: locate MsBetweenPresents column by name.
            let mut header = String::new();
            match reader.read_line(&mut header) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            let cols: Vec<&str> = header.trim_end().split(',').collect();
            let col_idx = match cols
                .iter()
                .position(|c| c.trim() == COL_MS_BETWEEN_PRESENTS)
            {
                Some(i) => i,
                None => {
                    tracing::warn!(
                        "PresentMon CSV missing '{}' column — frame timing disabled for this session. \
                         Header: {}",
                        COL_MS_BETWEEN_PRESENTS,
                        header.trim_end()
                    );
                    return;
                }
            };

            // Without one of these two the average is told as it always was.
            let clock_col = cols.iter().position(|c| c.trim() == COL_TIME_IN_MS);
            let stream_col = cols.iter().position(|c| c.trim() == COL_SWAP_CHAIN);

            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => return, // EOF — child exited
                    Ok(_) => {}
                    Err(_) => return,
                }
                let trimmed = line.trim_end();
                if trimmed.is_empty() {
                    continue;
                }
                let row = frame_row(trimmed, col_idx, clock_col, stream_col);
                if tx.send(row).is_err() {
                    return; // receiver dropped
                }
            }
        });

        self.child = Some(child);
        self.rx = Some(rx);
    }

    fn detach(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        // Dropping rx signals the reader thread to exit on next send.
        self.rx = None;
        self.ring.clear();
        self.clock = FrameClock::after_the_first_frame();
    }

    fn next_sample(&mut self) -> Option<FrameReading> {
        let rx = self.rx.as_ref()?;

        // Drain everything available without blocking.
        let mut rows: Vec<FrameRow> = Vec::new();
        let mut disconnected = false;
        loop {
            match rx.try_recv() {
                Ok(row) => rows.push(row),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }
        if disconnected {
            self.rx = None;
        }

        // Track new arrivals for tick-scoped stats (stutter, variance, mean frametime).
        let look = self.clock.look(&rows);
        let mut new_this_tick: Vec<f64> = Vec::new();
        for (i, row) in rows.iter().enumerate() {
            // Garbage and freezes are in no average and no low.
            if !row.is_play() {
                continue;
            }
            if self.ring.len() == RING_CAP {
                self.ring.pop_front();
            }
            self.ring.push_back(row.frametime_ms);
            if i >= look.first {
                new_this_tick.push(row.frametime_ms);
            }
        }

        let sample = self.statistics(&new_this_tick, look.average());
        let covered_s = look.covered_s;
        let mut long_ms = look.freezes;
        let sample_count = covered_s.map(|_| new_this_tick.len() + long_ms.len());
        if sample_count.is_some() {
            let long = new_this_tick.iter().filter(|&&ft| ft > FRAMETIME_CUTOFF_MS);
            long_ms.extend(long);
        }
        if sample.is_none() && long_ms.is_empty() {
            return None;
        }
        Some(FrameReading {
            sample,
            covered_s,
            sample_count,
            long_ms,
        })
    }
}

impl PresentMonSource {
    /// The averages and lows of a tick with these frames in it.
    fn statistics(&self, new_this_tick: &[f64], by_time: Option<f64>) -> Option<FrameSample> {
        if new_this_tick.is_empty() || self.ring.is_empty() {
            return None;
        }

        // By frames and time, else smoothed over the ring (1 dp).
        let mean_ft_ring: f64 = self.ring.iter().sum::<f64>() / self.ring.len() as f64;
        let fps = by_time.unwrap_or((1000.0 / mean_ft_ring * 10.0).round() / 10.0);

        // Per-tick mean frametime + variance (mirrors Linux collector).
        let n_new = new_this_tick.len() as f64;
        let mean_ft_tick: f64 = new_this_tick.iter().sum::<f64>() / n_new;
        let frametime_ms = (mean_ft_tick * 1000.0).round() / 1000.0;
        let variance: f64 = new_this_tick
            .iter()
            .map(|x| (x - mean_ft_tick).powi(2))
            .sum::<f64>()
            / n_new;
        let frametime_variance = (variance * 1000.0).round() / 1000.0;

        // Stutter: frames this tick where ft exceeds 2× tick mean.
        let stutter_count = new_this_tick
            .iter()
            .filter(|&&ft| ft > 2.0 * mean_ft_tick)
            .count() as i64;

        // Most recent instantaneous FPS.
        let last_ft = *self.ring.back().unwrap();
        let current_fps = (1000.0 / last_ft).round() as i64;

        // Low percentiles: sort ring as FPS ascending.
        let mut fps_sorted: Vec<f64> = self.ring.iter().map(|ft| 1000.0 / ft).collect();
        fps_sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let low_1pct = percentile(&fps_sorted, 1.0).round() as i64;
        let low_01pct = percentile(&fps_sorted, 0.1).round() as i64;

        Some(FrameSample {
            fps,
            frametime_ms,
            current_fps,
            low_1pct,
            low_01pct,
            frametime_variance,
            stutter_count,
        })
    }
}

// ── FrameCollector ────────────────────────────────────────────────────────────

pub struct FrameCollector {
    source: Box<dyn FrameSource>,
    game_pid: Option<u32>,
    covered_s: Option<(f64, f64)>,
}

impl FrameCollector {
    pub fn new(game_pid: Option<u32>) -> Self {
        let source: Box<dyn FrameSource> = Box::new(PresentMonSource::new());
        let mut fc = FrameCollector {
            source,
            game_pid,
            covered_s: None,
        };
        if let Some(pid) = game_pid {
            fc.source.attach(pid);
        }
        fc
    }
}

impl Collector for FrameCollector {
    fn dataset(&self) -> &'static str {
        "rigsignal.frame"
    }

    fn collect(&mut self) -> Result<Option<Value>> {
        let Some(reading) = self.source.next_sample() else {
            return Ok(None);
        };
        self.covered_s = reading.covered_s;
        let mut fps = match reading.sample {
            None => json!({}),
            Some(s) => json!({
                "avg_1s": s.fps,
                "current": s.current_fps,
                "low_1pct": s.low_1pct,
                "low_01pct": s.low_01pct,
                "frametime_ms": s.frametime_ms,
                "frametime_variance": s.frametime_variance,
                "stutter_count": s.stutter_count,
            }),
        };
        if let Some(count) = reading.sample_count {
            fps["frametime_sample_count"] = json!(count);
            fps["frametime_cutoff_ms"] = json!(FRAMETIME_CUTOFF_MS);
        }
        if reading.sample_count.is_some() || !reading.long_ms.is_empty() {
            fps["frametime_over_cutoff_count"] = json!(reading.long_ms.len());
        }
        if let Some(longest) = reading.long_ms.into_iter().reduce(f64::max) {
            fps["frametime_over_cutoff_max_ms"] = json!(longest);
        }
        Ok(Some(json!({
            "rigsignal": {
                "session": { "capture_source": self.source.capture_source() },
                "fps": fps,
            }
        })))
    }

    fn covered_s(&mut self) -> Option<(f64, f64)> {
        self.covered_s.take()
    }

    fn set_game_pid(&mut self, pid: Option<u32>) {
        if pid == self.game_pid {
            return;
        }
        match (self.game_pid, pid) {
            (_, Some(new)) => self.source.attach(new),
            (Some(_), None) => self.source.detach(),
            (None, None) => {}
        }
        self.game_pid = pid;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How many rows, their frame time and the clock's step in ms, and their stream.
    type Run = (usize, f64, f64, &'static str);

    const FIGURES: [&str; 6] = [
        "avg_1s",
        "stutter_count",
        "low_1pct",
        "frametime_sample_count",
        "frametime_over_cutoff_count",
        "frametime_over_cutoff_max_ms",
    ];

    /// A source that is fed by the test in place of PresentMon.
    fn fed_source() -> (mpsc::Sender<FrameRow>, PresentMonSource) {
        let (tx, rx) = mpsc::channel();
        let source = PresentMonSource {
            child: None,
            rx: Some(rx),
            ring: VecDeque::new(),
            clock: FrameClock::after_the_first_frame(),
            presentmon_path: None,
            presentmon_missing_logged: false,
        };
        (tx, source)
    }

    struct Game {
        tx: mpsc::Sender<FrameRow>,
        clock_ms: f64,
        collector: FrameCollector,
    }

    impl Game {
        fn found() -> Self {
            let (tx, source) = fed_source();
            let collector = FrameCollector {
                source: Box::new(source),
                game_pid: None,
                covered_s: None,
            };
            Game {
                tx,
                clock_ms: 5000.0,
                collector,
            }
        }

        /// One tick with these rows in it: its figures, in the order of `FIGURES`.
        fn look(&mut self, runs: &[Run]) -> [Option<f64>; 6] {
            for &(count, frametime_ms, step_ms, stream) in runs {
                for _ in 0..count {
                    self.clock_ms += step_ms;
                    let row = FrameRow {
                        frametime_ms,
                        clock_ms: self.clock_ms,
                        stream: (!stream.is_empty()).then(|| stream.to_owned()),
                    };
                    self.tx.send(row).unwrap();
                }
            }
            let tick = self.collector.collect().unwrap().expect("a reading");
            FIGURES.map(|name| tick["rigsignal"]["fps"][name].as_f64())
        }

        /// The average, the long frames and the longest of them.
        fn short_look(&mut self, runs: &[Run]) -> [Option<f64>; 3] {
            let [average, _, _, _, over, longest] = self.look(runs);
            [average, over, longest]
        }
    }

    #[test]
    fn w1_fast_then_slow() {
        let mut game = Game::found();
        let look = game.look(&[(125, 4.0, 4.0, "A"), (25, 20.0, 20.0, "A")]);
        // The low goes by the last 120 frames.
        let right = [150.0, 25.0, 50.0, 150.0, 0.0].map(Some);
        assert_eq!((&look[..5], look[5]), (&right[..], None));
        assert_eq!(game.collector.covered_s(), Some((1.0, 150.0)));
    }

    #[test]
    fn w2_slow_then_fast() {
        let runs = [(25, 20.0, 20.0, "A"), (125, 4.0, 4.0, "A")];
        let look = Game::found().look(&runs);
        let right = [150.0, 25.0, 250.0, 150.0, 0.0].map(Some);
        assert_eq!((&look[..5], look[5]), (&right[..], None));
    }

    #[test]
    fn w3_freeze_of_1500_ms_stands_by_itself() {
        let mut game = Game::found();
        let look = game.look(&[(50, 10.0, 10.0, "A"), (1, 1500.0, 1500.0, "A")]);
        assert_eq!(look, [100.0, 0.0, 100.0, 51.0, 1.0, 1500.0].map(Some));
        assert_eq!(game.collector.covered_s(), Some((0.5, 50.0)));
    }

    #[test]
    fn w4_frame_of_900_ms_is_play() {
        let runs = [(10, 10.0, 10.0, "A"), (1, 900.0, 900.0, "A")];
        let look = Game::found().look(&runs);
        assert_eq!(look, [11.0, 1.0, 1.0, 11.0, 1.0, 900.0].map(Some));
    }

    #[test]
    fn w5_look_with_nothing_but_a_freeze() {
        let look = Game::found().look(&[(1, 5000.0, 5000.0, "A")]);
        let right = [None, None, None, Some(1.0), Some(1.0), Some(5000.0)];
        assert_eq!(look, right);
    }

    #[test]
    fn w6_first_row_of_a_game_counts() {
        let runs = [(1, 900.0, 900.0, "A"), (10, 10.0, 10.0, "A")];
        let look = Game::found().short_look(&runs);
        assert_eq!(look, [11.0, 1.0, 900.0].map(Some));
    }

    #[test]
    fn w7_one_row_of_a_second_stream() {
        let mut game = Game::found();
        let look = game.short_look(&[(59, 8.0, 8.0, "A")]);
        assert_eq!(look, [Some(125.0), Some(0.0), None]);
        let look = game.look(&[
            (30, 16.0, 16.0, "A"),
            (1, 4.0, 2.0, "B"),
            (1, 16.0, 14.0, "A"),
            (29, 16.0, 16.0, "A"),
        ]);
        let right = [Some(83.6), Some(0.0), Some(63.0), None, None, None];
        assert_eq!(look, right);
        assert_eq!(game.collector.covered_s(), None);
    }

    #[test]
    fn w8_one_row_without_its_stream() {
        let mut game = Game::found();
        let look = game.short_look(&[(60, 8.0, 8.0, "A")]);
        assert_eq!(look, [Some(125.0), Some(0.0), None]);
        let look = game.short_look(&[
            (30, 16.0, 16.0, "A"),
            (1, 16.0, 16.0, ""),
            (29, 16.0, 16.0, "A"),
        ]);
        assert_eq!(look, [Some(83.3), None, None]);
    }

    #[test]
    fn w9_no_column_for_the_stream() {
        let mut game = Game::found();
        let look = game.short_look(&[(60, 8.0, 8.0, "")]);
        assert_eq!(look, [Some(125.0), None, None]);
        let look = game.short_look(&[(60, 16.0, 16.0, "")]);
        assert_eq!(look, [Some(83.3), None, None]);
    }

    #[test]
    fn w10_freeze_beside_two_streams_is_not_counted() {
        let mut game = Game::found();
        let look = game.short_look(&[(59, 8.0, 8.0, "A")]);
        assert_eq!(look, [Some(125.0), Some(0.0), None]);
        let look = game.short_look(&[
            (30, 16.0, 16.0, "A"),
            (1, 4.0, 2.0, "B"),
            (1, 16.0, 14.0, "A"),
            (28, 16.0, 16.0, "A"),
            (1, 1500.0, 1500.0, "A"),
            (1, 16.0, 16.0, "A"),
        ]);
        assert_eq!(look, [Some(83.6), None, None]);
    }

    #[test]
    fn w11_one_more_look_after_the_second_stream() {
        let mut game = Game::found();
        let look = game.short_look(&[(60, 16.0, 16.0, "A"), (1, 4.0, 2.0, "B")]);
        assert_eq!(look, [Some(63.3), None, None]);
        let look = game.short_look(&[(60, 16.0, 14.0, "A")]);
        assert_eq!(look, [Some(62.9), None, None]);
        let look = game.short_look(&[(30, 16.0, 16.0, "A"), (30, 8.0, 8.0, "A")]);
        assert_eq!(look, [Some(83.3), Some(0.0), None]);
    }

    #[test]
    fn stream_left_from_a_mixed_look_alone_refuses_the_next_look() {
        let mut game = Game::found();
        let look = game.short_look(&[(60, 16.0, 16.0, "A"), (1, 4.0, 2.0, "B")]);
        assert_eq!(look, [Some(63.3), None, None]);
        // Every step fits. The last 120 frames are 119 of 16 ms and one of 4 ms, so
        // 120 frames in 1.908 s: 62.9. By frames and time it would be 62.5.
        let look = game.short_look(&[(60, 16.0, 16.0, "A")]);
        assert_eq!(look, [Some(62.9), None, None]);
    }

    #[test]
    fn freeze_right_after_missing_rows_counts() {
        // Nine rows of 10 ms are missing between the last frame and the freeze.
        let mut game = Game::found();
        let look = game.short_look(&[(50, 10.0, 10.0, "A"), (1, 3500.0, 3590.0, "A")]);
        assert_eq!(look, [100.0, 1.0, 3500.0].map(Some));
        assert_eq!(game.collector.covered_s(), None);
    }

    #[test]
    fn w12_nothing_is_left_of_the_last_game() {
        let row = |frametime_ms, clock_ms, stream: &str| FrameRow {
            frametime_ms,
            clock_ms,
            stream: Some(stream.to_owned()),
        };
        let (tx, mut source) = fed_source();
        tx.send(row(16.0, 90_000.0, "A")).unwrap();
        assert!(source.next_sample().is_some());
        source.detach();

        let (tx, rx) = mpsc::channel();
        source.rx = Some(rx);
        tx.send(row(900.0, 1000.0, "B")).unwrap();
        for i in 1..=10_i32 {
            let row = row(10.0, 1000.0 + 10.0 * f64::from(i), "B");
            tx.send(row).unwrap();
        }
        let reading = source.next_sample().unwrap();
        assert_eq!(reading.sample.unwrap().fps, 11.0);
        assert_eq!(reading.long_ms, [900.0]);
        assert_eq!(source.ring.len(), 11);
    }

    #[test]
    fn f7_two_streams_in_one_second() {
        let step = 1000.0 / 130.0;
        let runs = [(100, 10.0, step, "A"), (30, 100.0 / 3.0, step, "B")];
        let look = Game::found().short_look(&runs);
        assert_eq!(look, [Some(63.2), None, None]);
    }

    #[test]
    fn row_is_read_by_its_columns() {
        let row = frame_row("game.exe, 0x1F ,16.5,1016.25", 2, Some(3), Some(1));
        assert_eq!((row.frametime_ms, row.clock_ms), (16.5, 1016.25));
        assert_eq!(row.stream.as_deref(), Some("0x1F"));
        // A field that is empty, no number, cut off or has no column.
        let row = frame_row("game.exe,,NA", 2, Some(3), Some(1));
        assert!(row.frametime_ms.is_nan() && row.clock_ms.is_nan());
        assert_eq!(row.stream, None);
        let row = frame_row("game.exe,0x1F,16.5", 2, None, None);
        assert!(row.clock_ms.is_nan() && row.stream.is_none());
    }

    #[test]
    fn presentmon_frame_tick_records_capture_source() {
        let mut game = Game::found();
        let row = frame_row("16.0", 0, None, None);
        game.tx.send(row).unwrap();

        let tick = game.collector.collect().unwrap().unwrap();
        assert_eq!(
            tick["rigsignal"]["session"]["capture_source"].as_str(),
            Some("presentmon")
        );
    }
}
