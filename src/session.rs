/// Game session lifecycle and target detection (Steam + future launchers).
///
/// On Linux: scans /proc/*/environ every 5 s for processes with SteamAppId
/// set, plus Lutris / Heroic / Bottles launchers. On Windows: returns None
/// until a Windows-native scanner is added (B3 follow-up).
/// B2.7 user-specified targets bypass polling entirely (pinned at startup).
///
/// Session.json: written to the platform session directory when a target is
/// detected; removed on game exit or agent shutdown. On Unix this remains
/// /tmp/rigsignal/session.json because the eBPF daemon reads the same path.
/// Fields read by the
/// eBPF daemon's SessionInfo struct:
///   {"session_id":"…","game_pid":N,"game_name":"…","game_pids":[…],
///    "target_source":"steam","steam_app_id":N}
/// `steam_app_id` is optional (absent for non-Steam sources). `target_source`
/// is new in B2.2 — daemon ignores it via default serde behaviour.
use anyhow::Result;
use chrono::{DateTime, Utc};
use fs2::FileExt;
use serde_json::{json, Value};
use std::cell::Cell;
use std::collections::HashMap;
use std::io::Read;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use sysinfo::{Pid, Process, ProcessRefreshKind, RefreshKind, System, UpdateKind};
use uuid::Uuid;

// ── Target (detected game/app) ─────────────────────────────────────────────────

/// Where a `Target` came from. Only `Steam` is constructed today; the other
/// variants are reserved for B2.3-B2.7 (Lutris/Heroic/Bottles/UserSpecified)
/// and B3 (AutoDetected). Per-crate `dead_code = "allow"` keeps them from
/// tripping clippy until their detectors land.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetSource {
    Steam,
    EpicGames,
    GogGalaxy,
    Lutris,
    Heroic,
    Bottles,
    UserSpecified,
    AutoDetected,
}

/// A running game/application that RigSignal is scoped to. Generalises the
/// previous Steam-only `DetectedGame`.
///
/// Runtime invariants (not compiler-checked):
/// - `source == TargetSource::Steam` ⇒ `steam_app_id.is_some()`.
/// - `source != TargetSource::Steam` ⇒ `steam_app_id.is_none()`.
/// - `launcher` mirrors `source` in human-readable form (e.g. "Steam", "Lutris",
///   "Heroic — Epic"). Absent only if the source doesn't have a launcher concept.
/// - `display_name` is non-empty.
#[derive(Debug, Clone)]
pub struct Target {
    pub source: TargetSource,
    pub display_name: String,
    pub pid: u32,
    /// Whose libraries are looked at. On Linux not always `pid`, the one measured.
    pub library_pid: u32,
    /// All PIDs that belong to this target — used by the eBPF daemon for TID filtering.
    pub all_pids: Vec<u32>,
    pub steam_app_id: Option<u32>,
    pub launcher: Option<String>,
    pub graphics_api: Option<String>,
    pub proton_version: Option<String>,
    pub dxvk_version: Option<String>,
}

impl Target {
    /// Construct a Steam-sourced `Target`. Used by `scan_for_steam_game`.
    pub fn from_steam(
        name: String,
        steam_app_id: u32,
        pid: u32,
        all_pids: Vec<u32>,
        graphics_api: Option<String>,
        proton_version: Option<String>,
        dxvk_version: Option<String>,
    ) -> Self {
        Target {
            source: TargetSource::Steam,
            display_name: name,
            pid,
            library_pid: pid,
            all_pids,
            steam_app_id: Some(steam_app_id),
            launcher: Some("Steam".to_string()),
            graphics_api,
            proton_version,
            dxvk_version,
        }
    }

    /// The Steam app id tells games apart; without one, the source and the name.
    fn game(&self) -> (Option<u32>, Option<(TargetSource, &str)>) {
        let named = (self.source, self.display_name.as_str());
        (
            self.steam_app_id,
            self.steam_app_id.is_none().then_some(named),
        )
    }
}

// ── Session events ─────────────────────────────────────────────────────────────

pub enum SessionEvent {
    NoChange,
    GameStarted(Target),
    GameEnded(Target),           // the target that just ended
    GameChanged(Target, Target), // the one that ended, the one now running
    /// The same game goes on, and this is the process to measure now.
    GameMoved(Target),
}

// ── Session manager ────────────────────────────────────────────────────────────

pub struct SessionManager {
    /// One for each game. The first game of a run takes the one made at startup;
    /// the time after a game keeps that game's.
    pub session_id: String,
    /// Has a game taken `session_id`?
    id_is_taken: bool,
    pub current_game: Option<Target>,
    /// Current label written to every doc. Auto-generated unless the user supplied
    /// a manual override via --label / [session].label in the config.
    ///
    /// Priority at runtime:
    ///   1. Manual label (user override) — set once, never changed.
    ///   2. Auto game label: <slug>-<YYYYMMDD>-<N> — updated on game detection.
    ///   3. Auto idle label: idle-<YYYYMMDD>-<HHMMSS> — set at startup and after each game.
    pub label: Option<String>,
    /// True when the user explicitly set a label — prevents auto-generation from
    /// overwriting it on game detection.
    label_is_manual: bool,
    /// "auto" | "manual" — emitted as rigsignal.session.label_source.
    pub label_source: &'static str,
    /// Per-game per-day ordinal counter. None for manual labels.
    pub sequence_number: Option<u32>,
    /// Pre-resolved Tier 1 settings overlay — merged into session-start and summary docs.
    /// Structure: { "rigsignal": { "settings": { ... } } }. None if nothing configured.
    pub settings_overlay: Option<Value>,
    session_json_path: PathBuf,
    last_scan: Option<Instant>,
    /// Tracks the last time a "no game detected" message was logged, to throttle
    /// INFO noise while still giving visibility into detection health.
    last_no_game_log: Option<Instant>,
    last_line_time: Cell<DateTime<Utc>>,
}

impl SessionManager {
    pub fn new() -> Self {
        Self::new_with_label_and_settings(None, None)
    }

    pub fn new_with_label(manual_label: Option<String>) -> Self {
        Self::new_with_label_and_settings(manual_label, None)
    }

    /// Create a `SessionManager`.
    ///
    /// If `manual_label` is `Some(s)` and non-empty, it is used as-is and never
    /// overridden by auto-generation. Otherwise an `idle-YYYYMMDD-HHMMSS` label
    /// is generated immediately; it will be replaced with a game slug label when
    /// the first game is detected.
    ///
    /// `settings_overlay` is a pre-built JSON value of the form
    /// `{ "rigsignal": { "settings": { ... } } }` derived from CLI flags and
    /// [session.settings] config. Pass `None` if nothing was configured.
    pub fn new_with_label_and_settings(
        manual_label: Option<String>,
        settings_overlay: Option<Value>,
    ) -> Self {
        let (label, label_is_manual, label_source) = match manual_label {
            Some(s) if !s.is_empty() => (Some(s), true, "manual"),
            _ => (Some(auto_label_idle()), false, "auto"),
        };
        SessionManager {
            session_id: Uuid::new_v4().to_string(),
            id_is_taken: false,
            current_game: None,
            label,
            label_is_manual,
            label_source,
            sequence_number: None,
            settings_overlay,
            session_json_path: session_json_file_path(),
            last_scan: None,
            last_no_game_log: None,
            last_line_time: Cell::new(Utc::now()),
        }
    }

    /// The time of the next line of the session stream, each in a millisecond of
    /// its own: of two lines in one, search refuses the second. But if the clock was
    /// set back, by more than a second, its time counts.
    pub(crate) fn next_line_time(&self) -> String {
        let now = Utc::now();
        let last = self.last_line_time.get();
        let time = if last - now > chrono::Duration::seconds(1) {
            now
        } else {
            now.max(last + chrono::Duration::milliseconds(1))
        };
        self.last_line_time.set(time);
        time.to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
    }

    /// Poll for game changes. Scans /proc every 5s — cheaper than every tick.
    pub fn poll(&mut self) -> SessionEvent {
        let now = Instant::now();
        if let Some(last) = self.last_scan {
            if now.duration_since(last) < Duration::from_secs(5) {
                return SessionEvent::NoChange;
            }
        }
        self.last_scan = Some(now);

        self.observe_detected_target(scan_for_game(self.current_game.as_ref()), now)
    }

    pub(crate) fn observe_detected_target(
        &mut self,
        detected: Option<Target>,
        now: Instant,
    ) -> SessionEvent {
        match (self.current_game.take(), detected) {
            (None, None) => {
                // Log "no game" at INFO once every 30 s so service logs show detection
                // is running even during long idle periods. This was ranked fix #1 from
                // the 2026-04-14 systemctl bug analysis.
                let log_now = match self.last_no_game_log {
                    None => true,
                    Some(t) => now.duration_since(t) >= Duration::from_secs(30),
                };
                if log_now {
                    tracing::info!("No game detected — idle polling");
                    self.last_no_game_log = Some(now);
                }
                SessionEvent::NoChange
            }

            (None, Some(target)) => {
                if self.id_is_taken {
                    self.session_id = Uuid::new_v4().to_string();
                }
                self.id_is_taken = true;
                // Auto-generate a game slug label unless the user set a manual one.
                if !self.label_is_manual {
                    let slug = slug_from_game_name(&target.display_name);
                    let n = increment_session_counter(&slug);
                    self.sequence_number = Some(n);
                    self.label = Some(auto_label_game_n(&slug, n));
                }
                tracing::info!(
                    "Game detected: {} (source={:?}, app_id={:?}, pid={}, api={:?}, label={:?})",
                    target.display_name,
                    target.source,
                    target.steam_app_id,
                    target.pid,
                    target.graphics_api.as_deref().unwrap_or("unknown"),
                    self.label.as_deref().unwrap_or("")
                );
                if let Err(e) = self.write_session_json(&target) {
                    tracing::warn!("Failed to write session.json: {}", e);
                }
                self.current_game = Some(target.clone());
                self.last_no_game_log = None; // reset so "no game" logs resume if game exits
                SessionEvent::GameStarted(target)
            }

            (Some(old), None) => {
                self.remove_session_json();
                SessionEvent::GameEnded(old)
            }

            (Some(old), Some(new_target)) => {
                if old.game() != new_target.game() {
                    // `current_game` stays empty: the new one starts afresh.
                    SessionEvent::GameChanged(old, new_target)
                } else if old.pid != new_target.pid {
                    // The same game goes on in another process.
                    if let Err(e) = self.write_session_json(&new_target) {
                        tracing::warn!("Failed to write session.json: {}", e);
                    }
                    self.current_game = Some(new_target.clone());
                    SessionEvent::GameMoved(new_target)
                } else {
                    // Same target — silently update all_pids (grows as Proton spins up threads).
                    self.current_game = Some(new_target);
                    SessionEvent::NoChange
                }
            }
        }
    }

    /// Label the time after a game as idle. Call it only once the summary of
    /// that game is built: it carries the game's label.
    pub(crate) fn drop_game_label(&mut self) {
        if !self.label_is_manual {
            self.label = Some(auto_label_idle());
            self.sequence_number = None;
        }
    }

    #[cfg(test)]
    pub(crate) fn set_session_json_path(&mut self, path: PathBuf) {
        self.session_json_path = path;
    }

    /// Build the base document fields included in every per-tick doc.
    /// Matches Python Session.base_doc() exactly.
    pub fn base_doc(&self, hostname: &str) -> Value {
        let mut gp_session = serde_json::Map::new();
        gp_session.insert("id".to_string(), Value::String(self.session_id.clone()));
        gp_session.insert(
            "agent_version".to_string(),
            Value::String(env!("CARGO_PKG_VERSION").to_string()),
        );
        gp_session.insert("opt_in_public".to_string(), Value::Bool(false));
        if let Some(label) = &self.label {
            gp_session.insert("label".to_string(), Value::String(label.clone()));
        }
        gp_session.insert(
            "label_source".to_string(),
            Value::String(self.label_source.to_string()),
        );
        if let Some(n) = self.sequence_number {
            gp_session.insert("sequence_number".to_string(), Value::from(n));
        }

        let mut gp = serde_json::Map::new();
        gp.insert("session".to_string(), Value::Object(gp_session));

        if let Some(target) = &self.current_game {
            gp.insert(
                "game".to_string(),
                Value::Object(target_to_game_doc(target)),
            );
        }

        json!({
            "host": { "name": crate::host::normalize_hostname(hostname) },
            "rigsignal": gp,
        })
    }

    /// Base context for remote stream-client telemetry.  Unlike normal agent
    /// metrics, this must not associate an idle agent session with a remote
    /// client's activity.  The optional session and game context is included
    /// only while a local game is active.
    pub fn stream_client_base_doc(&self, hostname: &str) -> Value {
        let mut root = serde_json::Map::new();
        root.insert(
            "host".to_string(),
            json!({ "name": crate::host::normalize_hostname(hostname) }),
        );

        if let Some(target) = &self.current_game {
            root.insert(
                "rigsignal".to_string(),
                json!({
                    "session": {
                        "id": self.session_id,
                        "label": self.label,
                        "agent_version": env!("CARGO_PKG_VERSION"),
                    },
                    "game": target_to_game_doc(target),
                }),
            );
        }

        Value::Object(root)
    }

    /// Write session.json for the eBPF daemon.
    ///
    /// The daemon's `SessionInfo` reads: session_id, game_pid, game_name,
    /// game_pids (optional, falls back to game_pid), steam_app_id (optional).
    /// `target_source` is new in B2.2 — the daemon silently ignores unknown
    /// fields via default serde behaviour (no `deny_unknown_fields`).
    fn write_session_json(&self, target: &Target) -> Result<()> {
        let dir = self.session_json_path.parent().unwrap();
        std::fs::create_dir_all(dir)?;
        // Set mode 1777 so non-root processes can write session.json later.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o1777));
        }
        let mut doc = serde_json::Map::new();
        doc.insert(
            "session_id".to_string(),
            Value::String(self.session_id.clone()),
        );
        doc.insert("game_pid".to_string(), Value::from(target.pid));
        doc.insert(
            "game_name".to_string(),
            Value::String(target.display_name.clone()),
        );
        doc.insert(
            "game_pids".to_string(),
            Value::Array(target.all_pids.iter().map(|&p| Value::from(p)).collect()),
        );
        doc.insert(
            "target_source".to_string(),
            Value::String(target_source_str(target.source).to_string()),
        );
        if let Some(app_id) = target.steam_app_id {
            doc.insert("steam_app_id".to_string(), Value::from(app_id));
        }
        std::fs::write(
            &self.session_json_path,
            serde_json::to_string(&Value::Object(doc))?,
        )?;
        tracing::debug!(
            "wrote session.json: {} (pids: {:?})",
            self.session_json_path.display(),
            target.all_pids
        );
        Ok(())
    }

    /// Remove session.json on game exit or agent shutdown.
    pub fn remove_session_json(&self) {
        match std::fs::remove_file(&self.session_json_path) {
            Ok(_) => tracing::debug!("removed session.json"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => tracing::warn!("Failed to remove session.json: {}", e),
        }
    }
}

// ── Target helpers ────────────────────────────────────────────────────────────

fn session_json_file_path() -> PathBuf {
    session_json_dir().join("session.json")
}

fn session_json_dir() -> PathBuf {
    #[cfg(unix)]
    {
        // Contract with ebpf/rigsignal-ebpf/src/session.rs; do not change.
        PathBuf::from("/tmp/rigsignal")
    }

    #[cfg(windows)]
    {
        std::env::temp_dir().join("rigsignal")
    }

    #[cfg(not(any(unix, windows)))]
    {
        std::env::temp_dir().join("rigsignal")
    }
}

/// Canonical wire-format string for a `TargetSource`.
/// Must stay in sync with the `rigsignal.game.source` enum in fields.yml.
/// Exhaustive match forces an update here whenever a new variant is added.
fn target_source_str(source: TargetSource) -> &'static str {
    match source {
        TargetSource::Steam => "steam",
        TargetSource::EpicGames => "epic_games",
        TargetSource::GogGalaxy => "gog_galaxy",
        TargetSource::Lutris => "lutris",
        TargetSource::Heroic => "heroic",
        TargetSource::Bottles => "bottles",
        TargetSource::UserSpecified => "user_specified",
        TargetSource::AutoDetected => "auto_detected",
    }
}

/// Build the `rigsignal.game.*` doc map for a target.
/// Shared by `SessionManager::base_doc` (per-tick context) and
/// `build_summary_doc` in main.rs (session-end summary).
pub fn target_to_game_doc(target: &Target) -> serde_json::Map<String, Value> {
    let mut game_doc = serde_json::Map::new();
    game_doc.insert(
        "name".to_string(),
        Value::String(target.display_name.clone()),
    );
    game_doc.insert(
        "source".to_string(),
        Value::String(target_source_str(target.source).to_string()),
    );
    if let Some(app_id) = target.steam_app_id {
        game_doc.insert("steam_app_id".to_string(), Value::from(app_id));
    }
    if let Some(launcher) = &target.launcher {
        game_doc.insert("launcher".to_string(), Value::String(launcher.clone()));
    }
    if let Some(api) = &target.graphics_api {
        game_doc.insert("graphics_api".to_string(), Value::String(api.clone()));
    }
    game_doc
}

// ── Label helpers ──────────────────────────────────────────────────────────────

/// Generate a UTC timestamp string in the format YYYYMMDD-HHMMSS (idle labels only).
fn label_timestamp() -> String {
    Utc::now().format("%Y%m%d-%H%M%S").to_string()
}

/// Slugify a game name: lowercase, spaces→hyphens, strip non-alphanumeric
/// (except hyphens), truncate to 32 chars.
///
/// Examples:
///   "Starfield"                      → "starfield"
///   "Cyberpunk 2077"                  → "cyberpunk-2077"
///   "The Elder Scrolls V: Skyrim"     → "the-elder-scrolls-v-skyrim"
pub(crate) fn slug_from_game_name(name: &str) -> String {
    name.to_lowercase()
        .chars()
        .map(|c| if c == ' ' { '-' } else { c })
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(32)
        .collect()
}

/// Auto-label for when no game is running: "idle-YYYYMMDD-HHMMSS".
fn auto_label_idle() -> String {
    format!("idle-{}", label_timestamp())
}

/// Auto-label once a game is detected: "<slug>-YYYYMMDD-N".
fn auto_label_game_n(slug: &str, n: u32) -> String {
    let date = Utc::now().format("%Y%m%d").to_string();
    format!("{}-{}-{}", slug, date, n)
}

// ── Home directory resolution ──────────────────────────────────────────────────

/// Resolve the invoking user's home directory without assuming $HOME is set.
///
/// Priority:
///   1. `$HOME` (set by PAM for interactive sessions and systemd user services)
///   2. `$SUDO_USER` → `/home/<username>` (when the agent is run via sudo)
///   3. None — callers must handle the missing-home case gracefully
///
/// Does not use getpwuid to avoid a libc dependency; the env-var chain covers
/// all practical deployment scenarios (user session, sudo, systemd user unit).
fn home_dir() -> Option<PathBuf> {
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return Some(PathBuf::from(home));
        }
    }
    if let Ok(sudo_user) = std::env::var("SUDO_USER") {
        if !sudo_user.is_empty() {
            let p = PathBuf::from("/home").join(&sudo_user);
            if p.exists() {
                return Some(p);
            }
        }
    }
    None
}

// ── Session counter (B.8) ──────────────────────────────────────────────────────

// Tests count in a file of their own, one for each test thread, never in the
// user's file.
#[cfg(test)]
thread_local! {
    static TEST_COUNTERS: PathBuf =
        std::env::temp_dir().join(format!("rigsignal-test-{}", Uuid::new_v4()));
}

#[cfg(test)]
fn counter_file_path() -> PathBuf {
    TEST_COUNTERS.with(|dir| dir.join("session-counters.json"))
}

/// Path to the per-game-per-day session counter file.
#[cfg(not(test))]
fn counter_file_path() -> PathBuf {
    #[cfg(unix)]
    {
        let state_dir = std::env::var("XDG_STATE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| {
                home_dir()
                    .map(|h| h.join(".local/state"))
                    .unwrap_or_else(|| PathBuf::from("/var/lib/rigsignal"))
            });
        state_dir.join("rigsignal/session-counters.json")
    }
    #[cfg(windows)]
    {
        let local_app_data = std::env::var("LOCALAPPDATA")
            .unwrap_or_else(|_| r"C:\Users\Default\AppData\Local".to_string());
        PathBuf::from(local_app_data).join(r"RigSignal\session-counters.json")
    }
}

/// Increment and persist the session counter for `slug` on today's UTC date.
/// Returns the new counter value (1-based). On any I/O error returns 1 and
/// logs a warning so the agent keeps running.
pub(crate) fn increment_session_counter(slug: &str) -> u32 {
    increment_counter_at(slug, &counter_file_path())
}

fn increment_counter_at(slug: &str, path: &std::path::Path) -> u32 {
    let dir = match path.parent() {
        Some(d) => d,
        None => return 1,
    };

    if !dir.exists() {
        if let Err(e) = std::fs::create_dir_all(dir) {
            tracing::warn!(
                "session counter: cannot create dir {}: {}",
                dir.display(),
                e
            );
            return 1;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
    }

    let mut lock_file = match std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false) // we read before overwriting; atomic rename handles the write
        .open(path)
    {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!("session counter: cannot open {}: {}", path.display(), e);
            return 1;
        }
    };

    if let Err(e) = lock_file.lock_exclusive() {
        tracing::warn!("session counter: cannot lock {}: {}", path.display(), e);
        return 1;
    }

    let mut contents = String::new();
    let _ = lock_file.read_to_string(&mut contents);

    let mut counters: serde_json::Map<String, Value> = if contents.trim().is_empty() {
        serde_json::Map::new()
    } else {
        serde_json::from_str(&contents).unwrap_or_default()
    };

    let today = Utc::now().format("%Y-%m-%d").to_string();

    // Prune entries older than 30 days when _last_pruned differs from today.
    let last_pruned = counters
        .get("_last_pruned")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if last_pruned != today {
        let cutoff = (Utc::now() - chrono::Duration::days(30))
            .format("%Y-%m-%d")
            .to_string();
        counters.retain(|k, _| {
            if k == "_last_pruned" {
                return true;
            }
            // key format: "<slug>:<YYYY-MM-DD>"
            k.split(':')
                .nth(1)
                .map(|d| d >= cutoff.as_str())
                .unwrap_or(true)
        });
        counters.insert("_last_pruned".to_string(), Value::String(today.clone()));
    }

    let key = format!("{}:{}", slug, today);
    let n = counters.get(&key).and_then(|v| v.as_u64()).unwrap_or(0) + 1;
    counters.insert(key, Value::from(n));

    // Atomic write: write to a tmpfile then rename over the target.
    let mut tmp_name = std::ffi::OsString::from(path.file_name().unwrap_or_default());
    tmp_name.push(".tmp");
    let tmp_path = dir.join(tmp_name);

    let serialised =
        serde_json::to_string_pretty(&Value::Object(counters)).unwrap_or_else(|_| "{}".to_string());
    if let Err(e) = std::fs::write(&tmp_path, &serialised) {
        tracing::warn!("session counter: write tmpfile failed: {}", e);
    } else if let Err(e) = std::fs::rename(&tmp_path, path) {
        tracing::warn!("session counter: rename failed: {}", e);
    }

    // lock_file dropped here releases the exclusive lock.
    n as u32
}

pub(crate) fn parse_vdf_paths(content: &str) -> Vec<PathBuf> {
    content
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.starts_with("\"path\"") {
                // VDF escapes backslashes, so Windows paths are stored as
                // "D:\\SteamLibrary". Unescape so downstream prefix matching
                // against real exe paths (single backslashes) works.
                trimmed
                    .split('"')
                    .nth(3)
                    .map(|p| PathBuf::from(p.replace("\\\\", "\\")))
            } else {
                None
            }
        })
        .collect()
}

pub(crate) fn parse_acf_field<'a>(content: &'a str, key: &str) -> Option<&'a str> {
    let key_prefix = format!("\"{}\"", key);
    content.lines().find_map(|line| {
        let trimmed = line.trim();
        if trimmed.starts_with(&key_prefix) {
            let parts: Vec<&str> = trimmed.split('"').collect();
            if parts.len() >= 4 {
                let value = parts[3].trim();
                if !value.is_empty() {
                    return Some(value);
                }
            }
        }
        None
    })
}

#[derive(serde::Deserialize)]
pub(crate) struct EpicManifest {
    #[serde(rename = "DisplayName")]
    pub(crate) display_name: String,
    #[serde(rename = "InstallLocation")]
    pub(crate) install_location: String,
    #[serde(rename = "LaunchExecutable")]
    pub(crate) launch_executable: Option<String>,
}

// ── Unit tests ─────────────────────────────────────────────────────────────────

// session.rs interleaves unix/windows variants after this module; restructuring is out of
// scope for the CI --all-targets enablement (spec d3 §5).
#[allow(clippy::items_after_test_module)]
#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_counter_path() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("gp-counter-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join("session-counters.json")
    }

    #[test]
    fn counter_increments_per_game_per_day() {
        let path = tmp_counter_path();

        let n1 = increment_counter_at("starfield", &path);
        assert_eq!(n1, 1, "first session should be 1");

        let n2 = increment_counter_at("starfield", &path);
        assert_eq!(n2, 2, "second session same game same day should be 2");

        let n3 = increment_counter_at("cyberpunk-2077", &path);
        assert_eq!(n3, 1, "different game starts at 1");

        let n4 = increment_counter_at("starfield", &path);
        assert_eq!(n4, 3, "starfield continues from 2");
    }

    #[test]
    fn counter_prunes_old_entries() {
        let path = tmp_counter_path();

        // Seed with an old entry and a _last_pruned that's not today.
        let old_date = (Utc::now() - chrono::Duration::days(40))
            .format("%Y-%m-%d")
            .to_string();
        let yesterday = (Utc::now() - chrono::Duration::days(1))
            .format("%Y-%m-%d")
            .to_string();
        let seed = serde_json::json!({
            format!("old-game:{}", old_date): 5,
            format!("recent-game:{}", yesterday): 2,
            "_last_pruned": yesterday,
        });
        std::fs::write(&path, serde_json::to_string(&seed).unwrap()).unwrap();

        increment_counter_at("new-game", &path);

        let contents = std::fs::read_to_string(&path).unwrap();
        let counters: serde_json::Map<String, Value> = serde_json::from_str(&contents).unwrap();

        // Old entry (>30 days) must be gone.
        assert!(
            !counters.contains_key(&format!("old-game:{}", old_date)),
            "40-day-old entry should be pruned"
        );
        // Recent entry within 30 days survives.
        assert!(
            counters.contains_key(&format!("recent-game:{}", yesterday)),
            "yesterday's entry should survive"
        );
    }

    #[test]
    fn another_game_is_a_change_and_another_process_is_a_move() {
        let steam =
            |id, pid| Target::from_steam("Game".into(), id, pid, vec![pid], None, None, None);
        let now = Instant::now();
        let mut session = SessionManager::new_with_label(Some("switch-test".into()));
        session.set_session_json_path(tmp_counter_path().with_file_name("session.json"));
        session.observe_detected_target(Some(steam(42, 1)), now);

        let event = session.observe_detected_target(Some(steam(42, 2)), now);
        assert!(matches!(event, SessionEvent::GameMoved(new) if new.pid == 2));
        assert_eq!(session.current_game.as_ref().map(|game| game.pid), Some(2));

        let event = session.observe_detected_target(Some(steam(43, 2)), now);
        assert!(matches!(
            event,
            SessionEvent::GameChanged(old, new)
                if old.steam_app_id == Some(42) && new.steam_app_id == Some(43)
        ));
        assert!(session.current_game.is_none());

        // Without a Steam id the name decides, also in one process.
        let heroic = |name: &str| Target {
            source: TargetSource::Heroic,
            display_name: name.into(),
            steam_app_id: None,
            ..steam(0, 2)
        };
        session.current_game = Some(heroic("A"));
        let event = session.observe_detected_target(Some(heroic("A")), now);
        assert!(matches!(event, SessionEvent::NoChange));
        let event = session.observe_detected_target(Some(heroic("B")), now);
        assert!(matches!(
            event,
            SessionEvent::GameChanged(old, new)
                if old.display_name == "A" && new.display_name == "B"
        ));
    }

    #[test]
    fn each_game_of_a_run_has_an_id_and_the_session_file_names_it() {
        let steam =
            |id, pid| Target::from_steam("Game".into(), id, pid, vec![pid], None, None, None);
        let now = Instant::now();
        let file = tmp_counter_path().with_file_name("session.json");
        let mut session = SessionManager::new_with_label(Some("id-test".into()));
        session.set_session_json_path(file.clone());
        // The agent's own id is the first; each new one gets the next number.
        let mut ids = vec![session.session_id.clone()];
        let mut numbers = Vec::new();
        for detected in [
            Some(steam(42, 1)),
            Some(steam(42, 2)), // the same game in another process
            None,
            Some(steam(42, 3)), // the same game once more
            Some(steam(43, 4)), // a direct change to another game
        ] {
            let event = session.observe_detected_target(detected, now);
            if let SessionEvent::GameChanged(_, new) = event {
                session.observe_detected_target(Some(new), now);
            }
            let id = session.session_id.clone();
            if session.current_game.is_some() {
                let written = std::fs::read_to_string(&file).unwrap();
                let written: Value = serde_json::from_str(&written).unwrap();
                assert_eq!(written["session_id"], id.as_str());
            }
            let known = ids.iter().position(|known| *known == id);
            numbers.push(known.unwrap_or(ids.len()));
            if known.is_none() {
                ids.push(id);
            }
        }
        assert_eq!(numbers, [0, 0, 0, 1, 2]);
    }

    #[test]
    fn line_after_a_clock_set_back_has_the_time_of_the_clock() {
        let session = SessionManager::new();
        let mut seconds_ahead = Vec::new();
        for last_ahead_ms in [5_430_500, 3_500] {
            let last = Utc::now() + chrono::Duration::milliseconds(last_ahead_ms);
            session.last_line_time.set(last);
            let time: DateTime<Utc> = session.next_line_time().parse().unwrap();
            seconds_ahead.push((time - Utc::now()).num_seconds());
        }
        assert_eq!(seconds_ahead, [0, 0]);
    }

    #[test]
    fn line_after_a_clock_a_little_behind_is_later_than_the_last() {
        let session = SessionManager::new();
        let mut last = Utc::now() + chrono::Duration::milliseconds(900);
        session.last_line_time.set(last);
        for _ in 0..3 {
            let time: DateTime<Utc> = session.next_line_time().parse().unwrap();
            assert!(time > last, "{time} after {last}");
            last = time;
        }
    }

    #[test]
    #[cfg(unix)]
    fn helpers_alone_name_the_app_with_the_lowest_pid() {
        // Each map has an order of its own; the answer must not depend on it.
        for _ in 0..64 {
            let pids = HashMap::from([(7, vec![300, 301]), (9, vec![200]), (8, vec![400])]);
            assert_eq!(lowest_pid_app_id(&pids), Some(9));
        }
        assert_eq!(lowest_pid_app_id(&HashMap::new()), None);
    }

    /// App id, pid, program, command line and memory in pages.
    #[cfg(unix)]
    pub(crate) type FakeProcess = (u32, u32, &'static str, &'static str, u64);

    /// Two app ids that no real game has.
    #[cfg(unix)]
    pub(crate) const GAME: u32 = u32::MAX;
    #[cfg(unix)]
    const OTHER_GAME: u32 = u32::MAX - 1;

    /// A Windows program: /proc names Wine's loader as the program of each.
    #[cfg(unix)]
    pub(crate) fn in_wine(pid: u32, command: &'static str, pages: u64) -> FakeProcess {
        let loader = "/x/steamapps/common/Proton 9.0/files/bin/wine64-preloader";
        (GAME, pid, loader, command, pages)
    }

    /// The app id and the pid that agent 0.4.0 names for a list, by a copy of its
    /// rule: the first process that is no helper, else the one of the lowest pid.
    #[cfg(unix)]
    fn choice_of_0_4_0(processes: &[FakeProcess]) -> Option<(u32, u32)> {
        let skip_contains = ["proton", "wine", "steam", "reaper"];
        let skip_basename = "sh bash dash zsh fish ksh python python3 perl ruby node";
        let is_helper = |program: &str| {
            let exe = program.to_lowercase();
            let basename = exe.rsplit('/').next().unwrap_or("");
            skip_contains.iter().any(|w| exe.contains(w))
                || skip_basename.split(' ').any(|w| w == basename)
        };
        let mut by_pid: Vec<&FakeProcess> = processes.iter().collect();
        by_pid.sort_unstable_by_key(|process| process.1);
        let representative = by_pid.iter().find(|process| !is_helper(process.2));
        let named = representative.or(by_pid.first())?;
        Some((named.0, named.1))
    }

    /// Scans a stand-in for /proc once for each list of processes. Returns what
    /// each scan finds. No real process has a pid above five million. Every list of
    /// the tests comes through here, and each must give the app id that agent 0.4.0
    /// gives, and its process for the look at the libraries.
    #[cfg(unix)]
    pub(crate) fn detections_of(scans: &[&[FakeProcess]]) -> Vec<Option<Target>> {
        let mut detections: Vec<Option<Target>> = Vec::new();
        for processes in scans {
            let proc = std::env::temp_dir().join(format!("gp-proc-test-{}", Uuid::new_v4()));
            for (app_id, pid, exe, command, pages) in *processes {
                let dir = proc.join(pid.to_string());
                std::fs::create_dir_all(&dir).unwrap();
                std::os::unix::fs::symlink(exe, dir.join("exe")).unwrap();
                std::fs::write(dir.join("environ"), format!("SteamAppId={app_id}\0")).unwrap();
                std::fs::write(dir.join("cmdline"), format!("{command}\0-w\0")).unwrap();
                std::fs::write(dir.join("statm"), format!("9 {pages} 9 9 0 9 0\n")).unwrap();
            }
            let followed = detections.last().and_then(Option::as_ref);
            let detected = scan_for_steam_game_in(&proc, followed);
            let choice = detected
                .as_ref()
                .and_then(|game| Some((game.steam_app_id?, game.library_pid)));
            assert_eq!(choice, choice_of_0_4_0(processes), "{processes:?}");
            detections.push(detected);
        }
        detections
    }

    /// What each scan says of the game, and the pid it says it of.
    #[cfg(unix)]
    fn scan_events(scans: &[&[FakeProcess]]) -> Vec<(&'static str, u32)> {
        let mut session = SessionManager::new_with_label(Some("scan-test".into()));
        session.set_session_json_path(tmp_counter_path().with_file_name("session.json"));
        let mut events = Vec::new();
        for detected in detections_of(scans) {
            let event = match session.observe_detected_target(detected, Instant::now()) {
                SessionEvent::GameStarted(game) => ("started", game.pid),
                SessionEvent::GameMoved(game) => ("moved", game.pid),
                SessionEvent::GameEnded(game) => ("ended", game.pid),
                SessionEvent::GameChanged(_, game) => {
                    let pid = game.pid;
                    session.observe_detected_target(Some(game), Instant::now());
                    ("changed", pid)
                }
                SessionEvent::NoChange => ("no change", 0),
            };
            events.push(event);
        }
        events
    }

    #[test]
    #[cfg(unix)]
    fn native_steam_game_is_watched_itself_until_it_ends() {
        let reaper = "/x/Steam/ubuntu12_32/reaper";
        let reaper = (GAME, 5_000_100, reaper, "reaper", 900);
        let game = "/x/steamapps/common/Foo/foo";
        let game = (GAME, 5_000_110, game, "foo", 900_000);
        // The launcher's watcher: a shell that starts a new `sleep` each second.
        let shell = (GAME, 5_000_120, "/usr/bin/dash", "/bin/sh", 300);
        let sleep = |pid| (GAME, pid, "/usr/bin/sleep", "sleep", 250);
        let events = scan_events(&[
            &[reaper, shell, sleep(5_000_121)],
            &[reaper, shell, sleep(5_000_126)],
            &[reaper, game, shell, sleep(5_000_131)],
            &[reaper, game, shell, sleep(5_000_136)],
            &[shell, sleep(5_000_141)],
            &[shell, sleep(5_000_146)],
            &[],
        ]);
        let expected = [
            ("started", 5_000_121),
            ("moved", 5_000_126),
            ("moved", 5_000_110),
            ("no change", 0),
            ("moved", 5_000_141),
            ("moved", 5_000_146),
            ("ended", 5_000_146),
        ];
        assert_eq!(events, expected);
    }

    #[test]
    #[cfg(unix)]
    fn proton_steam_game_is_watched_itself_until_it_ends() {
        let python = (GAME, 5_000_100, "/usr/bin/python3.11", "python3", 7_000);
        // Proton's starter names the game too, but behind its own name.
        let starter = "C:\\windows\\system32\\steam.exe\0Z:\\x\\steamapps\\common\\Bar\\Bar.exe";
        let starter = in_wine(5_000_101, starter, 4_000);
        let services = in_wine(5_000_102, r"C:\windows\system32\services.exe", 3_000);
        // A shop's client can stay when the game has ended.
        let shop = in_wine(5_000_103, r"C:\Program Files (x86)\Shop\shop.exe", 90_000);
        let reporter = r"Z:\x\steamapps\common\Bar\CrashReporter.exe";
        let reporter = in_wine(5_000_104, reporter, 12_000);
        let game = r"Z:\x\steamapps\common\Bar\Bar.exe";
        let game = in_wine(5_000_110, game, 1_500_000);
        let events = scan_events(&[
            &[python, starter, services, shop],
            &[python, starter, services, shop, reporter, game],
            &[python, starter, services, shop, reporter, game],
            &[python, services, shop],
            &[services, shop],
            &[],
        ]);
        let expected = [
            ("started", 5_000_100),
            ("moved", 5_000_110),
            ("no change", 0),
            ("moved", 5_000_100),
            ("moved", 5_000_102),
            ("ended", 5_000_102),
        ];
        assert_eq!(events, expected);
    }

    #[test]
    #[cfg(unix)]
    fn process_of_a_game_is_left_only_for_one_of_twice_its_size() {
        // Proton can show the library as drive S:, and a game can start its
        // second process by the bare name.
        let first = |pages| in_wine(5_000_110, r"S:\common\Baz\Baz.exe", pages);
        let second = |pages| in_wine(5_000_120, "BazWorld.exe", pages);
        let events = scan_events(&[
            &[first(40_000), second(50_000)],
            &[first(60_000), second(50_000)],
            &[first(200_000), second(50_000)],
        ]);
        let expected = [
            ("started", 5_000_120),
            ("no change", 0),
            ("moved", 5_000_110),
        ];
        assert_eq!(events, expected);
    }

    #[test]
    #[cfg(unix)]
    fn game_that_stays_open_stays_the_game_while_another_comes_and_goes() {
        let python = (GAME, 5_000_100, "/usr/bin/python3.11", "python3", 7_000);
        let services = in_wine(5_000_102, r"C:\windows\system32\services.exe", 3_000);
        let game = r"Z:\x\steamapps\common\Bar\Bar.exe";
        let game = in_wine(5_000_110, game, 1_500_000);
        let other = "/x/steamapps/common/Foo/foo";
        let other = (OTHER_GAME, 5_000_210, other, "foo", 4_000_000);
        let sleep = |pid| (OTHER_GAME, pid, "/usr/bin/sleep", "sleep", 250);
        let events = scan_events(&[
            &[python, services, game],
            &[python, services, game, other, sleep(5_000_221)],
            &[python, services, game, other, sleep(5_000_226)],
            &[python, services, game],
        ]);
        let expected = [
            ("started", 5_000_110),
            ("no change", 0),
            ("no change", 0),
            ("no change", 0),
        ];
        assert_eq!(events, expected);
    }

    #[test]
    #[cfg(unix)]
    fn crash_window_left_open_does_not_hide_the_next_proton_game() {
        let of_other = |(_, pid, exe, command, pages): FakeProcess| {
            // The same program, started for the other game.
            (OTHER_GAME, pid, exe, command, pages)
        };
        let python = |pid| (GAME, pid, "/usr/bin/python3.11", "python3", 7_000);
        let services = |pid| in_wine(pid, r"C:\windows\system32\services.exe", 3_000);
        let game = |pid| in_wine(pid, r"Z:\x\steamapps\common\Bar\Bar.exe", 1_500_000);
        let window = r"Z:\x\steamapps\common\Bar\CrashReportClient.exe";
        let window = in_wine(5_000_104, window, 30_000);
        let left = [services(5_000_102), window];
        let next = [
            of_other(python(5_000_200)),
            of_other(services(5_000_202)),
            of_other(game(5_000_210)),
        ];
        let events = scan_events(&[
            &[python(5_000_100), left[0], left[1], game(5_000_110)],
            &left,
            &[left[0], left[1], next[0], next[1]],
            &[left[0], left[1], next[0], next[1], next[2]],
            &[left[0], left[1], next[0], next[1], next[2]],
            &left,
        ]);
        let expected = [
            ("started", 5_000_110),
            ("moved", 5_000_104),
            ("changed", 5_000_200),
            ("moved", 5_000_210),
            ("no change", 0),
            ("changed", 5_000_104),
        ];
        assert_eq!(events, expected);
    }

    #[test]
    #[cfg(unix)]
    fn crash_window_does_not_hide_a_native_game_with_the_launch_option() {
        let python = (GAME, 5_000_100, "/usr/bin/python3.11", "python3", 7_000);
        let services = in_wine(5_000_102, r"C:\windows\system32\services.exe", 3_000);
        let window = r"Z:\x\steamapps\common\Bar\CrashReportClient.exe";
        let window = in_wine(5_000_104, window, 30_000);
        let game = r"Z:\x\steamapps\common\Bar\Bar.exe";
        let game = in_wine(5_000_110, game, 1_500_000);
        let other = "/x/steamapps/common/Foo/foo";
        let other = (OTHER_GAME, 5_000_210, other, "foo", 900_000);
        let shell = (OTHER_GAME, 5_000_220, "/usr/bin/dash", "/bin/sh", 300);
        // The release knows the other game by this one alone.
        let sleep = |pid| (OTHER_GAME, pid, "/usr/bin/sleep", "sleep", 250);
        let events = scan_events(&[
            &[python, services, window, game],
            &[services, window],
            &[services, window, other, shell, sleep(5_000_221)],
            &[services, window, other, shell, sleep(5_000_226)],
            &[services, window],
        ]);
        let expected = [
            ("started", 5_000_110),
            ("moved", 5_000_104),
            ("changed", 5_000_210),
            ("no change", 0),
            ("changed", 5_000_104),
        ];
        assert_eq!(events, expected);
    }

    #[test]
    #[cfg(unix)]
    fn helpers_left_over_from_one_game_hide_a_native_one_as_in_0_4_0() {
        let services = in_wine(5_000_102, r"C:\windows\system32\services.exe", 3_000);
        let game = r"Z:\x\steamapps\common\Bar\Bar.exe";
        let game = in_wine(5_000_110, game, 1_500_000);
        let reaper = "/x/Steam/ubuntu12_32/reaper";
        let reaper = (OTHER_GAME, 5_000_200, reaper, "reaper", 900);
        let other = "/x/steamapps/common/Foo/foo";
        let other = (OTHER_GAME, 5_000_210, other, "foo", 900_000);
        let events = scan_events(&[
            &[services, game],
            &[services],
            &[services, reaper],
            &[services, reaper, other],
            &[reaper, other],
        ]);
        let expected = [
            ("started", 5_000_110),
            ("moved", 5_000_102),
            ("no change", 0),
            ("no change", 0),
            ("changed", 5_000_210),
        ];
        assert_eq!(events, expected);
    }

    #[test]
    #[cfg(unix)]
    fn steamvr_hides_a_native_game_and_no_proton_game_as_in_0_4_0() {
        let monitor = "/x/steamapps/common/SteamVR/bin/linux64/vrmonitor";
        let monitor = (250820, 5_000_110, monitor, "vrmonitor", 60_000);
        let compositor = "/x/steamapps/common/SteamVR/bin/linux64/vrcompositor";
        let compositor = (250820, 5_000_120, compositor, "vrcompositor", 200_000);
        let native = "/x/steamapps/common/Foo/foo";
        let native = (OTHER_GAME, 5_000_210, native, "foo", 350_000);
        let python = (GAME, 5_000_300, "/usr/bin/python3.11", "python3", 7_000);
        let game = r"Z:\x\steamapps\common\Bar\Bar.exe";
        let game = in_wine(5_000_310, game, 350_000);
        let events = scan_events(&[
            &[monitor, compositor],
            &[monitor, compositor],
            &[monitor, compositor, native],
            &[monitor, compositor, python, game],
            &[monitor, compositor],
        ]);
        let expected = [
            ("started", 5_000_120),
            ("no change", 0),
            ("no change", 0),
            ("changed", 5_000_310),
            ("changed", 5_000_120),
        ];
        assert_eq!(events, expected);
    }

    /// A folder of its own with these files.
    #[cfg(unix)]
    fn fake_home(files: &[(&str, &str)]) -> PathBuf {
        let home = std::env::temp_dir().join(format!("gp-home-test-{}", Uuid::new_v4()));
        for (name, text) in files {
            let file = home.join(name);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, text).unwrap();
        }
        home
    }

    /// A stand-in for /proc: the pid, the variables and the command line of each
    /// process. No real process has a pid above five million.
    #[cfg(unix)]
    fn fake_proc(processes: &[(u32, &str, &str)]) -> PathBuf {
        let mut files = Vec::new();
        for (pid, environ, command) in processes {
            files.push((format!("{pid}/environ"), *environ));
            files.push((format!("{pid}/cmdline"), *command));
        }
        let files: Vec<(&str, &str)> = files.iter().map(|(n, t)| (n.as_str(), *t)).collect();
        fake_home(&files)
    }

    #[test]
    #[cfg(unix)]
    fn gog_game_of_heroic_is_found_with_its_title() {
        // Heroic's list of installed GOG games has no titles; its library has.
        let installed = r#"{"installed": [{"appName": "1207658883", "is_dlc": false}]}"#;
        let library = r#"{"games": [{"app_name": "1207658883", "title": "Age of Wonders"}],
            "__timestamp": {"games": "Thu Dec 24 2026"}}"#;
        let environ = "SteamGameId=heroic-Age of Wonders\0HEROIC_APP_NAME=1207658883\0";
        let proc = fake_proc(&[(5_000_400, environ, "gogdl\0launch\0")]);
        let mut found = Vec::new();
        for config in [".config", ".var/app/com.heroicgameslauncher.hgl/config"] {
            let list = format!("{config}/heroic/gog_store/installed.json");
            let store = format!("{config}/heroic/store_cache/gog_library.json");
            let home = fake_home(&[(list.as_str(), installed), (store.as_str(), library)]);
            let game = scan_for_heroic_game_in(&proc, &home);
            found.push(game.map(|game| (game.display_name, game.launcher.unwrap())));
        }
        let title = "Age of Wonders".to_string();
        let expected = Some((title, "Heroic \u{2014} GOG".to_string()));
        assert_eq!(found, [expected.clone(), expected]);
    }

    #[cfg(unix)]
    const HEROIC_EPIC: (&str, &str) = (
        ".config/heroic/legendaryConfig/legendary/installed.json",
        r#"{"Catnip": {"app_name": "Catnip", "title": "Borderlands 3", "is_dlc": false}}"#,
    );

    #[test]
    #[cfg(unix)]
    fn epic_game_of_heroic_is_found_whatever_its_steam_id_says() {
        let home = fake_home(&[HEROIC_EPIC]);
        let mut found = Vec::new();
        for environ in [
            "SteamGameId=heroic-Catnip\0",
            // The name of the folder, as Heroic writes it.
            "SteamGameId=heroic-Borderlands3\0HEROIC_APP_NAME=Catnip\0",
            // umu puts its own number there.
            "SteamGameId=397540\0HEROIC_APP_NAME=Catnip\0",
            "SteamGameId=397540\0",
        ] {
            let proc = fake_proc(&[(5_000_400, environ, "legendary\0")]);
            found.push(scan_for_heroic_game_in(&proc, &home).is_some());
        }
        assert_eq!(found, [true, true, true, false]);
    }

    #[test]
    #[cfg(unix)]
    fn game_with_a_steam_number_from_umu_has_the_name_of_its_launcher() {
        let home = fake_home(&[HEROIC_EPIC]);
        let of_heroic = "SteamGameId=heroic-Catnip\0HEROIC_APP_NAME=Catnip\0";
        // In no Steam library, so its name is only the number.
        let number = format!("SteamAppId={GAME}\0");
        let in_umu = format!("{number}SteamGameId={GAME}\0HEROIC_APP_NAME=Catnip\0");
        let starter = (5_000_400, of_heroic, "legendary\0");
        let game = (5_000_410, in_umu.as_str(), "Z:\\x\\Borderlands3.exe\0");
        let of_steam = (5_000_420, number.as_str(), "foo\0");
        let mut names = Vec::new();
        for processes in [
            vec![starter],
            vec![starter, game],
            vec![game],
            vec![of_steam],
            // Two games: the one of Steam goes first, as in the release.
            vec![starter, of_steam],
        ] {
            let proc = fake_proc(&processes);
            let steam = scan_for_steam_game_in(&proc, None);
            let launcher = || scan_for_heroic_game_in(&proc, &home);
            let found = steam_or_launcher(steam, None, launcher);
            names.push(found.unwrap().display_name);
        }
        let title = "Borderlands 3".to_string();
        let number = format!("App {GAME}");
        let expected = [&title, &title, &title, &number, &number];
        assert_eq!(names.iter().collect::<Vec<_>>(), expected);
    }

    #[test]
    #[cfg(unix)]
    fn game_that_steam_has_too_does_not_change_its_launcher_while_it_runs() {
        let steam = Target::from_steam("Foo".into(), 7, 2, vec![2], None, None, None);
        let heroic = Target {
            source: TargetSource::Heroic,
            display_name: "Foo of Heroic".into(),
            steam_app_id: None,
            all_pids: vec![1, 2],
            ..steam.clone()
        };
        let ended = Target {
            all_pids: vec![1],
            ..heroic.clone()
        };
        let source = |followed: Option<&Target>, launcher: &Target| {
            let found = steam_or_launcher(Some(steam.clone()), followed, || Some(launcher.clone()));
            found.unwrap().source
        };
        let found = [
            source(None, &heroic),
            source(Some(&steam), &heroic),
            source(Some(&heroic), &heroic),
            source(Some(&heroic), &ended), // the game of Steam is another one
        ];
        let expected = [
            TargetSource::Steam,
            TargetSource::Steam,
            TargetSource::Heroic,
            TargetSource::Steam,
        ];
        assert_eq!(found, expected);
    }

    #[test]
    #[cfg(unix)]
    fn test_lutris_slug_to_title() {
        assert_eq!(
            lutris_slug_to_title("cyberpunk-2077-1683316261"),
            "Cyberpunk 2077"
        );
        assert_eq!(
            lutris_slug_to_title("untitled-goose-game-1683316261"),
            "Untitled Goose Game"
        );
        assert_eq!(
            lutris_slug_to_title("the-elder-scrolls-v-skyrim-1683316261"),
            "The Elder Scrolls V Skyrim"
        );
        assert_eq!(lutris_slug_to_title("mygame"), "Mygame");
    }

    #[test]
    fn test_resolve_user_target_invalid_pid() {
        let result = resolve_user_target(Some(9_999_999), None);
        assert!(result.is_none());
    }

    #[test]
    fn test_resolve_user_target_self_pid() {
        let result = resolve_user_target(Some(std::process::id()), None);
        assert!(result.is_some());
        assert!(!result.unwrap().display_name.is_empty());
    }

    #[test]
    fn test_resolve_user_target_no_args() {
        let result = resolve_user_target(None, None);
        assert!(result.is_none());
    }

    #[test]
    #[cfg(unix)]
    fn test_enrich_from_proton_env() {
        let mut env = std::collections::HashMap::new();
        env.insert("PROTON_VERSION".to_string(), "GE-Proton9-20".to_string());
        env.insert("DXVK_CONFIG_FILE".to_string(), "/tmp/dxvk.conf".to_string());

        let (graphics_api, _) = detect_graphics_api(&env);
        let proton_version = proton_version_from_env(&env);

        assert_eq!(graphics_api.as_deref(), Some("dx11_via_dxvk"));
        assert_eq!(proton_version.as_deref(), Some("GE-Proton9-20"));
    }

    #[test]
    fn slug_from_name_examples() {
        assert_eq!(slug_from_game_name("Starfield"), "starfield");
        assert_eq!(slug_from_game_name("Cyberpunk 2077"), "cyberpunk-2077");
        assert_eq!(
            slug_from_game_name("The Elder Scrolls V: Skyrim"),
            "the-elder-scrolls-v-skyrim"
        );
    }

    #[test]
    fn test_parse_vdf_paths_basic() {
        const VDF: &str = r#"
"libraryfolders"
{
    "0"
    {
        "path"  "/mnt/fast/SteamLibrary"
    }
    "1"
    {
        "path"  "D:\\Games\\SteamLibrary"
    }
}
"#;

        assert_eq!(
            parse_vdf_paths(VDF),
            vec![
                PathBuf::from("/mnt/fast/SteamLibrary"),
                PathBuf::from(r"D:\Games\SteamLibrary")
            ]
        );
    }

    #[test]
    fn test_parse_vdf_paths_unescapes_windows_backslashes() {
        const VDF: &str = r#"
"libraryfolders"
{
    "0"
    {
        "path"  "/home/user/.local/share/Steam"
    }
    "1"
    {
        "path"  "D:\\SteamLibrary"
    }
}
"#;

        assert_eq!(
            parse_vdf_paths(VDF),
            vec![
                PathBuf::from("/home/user/.local/share/Steam"),
                PathBuf::from(r"D:\SteamLibrary")
            ]
        );
    }

    #[test]
    fn test_parse_vdf_paths_empty() {
        const VDF: &str = r#"
"libraryfolders"
{
    "0"
    {
        "label"  "No path here"
    }
}
"#;

        assert!(parse_vdf_paths(VDF).is_empty());
    }

    #[test]
    fn test_parse_acf_field_name() {
        assert_eq!(parse_acf_field(ACF_FIXTURE, "name"), Some("Cyberpunk 2077"));
    }

    #[test]
    fn test_parse_acf_field_installdir() {
        assert_eq!(
            parse_acf_field(ACF_FIXTURE, "installdir"),
            Some("Cyberpunk 2077")
        );
    }

    #[test]
    fn test_parse_acf_field_missing_key() {
        assert_eq!(parse_acf_field(ACF_FIXTURE, "StateFlags"), None);
    }

    #[test]
    fn test_epic_manifest_parse() {
        const MANIFEST: &str = r#"{
  "DisplayName": "Alan Wake 2",
  "InstallLocation": "C:\\Games\\AlanWake2",
  "LaunchExecutable": "AlanWake2.exe"
}"#;

        let parsed: EpicManifest = serde_json::from_str(MANIFEST).unwrap();
        assert_eq!(parsed.display_name, "Alan Wake 2");
        assert_eq!(parsed.install_location, r"C:\Games\AlanWake2");
        assert_eq!(parsed.launch_executable.as_deref(), Some("AlanWake2.exe"));
    }

    #[test]
    fn test_epic_manifest_missing_field() {
        const MANIFEST: &str = r#"{
  "DisplayName": "DLC Entry",
  "InstallLocation": "C:\\Games\\BaseGame"
}"#;

        let parsed: EpicManifest = serde_json::from_str(MANIFEST).unwrap();
        assert_eq!(parsed.display_name, "DLC Entry");
        assert_eq!(parsed.install_location, r"C:\Games\BaseGame");
        assert_eq!(parsed.launch_executable, None);
    }

    const ACF_FIXTURE: &str = r#""AppState"
{
    "appid"  "1091500"
    "name"  "Cyberpunk 2077"
    "installdir"  "Cyberpunk 2077"
}"#;

    #[test]
    fn stream_client_base_omits_idle_session_and_game() {
        let session = SessionManager::new();
        let doc = session.stream_client_base_doc("StreamClient");
        assert_eq!(doc["host"]["name"], "streamclient");
        assert!(doc.get("rigsignal").is_none());
        assert!(!doc.to_string().contains("idle-"));
    }

    #[test]
    fn base_doc_normalizes_host_name() {
        let doc = SessionManager::new().base_doc("GamingPC");
        assert_eq!(doc["host"]["name"], "gamingpc");
    }
}

#[cfg(all(test, unix))]
pub(crate) use tests::{detections_of, in_wine, FakeProcess, GAME};

// ── Lutris detection (Unix only) ──────────────────────────────────────────────

#[cfg(unix)]
#[derive(serde::Deserialize, Default)]
struct LutrisGameConfig {
    #[serde(default)]
    game: LutrisGameSection,
    #[serde(default)]
    wine: serde_yaml::Value,
}

#[cfg(unix)]
#[derive(serde::Deserialize, Default)]
struct LutrisGameSection {
    exe: Option<String>,
    prefix: Option<String>,
}

/// Strip trailing `-<timestamp>` suffix from a Lutris filename stem, then
/// convert the remaining slug to Title Case.
#[cfg(unix)]
fn lutris_slug_to_title(stem: &str) -> String {
    let parts: Vec<&str> = stem.split('-').collect();
    let slug = if let Some(last) = parts.last() {
        if last.len() >= 10 && last.chars().all(|c| c.is_ascii_digit()) {
            &stem[..stem.len() - last.len() - 1]
        } else {
            stem
        }
    } else {
        stem
    };

    slug.split('-')
        .map(|w| {
            let mut c = w.chars();
            match c.next() {
                None => String::new(),
                Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Scan `~/.local/share/lutris/games/*.yml` and cross-reference running
/// processes to detect a Lutris-managed game. Returns the first match.
#[cfg(unix)]
pub(crate) fn scan_for_lutris_game() -> Option<Target> {
    let home = std::env::var("HOME").ok()?;
    let games_dir = PathBuf::from(&home).join(".local/share/lutris/games");

    let dir_iter = match std::fs::read_dir(&games_dir) {
        Ok(it) => it,
        Err(_) => return None,
    };

    // Parse all *.yml configs up front.
    let mut configs: Vec<(String, LutrisGameConfig)> = Vec::new();
    for entry in dir_iter.filter_map(|e| e.ok()) {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("yml") {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        let display_name = lutris_slug_to_title(&stem);

        let content = match std::fs::read_to_string(&path) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("Lutris: failed to read {:?}: {}", path, e);
                continue;
            }
        };
        let config: LutrisGameConfig = match serde_yaml::from_str(&content) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!("Lutris: failed to parse {:?}: {}", path, e);
                continue;
            }
        };
        configs.push((display_name, config));
    }

    if configs.is_empty() {
        return None;
    }

    // Build exe → PIDs map from /proc.
    let pids: Vec<u32> = std::fs::read_dir("/proc")
        .ok()?
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .collect();

    let mut exe_map: HashMap<PathBuf, Vec<u32>> = HashMap::new();
    for &pid in &pids {
        if let Ok(exe) = std::fs::read_link(format!("/proc/{}/exe", pid)) {
            exe_map.entry(exe).or_default().push(pid);
        }
    }

    // Match configs against running processes.
    for (display_name, config) in &configs {
        let is_wine = !config.wine.is_null();
        let launcher = Some(if is_wine {
            "Lutris \u{2014} Wine".to_string()
        } else {
            "Lutris \u{2014} Native".to_string()
        });

        let mut matched_pids: Vec<u32> = Vec::new();

        // Native exe match.
        if let Some(exe_str) = &config.game.exe {
            if let Ok(canonical) = std::fs::canonicalize(exe_str) {
                if let Some(p) = exe_map.get(&canonical) {
                    matched_pids.extend_from_slice(p);
                }
            }
        }

        // Wine prefix match (secondary).
        if matched_pids.is_empty() {
            if let Some(prefix) = &config.game.prefix {
                for &pid in &pids {
                    if let Some(env) = read_environ(pid) {
                        if env.get("WINEPREFIX").map(String::as_str) == Some(prefix.as_str()) {
                            matched_pids.push(pid);
                        }
                    }
                }
            }
        }

        if !matched_pids.is_empty() {
            let pid = matched_pids[0];
            let env = read_environ(pid).unwrap_or_default();
            let (graphics_api, _) = graphics_api_with_maps_fallback(&env, pid);
            let proton_version = proton_version_from_env(&env);
            let dxvk_version = dxvk_version_from_env(&env);
            return Some(Target {
                source: TargetSource::Lutris,
                display_name: display_name.clone(),
                pid,
                library_pid: pid,
                all_pids: matched_pids,
                steam_app_id: None,
                launcher,
                graphics_api,
                proton_version,
                dxvk_version,
            });
        }
    }

    None
}

// ── /proc/environ parsing (Linux/Unix only) ────────────────────────────────────

/// Read /proc/{pid}/environ as a null-separated key=value store.
#[cfg(unix)]
fn read_environ(pid: u32) -> Option<HashMap<String, String>> {
    read_environ_in(std::path::Path::new("/proc"), pid)
}

#[cfg(unix)]
fn read_environ_in(proc: &std::path::Path, pid: u32) -> Option<HashMap<String, String>> {
    let bytes = std::fs::read(proc.join(pid.to_string()).join("environ")).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let mut map = HashMap::new();
    for entry in bytes.split(|&b| b == 0) {
        if let Some(pos) = entry.iter().position(|&b| b == b'=') {
            let key = String::from_utf8_lossy(&entry[..pos]).to_string();
            let val = String::from_utf8_lossy(&entry[pos + 1..]).to_string();
            map.insert(key, val);
        }
    }
    if map.is_empty() {
        None
    } else {
        Some(map)
    }
}

// ── ACF game name lookup ───────────────────────────────────────────────────────

/// Search Steam library paths for appmanifest_{app_id}.acf and extract the
/// "name" field. Matches Python _game_name_from_appid().
#[cfg(unix)]
fn game_name_from_appid(app_id: u32) -> Option<String> {
    let home = home_dir()?;

    let mut roots: Vec<PathBuf> = vec![
        home.join(".steam/steam/steamapps"),
        home.join(".local/share/Steam/steamapps"),
        home.join(".var/app/com.valvesoftware.Steam/data/Steam/steamapps"),
    ];

    // Also scan libraryfolders.vdf for extra library paths.
    let mut extra: Vec<PathBuf> = Vec::new();
    for root in &roots {
        let vdf = root.join("libraryfolders.vdf");
        if let Ok(content) = std::fs::read_to_string(&vdf) {
            extra.extend(
                parse_vdf_paths(&content)
                    .into_iter()
                    .map(|p| p.join("steamapps")),
            );
        }
    }
    roots.extend(extra);

    for root in &roots {
        let acf = root.join(format!("appmanifest_{}.acf", app_id));
        if let Ok(content) = std::fs::read_to_string(&acf) {
            if let Some(name) = parse_acf_field(&content, "name") {
                return Some(name.to_string());
            }
        }
    }
    None
}

// ── Graphics API detection ─────────────────────────────────────────────────────

/// Detect graphics API from process environment. Matches Python _detect_graphics_api().
#[cfg(unix)]
fn detect_graphics_api(env: &HashMap<String, String>) -> (Option<String>, bool) {
    let uses_proton =
        env.contains_key("PROTON_VERSION") || env.contains_key("STEAM_COMPAT_DATA_PATH");

    let dll_overrides = env
        .get("WINEDLLOVERRIDES")
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    if dll_overrides.contains("vkd3d") || env.contains_key("VKD3D_CONFIG") {
        return (Some("dx12_via_vkd3d".to_string()), uses_proton);
    }
    if dll_overrides.contains("dxvk") || env.contains_key("DXVK_CONFIG_FILE") {
        return (Some("dx11_via_dxvk".to_string()), uses_proton);
    }
    if env.contains_key("VULKAN_DEVICE_INDEX") || env.contains_key("VK_ICD_FILENAMES") {
        return (Some("vulkan".to_string()), uses_proton);
    }
    if uses_proton {
        return (Some("dx_via_proton".to_string()), uses_proton);
    }
    (None, false)
}

/// Detect graphics API from environment; fall back to `/proc/<pid>/maps` scanning
/// when env-var detection returns `None` (e.g. native games that skip Wine env vars).
#[cfg(unix)]
fn graphics_api_with_maps_fallback(
    env: &HashMap<String, String>,
    pid: u32,
) -> (Option<String>, bool) {
    let (api, uses_proton) = detect_graphics_api(env);
    if api.is_some() {
        return (api, uses_proton);
    }
    (crate::dllscan::graphics_api_from_maps(pid), false)
}

#[cfg(unix)]
fn proton_version_from_env(env: &HashMap<String, String>) -> Option<String> {
    if let Some(v) = env.get("PROTON_VERSION") {
        return Some(v.clone());
    }
    let compat_path = env.get("STEAM_COMPAT_TOOL_PATHS")?;
    for part in compat_path.split(':') {
        let vf = std::path::Path::new(part).join("version");
        if let Ok(v) = std::fs::read_to_string(&vf) {
            let v = v.trim().to_string();
            if !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

#[cfg(unix)]
fn dxvk_version_from_env(env: &HashMap<String, String>) -> Option<String> {
    let log_path = env.get("DXVK_LOG_PATH")?;
    let log_file = std::path::Path::new(log_path).join("dxvk.log");
    let content = std::fs::read_to_string(&log_file).ok()?;
    let first_line = content.lines().next()?;
    // Look for vN.N[.N] in the first log line
    let mut in_v = false;
    let mut version = String::new();
    for ch in first_line.chars() {
        if ch == 'v' && !in_v {
            in_v = true;
            version.clear();
        } else if in_v && (ch.is_ascii_digit() || ch == '.') {
            version.push(ch);
        } else if in_v {
            if !version.is_empty() {
                return Some(version);
            }
            in_v = false;
        }
    }
    if !version.is_empty() {
        Some(version)
    } else {
        None
    }
}

// Windows stubs — Proton/DXVK/proc-environ concepts don't exist on Windows.
#[cfg(not(unix))]
fn read_environ(_pid: u32) -> Option<HashMap<String, String>> {
    None
}

#[cfg(not(unix))]
fn graphics_api_with_maps_fallback(
    _env: &HashMap<String, String>,
    _pid: u32,
) -> (Option<String>, bool) {
    (None, false)
}

#[cfg(not(unix))]
fn proton_version_from_env(_env: &HashMap<String, String>) -> Option<String> {
    None
}

#[cfg(not(unix))]
fn dxvk_version_from_env(_env: &HashMap<String, String>) -> Option<String> {
    None
}

// ── Heroic detection (Unix only) ──────────────────────────────────────────────

#[cfg(unix)]
#[derive(Clone, Copy)]
enum HeroicStore {
    Epic,
    Gog,
}

/// Probe all known Heroic game lists (native + Flatpak, Epic + GOG).
/// Returns (app_name, display_title, store) for every non-DLC installed game, and
/// for all GOG games of the library: the list of the installed ones has no titles.
/// Deduplicates by app_name across all candidate paths.
#[cfg(unix)]
fn heroic_installed_games(home: &std::path::Path) -> Vec<(String, String, HeroicStore)> {
    let candidates: &[(&str, HeroicStore)] = &[
        (
            ".config/heroic/legendaryConfig/legendary/installed.json",
            HeroicStore::Epic,
        ),
        (
            ".var/app/com.heroicgameslauncher.hgl/config/heroic/legendaryConfig/legendary/installed.json",
            HeroicStore::Epic,
        ),
        (
            ".config/heroic/gog_store/installed.json",
            HeroicStore::Gog,
        ),
        (
            ".var/app/com.heroicgameslauncher.hgl/config/heroic/gog_store/installed.json",
            HeroicStore::Gog,
        ),
        (
            ".config/heroic/store_cache/gog_library.json",
            HeroicStore::Gog,
        ),
        (
            ".var/app/com.heroicgameslauncher.hgl/config/heroic/store_cache/gog_library.json",
            HeroicStore::Gog,
        ),
    ];

    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut result: Vec<(String, String, HeroicStore)> = Vec::new();

    for &(rel, store) in candidates {
        let path = home.join(rel);
        if !path.exists() {
            continue;
        }
        let content = match std::fs::read_to_string(&path) {
            Ok(c) if !c.trim().is_empty() => c,
            Ok(_) => continue,
            Err(e) => {
                tracing::warn!("Heroic: failed to read {:?}: {}", path, e);
                continue;
            }
        };
        let json: serde_json::Value = match serde_json::from_str(&content) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("Heroic: failed to parse {:?}: {}", path, e);
                continue;
            }
        };
        let json = json.get("games").unwrap_or(&json); // the library's list

        // Object format (Legendary: keyed by app_name UUID; newer GOG: keyed by appName).
        if let Some(obj) = json.as_object() {
            for (key, val) in obj {
                let app_name = val
                    .get("app_name")
                    .and_then(|v| v.as_str())
                    .unwrap_or(key)
                    .to_string();
                let title = match val.get("title").and_then(|v| v.as_str()) {
                    Some(t) => t.to_string(),
                    None => continue,
                };
                if val.get("is_dlc").and_then(|v| v.as_bool()).unwrap_or(false) {
                    continue;
                }
                if seen.insert(app_name.clone()) {
                    result.push((app_name, title, store));
                }
            }
        } else if let Some(arr) = json.as_array() {
            // Array format (the GOG library; older GOG builds).
            for val in arr {
                let app_name = val
                    .get("appName")
                    .or_else(|| val.get("app_name"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                let title = val
                    .get("title")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string());
                if let (Some(app_name), Some(title)) = (app_name, title) {
                    if !val.get("is_dlc").and_then(|v| v.as_bool()).unwrap_or(false)
                        && seen.insert(app_name.clone())
                    {
                        result.push((app_name, title, store));
                    }
                }
            }
        }
    }

    result
}

/// Detect a running Heroic-managed game by scanning /proc/*/environ for
/// `HEROIC_APP_NAME=<AppName>`. Heroic sets this env var on child processes
/// for both Epic (via Legendary) and GOG (via gogdl) games. The app_name
/// is a UUID hash for many Epic games (e.g. `a7594e61a4f24e6d9495ea959749598e`).
/// `SteamGameId=heroic-<...>` can hold the name of the game's folder instead, and
/// umu writes over it; it counts only where the other is missing.
#[cfg(unix)]
pub(crate) fn scan_for_heroic_game() -> Option<Target> {
    let home = std::env::var("HOME").ok()?;
    let proc = std::path::Path::new("/proc");
    scan_for_heroic_game_in(proc, std::path::Path::new(&home))
}

/// The scan of given folders.
#[cfg(unix)]
fn scan_for_heroic_game_in(proc: &std::path::Path, home: &std::path::Path) -> Option<Target> {
    let installed = heroic_installed_games(home);
    if installed.is_empty() {
        return None;
    }

    let pids: Vec<u32> = std::fs::read_dir(proc)
        .ok()?
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .collect();

    let mut heroic_pids: HashMap<String, Vec<u32>> = HashMap::new();
    for &pid in &pids {
        if let Some(env) = read_environ_in(proc, pid) {
            if let Some(app_name) = env
                .get("HEROIC_APP_NAME")
                .map(String::as_str)
                .or_else(|| env.get("SteamGameId")?.strip_prefix("heroic-"))
            {
                heroic_pids
                    .entry(app_name.to_string())
                    .or_default()
                    .push(pid);
            }
        }
    }

    if heroic_pids.is_empty() {
        return None;
    }

    for (app_name, title, store) in &installed {
        if let Some(pids) = heroic_pids.get(app_name) {
            let mut all_pids = pids.clone();
            all_pids.sort_unstable();
            let pid = all_pids[0];
            let launcher = Some(match store {
                HeroicStore::Epic => "Heroic \u{2014} Epic".to_string(),
                HeroicStore::Gog => "Heroic \u{2014} GOG".to_string(),
            });
            let env = read_environ_in(proc, pid).unwrap_or_default();
            let (graphics_api, _) = graphics_api_with_maps_fallback(&env, pid);
            let proton_version = proton_version_from_env(&env);
            let dxvk_version = dxvk_version_from_env(&env);
            return Some(Target {
                source: TargetSource::Heroic,
                display_name: title.clone(),
                pid,
                library_pid: pid,
                all_pids,
                steam_app_id: None,
                launcher,
                graphics_api,
                proton_version,
                dxvk_version,
            });
        }
    }

    None
}

// ── Bottles detection (Unix only) ─────────────────────────────────────────────

#[cfg(unix)]
#[derive(serde::Deserialize, Default)]
struct BottleConfig {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Programs", default)]
    programs: std::collections::HashMap<String, BottleProgram>,
}

#[cfg(unix)]
#[derive(serde::Deserialize, Default)]
struct BottleProgram {
    name: Option<String>,
    executable: Option<String>,
    #[serde(default)]
    removed: Option<serde_json::Value>,
}

#[cfg(unix)]
impl BottleProgram {
    fn is_active(&self) -> bool {
        match &self.removed {
            None => true,
            Some(serde_json::Value::Null) => true,
            Some(serde_json::Value::Bool(b)) => !b,
            Some(serde_json::Value::String(s)) => s.is_empty(),
            _ => false,
        }
    }
}

/// Detect a running Bottles-managed game by scanning /proc/*/environ for a
/// WINEPREFIX that matches a known bottle directory. Each bottle directory IS
/// the WINEPREFIX. Uses /proc/<pid>/exe basename to identify which program
/// within the bottle is running; falls back to the bottle Name if no match.
#[cfg(unix)]
pub(crate) fn scan_for_bottles_game() -> Option<Target> {
    let home = std::env::var("HOME").ok()?;

    let roots: Vec<PathBuf> = [
        format!("{}/.local/share/bottles/bottles", home),
        format!(
            "{}/.var/app/com.usebottles.bottles/data/bottles/bottles",
            home
        ),
    ]
    .into_iter()
    .map(PathBuf::from)
    .filter(|p| p.exists())
    .collect();

    if roots.is_empty() {
        return None;
    }

    // Collect all bottle dirs and their parsed configs.
    let mut bottles: Vec<(PathBuf, BottleConfig)> = Vec::new();
    for root in &roots {
        let dir_iter = match std::fs::read_dir(root) {
            Ok(it) => it,
            Err(e) => {
                tracing::warn!("Bottles: failed to read {:?}: {}", root, e);
                continue;
            }
        };
        for entry in dir_iter.filter_map(|e| e.ok()) {
            let bottle_dir = entry.path();
            if !bottle_dir.is_dir() {
                continue;
            }
            let yml_path = bottle_dir.join("bottle.yml");
            if !yml_path.exists() {
                continue;
            }
            let content = match std::fs::read_to_string(&yml_path) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!("Bottles: failed to read {:?}: {}", yml_path, e);
                    continue;
                }
            };
            let config: BottleConfig = match serde_yaml::from_str(&content) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!("Bottles: failed to parse {:?}: {}", yml_path, e);
                    continue;
                }
            };
            bottles.push((bottle_dir, config));
        }
    }

    if bottles.is_empty() {
        return None;
    }

    // Build WINEPREFIX → PIDs map from /proc once, reused across all bottles.
    let pids: Vec<u32> = std::fs::read_dir("/proc")
        .ok()?
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .collect();

    let mut prefix_pids: HashMap<PathBuf, Vec<u32>> = HashMap::new();
    for &pid in &pids {
        if let Some(env) = read_environ(pid) {
            if let Some(prefix) = env.get("WINEPREFIX") {
                prefix_pids
                    .entry(PathBuf::from(prefix))
                    .or_default()
                    .push(pid);
            }
        }
    }

    for (bottle_dir, config) in &bottles {
        let matched = prefix_pids.get(bottle_dir);
        let Some(pids_for_bottle) = matched else {
            continue;
        };

        let mut all_pids = pids_for_bottle.clone();
        all_pids.sort_unstable();
        let pid = all_pids[0];

        // Try to match running exe basename against Programs entries.
        let exe_name = std::fs::read_link(format!("/proc/{}/exe", pid))
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_lowercase()));

        let display_name = exe_name
            .as_deref()
            .and_then(|exe_base| {
                config
                    .programs
                    .iter()
                    .filter(|(_, prog)| prog.is_active())
                    .find(|(_, prog)| {
                        prog.executable
                            .as_deref()
                            .map(|e| e.to_lowercase() == exe_base)
                            .unwrap_or(false)
                    })
                    .map(|(slug, prog)| prog.name.clone().unwrap_or_else(|| slug.clone()))
            })
            .unwrap_or_else(|| config.name.clone());

        let env = read_environ(pid).unwrap_or_default();
        let (graphics_api, _) = graphics_api_with_maps_fallback(&env, pid);
        let proton_version = proton_version_from_env(&env);
        let dxvk_version = dxvk_version_from_env(&env);
        return Some(Target {
            source: TargetSource::Bottles,
            display_name,
            pid,
            library_pid: pid,
            all_pids,
            steam_app_id: None,
            launcher: Some("Bottles".to_string()),
            graphics_api,
            proton_version,
            dxvk_version,
        });
    }

    None
}

// ── Target scanner (dispatcher + per-source helpers) ──────────────────────────

/// Try every detection source in order; return the first match.
/// B2.1 only knows Steam. Future WPs slot launcher-specific scanners into this
/// chain without restructuring callers.
/// Try every detection source in order; return the first match.
/// On Windows this is a stub returning None until a Windows-native scanner
/// is wired in (B3 follow-up: Steam registry + ETW game detection).
#[cfg(unix)]
pub fn scan_for_game(followed: Option<&Target>) -> Option<Target> {
    steam_or_launcher(scan_for_steam_game(followed), followed, || {
        scan_for_lutris_game()
            .or_else(scan_for_heroic_game)
            .or_else(scan_for_bottles_game)
    })
    // B2.7 (UserSpecified) is resolved at startup via resolve_user_target() in main.rs,
    // not polled here — user targets are pinned, not re-scanned every 5 s.
}

/// The game of Steam, else the one of another launcher. umu, which runs Proton for
/// Heroic and Lutris, can give their games a Steam app id. So a game that no Steam
/// library knows, or that began as a launcher's, is the launcher's as long as both
/// name one of the same processes.
#[cfg(unix)]
fn steam_or_launcher(
    steam: Option<Target>,
    followed: Option<&Target>,
    launcher: impl FnOnce() -> Option<Target>,
) -> Option<Target> {
    let Some(game) = steam else {
        return launcher();
    };
    let has_name = game.display_name != format!("App {}", game.steam_app_id.unwrap_or(0));
    if has_name && followed.is_none_or(|last| last.source == TargetSource::Steam) {
        return Some(game);
    }
    let is_same = |other: &Target| other.all_pids.iter().any(|p| game.all_pids.contains(p));
    launcher().filter(is_same).or(Some(game))
}

#[cfg(windows)]
pub fn scan_for_game(_followed: Option<&Target>) -> Option<Target> {
    crate::launchers_windows::scan_for_steam_game_windows()
        .or_else(crate::launchers_windows::scan_for_epic_game_windows)
        .or_else(crate::launchers_windows::scan_for_gog_game_windows)
}

#[cfg(not(any(unix, windows)))]
pub fn scan_for_game(_followed: Option<&Target>) -> Option<Target> {
    None
}

/// The app id whose first process has the lowest pid. A `HashMap` has no order
/// of its own: its first key can change from one scan to the next.
#[cfg(unix)]
fn lowest_pid_app_id(pids_by_appid: &HashMap<u32, Vec<u32>>) -> Option<u32> {
    pids_by_appid
        .iter()
        .min_by_key(|(_, pids)| pids.first().copied())
        .map(|(&app_id, _)| app_id)
}

/// Does this process run a program from the folder of a Steam game? For Wine's
/// loader that is the first word of the command line. Steam keeps its own tools
/// beside the games. Proton can show a library as drive S:, and Windows programs
/// can start each other by a name without a folder.
#[cfg(unix)]
fn is_from_game_folder(proc: &std::path::Path, pid: u32) -> bool {
    let dir = proc.join(pid.to_string());
    let exe = std::fs::read_link(dir.join("exe")).unwrap_or_default();
    let mut program = exe.to_string_lossy().to_lowercase();
    let name = program.rsplit('/').next().unwrap_or("");
    if name.starts_with("wine") {
        let command = std::fs::read(dir.join("cmdline")).unwrap_or_default();
        let first_word = command.split(|&b| b == 0).next().unwrap_or(&[]);
        program = String::from_utf8_lossy(first_word).to_lowercase();
        program = program.replace('\\', "/");
    }
    let tools = ["proton", "steamlinuxruntime", "steamworks shared"];
    let in_library = program
        .split_once("/steamapps/common/")
        .or_else(|| program.split_once("s:/common/"));
    match in_library {
        Some((_, path)) => !tools.iter().any(|tool| path.starts_with(tool)),
        None => program.ends_with(".exe") && !program.starts_with('/') && !program.contains(':'),
    }
}

/// The memory a process holds, in pages; 0 if it can't be read.
#[cfg(unix)]
fn resident_pages(proc: &std::path::Path, pid: u32) -> u64 {
    std::fs::read_to_string(proc.join(pid.to_string()).join("statm"))
        .ok()
        .and_then(|statm| statm.split_whitespace().nth(1)?.parse().ok())
        .unwrap_or(0)
}

/// Scan /proc for a running Steam game. Returns the best candidate or None.
#[cfg(unix)]
pub(crate) fn scan_for_steam_game(followed: Option<&Target>) -> Option<Target> {
    scan_for_steam_game_in(std::path::Path::new("/proc"), followed)
}

/// The scan of a given folder. `followed` is the game that the last scan found.
#[cfg(unix)]
fn scan_for_steam_game_in(proc: &std::path::Path, followed: Option<&Target>) -> Option<Target> {
    let mut pids: Vec<u32> = std::fs::read_dir(proc)
        .ok()?
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .collect();
    pids.sort_unstable(); // the order of /proc, in any other folder too

    let mut representative: Option<(u32, HashMap<String, String>)> = None;
    let mut all_pids_by_appid: HashMap<u32, Vec<u32>> = HashMap::new();

    for &pid in &pids {
        let env = match read_environ_in(proc, pid) {
            Some(e) => e,
            None => continue,
        };

        let app_id_str = env.get("SteamAppId").or_else(|| env.get("STEAM_APP_ID"));
        let app_id: u32 = match app_id_str.and_then(|s| s.trim().parse().ok()) {
            Some(id) if id != 0 => id,
            _ => continue,
        };

        all_pids_by_appid.entry(app_id).or_default().push(pid);

        // Pick first non-helper process as the representative for metadata.
        // Wine/Proton subprocesses are in all_pids for eBPF but bad sources of metadata.
        // Shell interpreters are also excluded: the rigsignal launcher's watcher
        // subshell inherits Steam env vars and would otherwise be misidentified
        // as the game, preventing correct game-exit detection.
        if representative.is_none() {
            let exe_path = std::fs::read_link(proc.join(pid.to_string()).join("exe"))
                .ok()
                .and_then(|p| Some(p.to_string_lossy().to_lowercase()))
                .unwrap_or_default();
            let skip_contains = ["proton", "wine", "steam", "reaper"];
            let skip_basename = [
                "sh", "bash", "dash", "zsh", "fish", "ksh", "python", "python3", "perl", "ruby",
                "node",
            ];
            let exe_basename = std::path::Path::new(&exe_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            if !skip_contains.iter().any(|w| exe_path.contains(w))
                && !skip_basename.contains(&exe_basename)
            {
                representative = Some((pid, env));
            }
        }
    }

    if all_pids_by_appid.is_empty() {
        return None;
    }

    // Resolve representative → (pid, env, app_id)
    let (pid, env, app_id) = if let Some((rep_pid, rep_env)) = representative {
        let app_id = rep_env
            .get("SteamAppId")
            .or_else(|| rep_env.get("STEAM_APP_ID"))
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0u32);
        (rep_pid, rep_env, app_id)
    } else {
        // All were helpers — the app id must not change from scan to scan.
        let app_id = lowest_pid_app_id(&all_pids_by_appid)?;
        let first_pid = all_pids_by_appid[&app_id][0];
        let env = read_environ_in(proc, first_pid).unwrap_or_default();
        (first_pid, env, app_id)
    };

    let name = game_name_from_appid(app_id).unwrap_or_else(|| format!("App {}", app_id));
    let (graphics_api, _uses_proton) = graphics_api_with_maps_fallback(&env, pid);
    let proton_version = proton_version_from_env(&env);
    let dxvk_version = dxvk_version_from_env(&env);
    let all_pids = all_pids_by_appid
        .get(&app_id)
        .cloned()
        .unwrap_or_else(|| vec![pid]);

    // Whose memory: the biggest program from the game's folder, the one measured
    // last counting double, else the process above. No start or end hangs on it.
    let programs: Vec<(u32, u64)> = all_pids
        .iter()
        .filter(|&&pid| is_from_game_folder(proc, pid))
        .map(|&pid| {
            let weight = 1 + u64::from(followed.is_some_and(|game| game.pid == pid));
            (pid, weight * resident_pages(proc, pid))
        })
        .collect();

    let mut target = Target::from_steam(
        name,
        app_id,
        pid,
        all_pids,
        graphics_api,
        proton_version,
        dxvk_version,
    );
    target.pid = crate::launchers_windows::choose_primary_pid(&programs).unwrap_or(pid);
    Some(target)
}

// ── User-specified target ──────────────────────────────────────────────────────

/// Resolve a user-specified target by PID or process name.
/// Called from main.rs at startup when --target-pid or --target-name is given.
/// Returns None if the process cannot be found; caller falls back to auto-detection.
///
/// PID mode: validates the PID exists, reads process metadata for a display name,
/// runs standard enrichment helpers on the process environ where available.
///
/// Name mode: scans processes for a process whose name or exe basename matches
/// case-insensitively; uses the first match as the PID and proceeds as PID mode.
pub fn resolve_user_target(
    pid_override: Option<u32>,
    name_override: Option<&str>,
) -> Option<Target> {
    let system = System::new_with_specifics(
        RefreshKind::nothing()
            .with_processes(ProcessRefreshKind::nothing().with_exe(UpdateKind::Always)),
    );

    let pid = match (pid_override, name_override) {
        (Some(p), _) => {
            if system.process(Pid::from_u32(p)).is_none() {
                tracing::warn!("--target-pid {}: process not found", p);
                return None;
            }
            p
        }
        (None, Some(name)) => {
            let wanted = name.to_lowercase();
            let found = system
                .processes()
                .iter()
                .find(|(_, process)| process_matches_name(process, &wanted))
                .map(|(pid, _)| pid.as_u32());
            match found {
                Some(p) => p,
                None => {
                    tracing::warn!("--target-name {:?}: no running process found", name);
                    return None;
                }
            }
        }
        (None, None) => return None,
    };

    let process = system.process(Pid::from_u32(pid))?;
    let display_name = process_display_name(process, pid);

    #[cfg(unix)]
    let (graphics_api, proton_version, dxvk_version) = {
        let env = read_environ(pid).unwrap_or_default();
        let (graphics_api, _) = graphics_api_with_maps_fallback(&env, pid);
        (
            graphics_api,
            proton_version_from_env(&env),
            dxvk_version_from_env(&env),
        )
    };
    #[cfg(windows)]
    let (graphics_api, proton_version, dxvk_version) =
        (crate::dllscan::graphics_api_from_maps(pid), None, None);
    #[cfg(not(any(unix, windows)))]
    let (graphics_api, proton_version, dxvk_version) = (None, None, None);

    Some(Target {
        source: TargetSource::UserSpecified,
        display_name,
        pid,
        library_pid: pid,
        all_pids: vec![pid],
        steam_app_id: None,
        launcher: Some("User-specified".to_string()),
        graphics_api,
        proton_version,
        dxvk_version,
    })
}

fn process_matches_name(process: &Process, wanted: &str) -> bool {
    let name = process.name().to_string_lossy().to_lowercase();
    if name == wanted {
        return true;
    }

    process
        .exe()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().to_lowercase() == wanted)
        .unwrap_or(false)
}

fn process_display_name(process: &Process, pid: u32) -> String {
    let name = process.name().to_string_lossy().trim().to_string();
    if !name.is_empty() {
        return name;
    }

    process
        .exe()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("pid-{}", pid))
}
