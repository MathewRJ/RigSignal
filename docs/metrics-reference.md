# Metrics Reference

RigSignal ships data to 12 metrics data streams plus one logs data stream. This
repository does not currently ship a `data_stream/*/fields/fields.yml` — that
schema is produced separately for the Elastic integration package submission
(see `docs/README.md`). The authoritative field definitions are the collector
source: `src/collectors/linux/*.rs`, `src/collectors/windows/*.rs`,
`src/main.rs` (session/summary), and `ebpf/rigsignal-ebpf/src/es_model.rs`
(eBPF streams). This document summarises the key fields per stream, kept in
sync with that source.

All streams use the ECS data stream naming convention:
- **Data stream name:** `metrics-rigsignal.<dataset>-default`
- **Index pattern (Kibana data view):** `metrics-rigsignal.*`

---

## Common fields — all streams

Every document includes these fields.

| Field | Type | Description |
|-------|------|-------------|
| `@timestamp` | date | Collection timestamp |
| `data_stream.type` | keyword | `metrics` or `logs` |
| `data_stream.dataset` | keyword | e.g. `rigsignal.cpu` |
| `data_stream.namespace` | keyword | `default` |
| `host.name` | keyword | Hostname |
| `rigsignal.session.id` | keyword | Session UUID, the same in all streams for one game session. The time after a game keeps its id, and the first game takes over the id of the time before it. The records of both times have no `rigsignal.game.name`: filter on that field to see the game alone (eBPF records never have it). |
| `rigsignal.session.agent_version` | keyword | Agent version string |
| `rigsignal.game.name` | keyword | Game title. Present only once a game target has been detected (absent on the initial session-start document). |
| `rigsignal.game.source` | keyword | `steam` \| `epic_games` \| `gog_galaxy` \| `lutris` \| `heroic` \| `bottles` \| `user_specified` \| `auto_detected` |
| `rigsignal.game.launcher` | keyword | Human-readable launcher (e.g. `Steam`, `Heroic — Epic`). Present only when detected. |
| `rigsignal.game.steam_app_id` | long | Steam App ID (present only when `source == steam`) |
| `rigsignal.game.graphics_api` | keyword | `vulkan` \| `dx12_via_vkd3d` \| `dx11_via_dxvk` \| `opengl` \| etc. Present only when detected. |

---

## `metrics-rigsignal.session-default`

One document on game start, updated on game end. The primary correlation anchor.

### Session identity

| Field | Type | Description |
|-------|------|-------------|
| `rigsignal.session.capture_source` | keyword | On the final summary, the sole source of its accumulated frame ticks: `mangohud`, `gamescope`, or `presentmon`. Omitted on agent-start and game-detected documents, which precede collection for those events. Also omitted when the summary has no frame ticks, mixed sources, or a frame tick with unknown provenance. |
| `rigsignal.session.label` | keyword | Auto-generated label: `<slug>-YYYYMMDD-N` for a game, `idle-YYYYMMDD-HHMMSS` for the time without one. Present only when a label has been assigned. |
| `rigsignal.session.label_source` | keyword | `auto` or `manual`. Always present. |
| `rigsignal.session.sequence_number` | long | Per-game-per-day counter (auto labels only). Present only when assigned. |
| `rigsignal.session.opt_in_public` | boolean | Whether anonymous data is shared publicly. Always present; currently hardcoded to `false` — opt-in public sharing is not yet implemented. |

A gap in frame ticks or a return of the same backend leaves the source label unchanged.

### Hardware snapshot

| Field | Type | Description |
|-------|------|-------------|
| `rigsignal.hardware.cpu.model` | keyword | CPU model string |
| `rigsignal.hardware.cpu.cores` | integer | Physical core count |
| `rigsignal.hardware.gpu.model` | keyword | GPU model string |
| `rigsignal.hardware.gpu.vendor` | keyword | `amd` \| `nvidia` \| `intel` |
| `rigsignal.hardware.gpu.vram_mb` | long | Total VRAM in MB |
| `rigsignal.hardware.gpu.driver_version` | keyword | Driver version |
| `rigsignal.hardware.gpu.mesa_version` | keyword | Mesa version (Linux) |
| `rigsignal.hardware.ram.total_mb` | long | Total system RAM. This is the one-time hardware-snapshot copy; the memory data stream also emits a per-tick `rigsignal.memory.total_mb` (see below) — the two describe the same physical RAM figure but are separate fields on separate streams. |

### Game context

| Field | Type | Description |
|-------|------|-------------|
| `rigsignal.compatibility.proton_version` | keyword | Proton version (e.g. `GE-Proton9-20`). Present only when detected (Linux/Proton titles). |
| `rigsignal.compatibility.dxvk_version` | keyword | DXVK version. Present only when detected. |

Note: a `rigsignal.compatibility.vkd3d_proton_version` field does not currently
exist in the agent — VKD3D-Proton version detection is not implemented. Do not
rely on this field; it was previously documented in error.

### Settings capture

| Field | Type | Description |
|-------|------|-------------|
| `rigsignal.settings.preset` | keyword | `low` \| `medium` \| `high` \| `ultra` \| `custom` \| `unknown` |
| `rigsignal.settings.upscaler.tech` | keyword | `dlss` \| `fsr` \| `xess` \| etc. (free text tech name from `--upscaler tech[:preset]`) |
| `rigsignal.settings.upscaler.preset` | keyword | `quality` \| `balanced` \| `performance` \| `ultra_performance` \| etc. (free text) |
| `rigsignal.settings.frame_gen.tech` | keyword | `dlss3` \| `fsr3` \| `afmf` \| `lossless-scaling` \| `none` |
| `rigsignal.settings.features_active` | keyword[] | Active features, comma-separated on the CLI: `ray_tracing`, `path_tracing`, `direct_storage`, etc. |
| `rigsignal.settings.render.resolution_output` | keyword | Output render resolution, e.g. `3440x1440` |
| `rigsignal.settings.render.vsync` | keyword | `off` \| `on` \| `adaptive` \| `fast` |
| `rigsignal.settings.source` | keyword | `manual` (CLI flags or `[session.settings]` in the config file) \| `profile` (a game profile) \| `auto_detected` (upscaler and frame generation only, from the libraries a game has loaded; on Linux the agent mostly doesn't look into the game's own process yet). If several add to one record, the first of these is named. |
| `rigsignal.settings.confidence` | keyword | `high` with `manual`, else `medium`. |
| `rigsignal.settings.notes` | keyword | Free-text user notes |

`rigsignal.settings.*` is in a session document only if one of these three
supplied something. The flags are `--preset`, `--upscaler`, `--frame-gen`,
`--features`, `--resolution`, `--vsync` and `--notes`.

Migration note: documents with a scalar `rigsignal.settings.frame_gen` predate
RigSignal 0.2.3. From 0.2.3 onward, the field is an object with the technology at
`rigsignal.settings.frame_gen.tech`; reindex affected historical documents into a
new index or roll over to a new backing index before mixing both shapes in one data
stream.

### Session summary (updated on game exit)

The session template maps `rigsignal.summary.fps_coverage_s` as a `long` gauge
in seconds.

| Field | Type | Description |
|-------|------|-------------|
| `rigsignal.summary.ended` | boolean | `true` on session-end document. Always present on the summary doc. |
| `rigsignal.summary.duration_s` | long | Total session duration in seconds. Always present. On Linux the session of a Steam game lasts until no process with the game's app id is left, or until the agent tells another game (see below): a helper program left over after the game keeps it open, and a game that restarts itself, or is started again within one scan or beside such a helper, stays one session. It counts from the scan that finds the game; in a run of the agent without any game, from the agent's start. Through agent 0.4.0 it counted from the start of the agent or the end of the game before, so the idle time before a game was in it. (Not `duration_secs` — corrected from a prior version of this doc.) |
| `rigsignal.summary.fps_coverage_s` | long | Seconds of the session that the frame readings stand for; the coverage denominator for `total_frames`. A MangoHud or PresentMon tick counts for the time its frames took, without freezes, or as one second if it is read the old way. A Gamescope report counts for the time since the report before it (see the frame stream). Through agent 0.4.0 every tick counted as one second. Always present: `0` when no FPS samples were captured, otherwise at least `1`. |
| `rigsignal.summary.stutter_count` | long | Sum of the per-tick stutter counts. Absent when no tick supplied a count (always with Gamescope, and in a session without frame ticks), and when the frames came from both MangoHud and Gamescope. The definition of a MangoHud stutter changes with the agent version as described under the frame stream. |
| `rigsignal.summary.frametime_over_cutoff_count` | long | Number of frames over 0.2 seconds, freezes too: the sum of the MangoHud and PresentMon ticks’ counts. Zero means at least one tick supplied a count and every supplied count was zero. Absent when the session supplied no counts. |
| `rigsignal.summary.frametime_over_cutoff_max_ms` | double | The longest frame over 0.2 seconds, in milliseconds, across all MangoHud and PresentMon ticks. Present only when a tick supplied a maximum. |
| `rigsignal.summary.avg_fps` | float | Average FPS over the session: its frames divided by the seconds that the frame readings stand for, so a slow Gamescope report counts for longer than a fast one. A frame over one second is in neither with MangoHud and PresentMon. Through agent 0.4.0 every reading counted alike, so older sessions can't be compared fairly. Present only when `fps_coverage_s > 0`. (Not `fps_avg` — corrected from a prior version of this doc.) |
| `rigsignal.summary.low_1pct_fps` | long | 1% low FPS over session. With Gamescope it is the low of averages over 300 frames each, which hides single slow frames. Present only when `fps_coverage_s > 0`. (Not `fps_1pct_low` — corrected from a prior version of this doc.) |
| `rigsignal.summary.total_frames` | long | Frames in the seconds that `fps_coverage_s` counts: the frames of each MangoHud or PresentMon tick without freezes (its `avg_1s` if it is read the old way), and each Gamescope report’s FPS times its seconds; not session duration × average FPS. Present only when `fps_coverage_s > 0`. |
| `rigsignal.summary.p99_frametime_ms` | float | 99th-percentile frametime in ms over the session. Present only when frametime samples were captured. |
| `rigsignal.summary.peak_gpu_temp_c` | float | Peak GPU temperature observed during the session. Present only when GPU temperature data was available. |
| `rigsignal.summary.peak_cpu_temp_c` | float | Peak CPU temperature observed during the session. Present only when CPU temperature data was available. |
| `rigsignal.summary.peak_gpu_power_w` | float | Peak GPU power draw observed during the session. Present only when GPU power data was available. |
| `rigsignal.summary.bottleneck_dominant` | keyword | `gpu` \| `cpu` \| `balanced`, the most common per-tick bottleneck classification (GPU util > 90% vs CPU util > 90%). Present only when at least one tick had both GPU and CPU utilisation data. |

Of several Steam app ids that run at once, the agent on Linux tells one: that of
the process with the lowest pid that is no known helper, else that of the lowest
pid. Whatever runs from a path with `steam`, `proton`, `wine` or `reaper` in it, the
games among them, counts as a helper here, as do shells and script interpreters called
by their plain names. Agent 0.4.0 chose the same way. So it can happen that a game
beside SteamVR, beside a second game or beside programs left over from another one is
not recorded, or ends another game's session. Memory and page faults are read from the
biggest program in the folder of the game that is told.

Note: a session-level `rigsignal.summary.fps_01pct_low` (0.1% low) field does
not currently exist — only the 1% low is aggregated into the summary. The
per-tick 0.1% low is available on the frame stream as `rigsignal.fps.low_01pct`
(see below). This row was previously documented in error and has been removed.

---

## `metrics-rigsignal.cpu-default`

| Field | Type | Unit | Description |
|-------|------|------|-------------|
| `rigsignal.cpu.total_utilisation_pct` | float | % | Total CPU utilisation across all cores. Always present. |
| `rigsignal.cpu.per_core` | float[] | % | Per-core utilisation. Always present (may be empty on the very first tick). |
| `rigsignal.cpu.boost_state` | boolean | — | Boost/turbo active. Always present. On Windows this is currently hardcoded `true` (no cross-vendor boost-state API without a vendor SDK); on Linux it reads the AMD boost sysfs toggle or Intel `no_turbo`. |
| `rigsignal.cpu.clock_mhz_avg` | long | MHz | Average clock across cores. Present only when readable (sysfs `scaling_cur_freq` on Linux, a PDH frequency counter on Windows). |
| `rigsignal.cpu.temperature_c` | float | °C | Package/die temperature. Present only when readable (Linux: k10temp/coretemp hwmon; Windows: WMI thermal zone, which is frequently ambient/ACPI rather than true die temperature). |
| `rigsignal.cpu.power_w` | float | W | Package power (Intel RAPL only, Linux). Absent on AMD and on Windows. |
| `rigsignal.cpu.governor` | keyword | — | cpufreq scaling governor, e.g. `performance`, `schedutil` (Linux only; not emitted on Windows). |
| `rigsignal.cpu.game_utilisation_pct` | float | % | Process-scoped CPU utilisation. **Not currently emitted on either platform** — documented as a known parity gap in the collector source (`TODO(C.1-game-util)`); requires ETW kernel callbacks or a Job Object on Windows, and is not yet wired on Linux either. Do not rely on this field being present.

---

## `metrics-rigsignal.gpu-default`

Linux GPU metrics currently support AMD only (`/sys/class/drm` cards are
filtered to PCI vendor `0x1002`); there is no NVIDIA or Intel GPU collector on
Linux yet. Windows GPU metrics use PDH + DXGI + WMI and are vendor-agnostic
but expose fewer fields than the Linux/AMD path.

| Field | Type | Unit | Description |
|-------|------|------|-------------|
| `rigsignal.gpu.utilisation_pct` | float | % | Core utilisation (`gpu_busy_percent` on Linux/AMD; PDH 3D engine counter on Windows). Present when readable. |
| `rigsignal.gpu.memory_used_mb` | long | MB | VRAM in use. Present when readable. |
| `rigsignal.gpu.memory_total_mb` | long | MB | Total VRAM. Present when readable. |
| `rigsignal.gpu.temperature_c` | float | °C | Edge/die temperature. Present when readable. |
| `rigsignal.gpu.temp_source` | keyword | — | Temperature data source: `hwmon` (Linux) \| `wmi_acpi` (Windows). Present alongside `temperature_c`. |
| `rigsignal.gpu.clock_mhz` | long | MHz | Current core clock, from the active `pp_dpm_sclk` P-state marker. Linux/AMD only; not emitted on Windows. |
| `rigsignal.gpu.hotspot_c` | float | °C | Hotspot/junction temperature. Linux/AMD only (hwmon `temp2_input`); not emitted on Windows. |
| `rigsignal.gpu.memory_temperature_c` | float | °C | VRAM temperature. Linux/AMD only (hwmon `temp3_input`); not emitted on Windows. |
| `rigsignal.gpu.power_w` | float | W | Board power draw. Linux/AMD only (hwmon `power1_average`); not emitted on Windows. |
| `rigsignal.gpu.fan_speed_rpm` | long | RPM | Fan speed in RPM. Linux/AMD only; present whenever the fan sensor is readable. |
| `rigsignal.gpu.fan_pct` | float | % | Fan speed as a percentage of max RPM. Linux/AMD only; present only when both `fan_speed_rpm` and a nonzero `fan1_max` are readable. |

Note: a `rigsignal.gpu.voltage` field does not currently exist — no collector
on either platform reads GPU core voltage. This row was previously documented
in error and has been removed.

---

## `metrics-rigsignal.memory-default`

The Linux and Windows memory collectors emit different field sets from
different OS memory APIs; they are not a 1:1 match. Both always include
`total_mb`.

### Fields common to both platforms

| Field | Type | Unit | Description |
|-------|------|------|-------------|
| `rigsignal.memory.total_mb` | long | MB | Total system RAM. Always present. This is the per-tick figure; the session stream also carries a one-time `rigsignal.hardware.ram.total_mb` snapshot (see above) describing the same physical RAM. |
| `rigsignal.memory.game_rss_mb` | long | MB | Game process resident set size (Linux: `/proc/<pid>/status` VmRSS; Windows: `GetProcessMemoryInfo` working-set size). Present only while a game is being monitored. |

### Linux-only fields (`/proc/meminfo`, `/proc/<pid>/status`, `/proc/<pid>/stat`)

| Field | Type | Unit | Description |
|-------|------|------|-------------|
| `rigsignal.memory.system_used_mb` | long | MB | `MemTotal - MemAvailable`. Always present. |
| `rigsignal.memory.page_cache_mb` | long | MB | `Cached` from `/proc/meminfo`. Always present. |
| `rigsignal.memory.shared_mb` | long | MB | `Shmem` from `/proc/meminfo`. Always present. |
| `rigsignal.memory.swap_used_mb` | long | MB | `SwapTotal - SwapFree`. Always present. |
| `rigsignal.memory.virtual_mb` | long | MB | Game process virtual memory size (`VmSize`). Present only while a game is being monitored. |
| `rigsignal.memory.page_faults_major` | long | — | Major page faults (read from disk) of the game process since it began: `majflt` in `/proc/<pid>/stat`. Through agent 0.4.0 this field held `minflt`. Present only while a game is being monitored. |
| `rigsignal.memory.page_faults_minor` | long | — | Minor page faults of the game process since it began: `minflt` in `/proc/<pid>/stat`. Through agent 0.4.0 this field held `majflt`. Present only while a game is being monitored. |

### Windows-only fields (`GlobalMemoryStatusEx`)

| Field | Type | Unit | Description |
|-------|------|------|-------------|
| `rigsignal.memory.used_mb` | long | MB | `total_mb - available_mb`. Always present. |
| `rigsignal.memory.available_mb` | long | MB | Available physical RAM (`ullAvailPhys`). Always present. |
| `rigsignal.memory.used_pct` | float | % | `used_mb / total_mb * 100`, rounded to 1 decimal. Always present. |

Note: `used_mb`, `available_mb`, and `used_pct` are Windows-only — the Linux
collector does not emit them (it emits `system_used_mb` etc. instead, above).
This doc previously implied a single unified field set; it was wrong.

---

## `metrics-rigsignal.frame-default`

Fields are under `rigsignal.fps.*` (not `rigsignal.frame.*`) to match the Linux MangoHud collector naming. On Linux, one of two collectors is active: the Gamescope stats-pipe collector (SteamOS, or any Gamescope session — always overrides MangoHud CSV logging) or the MangoHud CSV collector (used when no Gamescope stats pipe is present). Windows uses a PresentMon-backed collector. All three emit the same `rigsignal.fps.*` field names, but with the caveats noted below.

| Field | Type | Unit | Description |
|-------|------|------|-------------|
| `rigsignal.session.capture_source` | keyword | — | `mangohud`, `gamescope`, or `presentmon`. |
| `rigsignal.fps.current` | integer | fps | FPS of the most recent frame sample in the tick window. With MangoHud and PresentMon a freeze is left out. Absent in a tick with nothing but a freeze. |
| `rigsignal.fps.avg_1s` | float | fps | Average FPS of the tick: its frames divided by the time they took, without freezes (see below). Absent in a tick with nothing but a freeze. |
| `rigsignal.fps.low_1pct` | integer | fps | 1% low FPS (sorted-ascending percentile over the tick window; with PresentMon over the last 120 frames, freezes left out). Absent in a tick with nothing but a freeze. |
| `rigsignal.fps.low_01pct` | integer | fps | 0.1% low FPS, over the same frames as the 1% low. Absent in a tick with nothing but a freeze. |
| `rigsignal.fps.frametime_ms` | float | ms | Mean frame time. Present only when frametime data is available for the tick. **Gamescope path only:** this value is a sample-derived approximation computed as `1000 / fps` for each sample, not a per-frame measurement — it is coarser than the MangoHud and PresentMon paths, which read frametimes directly. |
| `rigsignal.fps.frametime_variance` | float | ms² | Frame time variance. Present only on the MangoHud (Linux) and PresentMon (Windows) paths — **not emitted on the Gamescope stats-pipe path**, which does not compute variance. |
| `rigsignal.fps.stutter_count` | integer | — | On MangoHud, count eligible timings strictly greater than twice the mean of all eligible timings in the tick, including long samples in both the mean and the comparison. PresentMon retains its twice-tick-mean definition. A freeze is in neither. On these two paths zero is also emitted when timing is unavailable. Absent in a tick with nothing but a freeze. **Not emitted on the Gamescope path**, whose reports show no single frame. |
| `rigsignal.fps.frametime_sample_count` | long | samples | Number of eligible timing samples parsed this tick, including samples above the cutoff and freezes. Present when at least one qualifies. With PresentMon only if the average goes by frames and time. |
| `rigsignal.fps.frametime_cutoff_ms` | double | ms | Cutoff applied to these samples (currently 200 ms). Present with the sample count. |
| `rigsignal.fps.frametime_over_cutoff_count` | long | samples | Count of eligible samples strictly above the cutoff, freezes too. Present with the sample count, including zero. A PresentMon tick that is read the old way counts only the freezes that fit the clock, and has the field only if there is one. If the swap chain changes or isn't named (see below), it counts none. |
| `rigsignal.fps.frametime_over_cutoff_max_ms` | double | ms | Longest eligible sample strictly above the cutoff. Present when the over-cutoff count is positive. |

**What the average means.** From agent 0.5.0 on, `avg_1s` with MangoHud and
PresentMon is the number of frames divided by the time these frames took, if the timing
check below accepts the tick. Nine frames of 12 ms and one of 60 ms are 59.5 FPS.
Through 0.4.0 it was 76.7 on Linux, the mean of the FPS of the single frames. On
Windows it was the average of the last 120 frames.

**Freezes stand in a place of their own.** A frame that took more than one second is a
freeze. It is in no average, no low, no stutter count and no mean frame time. If it fits
the log's clock, it is counted in `frametime_over_cutoff_count`, and its length can be
read in `frametime_over_cutoff_max_ms`. A frame of exactly one second still counts as
play. No table in the dashboards shows these two fields yet.

**When a tick is read the old way.** The new average needs a row for every frame. So the
timing check compares the frame times with the clock in the log, MangoHud's `elapsed` or
PresentMon's `TimeInMs`. If the timing check rejects a tick, the average is worked out
as in 0.4.0, but without freezes. So it is if the log has no such column, or if the
first rows found in a log span more than ten seconds. The tick then counts as one
second, and nothing in the record says so. Missing rows or a `log_interval` that you set
for MangoHud can make the check reject a tick, but some gaps pass it. One very short
frame that is missing isn't noticed. On Windows a tick is also read the old way if its
rows and the row before them, if there is one, don't all name the same swap chain
(`SwapChainAddress`). Then no freeze is counted.

**A freeze can be missing** if it is the first thing in a log, if it never ends, or if its
row doesn't fit the clock. None is counted either in first rows that span more than ten
seconds, or on Windows in a tick with more than one swap chain.

**Old and new evenings can't be compared fairly.** Old figures stay as they are.
`rigsignal.session.agent_version` tells the release series, not how a single tick was
read.

An eligible MangoHud timing sample has finite FPS of at least 1 and a finite,
positive frametime of up to one second. A freeze counts whatever FPS its row has.
Missing rows and ticks with no eligible timings provide no over-cutoff measurement.
Gamescope omits these four sample and cutoff fields, and a freeze can still lower its
average.

Gamescope reports once per 300 frames (read in its source code): the average FPS
since its last report, and the game in focus. A tick has a frame document only when
such a report came in, about every 2.5 seconds at 120 FPS, and its `current`, `avg_1s`, `low_1pct`
and `low_01pct` are that average. In the summary a report counts for the time
since the report before it, whichever game had the focus then, and the first one
for the time since the agent opened the pipe. A report below 1 FPS, as after a
pause of more than five minutes, is dropped together with its time. So is one that
stands for more than 20 seconds at less than a fifth of the FPS of the game's last
report: another picture was in front, or the game paused. At most 300 frames of
the game are lost with it. A short real scene below 15 FPS can be taken for that
and is then missing from the average and the low. A shorter or livelier interruption
counts as the game's time. The frames after the last report of a game are not
counted. Through agent 0.4.0 a tick with reports counted as one second, and Gamescope
sessions had a `stutter_count` of 0.

The MangoHud reader begins where the logs stand when the agent starts, and again
when Gamescope is no longer read. Older rows give no reading. A log made later is
read from its first row, and a log left for a newer one is read on from where it
was left. All rows that a tick finds make one reading. The first rows of a log found
late, or of an old log that is copied or saved anew into the folder, count as one
second if they span more than ten seconds.

The MangoHud reader waits for a newline across reads and flushes an unterminated
tail once on a log switch or after 10 seconds without growth. A writer that
pauses mid-number for that long can leave a syntactically valid partial value.
A zero count describes the samples parsed during that tick.

MangoHud still uses timings at or below 200 ms for `frametime_ms` and
`frametime_variance`. The revised stutter calculation includes eligible long
samples of up to one second in its mean. Through agent 0.3.5, it excluded them and used only the
twice-mean rule. Segment historical stutter comparisons by collection path
and `rigsignal.session.agent_version`.

Note: a `rigsignal.fps.stutter_detected` boolean field and a per-tick
`rigsignal.performance.bottleneck` field do not currently exist in any
collector — only `rigsignal.summary.bottleneck_dominant` (session-summary,
end of session) exists for bottleneck classification. Both rows were
previously documented in error and have been removed; use `stutter_count > 0`
and `rigsignal.summary.bottleneck_dominant` respectively.

---

## `metrics-rigsignal.storage-default`

The Linux and Windows storage collectors emit substantially different field
sets. Windows currently emits only the two aggregate throughput fields;
Linux emits a much richer set (I/O latency, queue depth, merge rates) derived
from `/proc/diskstats`.

### Linux (`/proc/diskstats` delta, per selected device)

| Field | Type | Unit | Description |
|-------|------|------|-------------|
| `rigsignal.storage.read_mbps` | float | MB/s | Read throughput, 2 dp. Always present once a second delta sample exists. |
| `rigsignal.storage.write_mbps` | float | MB/s | Write throughput, 2 dp. Always present once a second delta sample exists. |
| `rigsignal.storage.read_iops` | long | IOPS | Read I/Os per second (truncated). Always present. |
| `rigsignal.storage.write_iops` | long | IOPS | Write I/Os per second (truncated). Always present. |
| `rigsignal.storage.io_latency_read_us.avg` | long | µs | Average read latency this tick. Always present (`0` when no reads occurred). |
| `rigsignal.storage.io_latency_write_us.avg` | long | µs | Average write latency this tick. Always present (`0` when no writes occurred). |
| `rigsignal.storage.queue_depth_current` | long | — | I/Os currently in progress (instantaneous). Always present. |
| `rigsignal.storage.io_wait_pct` | float | % | Percentage of the tick window the drive was busy, 1 dp, capped at 100. Always present. |
| `rigsignal.storage.merged_reads` | long | ops/s | Merged read operations per second (truncated). Always present. |
| `rigsignal.storage.merged_writes` | long | ops/s | Merged write operations per second (truncated). Always present. |

These figures are for the partition that holds the Steam folder in your home
directory. A game on an SD card or a second drive is not measured, nor is a Steam
folder that is a link to another place. If that partition is encrypted or on LVM, or
if there is no Steam folder, they are for the first drive that Linux lists.

### Windows (PDH `\PhysicalDisk(_Total)`, aggregate across all physical disks)

| Field | Type | Unit | Description |
|-------|------|------|-------------|
| `rigsignal.storage.read_bytes_per_sec` | long | B/s | Aggregate read throughput across all physical disks. Always present once PDH initialises. |
| `rigsignal.storage.write_bytes_per_sec` | long | B/s | Aggregate write throughput across all physical disks. Always present once PDH initialises. |

Game-scoped (per-process) storage I/O is not implemented on either platform;
it would require ETW kernel-level IO tracing on Windows or an equivalent
eBPF/bio approach on Linux (the latter exists separately in the eBPF `bio`
probe — see the eBPF section below).

---

## `metrics-rigsignal.network-default`

As with storage, Linux and Windows emit different field sets. Both are
aggregate across the primary network interface, not per-process.

### Linux (`/proc/net/dev` + `/proc/net/snmp` delta, primary interface only)

| Field | Type | Unit | Description |
|-------|------|------|-------------|
| `rigsignal.network.rx_mbps` | float | MB/s | Receive throughput, 3 dp. Always present once a second delta sample exists. |
| `rigsignal.network.tx_mbps` | float | MB/s | Transmit throughput, 3 dp. Always present. |
| `rigsignal.network.rx_packets_per_sec` | float | pkt/s | Receive packet rate, 1 dp. Always present. |
| `rigsignal.network.tx_packets_per_sec` | float | pkt/s | Transmit packet rate, 1 dp. Always present. |
| `rigsignal.network.tcp_retransmits_per_sec` | float | retrans/s | TCP retransmit rate, 2 dp, system-wide (not scoped to the game connection). Always present. |
| `rigsignal.network.bandwidth_utilisation_mbps` | float | MB/s | `rx_mbps + tx_mbps`, 3 dp. Always present. |
| `rigsignal.network.connection_type` | keyword | — | `wifi` or `ethernet`, inferred from the interface name prefix. Always present. |
| `rigsignal.network.interface` | keyword | — | Selected interface name, e.g. `enp14s0`. The interface with the highest cumulative received bytes is chosen as primary. Always present. |

### Windows (PDH `\Network Interface(*)`, summed across non-tunnel/non-loopback adapters)

| Field | Type | Unit | Description |
|-------|------|------|-------------|
| `rigsignal.network.bytes_sent_per_sec` | long | B/s | Aggregate upload throughput across all real network interfaces. Always present once PDH initialises. |
| `rigsignal.network.bytes_recv_per_sec` | long | B/s | Aggregate download throughput across all real network interfaces. Always present once PDH initialises. |

---

## `metrics-rigsignal.audio-default`

| Field | Type | Description |
|-------|------|-------------|
| `rigsignal.audio.backend` | keyword | `pipewire` \| `pulseaudio` \| `alsa` \| `unknown` (Linux) \| `wasapi` (Windows). Always present. |
| `rigsignal.audio.latency_ms` | float | Configured PipeWire scheduling latency in ms, 2 dp, calculated from effective quantum and rate from `pw-metadata`. It is not observed, sink-driver, round-trip, or stream latency. |
| `rigsignal.audio.quantum` | long | Effective PipeWire scheduling quantum in frames, from `pw-metadata`. PipeWire only, present when parseable. |
| `rigsignal.audio.sample_rate_hz` | long | Effective PipeWire clock rate from `pw-metadata`, or PulseAudio server rate on that backend. Present when parseable; absent on Windows. |
| `rigsignal.audio.sink_name` | keyword | Default PipeWire sink name. PipeWire only, present when parseable. Added in 0.2.3 (audio enrichment). |
| `rigsignal.audio.card_profile` | keyword | Default sink's active device profile. PipeWire only, present when parseable. Added in 0.2.3. |
| `rigsignal.audio.channels` | long | Default sink channel count. PipeWire only, present when parseable. Added in 0.2.3. |
| `rigsignal.audio.sample_format` | keyword | Default sink sample format (e.g. `s16le`, `f32le`). PipeWire only, present when parseable. Added in 0.2.3. |
| `rigsignal.audio.driver_latency_ms` | float | Default sink's actual driver latency, 2 dp. PipeWire only, present when parseable. Added in 0.2.3. |

Note: parsing of the PipeWire "Sample Specification" line is atomic — if the
channel count segment fails to parse, `sample_format` is omitted for that
tick. PipeWire's `sample_rate_hz` instead comes from `pw-metadata`.

---

## `metrics-rigsignal.stream_client-default`

Client-observer metrics for Steam Remote Play on Linux. These documents are
emitted only while the client process is eligible. They include game/session
context only when a local game is active; otherwise those groups are omitted.

| Field | Type | Unit | Description |
|-------|------|------|-------------|
| `rigsignal.stream.client.video_busy_pct` | float | % | 0–100 GPU video-engine busy percentage during the monotonic sample interval. This is a saturation proxy, not a decode-drop counter. |
| `rigsignal.stream.client.video_engine` | keyword | — | Source engine label: `dec`, `enc`, or `dec+enc`. Present only with `video_busy_pct`. |
| `rigsignal.stream.client.gfx_busy_pct` | float | % | 0–100 DRM gfx-engine busy percentage during the monotonic sample interval. |

---

## `metrics-rigsignal.power-default`

| Field | Type | Description |
|-------|------|-------------|
| `rigsignal.power.ac_connected` | boolean | AC power connected. Present when the platform reports a definite state (absent on desktops with no battery on Windows if the state is unknown; Linux checks `/sys/class/power_supply/AC*` or `ADP*`). |
| `rigsignal.power.battery_pct` | float | Battery charge percentage. Absent on desktops with no battery on either platform. |
| `rigsignal.power.battery_rate_w` | float | Battery discharge rate in W, 2 dp. Absent while the battery's `status` says `Charging`; through agent 0.4.0 the charging power stood here then. Linux only (reads `power_supply` current/voltage); not emitted on Windows (would require WMI `Win32_Battery` polling or `DeviceIoControl`, not yet implemented). |
| `rigsignal.power.tdp_current_w` | float | AMD GPU power cap in W, 1 dp (e.g. `330.0` on an RX 9070 XT). Linux/AMD only; not emitted on Windows. |
| `rigsignal.power.profile` | keyword | ACPI `platform_profile` string, e.g. `balanced`. Linux only; not emitted on Windows. |

The collector returns no document at all when no power sources are available
on the host (e.g. a VM with no battery and no AMD GPU hwmon) — this should not
occur on target gaming hardware.

---

## `metrics-rigsignal.ebpf-default`

eBPF kernel-level metrics from the companion `rigsignal-ebpf` daemon.
Correlated to session via `rigsignal.session.id`. Only one probe-specific
payload group is populated per document (selected by the `rigsignal.ebpf.probe`
discriminant); the rest are absent.

No release since 0.3.4 contains the daemon: this stream and `ebpf_thread` are
filled only if the eBPF daemon is installed (see [the eBPF guide](ebpf.md)).

Key field groups: `rigsignal.ebpf.runqueue.*` (scheduler runqueue latency),
`rigsignal.ebpf.migration.*` (CPU migrations), `rigsignal.ebpf.gpu_sched.*`,
`rigsignal.ebpf.gpu_fence.*`, `rigsignal.ebpf.gpu_submit.*` (GPU
scheduling latency, fence latency and submit count — three separate groups, not one combined
`gpu.*` group), `rigsignal.ebpf.futex.*`, `rigsignal.ebpf.irq.*`,
`rigsignal.ebpf.bio.*` (block I/O), `rigsignal.ebpf.mem.*` (memory pressure),
`rigsignal.ebpf.vfs.*`, and `rigsignal.ebpf.stutter.*` (cross-probe stutter
correlation — emitted when ≥2 subsystems spike in the same 1-second window).

`rigsignal.ebpf.gpu_sched.*` supports the legacy GPU-scheduler tracepoint
names found on Valve 6.16-era kernels. Shipped in 0.2.4, attach-time format
parsing selects the compatible `drm_sched_job`/`drm_run_job` name variants
when the `drm_sched_job_queue`/`drm_sched_job_run` tracepoints are absent.

The field definitions live in `ebpf/rigsignal-ebpf/src/es_model.rs`
(`EbpfPayload` and its snapshot structs); there is no separate `fields.yml`
for this stream in the current repository.

---

## `metrics-rigsignal.ebpf_thread-default`

Per-thread scheduler metrics from the companion `rigsignal-ebpf` daemon.
Each document represents one top-ranked game thread in a 1-second scheduler window.
A thread that a running game starts can be missing for up to 30 seconds; for a native
Steam game with the launch option it was 5 in agent 0.4.0.

| Field | Type | Description |
|-------|------|-------------|
| `rigsignal.ebpf_thread.comm` | keyword | Thread name (`comm`) |
| `rigsignal.ebpf_thread.tid` | long | Thread ID |
| `rigsignal.ebpf_thread.rank` | integer | Rank by switch count within the window |
| `rigsignal.ebpf_thread.runqueue_min_us` | double | Minimum runqueue latency for the thread |
| `rigsignal.ebpf_thread.runqueue_max_us` | double | Maximum runqueue latency for the thread |
| `rigsignal.ebpf_thread.runqueue_avg_us` | double | Mean runqueue latency for the thread |
| `rigsignal.ebpf_thread.switch_count` | long | Context switches for the thread |
| `rigsignal.ebpf_thread.migration_count` | long | CPU migrations for the thread |

Note: the per-TID `GAME_PIDS` scheduler filter map holds up to 1024 entries
(raised from 256 in 0.2.3); games that spawn more threads than that will
silently drop the excess TIDs from this stream (with a warning logged),
rather than crashing.

---

## `logs-rigsignal.events-default`

Steam Remote Play connection transitions are emitted from the client log. They
carry local game/session context only when a local game is active; otherwise
those groups are omitted.

| Field | Type | Description |
|-------|------|-------------|
| `rigsignal.event.kind` | keyword | Event type: `shader_compile`, `save`, `crash`, etc. |
| `rigsignal.event.severity` | keyword | `info` \| `warning` \| `error` |
| `message` | text | Human-readable event description |
| `rigsignal.stream.client.event` | keyword | Remote Play transition: `connected` or `disconnected`. |
| `rigsignal.stream.client.transport` | keyword | Parsed connection transport: `direct`, `relay`, or `unknown`; omitted when Steam supplies no `via` phrase. |
| `rigsignal.stream.client.peer.id` | keyword | Steam peer/device identifier. |
| `rigsignal.stream.client.peer.name` | keyword | Peer-selected hostname. |

### Privacy boundary

`rigsignal.stream.client.peer.id` and `rigsignal.stream.client.peer.name` are
privacy-sensitive, local-only fields. Do not export their raw values. They do
not belong under `host.*` or `user.*`; a future export feature must define the
sanitization, opt-in, and retention policy first.
