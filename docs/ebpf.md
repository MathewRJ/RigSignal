# eBPF Deep Telemetry Guide

> **STATUS:** eBPF is not shipped since 0.3.4 (owner ruling 2026-08-26; N1 SCOPE contradiction unresolved; re-enable pre-registered in the Workflow hub stub). The capability contradiction between :9 (`CAP_BPF` + `CAP_PERFMON`, or root) and :30 (also `CAP_SYS_ADMIN` + `CAP_DAC_READ_SEARCH`) is RECORDED; resolution is deferred to the re-enable design.

eBPF is not part of any release since 0.3.4.

RigSignal's eBPF probes trace kernel-level behaviour to answer the question that FPS counters can't: *why* did performance drop?

The agent does not run the probes. A program of its own does, the daemon `rigsignal-ebpf`: it loads them into the kernel and sends its figures to Elasticsearch itself. It needs the agent beside it, because the agent finds the game and writes it to `/tmp/rigsignal/session.json`, where the daemon reads it.

`rigsignal start` and `rigsignal stop` try to start and stop the daemon too, and `rigsignal status` shows whether it runs. `rigsignal run` neither starts nor stops it.

## Requirements

- Linux kernel 5.8 or newer
- BTF (BPF Type Format) enabled — check with `ls /sys/kernel/btf/vmlinux`
- CAP_BPF + CAP_PERFMON capabilities, or root

Most modern gaming distros (SteamOS 3.5+, Fedora 38+, Ubuntu 22.04+, Arch) meet these requirements out of the box.

## Enabling eBPF

No release since 0.3.4 contains the daemon, its probe file or its service, and the installer does not set them up. The three options are for a daemon that you have built and installed yourself.

A daemon that an installer before 0.3.4 put on your PC stays there; newer installers neither update nor remove it.

### Option 1: System service

The system service `rigsignal-ebpf` runs the daemon with the required capabilities. The unit file for a daemon you build yourself, `packaging/systemd/rigsignal-ebpf.user-install.service` in the source, expects the program in `/usr/local/bin/` and the probe file in `/usr/local/lib/rigsignal/`:

```bash
sudo systemctl enable --now rigsignal-ebpf
```

It takes the server and the API key from `/etc/rigsignal/rigsignal.toml`; `rigsignal setup` writes that file if it finds the daemon installed. There is no switch to set: neither the agent nor the daemon reads `ebpf` under `[collection]`.

### Option 2: Capabilities on the binary

If you prefer not to run as root:

```bash
sudo setcap 'cap_bpf,cap_perfmon,cap_sys_admin,cap_dac_read_search+ep' /usr/local/bin/rigsignal-ebpf
```

Then run the daemon as your own user, beside the agent:

```bash
env -u XDG_RUNTIME_DIR rigsignal-ebpf --config ~/.config/rigsignal/rigsignal.toml \
    --probe-path /usr/local/lib/rigsignal/rigsignal-ebpf-probes
```

With `XDG_RUNTIME_DIR` set, the daemon would look for the agent's `session.json` in that folder, where the agent does not write it. Depending on how you installed it, the program may be in `/usr/bin/`, and the probe file in `/usr/lib/rigsignal/`.

### Option 3: Run manually as root

```bash
sudo rigsignal-ebpf --config ~/.config/rigsignal/rigsignal.toml \
    --probe-path /usr/local/lib/rigsignal/rigsignal-ebpf-probes --log debug
```

## The probes

### biolatency — Block I/O latency

Attaches to `block_rq_issue` and `block_rq_complete` tracepoints. Measures the time from when a disk I/O request is submitted to the device driver until it completes.

**What it reveals:** asset loading stalls, shader cache reads hitting slow storage, texture streaming bottlenecks. High p99 bio latency correlating with frame drops means the game is I/O bound.

### schedlatency — Scheduler run-queue latency

Attaches to `sched_wakeup` and `sched_switch` tracepoints. Measures how long a game thread waits in the CPU run queue before being scheduled.

**What it reveals:** CPU contention from background processes, poor thread affinity, kernel preemption issues. If a game thread is runnable but waits >5ms to be scheduled, that's a visible stutter.

### vfslatency — VFS read/write latency

Kprobes on `vfs_read` and `vfs_write`, filtered to the game process. Measures individual file operation latency.

**What it reveals:** which file operations are slow — shader compilation reading from cache, asset loading, save file writes. Correlate high VFS latency with specific frame drops to identify the exact bottleneck.

### pagefault — Page fault count

Tracepoint `page_fault_user`. Counts the page faults of the game process. It measures no time and does not tell minor faults from major ones.

**What it reveals:** a sudden rise shows that the game touches much new memory, for example while it loads a level or maps large files.

### futex — Futex contention

Traces the `futex` syscall with `FUTEX_WAIT` operations. Counts waits and measures total contention time.

**What it reveals:** thread synchronisation bottlenecks in the game engine. If many threads are contending on the same futex, the engine's threading model has a hot lock. This is actionable data for engine developers.

### gpu_submit — GPU command submission count (AMD)

Kprobe on `amdgpu_cs_ioctl`. Counts how many command buffers are handed to the GPU, by all programs on the PC. It measures no time.

**What it reveals:** how busily work is handed to the GPU. A high rate shows that it is kept busy; a very low one during a stutter, that little work reaches it.

### gpu_fence — GPU fence wait time

Kprobe on `dma_fence_default_wait`. Measures how long the CPU blocks waiting for the GPU to complete work.

**What it reveals:** this is the single most important eBPF metric for gaming performance. A fence wait > 16.6ms at 60fps means a frame was dropped because the GPU couldn't finish in time. Causes include GPU being overloaded, shader compilation on the GPU, VRAM pressure causing eviction, or V-Sync stalls.

## Stutter correlation

Once a second the daemon looks for signs that come together:

- **Scheduler**: a game thread waited more than 16 ms for a CPU
- **Block I/O**: a disk request took more than 16 ms
- **GPU scheduler**: a GPU job waited more than 16 ms to run
- **Memory**: a program had to wait while the kernel freed memory

If there are two or more in the same second, it writes a record of its own with the probe name `stutter_correlation`. `rigsignal.ebpf.stutter.contributing_probes` names them.

## Building the BPF programs

The eBPF kernel programs are in `ebpf/rigsignal-ebpf-probes/`. To build them and the daemon from source:

```bash
# Install the BPF linker (needs rustup: ebpf/rust-toolchain.toml names the nightly Rust the build uses)
cargo install bpf-linker

# Build the BPF programs, then the daemon
cd ebpf
cargo xtask build-ebpf --release
cargo build --release
```

To install them, see [the installation guide](install.md#building-from-source). These steps are not tested yet.

The compiled BPF bytecode is a file of its own, part of neither the agent nor the daemon. The daemon loads it when it starts, from the path given with `--probe-path`.

## Troubleshooting

**"eBPF not available"** — check:
- Kernel version: `uname -r` (need 5.8+)
- BTF: `ls /sys/kernel/btf/vmlinux`
- Capabilities: run as root or set capabilities with `setcap`

**Probe failed to attach** — the kernel symbol might not exist:
- `amdgpu_cs_ioctl` requires the amdgpu driver to be loaded
- `dma_fence_default_wait` requires DRM subsystem
- Check available symbols: `grep function_name /proc/kallsyms`

**No data from probes** — the probes are attached but no events are hitting:
- Ensure a game is running (most probes filter by game PID)
- Ensure the agent is running too: it tells the daemon which game is on. `game_detection` in the config is not read: the agent always looks for running games
- Run the daemon with `RUST_LOG=rigsignal=debug` for verbose output
