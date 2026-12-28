# Steam Deck Guide

RigSignal is optimised for the Steam Deck. It automatically detects the device model (LCD vs OLED), reads the APU sensors via sysfs, and integrates with gamescope for frame timing.

## Installation

### Desktop Mode (recommended for setup)

Switch to Desktop Mode, open Konsole, and run:

```bash
curl -sSfL https://mathewrj.github.io/RigSignal-Integration/install.sh | sh
```

This installs `rigsignal-agent` and the `rigsignal` launcher to `~/.local/bin/`. The eBPF
daemon is not part of any release since 0.3.4, and the installer does not set it up.
MangoHud is also configured to write frame-timing CSVs automatically. Outside Gaming Mode
`rigsignal run %command%` has it write them with the overlay hidden, from version 0.5.0 on; to see the overlay, use
`RIGSIGNAL_MANGOHUD=display rigsignal run %command%`. With 0.4.0 there is no log while the overlay is hidden: use
that line there, and make the folder for the logs once, `mkdir -p ~/.local/share/MangoHud`. If the agent is
already on, restart it afterwards: `systemctl --user restart rigsignal-agent`. `rigsignal-agent --version`
tells which one you have. More on this: [Steam setup](steam-setup.md).

Because `~/.local/` lives on the persistent home partition, **the agent survives SteamOS updates**.

### Configuration

```bash
rigsignal setup
```

This prompts for your Elasticsearch endpoint and API key, writes `${XDG_CONFIG_HOME:-~/.config}/rigsignal/rigsignal.toml`,
and, only if the eBPF daemon is installed, syncs credentials to
`/etc/rigsignal/rigsignal.toml` for it (restarting it if running). Re-run `rigsignal setup` any time you rotate your API key.

Optional settings you can add manually to `~/.config/rigsignal/rigsignal.toml`:

```toml
[collection]
network = true   # false: no network figures
```

After an edit, restart the agent: `systemctl --user restart rigsignal-agent`.

### Start the service

```bash
systemctl --user enable --now rigsignal-agent
```

The agent starts automatically on login and persists across Gaming Mode and Desktop Mode.

## Storage metrics on Steam Deck

The disk figures are for the partition that holds the Steam folder in your home directory, on a Deck the internal drive. A game on the SD card is not measured, nor is a Steam folder that is a link to another place. See [the storage stream](metrics-reference.md#metrics-rigsignalstorage-default).

## Frame timing

On Steam Deck, frame timing works automatically through two sources:

1. **Gamescope stats** — gamescope (the Steam Deck compositor) exposes frame timing data. RigSignal reads this when running in Gaming Mode.

2. **MangoHud** — the performance overlay built into SteamOS. RigSignal reads its log outside Gaming Mode. From version 0.5.0 on the launch option `rigsignal run %command%` is enough: it loads MangoHud into the game and has it write the log, without pressing F2.

`rigsignal run` does that with `MANGOHUD=1`, because the Steam Linux Runtime container ignores the host's
`mangohud` binary and brings a MangoHud of its own. If you use `MANGOHUD=1 %command%` without `rigsignal run`,
make the folder for the logs once, `mkdir -p ~/.local/share/MangoHud`; the overlay is then shown.

## TDP and power

RigSignal reads the Steam Deck's power envelope (TDP) from sysfs. Combined with FPS data, this enables performance-per-watt analysis — answering questions like "what TDP setting gives me stable 40fps in this game?"

## What gets detected automatically

When you launch a game on Steam Deck, RigSignal automatically captures:

- Device model (Steam Deck LCD or OLED)
- Power source (AC or battery)
- TDP setting
- Game name and Steam App ID
- Proton version, DXVK version, VKD3D-Proton version
- gamescope version
- Mesa driver version

## Known limitations on Steam Deck

- **No eBPF**: the daemon is not part of any release since 0.3.4. See [the eBPF guide](ebpf.md).
- **SteamOS updates**: the read-only rootfs means system-level installs (`/usr/bin`) are wiped on updates. User-level installs (`~/.local/bin`) persist.
- **Gaming Mode limitations**: the agent runs fine in Gaming Mode, but you can't see debug output. Check logs with `journalctl --user -u rigsignal-agent` in Desktop Mode.
