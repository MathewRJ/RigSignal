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
MangoHud is also configured to write frame-timing CSVs automatically. Outside Gaming Mode it writes
none while its overlay is hidden, and `rigsignal run` hides it unless you say otherwise. For frame
figures there, use `RIGSIGNAL_MANGOHUD=display rigsignal run %command%`, which shows the overlay, and make the folder
for the logs once: `mkdir -p ~/.local/share/MangoHud`. If the agent is already on, restart it afterwards:
`systemctl --user restart rigsignal-agent`. More on this: [Steam setup](steam-setup.md).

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

2. **MangoHud** — the performance overlay built into SteamOS. To enable logging, go to the Quick Access menu (the `...` button) → Performance → Performance Overlay Level 1+.

For the most detailed frame timing data, add to your per-game launch options in Steam:

```
MANGOHUD=1 %command%
```

`MANGOHUD=1` is required on Steam Deck — the host `mangohud` binary is ignored by the Steam Linux
Runtime container. `MANGOHUD=1` lets pressure-vessel inject its own MangoHud layer, which writes
CSVs correctly. The installer sets `autostart_log=1` in `~/.config/MangoHud/MangoHud.conf` so
logging starts automatically without pressing F2.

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
