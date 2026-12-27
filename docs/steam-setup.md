# Steam Integration

## Steam Launch Option

In Steam, right-click the game → **Properties** → **Launch Options**:

```
rigsignal run %command%
```

That's it. RigSignal starts automatically when you launch the game and stops
when you exit, unless it is always on (see below). The session is labelled automatically (e.g. `starfield-20260414-1`).

Outside Gaming Mode, MangoHud writes no log while its overlay is hidden, and `rigsignal run` hides it
unless you say otherwise. For frame figures there, use
`RIGSIGNAL_MANGOHUD=display rigsignal run %command%`, which shows the overlay. Two things must be there:

- The folder for the logs, which MangoHud doesn't make itself: `mkdir -p ~/.local/share/MangoHud`. If the agent is
  already on, restart it afterwards: it chooses the folder when it starts.
- These two lines in `~/.config/MangoHud/MangoHud.conf`. The one-line installer writes them
  if the file doesn't name them yet; after any other way of installing, add them yourself, with your own
  home folder. If you set `MANGOHUD_CONFIG` yourself, MangoHud reads this file only if the word
  `read_cfg` stands in it:

```ini
output_folder=/home/<you>/.local/share/MangoHud
autostart_log=1
```

If the agent is already on as an enabled service (`systemctl --user enable --now rigsignal-agent`), it
stays on after a Steam game; after a game that isn't from Steam it stops. An agent that stays on keeps
its settings from one game to the next: after an edit of the config file, run
`systemctl --user restart rigsignal-agent`. After an update of RigSignal, `rigsignal run` does that itself
as the next Steam game starts, unless a game is already on. The power source, the monitors and the drivers are read when
the agent starts too, so in a session's records they can be older than the game.

---

## First-time Setup

Before using the Steam integration, run setup once to configure your Elasticsearch
credentials:

```sh
rigsignal setup
```

This will prompt for your Elasticsearch endpoint and API key, verify the connection,
and write `${XDG_CONFIG_HOME:-~/.config}/rigsignal/rigsignal.toml`. Your API key is stored only in that
file (mode 600) and is never printed to the terminal after entry.

To get an API key from Elastic Cloud:
1. Open your deployment → **Management** → **Security** → **API keys**
2. Create a key with write access to `metrics-rigsignal.*` and `logs-rigsignal.*`
3. Copy the Base64-encoded key (shown once at creation time)

---

## Manual Start/Stop

If you prefer not to use the Steam integration:

```sh
rigsignal start   # before launching a game
rigsignal stop    # after exiting
```

`rigsignal start` starts the metrics agent (always) and tries to start the eBPF kernel daemon
(if you have sudo access). The eBPF daemon is optional — the agent ships all
CPU, GPU, memory, storage, network, audio, power, and frame metrics without it.
eBPF adds scheduler latency, GPU fence, and IRQ probe data.
No release since 0.3.4 contains the daemon ([eBPF guide](ebpf.md)).

---

## Checking Status

```sh
rigsignal status
```

Shows:
- Whether the agent and eBPF daemon are running
- The last detected game and session label
- The path to the active config file
- The streams that the config file switches off, if any

To stream live logs:

```sh
journalctl --user -u rigsignal-agent -f
```

---

## How It Works

`rigsignal run %command%` does three things:

1. **Starts** the rigsignal-agent (user service). The eBPF daemon is a service of its own: `rigsignal run` neither starts nor stops it
2. **Executes** the game command, waiting for it to finish
3. **Stops** the agent when the game exits — whether via normal exit, crash, or SIGTERM.
   An agent that was already on as an enabled service stays on after a Steam game

The agent detects the game via `/proc` environment scanning (looks for `SteamAppId`)
within ~5 seconds of the process appearing. Each session gets an auto-generated label
in the form `<game-slug>-YYYYMMDD-N` (e.g. `cyberpunk-2077-20260415-2` for the second
session of that day).

---

## Troubleshooting

**"rigsignal: command not found"**
The AUR package installs `rigsignal` to `/usr/bin/rigsignal`. If you installed
from source, ensure `packaging/rigsignal-launcher.sh` is on your PATH.

**"Failed to start rigsignal-agent"**
Check that the systemd user service is installed:
```sh
systemctl --user status rigsignal-agent
```
If not found, install the rigsignal AUR package or copy the service unit manually:
```sh
install -Dm644 packaging/systemd/rigsignal-agent.service \
    ~/.config/systemd/user/rigsignal-agent.service
systemctl --user daemon-reload
```

**"eBPF daemon not started"**
No release since 0.3.4 contains the daemon, so expect this unless the eBPF daemon is
installed (see [the eBPF guide](ebpf.md)). If it is installed:

The eBPF daemon requires `sudo` access or a polkit rule granting systemctl
permission for your user. Without it, RigSignal runs in agent-only mode —
all standard metrics (CPU, GPU, frame, etc.) are still collected and shipped.

To grant access without a password prompt, add a sudoers rule:
```
# /etc/sudoers.d/rigsignal-ebpf
%wheel ALL=(ALL) NOPASSWD: /usr/bin/systemctl start rigsignal-ebpf
%wheel ALL=(ALL) NOPASSWD: /usr/bin/systemctl stop rigsignal-ebpf
```

**"Already configured but connection failed"**
Your API key may have expired or the deployment may be paused. Re-run:
```sh
rigsignal setup
```
Enter new credentials when prompted — setup will overwrite the existing config
only after verifying the new connection succeeds.

**Game launches but no data in Kibana**
Check that the agent detected the game:
```sh
journalctl --user -u rigsignal-agent -n 50 | grep "Game detected"
```
If not present, the game may have launched before the agent started (the agent
needs ~5 seconds to begin scanning). This is unlikely with `rigsignal run` since
it waits for the agent to become active before launching the game.
