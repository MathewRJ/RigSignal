# Diagnose GPU boot enumeration

`rigsignal-agent diagnose gpu-boot` (D3) diagnoses an explicitly selected GPU
slot that is absent or enumerates differently after boot. PCI sysfs is the
authoritative presence and identity source; journald adds bounded, best-effort
corroboration, AMD/amdgpu precursor context, and reports of prior PCI access failures.

## Usage

Learn a healthy baseline first. Selection is intentionally explicit because a
machine may have both an iGPU and a dGPU:

```bash
rigsignal-agent diagnose gpu-boot --learn-baseline --slot 0000:03:00.0
rigsignal-agent diagnose gpu-boot
rigsignal-agent diagnose gpu-boot --reset-baseline
```

`--learn-baseline` never overwrites a baseline; reset it first. Add `--json`
for one JSON result and `--state-file PATH` to use a non-default state file.
The default is `$XDG_STATE_HOME/rigsignal/detectors/d3-gpu-boot.json` (or
`~/.local/state/...`).

Offline replay is deliberately explicit and never mixes fixtures with live
inputs. It requires `--offline`, `--pci-snapshot`, a non-default `--state-file`,
and either `--boot-list` or `--current-boot-id`; journal files are optional:

```bash
rigsignal-agent diagnose gpu-boot --offline \
  --pci-snapshot fixtures/d3/real/capture-a/pci-topology.txt \
  --boot-list fixtures/d3/real/capture-a/boot-inventory.txt \
  --journal-prior-tail fixtures/d3/real/capture-a/journal-previous-1-tail.log \
  --state-file /tmp/d3-state.json --slot 0000:03:00.0 --learn-baseline
```

For a black-screen symptom, run the command over SSH. Enabling `sshd` before a
failure is part of the setup; D3 cannot make a remote path appear after a GPU
has stopped presenting a local display.

## Verdict contract

| Verdict | Exit | Meaning |
| --- | ---: | --- |
| `baseline-required` | 0 | No explicit healthy slot baseline exists. |
| `hardware-changed` | 1 | Identity relocated, was replaced at the BDF, or is ambiguous. |
| `bus-absent` | 1 | Expected identity is absent and its BDF is empty or bridge-class. |
| `precursor-warning` | 1 | Paired prior boot meets the scoped AMD/amdgpu precursor rule. |
| `card-lost-prior-boot` | 1 | The system lists the GPU, and its paired prior boot contains a kernel report of access failure on this card. |
| `gpu-recovery-failed-prior-boot` | 1 | The system lists the GPU, and amdgpu reported failed recovery on the learned BDF in the paired prior boot. The retained log has no access failure for the card. |
| `recovered` | 0 | The expected identity is present on a later boot, and the check consumed one pending bus-absence. |
| `history-unavailable` | 0 | The GPU is present and paired history is insufficient to evaluate the prior-boot checks. |
| `ok` | 0 | The system lists the GPU, and no pattern matched the available paired prior log. D3 does not test whether the card answers. |
| incomplete/invalid invocation | 2 | Input/state/preflight error; details go to stderr. |

Every diagnosis includes confidence basis, evidence, falsifier, supported
scope, missing evidence, and nearest alternative. Findings say “most
consistent with”; they do not establish an absolute cause. A failed journal
query becomes missing evidence and cannot erase a sysfs finding.

## Prior-boot card access and recovery

D3 looks for an amdgpu `device lost from bus` report on the learned BDF, or a
kernel `device inaccessible` report on a function with the same PCI domain,
bus, and device number. An amdgpu `GPU Recovery Failed: -19` or
`GPU reset end with ret = -19` on the learned BDF raises confidence when
an access failure is present. On its own, a recovery report means the driver
could not restart the card, and the retained log leaves PCI responsiveness
unknown. The evidence includes the reported time and BDF.

The verdict table is in precedence order. A current PCI finding or a matched
precursor takes priority. `bus-absent` and `precursor-warning` include any
paired access or recovery report in their evidence. `precursor-warning` and
both standalone prior-boot findings also report an earlier pending bus-absence
and preserve it for a later `recovered` result.

The access check scans the retained paired records across the prior boot,
since a card can become inaccessible hours before shutdown. The precursor
still uses the last 900 seconds. Live collection retains up to 1 MiB per prior
journal source and caps the full tail at 2,048 entries. A flood can push
earlier records out of the retained end. D3 reports byte limits and reports
the tail's entry cap when the kernel excerpt is absent or byte-capped. A
byte-capped kernel excerpt lowers confidence in `ok`. A retained access or
recovery report still counts when the full tail is unavailable.

## Collection caveats and privacy

D3 selects journal boots by explicit normalized boot ID, never a relative
`-b -1` offset: multi-boot systems can boot another OS between Linux boots.
It validates that an end-oriented tail reaches the boot’s last entry before
using absent shutdown markers; an early `steam: Shutdown` log line is not a
clean OS shutdown. Journal retention can still remove relevant history. The
2026-07-21 capture from the gaming host lacked boot-time enumeration after an RTC-jump
rotation even with persistent journald, so `history-unavailable` is an honest
result rather than a healthy claim.

Evidence is emitted as normalized facts. Any retained excerpt is redacted for
user names, non-target host names, MAC addresses, serials, UUID-bearing command
lines, and control characters. The included fixture captures are redacted too.
