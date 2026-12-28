#!/usr/bin/env bash
set -euo pipefail

launcher_dir=$(dirname "$0")/..
launcher="$(cd "$launcher_dir"; pwd)/rigsignal-launcher.sh"
generation="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
test_tmp="$(mktemp -d)"

cleanup() {
    rm -rf "$test_tmp"
}
trap cleanup EXIT

plain="$($launcher status 2>&1 || true)"
case "$plain" in *"Agent"*) ;; *) echo "plain status no longer dispatches cmd_status" >&2; exit 1 ;; esac

expect_reserved() {
    local output status
    set +e
    output="$($launcher status "$@" 2>&1)"
    status=$?
    set -e
    [ "$status" -ne 0 ] || { echo "reserved form unexpectedly succeeded: $*" >&2; exit 1; }
    case "$output" in *"not yet available"*) ;; *) echo "valid reserved form was not recognized: $*" >&2; exit 1 ;; esac
}

expect_rejected() {
    local output status
    set +e
    output="$($launcher status "$@" 2>&1)"
    status=$?
    set -e
    [ "$status" -ne 0 ] || { echo "invalid form unexpectedly succeeded: $*" >&2; exit 1; }
    case "$output" in *"Agent"*) echo "invalid form invoked cmd_status: $*" >&2; exit 1 ;; esac
}

expect_reserved handshake recheck
expect_reserved handshake recheck "$generation"
expect_rejected handshake
expect_rejected handshake recheck "${generation^^}"
expect_rejected handshake recheck "${generation:0:63}"
expect_rejected handshake recheck "${generation}a"
expect_rejected handshake recheck "$(printf 'g%.0s' {1..64})"
expect_rejected handshake recheck "$generation" extra
expect_rejected something else

# Positional parameters are never reparsed as shell code, even if a hostile
# launcher environment supplies a surprising IFS value.
marker="$test_tmp/injection-marker"
injection="$(printf '%s%s%s%s' '$' '(touch ' "$marker" ')')"
expect_rejected handshake recheck "$injection"
[ ! -e "$marker" ] || { echo "generation argument was executed by the launcher" >&2; exit 1; }

set +e
ifs_output="$(IFS='/' "$launcher" status handshake recheck "$generation" 2>&1)"
ifs_status=$?
set -e
[ "$ifs_status" -ne 0 ] || { echo "IFS variant unexpectedly succeeded" >&2; exit 1; }
case "$ifs_output" in *"not yet available"*) ;; *) echo "IFS variant was not recognized" >&2; exit 1 ;; esac

test_home="$test_tmp/home"
test_bin="$test_tmp/bin"
mkdir -p "$test_home" "$test_bin"
printf '%s\n' '#!/usr/bin/env bash' \
    'if [ "$1" = "-c" ]; then exec /usr/bin/python3 "$@"; fi' \
    'if [ "${ES_TEST_VERSION:-}" = "__unknown__" ] && [ "$4" = "GET" ]; then printf '\''%s\n'\'' '\''200'\'' '\''{"name":"version-hidden"}'\''; exit; fi' \
    'case "$4" in' \
    "    GET) printf '%s\n' '200' \"{\\\"version\\\":{\\\"number\\\":\\\"\${ES_TEST_VERSION:-9.4.3}\\\"}}\" ;;" \
    "    POST) printf '%s\n' '200' '{\"has_all_requested\":true}' ;;" \
    "    *) printf '%s\n' '404' '{}' ;;" \
    'esac' >"$test_bin/python3"
chmod +x "$test_bin/python3"

expect_setup_version() {
    local version expected_status output status version_home
    version="$1"
    expected_status="$2"
    shift 2
    version_home="$test_tmp/version-$version"
    set +e
    output="$(printf 'http://127.0.0.1:9200\ntest-api-key\n' | \
        env SUDO_USER='' HOME="$version_home" XDG_CONFIG_HOME="$version_home/.config" \
        ES_TEST_VERSION="$version" PATH="$test_bin:/usr/bin:/bin" "$launcher" setup "$@" 2>&1)"
    status=$?
    set -e
    if [ "$expected_status" = "accepted" ]; then
        [ "$status" -eq 0 ] || { echo "Elasticsearch $version was unexpectedly refused: $output" >&2; exit 1; }
    else
        [ "$status" -ne 0 ] || { echo "Elasticsearch $version was unexpectedly accepted" >&2; exit 1; }
        case "$output" in *"requires 9.4.3 or newer"*) ;; *) echo "Elasticsearch $version was not refused by the supported floor: $output" >&2; exit 1 ;; esac
    fi
}

# The supported Elasticsearch floor rejects older releases while accepting the
# floor itself and newer releases.
expect_setup_version 9.4.2 refused
expect_setup_version 9.4.3 accepted
expect_setup_version 9.4.5 accepted

# An unknown version is refused by default, can be accepted explicitly with a
# prominent risk warning, and the escape hatch never rescues a known-old release.
unknown_home="$test_tmp/version-unknown-default"
set +e
unknown_output="$(printf 'http://127.0.0.1:9200\ntest-api-key\n' | \
    env SUDO_USER='' HOME="$unknown_home" XDG_CONFIG_HOME="$unknown_home/.config" \
    ES_TEST_VERSION='__unknown__' PATH="$test_bin:/usr/bin:/bin" "$launcher" setup 2>&1)"
unknown_status=$?
set -e
[ "$unknown_status" -ne 0 ] || { echo "unknown Elasticsearch version was accepted without an override" >&2; exit 1; }
case "$unknown_output" in
    *"requires 9.4.3 or newer"*) ;;
    *) echo "unknown Elasticsearch version refusal did not name the supported floor: $unknown_output" >&2; exit 1 ;;
esac

unknown_override_home="$test_tmp/version-unknown-override"
set +e
unknown_override_output="$(printf 'http://127.0.0.1:9200\ntest-api-key\n' | \
    env SUDO_USER='' HOME="$unknown_override_home" XDG_CONFIG_HOME="$unknown_override_home/.config" \
    ES_TEST_VERSION='__unknown__' PATH="$test_bin:/usr/bin:/bin" "$launcher" setup --allow-unknown-version 2>&1)"
unknown_override_status=$?
set -e
[ "$unknown_override_status" -eq 0 ] || { echo "unknown Elasticsearch version was refused despite the override: $unknown_override_output" >&2; exit 1; }
case "$unknown_override_output" in
    *"floor 9.4.3 could NOT be verified"*"accepting the compatibility risk"*) ;;
    *) echo "unknown Elasticsearch version override did not emit the required risk warning: $unknown_override_output" >&2; exit 1 ;;
esac

expect_setup_version 9.4.2 refused --allow-unknown-version

if ! (
    cd "$test_tmp"
    printf 'http://127.0.0.1:9200\ntest-api-key\n' | \
        env SUDO_USER='' HOME="$test_home" XDG_CONFIG_HOME='relative/config' \
        RIGSIGNAL_DEBUG=0 PATH="$test_bin:/usr/bin:/bin" "$launcher" setup
); then
    echo "relative XDG_CONFIG_HOME setup failed" >&2
    exit 1
fi
[ -f "$test_home/.config/rigsignal/rigsignal.toml" ] || {
    echo "relative XDG_CONFIG_HOME did not fall back to HOME/.config" >&2
    exit 1
}
[ ! -e "$test_tmp/relative/config/rigsignal/rigsignal.toml" ] || {
    echo "relative XDG_CONFIG_HOME was used as a config path" >&2
    exit 1
}

# Setup rejects a malformed API-key token before it can be sent or persisted.
bad_key_home="$test_tmp/bad-key-home"
set +e
bad_key_output="$(printf 'http://127.0.0.1:9200\nbad key\n' | env SUDO_USER='' HOME="$bad_key_home" XDG_CONFIG_HOME="$bad_key_home/.config" PATH="$test_bin:/usr/bin:/bin" "$launcher" setup 2>&1)"
bad_key_status=$?
set -e
if [ "$bad_key_status" -eq 0 ]; then
    echo "malformed API key was accepted" >&2
    exit 1
fi
case "$bad_key_output" in
    *"invalid shape"*) ;;
    *)
        echo "malformed API key was not rejected before validation" >&2
        exit 1
        ;;
esac
[ ! -e "$bad_key_home/.config/rigsignal/rigsignal.toml" ] || { echo "malformed API key was persisted" >&2; exit 1; }

# ── eBPF start must not report success for a daemon that is not staying up ────
#
# `systemctl start` returns as soon as a Type=simple unit has FORKED. The shipped
# ebpf_start reported "[OK] eBPF daemon started" on that alone, taking no sample
# at all; the configuration-sync site took exactly one, immediately, which
# measured 80/80 false success against a unit that was dying.
#
# The shims below model a CLOCK, like the agent-side scenarios: the sleep shim
# advances it and returns at once, and every is-active answer is a function of it.
# A wait loop that stopped spacing its samples would otherwise read one instant
# three times and call a crash loop healthy, and a fixture keyed on call count
# could not tell the difference.

ebpf_tmp="$test_tmp/ebpf"
mkdir -p "$ebpf_tmp/bin" "$ebpf_tmp/state"

cat > "$ebpf_tmp/bin/sleep" <<'SH'
#!/bin/sh
# Record the REQUESTED duration, not merely that a call happened: a loop that
# changed `sleep 1` to `sleep 0` would still satisfy a call-count assertion while
# sampling a single instant repeatedly.
printf '%s\n' "${1-}" >> "$RS_TEST_STATE/durations"
# Also attribute the sleep to a PHASE. cmd_start runs the agent wait and the
# eBPF wait in ONE launcher invocation, so a whole-run count measures both and
# moves whenever either wait changes. The eBPF phase is delimited by the first
# system-scoped systemctl call -- the agent half is entirely `--user` -- which
# is what sets this marker.
[ -f "$RS_TEST_STATE/ebpf-phase" ] &&
    printf '%s\n' "${1-}" >> "$RS_TEST_STATE/durations-ebpf"
t=$(cat "$RS_TEST_STATE/clock" 2>/dev/null || echo 0)
echo $((t + 1)) > "$RS_TEST_STATE/clock"
exit 0
SH
chmod +x "$ebpf_tmp/bin/sleep"

cat > "$ebpf_tmp/bin/sudo" <<'SH'
#!/bin/sh
# Drop sudo's own options and run the rest through the shim PATH, so the
# systemctl shim answers. Records whether -n was used, because the wait samples
# must be non-interactive.
# Record EVERY invocation and whether it was non-interactive, not only the
# compliant ones. Recording only the `-n` calls means an interactive call
# leaves NO trace, so the assertion can only fail by a call being absent --
# it cannot fail by a call being wrong, which is the case that matters.
if [ "${1-}" = "-n" ]; then
    printf 'n\n' >> "$RS_TEST_STATE/priv-calls"
else
    printf 'interactive\n' >> "$RS_TEST_STATE/priv-calls"
fi
while [ $# -gt 0 ]; do
    case "$1" in
        -*) shift ;;
        *)  break ;;
    esac
done
exec "$@"
SH
chmod +x "$ebpf_tmp/bin/sudo"

cat > "$ebpf_tmp/bin/systemctl" <<'SH'
#!/bin/sh
scope=system
[ "${1-}" = "--user" ] && { scope=user; shift; }
verb="${1-}"; shift
# Every system-scoped call in cmd_start belongs to ebpf_start, which runs AFTER
# wait_agent_active; the agent half uses `--user` throughout. So the first
# system-scoped call is the phase boundary.
#
# THAT HOLDS FOR cmd_start ONLY, and these stubs are PATH-wide. cmd_setup and
# cmd_status also make system-scoped calls, so reusing this fixture to exercise
# either would set the phase marker from one of THOSE calls and mis-attribute
# every sleep after it to the eBPF wait. The scenarios below are all cmd_start,
# which is what makes the boundary sound here. Anyone pointing these stubs at
# another subcommand must re-derive the boundary first -- it is a property of
# the code under test, not of the shim.
#
# TWO whole-run quantities have to be scoped here, not one. The sleep COUNTER is
# what the assertions read. The CLOCK is what the is-active oracle below answers
# from, and the agent wait advances it before ebpf_start is ever reached -- which
# silently disarms the scenarios whose predicate names a SPECIFIC early tick:
# `crashloop` (t -eq 0) and `twotick` (t -lt 2) stop firing and collapse into
# the inactive default, so a two-sample streak would ship GREEN.
#
# `flap` is clock-keyed too (t % 2) but SURVIVES AT ANY SHIFT: its predicate is
# periodic, so it never reaches three consecutive samples whatever tick it
# starts on (measured at shifts of 1, 2 and 3). That is what makes it dangerous
# here -- measured: with the clock unscoped it was flap, not crashloop, that
# still caught a single-sample streak, so flap MASKS the absence of the others.
#
# So the damage is not "every clock-keyed scenario", which is what an earlier
# revision of this comment wrongly said; it is exactly the two keyed to a
# specific early tick. Scoping the counter alone fixes a LOUD failure and
# leaves a silent one.
#
# `[ ! -f ]` is load-bearing: this runs on EVERY system-scoped call, so an
# unguarded reset would restart the clock at each sample.
if [ "$scope" = system ] && [ ! -f "$RS_TEST_STATE/ebpf-phase" ]; then
    : > "$RS_TEST_STATE/ebpf-phase"
    echo 0 > "$RS_TEST_STATE/clock"
fi
t=$(cat "$RS_TEST_STATE/clock" 2>/dev/null || echo 0)
case "$scope:$verb" in
    user:start)     exit 0 ;;
    user:is-active) exit 0 ;;   # the agent is healthy in every scenario here
    system:show)
        # `systemctl show -p ConditionResult --value UNIT`
        case "$RS_EBPF_SCENARIO" in
            skipped) printf 'no\n' ;;
            *)       printf 'yes\n' ;;
        esac
        exit 0 ;;
    system:start)
        case "$RS_EBPF_SCENARIO" in
            nostart) exit 1 ;;
            *)       exit 0 ;;
        esac ;;
    system:is-active)
        # Record the tick this sample actually observed, and its verdict. The
        # premise assertions below read this, so they measure what the scenario
        # SAW during the run rather than what its predicate would answer in
        # isolation -- which is the whole point: the incident this guards against
        # did not change any predicate, it changed which ticks the predicates
        # were ever shown.
        printf '%s:' "$t" >> "$RS_TEST_STATE/is-active-log"
        case "$RS_EBPF_SCENARIO" in
            healthy)   printf 'A\n' >> "$RS_TEST_STATE/is-active-log"; exit 0 ;;
            # Active at the instant of the fork, cycling thereafter: exactly the
            # shape a single immediate sample cannot distinguish from healthy.
            crashloop) if [ "$t" -eq 0 ]; then printf 'A\n' >> "$RS_TEST_STATE/is-active-log"; exit 0; fi
                       printf '.\n' >> "$RS_TEST_STATE/is-active-log"; exit 3 ;;
            # Never three in a row, but active half the time: a two-sample streak
            # would accept this.
            flap)      if [ $((t % 2)) -eq 0 ]; then printf 'A\n' >> "$RS_TEST_STATE/is-active-log"; exit 0; fi
                       printf '.\n' >> "$RS_TEST_STATE/is-active-log"; exit 3 ;;
            # Active for exactly two consecutive samples, then gone. This is the
            # ONLY scenario that separates a three-sample streak from a
            # two-sample one: crashloop and flap never reach two either, so
            # neither can tell those thresholds apart.
            twotick)   if [ "$t" -lt 2 ]; then printf 'A\n' >> "$RS_TEST_STATE/is-active-log"; exit 0; fi
                       printf '.\n' >> "$RS_TEST_STATE/is-active-log"; exit 3 ;;
            *)         printf '.\n' >> "$RS_TEST_STATE/is-active-log"; exit 3 ;;
        esac ;;
esac
exit 0
SH
chmod +x "$ebpf_tmp/bin/systemctl"

run_ebpf_scenario() {
    rm -rf "$ebpf_tmp/state"
    mkdir -p "$ebpf_tmp/state"
    RS_TEST_STATE="$ebpf_tmp/state" RS_EBPF_SCENARIO="$1" \
        PATH="$ebpf_tmp/bin:/usr/bin:/bin" "$launcher" start 2>&1
}

ebpf_sleeps() {
    # `wc -l < missing` is a REDIRECT failure reported by the shell, which
    # 2>/dev/null on wc does not suppress; test for the file instead.
    # Counts the eBPF phase ONLY. The unscoped whole-run file counts the agent
    # wait too, so this assertion moved when the consecutive-sample start check
    # landed and took the healthy scenario from 2 sleeps to 4.
    if [ -f "$ebpf_tmp/state/durations-ebpf" ]; then
        wc -l < "$ebpf_tmp/state/durations-ebpf"
    else
        echo 0
    fi
}

# Setup assertion: the agent half must succeed in every scenario, otherwise a
# missing eBPF line would be explained by the launcher never reaching ebpf_start
# rather than by the check under test.
healthy_out="$(run_ebpf_scenario healthy)"
case "$healthy_out" in
    *"Agent started"*) ;;
    *) echo "setup: cmd_start never reached ebpf_start" >&2; exit 1 ;;
esac
case "$healthy_out" in
    *"eBPF daemon started"*) ;;
    *) echo "healthy eBPF daemon was not reported as started" >&2; exit 1 ;;
esac
# Three consecutive samples means exactly two sleeps between them.
#
# This count is eBPF-PHASE-SCOPED (see ebpf_sleeps). It used to read the whole
# run and was justified by "wait_agent_active contributes none here because its
# first sample succeeds" -- a premise that expired when the agent wait began
# requiring consecutive samples, taking this from 2 to 4. Do not reintroduce a
# whole-run measurement here, and do not fix a mismatch by changing the expected
# number: the count must measure the eBPF wait alone.
[ "$(ebpf_sleeps)" -eq 2 ] || {
    echo "healthy scenario took $(ebpf_sleeps) sleeps, expected 2 (three consecutive samples)" >&2
    exit 1
}
# Every sample must be non-interactive; a wait that prompts would hang a start.
# SCOPE, and this comment previously committed the very defect R6 fixes above.
# It read "every sample must be non-interactive", stated as a property of the
# launcher. That is false of the launcher: ebpf_start DELIBERATELY falls back to
# a non-`-n` privileged call when the first one fails, and this shim records
# every privileged invocation, not only wait samples. Measured: in the `nostart`
# scenario priv-calls reads `n` then `interactive`.
#
# The assertion is sound because it is evaluated against the HEALTHY run's state
# only -- each run_ebpf_scenario wipes the state dir. So the claim is "the healthy
# start path never prompts", NOT "no privileged call is ever interactive".
# Widening this to every scenario would red on shipped, deliberate behaviour.
[ -s "$ebpf_tmp/state/priv-calls" ] || {
    echo "no privileged invocation was recorded at all, so the non-interactive check below measured nothing" >&2
    exit 1
}
if grep -q interactive "$ebpf_tmp/state/priv-calls"; then
    echo "a privileged invocation was INTERACTIVE; a wait that prompts would hang a start" >&2
    exit 1
fi
# And the samples must be a second apart, not zero.
# The file must EXIST before its contents are judged. A failing command
# substitution inside a `case` word does not trip `set -euo pipefail`, so an
# absent file would fall through to the default arm and blame sample SPACING --
# a wrong diagnosis for a missing measurement. Today that is unreachable only
# because the count assertion above exits first, i.e. it is protected by the
# ORDER of two assertions rather than by anything structural.
# -s, not -f: a file that EXISTS BUT IS EMPTY passes -f, reaches the case below
# with an empty word, and lands on exactly the wrong-diagnosis arm this guard
# exists to prevent. Not reachable today -- but `expect_start` 200 lines below
# already uses `: > .../durations` as its per-scenario reset, so an empty-file
# initialiser for this one is the obvious next edit, and it would restore the
# defect while leaving the guard green. The sibling assertion above already uses
# -s; using the weaker primitive here was an inconsistency, not a decision.
[ -s "$ebpf_tmp/state/durations-ebpf" ] || {
    echo "no eBPF sleep durations were recorded, so sample spacing was never measured" >&2
    exit 1
}
case "$(sort -u "$ebpf_tmp/state/durations-ebpf")" in
    1) ;;
    *) echo "eBPF wait did not space its samples by one second" >&2; exit 1 ;;
esac

# Placed AFTER the eBPF sleep-count and spacing assertions, deliberately. Run
# before them, these fire FIRST on a product regression and report it as a broken
# FIXTURE -- measured: a launcher streak of `-ge 3` weakened to `-ge 1` was
# announced as "crashloop premise broken" instead of "healthy took 0 sleeps".
# Still red either way, but naming the wrong side of the fixture/product line
# sends the reader to the wrong file.
# ── Setup assertions: each stub's documented behaviour, EXECUTED ─────────────
# Every sentence a scenario stub carries about itself is a claim about a FIXTURE,
# and fixture behaviour is executable. Three wrong comments accumulated in this
# file's history -- each written by a careful reader, each surviving review at the
# time -- and every one was such a claim. The most expensive silently disarmed two
# scenarios and let a two-sample streak ship GREEN.
#
# A comment cannot fail. These can.
#
# THEY READ WHAT THE RUN ACTUALLY OBSERVED, not what a predicate would answer in
# isolation, and that distinction is the whole mechanism. The incident being
# guarded against changed NO predicate -- it changed which ticks the predicates
# were ever shown, by letting the agent wait advance a whole-run clock before
# ebpf_start began. A probe that set the clock itself would have kept reporting
# the documented pattern throughout, and would not have caught it.
observed_pattern() {   # $1 = scenario -> echoes e.g. "0:A 1:. 2:."
    run_ebpf_scenario "$1" >/dev/null 2>&1 || true
    if [ -f "$ebpf_tmp/state/is-active-log" ]; then
        tr '\n' ' ' < "$ebpf_tmp/state/is-active-log"
    fi
}

# crashloop: "active at the instant of the fork, cycling thereafter".
# twotick:   "active for exactly two consecutive samples, then gone".
# Both name a SPECIFIC EARLY TICK, which is exactly what an unscoped clock takes
# away: they would collapse into the inactive default and stop discriminating.
# Collapse "0:A 1:. ..." to "A.." so the WHOLE shape is pinned, not a prefix.
# A prefix check accepts a stub that satisfies its opening and then misbehaves:
# measured by the reviewer, twotick active again on even ticks >= 4 passed the
# prefix form while falsifying its own documented "then gone".
verdicts() {          # $1 = scenario -> e.g. "A.."; empty means NOTHING was observed
    _vraw="$(observed_pattern "$1")"
    _vp="$(printf '%s' "$_vraw" | tr ' ' '\n' | sed -n 's/^[0-9][0-9]*://p' | tr -d '\n')"
    # A failed pipeline yields empty, and an empty string matches no positive
    # pattern below -- so this fails CLOSED. Asserted rather than assumed,
    # because the negative checks alone would silently accept it.
    [ -n "$_vp" ] || {
        echo "fixture premise broken -- $1 produced no is-active samples at all (raw: '$_vraw')" >&2
        exit 1
    }
    printf '%s' "$_vp"
}

_crash_p="$(observed_pattern crashloop)"
_crash_v="$(verdicts crashloop)"
case "$_crash_v" in
    A) echo "fixture premise broken -- crashloop produced only one sample, so 'cycling thereafter' was never exercised: $_crash_p" >&2; exit 1 ;;
esac
case "$_crash_v" in
    A.*) ;;
    *) echo "fixture premise broken -- crashloop must be active at tick 0 and inactive after; observed: $_crash_p" >&2
       exit 1 ;;
esac
# ... and ACTIVE EXACTLY ONCE. The prefix above admits a stub that goes active
# again later, which is the documented premise broken in the direction that
# quietly weakens the scenario.
case "${_crash_v#A}" in
    *A*) echo "fixture premise broken -- crashloop goes active again after tick 0; observed: $_crash_p" >&2
         exit 1 ;;
esac
_two_p="$(observed_pattern twotick)"
_two_v="$(verdicts twotick)"
case "$_two_v" in
    AA.*) ;;
    *) echo "fixture premise broken -- twotick must be active for exactly ticks 0 and 1; observed: $_two_p" >&2
       exit 1 ;;
esac
case "${_two_v#AA}" in
    *A*) echo "fixture premise broken -- twotick goes active again after tick 1, falsifying 'then gone'; observed: $_two_p" >&2
         exit 1 ;;
esac
# healthy is the control for both: if it were not active throughout, "inactive"
# above would be evidence of nothing.
_healthy_p="$(observed_pattern healthy)"
case "$_healthy_p" in
    *:.*) echo "fixture premise broken -- healthy went inactive, so the inactive samples above prove nothing; observed: $_healthy_p" >&2
          exit 1 ;;
esac
case "$_healthy_p" in
    "0:A"*) ;;
    *) echo "fixture premise broken -- healthy's first sample is not tick 0, so the eBPF clock is not scoped to its phase; observed: $_healthy_p" >&2
       exit 1 ;;
esac
# flap: "never three in a row, but active half the time". Its predicate is
# PERIODIC, so it survives any clock shift -- which is what let it keep catching a
# single-sample streak while crashloop and twotick were disarmed. flap therefore
# MASKS the absence of the others, and its own premise is pinned separately.
_flap_p="$(observed_pattern flap)"
case "$_flap_p" in
    *"A"*) ;;
    *) echo "fixture premise broken -- flap is never active, so it exercises no streak; observed: $_flap_p" >&2
       exit 1 ;;
esac
# NEVER TWO consecutive, not merely never three. The file's own prose says
# "crashloop and flap never reach two either" -- that sentence is what makes
# twotick the unique discriminator between a two- and three-sample streak, so it
# is the premise that has to hold. Measured by the reviewer: flap changed to
# `t % 4 -lt 2` reaches two consecutive and passed the three-only check.
_flap_v="$(verdicts flap)"
case "$_flap_v" in
    *AA*) echo "fixture premise broken -- flap reached two consecutive active samples, so twotick is no longer the only scenario separating a two-sample streak from a three-sample one; observed: $_flap_p" >&2
          exit 1 ;;
esac


# A daemon that is active only at the instant of the fork must NOT be reported as
# started. The absence assertion gets its own case: shell takes the first matching
# arm, so testing presence and absence in one case would let output carrying both
# the warning and the forbidden success line pass.
crash_out="$(run_ebpf_scenario crashloop)"
case "$crash_out" in
    *"eBPF daemon started ("*)
        echo "crash-looping eBPF daemon was reported as started" >&2; exit 1 ;;
esac
case "$crash_out" in
    *"did not stay active"*) ;;
    *) echo "crash-looping eBPF daemon produced no warning" >&2; exit 1 ;;
esac

# Active half the time but never three samples running is still a failure.
flap_out="$(run_ebpf_scenario flap)"
case "$flap_out" in
    *"eBPF daemon started ("*)
        echo "flapping eBPF daemon was reported as started" >&2; exit 1 ;;
esac

# Two consecutive samples are not enough. Without this scenario the streak
# threshold could be lowered to two and nothing above would notice.
twotick_out="$(run_ebpf_scenario twotick)"
case "$twotick_out" in
    *"eBPF daemon started ("*)
        echo "eBPF daemon active for only two samples was reported as started" >&2; exit 1 ;;
esac

# A unit skipped by its own ConditionPathExists is not a failure to report as one,
# and it must be detected WITHOUT paying the full poll: this is the ordinary case
# on a machine with no eBPF binary, and twelve seconds would be added to every
# `rigsignal start`.
skip_out="$(run_ebpf_scenario skipped)"
case "$skip_out" in
    *"eBPF daemon started ("*)
        echo "skipped eBPF unit was reported as started" >&2; exit 1 ;;
esac
case "$skip_out" in
    *"binary is absent"*) ;;
    *) echo "skipped eBPF unit was not reported as skipped" >&2; exit 1 ;;
esac
[ "$(ebpf_sleeps)" -eq 0 ] || {
    echo "skipped eBPF unit polled $(ebpf_sleeps) times instead of returning at once" >&2
    exit 1
}

# An unstartable unit keeps its existing message.
nostart_out="$(run_ebpf_scenario nostart)"
case "$nostart_out" in
    *"eBPF daemon started ("*)
        echo "unstartable eBPF unit was reported as started" >&2; exit 1 ;;
esac
case "$nostart_out" in
    *"no sudo/polkit"*) ;;
    *) echo "unstartable eBPF unit lost its diagnostic" >&2; exit 1 ;;
esac

# The configuration-sync site cannot be reached by the scenarios above: it sits
# inside synchronize_ebpf_system_config, behind privilege elevation, a read-only
# filesystem toggle and a CA rewrite. It is pinned by reading the source instead,
# which is WEAKER and is labelled as such -- it proves the call shape, not the
# behaviour. Without it the single-sample check could be restored there and every
# scenario above would stay green, because none of them execute that line.
launcher_src="$(cat "$launcher")"
case "$launcher_src" in
    *'systemctl start "$EBPF_UNIT" && '*'is-active'*)
        echo "the eBPF sync site still pairs start with one immediate is-active" >&2
        exit 1 ;;
esac
sync_region="$(sed -n '/^synchronize_ebpf_system_config()/,/^}/p' "$launcher")"
case "$sync_region" in
    *"wait_ebpf_active"*) ;;
    *) echo "the eBPF sync site does not use wait_ebpf_active" >&2; exit 1 ;;
esac
# A skipped unit must not roll the configuration transaction back: an absent
# binary says nothing about the configuration just written.
# Match the variable and its comparison ADJACENTLY. An earlier version of this
# guard allowed anything between them, and the function has more than twenty
# later `= "1"` tests on unrelated variables -- so it matched one of those and
# passed against a mutation of the very comparison it pins. A glob with a gap in
# it asserts far less than it appears to.
case "$sync_region" in
    *'"$_sync_ebpf_rc" = "1"'*) ;;
    *) echo "the eBPF sync site does not separate 'did not stay active' from 'skipped'" >&2; exit 1 ;;
esac

echo "rigsignal eBPF active-check guard: PASS"

echo "rigsignal launcher handshake status guard: PASS"

# ── cmd_start must not report success for a unit that is not staying active ───
#
# A unit under Restart= is genuinely active for a moment on every restart cycle,
# so a single is-active sample is true of a crash-looping unit. systemd reports
# that moment correctly; the launcher's question was the wrong one.
#
# The shims below model a CLOCK rather than a call count: the sleep shim advances
# it and returns immediately, and every scenario answer is a function of it. That
# is deliberate. The fix depends on its samples being separated in time, so a wait
# loop that stopped sleeping would read one tick three times and the crash-loop
# scenario would pass. A fixture keyed on call count could not see that, and would
# assert the outcome while leaving the constraint that produces it untested.

start_tmp="$test_tmp/start"
mkdir -p "$start_tmp/bin" "$start_tmp/state"

cat > "$start_tmp/bin/sleep" <<'SH'
#!/bin/sh
# Record the REQUESTED duration, not merely the fact of a call. A shim that
# ignores its argument cannot tell `sleep 1` from `sleep 0`, so a wait loop that
# stopped spacing its samples would still satisfy a call-count assertion while
# sampling one instant three times.
printf '%s\n' "${1-}" >> "$RS_TEST_STATE/durations"
t=$(cat "$RS_TEST_STATE/clock" 2>/dev/null || echo 0)
echo $((t + 1)) > "$RS_TEST_STATE/clock"
n=$(cat "$RS_TEST_STATE/sleeps" 2>/dev/null || echo 0)
echo $((n + 1)) > "$RS_TEST_STATE/sleeps"
exit 0
SH

# Coverage, MEASURED by mutating one statement of the fix at a time and running
# each scenario ALONE (the suite stops at its first failure, so a whole-suite run
# credits scenarios that never executed). CATCH = that scenario goes red.
#
#  mutation                              healthy fastloop slowfail twotick reset norestarts latestart
#  streak -ge 3 -> -ge 2                    .       .      CATCH   CATCH     .       .         .
#  restart-counter check deleted            .       .      CATCH     .       .       .         .
#  any counter CHANGE is failure (-ne)      .       .        .       .     CATCH     .         .
#  poll bound -lt 12 -> -lt 10              .       .        .       .       .       .       CATCH
#  exit status reverted to always 0         .     CATCH    CATCH   CATCH     .       .         .
#  sleep 1 -> sleep 0                     CATCH   CATCH    CATCH   CATCH   CATCH   CATCH     CATCH
#  warning branch also prints success       .     CATCH    CATCH   CATCH     .       .         .
#  whole fix reverted                       .     CATCH    CATCH   CATCH     .       .         .
#
# Read it this way. twotick pins the sample count at three rather than two --
# fastloop's active window is one sample wide and cannot tell those apart.
# counterreset is the only guard on the difference between a counter that
# INCREASED and one that merely CHANGED, which is the difference between a
# crash loop and a healthy manual start. latestart is the only guard on the poll
# bound. The sleep-duration assertion is what makes `sleep 0` visible at all,
# and it fires everywhere because a loop that does not space its samples
# invalidates every scenario at once.
#
# COLUMN LABELS ARE ABBREVIATED; the real scenario strings are `counterreset`
# (shown as reset) and `nonrestarts` (shown as norestarts). Spelled out because
# `norestarts` differs from the real value by one letter, which reads as a name
# rather than as an abbreviation and sends a reader looking for a scenario that
# does not exist.
#
# ONE ROW THIS TABLE DOES NOT CARRY, recorded rather than silently dropped. A
# retracted earlier version of this table had a `counter fail-closed when absent`
# row, CATCHing on nonrestarts alone -- the property `expect_start nonrestarts`
# names, that an absent NRestarts reading must DEGRADE and never fail closed.
# There is no equivalent row here: this table's `any counter CHANGE is failure`
# row targets the inner comparison, not the outer empty-check. The row is NOT
# reinstated because it has not been re-measured on this revision, and a coverage
# row asserted without measurement is the exact defect that made the earlier table
# worth retracting. The scenario itself still runs and still enforces the
# property; only its mutation evidence is missing.
#
# The full-revert row is deliberately not all CATCH: the old code succeeded for
# a healthy unit, a reset counter, an absent counter and a slow start, and those
# four cells SHOULD stay `.`. Only the three crash-loop scenarios distinguish the
# revisions by outcome. An earlier version of this table showed five CATCHes
# there, but they came from a precondition firing before the output assertion --
# the implementations differing in whether they sleep, not five independent
# detections of false success.
#
start_tmp="$test_tmp/start"
mkdir -p "$start_tmp/bin" "$start_tmp/state"

cat > "$start_tmp/bin/sleep" <<'SH'
#!/bin/sh
# Record the REQUESTED duration, not merely the fact of a call. A shim that
# ignores its argument cannot tell `sleep 1` from `sleep 0`, so a wait loop that
# stopped spacing its samples would still satisfy a call-count assertion while
# sampling one instant three times.
printf '%s\n' "${1-}" >> "$RS_TEST_STATE/durations"
t=$(cat "$RS_TEST_STATE/clock" 2>/dev/null || echo 0)
echo $((t + 1)) > "$RS_TEST_STATE/clock"
n=$(cat "$RS_TEST_STATE/sleeps" 2>/dev/null || echo 0)
echo $((n + 1)) > "$RS_TEST_STATE/sleeps"
exit 0
SH

cat > "$start_tmp/bin/systemctl" <<'SH'
#!/bin/sh
t=$(cat "$RS_TEST_STATE/clock" 2>/dev/null || echo 0)
case " $* " in
    *" is-active "*)
        case "$RS_SCENARIO" in
            fastloop)  if [ $((t % 5)) -eq 0 ]; then exit 0; fi; echo activating; exit 3 ;;
            twotick)   if [ $((t % 5)) -le 1 ]; then exit 0; fi; echo activating; exit 3 ;;
            counterreset) exit 0 ;;
            latestart) if [ "$t" -ge 9 ];        then exit 0; fi; echo inactive;   exit 3 ;;
            *) exit 0 ;;
        esac ;;
    *" NRestarts "*)
        case "$RS_SCENARIO" in
            nonrestarts) printf '' ;;
            slowfail)    if [ "$t" -ge 2 ]; then echo 1; else echo 0; fi ;;
            counterreset) if [ "$t" -eq 0 ]; then echo 7; else echo 0; fi ;;
            *)           echo 0 ;;
        esac
        exit 0 ;;
esac
exit 0
SH

# The privilege helper is stubbed as unavailable so the optional eBPF branch of
# cmd_start degrades instead of reaching the real system.
printf '%s\n' '#!/bin/sh' 'exit 1' > "$start_tmp/bin/sudo"
chmod +x "$start_tmp/bin/sleep" "$start_tmp/bin/systemctl" "$start_tmp/bin/sudo"

expect_start() {   # $1 = scenario, $2 = ok|notok, $3 = description
    local scenario="$1" want="$2" desc="$3" output sleeps status
    echo 0 > "$start_tmp/state/clock"
    echo 0 > "$start_tmp/state/sleeps"
    : > "$start_tmp/state/durations"
    set +e
    output="$(RS_SCENARIO="$scenario" RS_TEST_STATE="$start_tmp/state" \
              PATH="$start_tmp/bin:$PATH" "$launcher" start 2>&1)"
    status=$?
    set -e
    sleeps="$(cat "$start_tmp/state/sleeps" 2>/dev/null || echo 0)"

    # Assert the SETUP, not only the outcome. Two separate things must hold:
    # the loop must sleep between samples, and each sleep must actually request
    # the second the fix depends on. Checking only that sleep was CALLED accepts
    # `sleep 0`, which samples one instant three times and reports a crash loop
    # as healthy.
    while read -r _d; do
        case "$_d" in
            ""|*[!0-9.]*) echo "start/$scenario ($desc): sleep called with a non-numeric duration: '$_d'" >&2; exit 1 ;;
        esac
        # EXACTLY one second, not merely at least one. `>= 1` left the agent
        # half unpinned: changing its `sleep 1` to `sleep 2` reddened nothing
        # here, and nothing in the eBPF block either, because that block's
        # duration assertion is scoped to eBPF sleeps. Tightening HERE is the
        # repair; re-widening the eBPF assertion is not, because that restores
        # exactly the whole-run coupling whose removal this scoping achieved.
        awk -v v="$_d" 'BEGIN { exit !(v + 0 == 1) }' || {
            echo "start/$scenario ($desc): wait loop slept ${_d}s, expected exactly 1 — samples are not separated by the required second" >&2
            exit 1
        }
    done < "$start_tmp/state/durations"

    case "$want" in
        ok)
            case "$output" in
                *"Agent started"*) ;;
                *) echo "start/$scenario ($desc): expected success, got: $output" >&2; exit 1 ;;
            esac
            [ "$status" -eq 0 ] || { echo "start/$scenario ($desc): healthy start exited $status" >&2; exit 1; } ;;
        notok)
            # ABSENCE first, and in its own case. A single case listing both
            # patterns takes whichever arm matches first, so output carrying the
            # warning AND the forbidden success line was accepted by the warning
            # arm before the rejection arm could run.
            case "$output" in
                *"Agent started"*) echo "start/$scenario ($desc): reported success for a unit that is not staying active" >&2; exit 1 ;;
            esac
            case "$output" in
                *"did not stay active"*) ;;
                *) echo "start/$scenario ($desc): expected the not-staying-active warning, got: $output" >&2; exit 1 ;;
            esac
            # An exit status is a report. A warning on stderr paired with exit 0
            # is still a machine-readable claim of success.
            [ "$status" -ne 0 ] || { echo "start/$scenario ($desc): warned on stderr but still exited 0" >&2; exit 1; }
            # A rejection is only meaningful if the loop actually sampled across
            # time. (Asserted here and not for the ok arm: a launcher that
            # returns on the first active sample sleeps zero times and is still
            # correct for a healthy unit, so requiring a sleep there would red
            # the ok cases for the wrong reason.)
            [ "$sleeps" -gt 0 ] || { echo "start/$scenario ($desc): rejected without sampling across time" >&2; exit 1; } ;;
    esac
}

expect_start healthy     ok    "unit active on every sample"
expect_start fastloop    notok "active window shorter than the poll interval (measured: 0.02-0.53 s)"
expect_start slowfail    notok "active on every sample but the restart counter advances"
expect_start twotick     notok "unit stays up for two samples then fails — pins the three-sample requirement"
expect_start counterreset ok   "restart counter goes 7 -> 0: systemd clears it on a manual start, and that is NOT a restart"
expect_start nonrestarts ok    "NRestarts property absent — must degrade, never fail closed"
expect_start latestart   ok    "slow start still tolerated: inactive until t=9"

echo "rigsignal launcher start honesty guard: PASS (7 scenarios)"

# ── `rigsignal run` must keep the player's own words for MangoHud ─────────────
#
# The stand-in game below does what MangoHud 0.8.1 to 0.8.4 do, by their source. That
# a log comes with alpha=0 and nothing is drawn was also seen with a real 0.8.4:
# - overlay_params.cpp, parse_overlay_config: `if (!env || read_cfg)` the settings file
#   is read, and MANGOHUD_CONFIG is read again after it. The last word wins.
# - overlay.cpp, update_hud_info: `if (!params.no_display || logger->is_active())` the
#   frame is counted. Only there, in update_hud_info_with_frametime, does autostart_log
#   start the log. So with no_display it never starts (0.8.5 mends this).
# - overlay.cpp, overlay_new_frame: `PushStyleVar(ImGuiStyleVar_Alpha, params.alpha)`,
#   and ImGui::Begin: `if (style.Alpha <= 0.0f)` the window is hidden, with the red dot
#   and the table at the end of a log. The log knows nothing of alpha.
# - logging.cpp: the log goes to output_folder, or to HOME without one. No folder is
#   made; without it comes "Failed to write log file".

run_tmp="$test_tmp/run"
mkdir -p "$run_tmp/bin"
printf '%s\n' '#!/bin/sh' 'exit 0' > "$run_tmp/bin/rigsignal-agent"
printf '%s\n' '#!/bin/sh' 'exit 0' > "$run_tmp/bin/journalctl"
cat > "$run_tmp/bin/systemctl" <<'SH'
#!/bin/sh
# Notes each call. The unit is active and enabled only if the round says so.
printf ' %s \n' "$*" >> "$HOME/systemctl-calls"
case " $* " in
    *' is-active '*)  [ "${UNIT_ACTIVE-}" = 1 ] ;;
    *' is-enabled '*) [ "${UNIT_ENABLED-}" = 1 ] ;;
    *' MainPID '*)    printf '%s\n' "${UNIT_PID-0}" ;;
    *' restart '*)
        [ "${UNIT_RESTART-}" != refused ] || exit 1
        # As systemd does: only with --no-block nobody waits for the old agent's end.
        case " $* " in *' --no-block '*) exit 0 ;; esac
        sleep 6
        printf ' waited \n' >> "$HOME/systemctl-calls" ;;
esac
SH
cat > "$run_tmp/bin/game" <<'SH'
#!/bin/sh
printf ' game \n' >> "$HOME/systemctl-calls"
printf 'MANGOHUD=%s\n' "${MANGOHUD-unset}"
printf 'MANGOHUD_CONFIG=%s\n' "${MANGOHUD_CONFIG-unset}"
[ "${MANGOHUD-}" = 1 ] || exit 0
case ",${MANGOHUD_CONFIG-read_cfg}," in
    *,read_cfg,*) settings="$(cat "$HOME/.config/MangoHud/MangoHud.conf")" ;;
    *) settings='' ;;
esac
settings="$(printf '%s\n%s\n' "$settings" "${MANGOHUD_CONFIG-}" | tr ',' '\n')"
setting() { printf '%s\n' "$settings" | sed -n "s/ *#.*//; s/^$1 *= *//p" | tail -n 1; }
printf 'capped at %s\n' "$(setting fps_limit)"
[ "$(setting no_display)" != 1 ] || exit 0
[ "$(setting alpha)" = 0 ] || echo 'overlay drawn'
if [ "$(setting autostart_log)" = 1 ]; then
    folder="$(setting output_folder)"
    { echo 'fps,frametime' > "${folder:-$HOME}/game.csv"; } 2>/dev/null \
        || echo 'Failed to write log file'
fi
SH
chmod +x "$run_tmp/bin/rigsignal-agent" "$run_tmp/bin/systemctl" "$run_tmp/bin/journalctl" \
    "$run_tmp/bin/game"

run_failures=0
run_fail() {
    echo "run/$1" >&2
    run_failures=$((run_failures + 1))
}

# $1 = name, $2 = no-folder on a new PC; sets player_home, log_dir and own_dir, the folder
# for the logs that the launcher itself asks for. The settings are
# the two lines that the installer writes. It makes no folder for the logs. With a
# config file of their own nobody's test depends on the /etc/rigsignal of this PC.
new_player() {
    player_home="$run_tmp/$1"
    log_dir="$player_home/.local/share/MangoHud"
    own_dir="$player_home/.local/share/rigsignal/mangohud"
    mkdir -p "$player_home/.config/MangoHud" "$player_home/.config/rigsignal"
    echo '[collection]' > "$player_home/.config/rigsignal/rigsignal.toml"
    [ "${2-}" = no-folder ] || mkdir -p "$log_dir"
    printf '%s\n' "output_folder=$log_dir" 'autostart_log=1' \
        > "$player_home/.config/MangoHud/MangoHud.conf"
}

run_game() {     # $@ = the player's environment; prints what the game printed
    env -i HOME="$player_home" XDG_RUNTIME_DIR="$player_home/runtime" \
        PATH="$run_tmp/bin:/usr/bin:/bin" "$@" "$launcher" run "$run_tmp/bin/game" 2>&1
}

# With the overlay shown the settings file is read and there is a log. So the
# stand-in can log, and the missing log below means something.
new_player overlay-shown
run_out="$(run_game RIGSIGNAL_MANGOHUD=display)"
[ -f "$log_dir/game.csv" ] || run_fail "overlay-shown: no frame log: $run_out"
case "$run_out" in *'overlay drawn'*) ;; *) run_fail "overlay-shown: no overlay: $run_out" ;; esac
run_out="$(run_game RIGSIGNAL_MANGOHUD=display MANGOHUD_CONFIG=fps_limit=60)"
case "$run_out" in
    *'MANGOHUD_CONFIG='*'fps_limit=60'*'capped at 60'*'overlay drawn'*) ;;
    *) run_fail "overlay-shown: the player's MANGOHUD_CONFIG is gone: $run_out" ;;
esac
# With words of their own MangoHud reads no file, and there is a log all the same.
new_player shown-own-words
run_out="$(run_game RIGSIGNAL_MANGOHUD=display MANGOHUD_CONFIG=fps_limit=60)"
[ -f "$own_dir/game.csv" ] || run_fail "shown-own-words: no frame log: $run_out"
case "$run_out" in
    *',fps_limit=60'$'\n'*) ;;
    *) run_fail "shown-own-words: the player's words are not the last: $run_out" ;;
esac
# Whoever has the file read as well keeps the folder that the file names.
new_player shown-own-file
mkdir "$player_home/mine"
printf '%s\n' "output_folder=$player_home/mine" >> "$player_home/.config/MangoHud/MangoHud.conf"
run_out="$(run_game RIGSIGNAL_MANGOHUD=display MANGOHUD_CONFIG=read_cfg,fps_limit=60)"
[ -f "$player_home/mine/game.csv" ] || run_fail "shown-own-file: no log in their folder: $run_out"

# The plain launch option: nothing is drawn, and there is a frame log.
for own in '' read_cfg; do
    new_player "plain-$own"
    echo 'fps_limit=30' >> "$player_home/.config/MangoHud/MangoHud.conf"
    run_out="$(run_game ${own:+"MANGOHUD_CONFIG=$own"})"
    # Only with the player's read_cfg is their settings file read.
    case "$own/$run_out" in
        read_cfg/*'capped at 30'* | /*'capped at ') ;;
        *) run_fail "plain $own: the settings file: $run_out" ;;
    esac
    case "$run_out" in *'overlay drawn'*) run_fail "plain $own: the overlay is drawn: $run_out" ;; esac
    [ -f "$own_dir/game.csv" ] || run_fail "plain $own: no frame log: $run_out"
done

# On a new PC nobody has made the folder for the logs yet. The agent reads
# /tmp/MangoHud only while there is no ~/.local/share/MangoHud, so whoever logs there
# must not get the other one. A PC that has a /tmp/MangoHud can't be such a new PC.
ran='20 scenarios'
if [ -e /tmp/MangoHud ]; then
    ran='15 scenarios, 5 skipped'
    echo "run/new-pc and tmp-folder: SKIPPED, this PC has a /tmp/MangoHud"
else
    for word in RIGSIGNAL_MANGOHUD=auto RIGSIGNAL_MANGOHUD=display MANGOHUD=1; do
        new_player "new-pc-$word" no-folder
        run_out="$(run_game "$word")"
        [ "$word" != RIGSIGNAL_MANGOHUD=auto ] || log_dir="$own_dir"
        [ -f "$log_dir/game.csv" ] || run_fail "new-pc $word: no frame log: $run_out"
    done
    for word in RIGSIGNAL_MANGOHUD=auto RIGSIGNAL_MANGOHUD=display; do
        new_player "tmp-folder-$word" no-folder
        printf '%s\n' 'output_folder=/tmp/MangoHud' 'autostart_log=1' \
            > "$player_home/.config/MangoHud/MangoHud.conf"
        mkdir /tmp/MangoHud
        run_out="$(run_game "$word")" || true
        mv /tmp/MangoHud "$player_home/logs"
        [ "$word" = RIGSIGNAL_MANGOHUD=auto ] || own_dir="$player_home/logs"
        [ -f "$own_dir/game.csv" ] ||
            run_fail "tmp-folder $word: no frame log in $own_dir: $run_out"
        [ ! -e "$log_dir" ] || run_fail "tmp-folder $word: a new folder hides /tmp/MangoHud"
    done
fi

# Gaming Mode: the agent reads Gamescope's pipe and no log, so none is written. With
# frame timing switched off in the config file it reads neither.
for why in gaming timing-off; do
    for round in 'auto no_display=1,fps_limit=60' 'display fps_limit=60'; do
        new_player "$why-${round%% *}" no-folder
        if [ "$why" = gaming ]; then
            mkdir -p "$player_home/runtime/gamescope.1"
            mkfifo "$player_home/runtime/gamescope.1/stats.pipe"
        else
            echo 'frame_timing = false' >> "$player_home/.config/rigsignal/rigsignal.toml"
        fi
        run_out="$(run_game "RIGSIGNAL_MANGOHUD=${round%% *}" MANGOHUD_CONFIG=fps_limit=60)"
        case "$run_out" in
            *"MANGOHUD_CONFIG=${round#* }"$'\n'*) ;;
            *) run_fail "$why ${round%% *}: other words than '${round#* }': $run_out" ;;
        esac
        for made in "$log_dir" "$own_dir"; do
            [ ! -e "$made" ] || run_fail "$why ${round%% *}: a folder for logs that nobody reads"
        done
    done
done

# What the player set stays, after the launcher's own word, so that it wins.
new_player own-words
run_out="$(run_game MANGOHUD_CONFIG=fps_limit=60,position=top-right)"
case "$run_out" in
    *'MANGOHUD_CONFIG='*',fps_limit=60,position=top-right'*'capped at 60'*) ;;
    *) run_fail "own-words: the player's MANGOHUD_CONFIG is gone: $run_out" ;;
esac
# Their no_display hides the overlay in MangoHud's own way, and that means no log.
new_player own-no-display
run_out="$(run_game MANGOHUD_CONFIG=no_display=1)"
[ ! -e "$own_dir/game.csv" ] || run_fail "own-no-display: a log under no_display: $run_out"
run_out="$(run_game MANGOHUD_CONFIG=no_display=0,alpha=1)"
case "$run_out" in
    *'overlay drawn'*) ;;
    *) run_fail "own-words: the player's words don't win: $run_out" ;;
esac

# Opted out, nothing is set and no folder made.
new_player opted-out no-folder
run_out="$(run_game RIGSIGNAL_MANGOHUD=0)"
case "$run_out" in
    *MANGOHUD=unset*MANGOHUD_CONFIG=unset*) ;;
    *) run_fail "opted-out: MangoHud was switched on: $run_out" ;;
esac
for made in "$log_dir" "$own_dir"; do
    [ ! -e "$made" ] || run_fail "opted-out: a folder for logs that nobody asked for"
done

# At the start of a game the finished logs in RigSignal's own folder go, and nothing
# else: no log of the last day, no other file, and none in a folder of the player's.
for word in RIGSIGNAL_MANGOHUD=auto RIGSIGNAL_MANGOHUD=display RIGSIGNAL_MANGOHUD=0; do
    new_player "old-logs-$word"
    mkdir -p "$own_dir/theirs" "$player_home/linked"
    for old in "$own_dir/old game.csv" "$own_dir/notes.txt" "$own_dir/theirs/old.csv" \
        "$log_dir/old.csv" "$player_home/linked/old.csv"; do
        echo 60 > "$old"
        touch -d '25 hours ago' "$old"
    done
    echo 60 > "$own_dir/running.csv"
    touch -d '23 hours ago' "$own_dir/running.csv"
    run_out="$(run_game "$word")"
    [ ! -e "$own_dir/old game.csv" ] || run_fail "old-logs $word: an old log is still there"
    for kept in "$own_dir/running.csv" "$own_dir/notes.txt" "$own_dir/theirs/old.csv" \
        "$log_dir/old.csv"; do
        [ -f "$kept" ] || run_fail "old-logs $word: gone: ${kept#"$player_home/"}"
    done
    # Nor through a link that stands in the folder's place.
    mv "$own_dir" "$own_dir.before"
    ln -s "$player_home/linked" "$own_dir"
    run_out="$(run_game "$word")"
    [ -f "$player_home/linked/old.csv" ] || run_fail "old-logs $word: gone behind a link"
done

[ "$run_failures" -eq 0 ] || { echo "rigsignal run: $run_failures checks failed" >&2; exit 1; }
echo "rigsignal launcher MangoHud settings guard: PASS ($ran)"

# ── `rigsignal run` must leave the always-on agent on after a Steam game ──────
#
# Always on means active AND enabled before the game. Active alone can be an agent
# left over from a game whose watcher was killed. A Steam game has a SteamAppId that
# is a number and not 0; without one the agent may not see the game end, and only its
# own end writes the summary. $(...) returns only when the watcher, which holds the
# pipe, has ended too: every call is noted by then.

# active, enabled, SteamAppId, stops
for round in '1 1 1091500 0' '1 1 0 1' '1 1 empty 1' '1 1 unset 1' '1 1 12ab 1' \
    '1 0 unset 1' '0 1 unset 1' '0 0 unset 1' '1 0 1091500 1' '0 1 1091500 1'; do
    # shellcheck disable=SC2086  # four words on purpose
    set -- $round
    case "$3" in
        unset) app_id='' ;;
        empty) app_id='SteamAppId=' ;;
        *)     app_id="SteamAppId=$3" ;;
    esac
    new_player "always-on-$1$2-$3"
    run_out="$(run_game "UNIT_ACTIVE=$1" "UNIT_ENABLED=$2" ${app_id:+"$app_id"})"
    stops="$(grep -c ' stop ' "$player_home/systemctl-calls" || true)"
    case "$run_out" in
        *MANGOHUD=1*) ;;
        *) run_fail "always-on: the game did not run: $run_out" ;;
    esac
    [ "$stops" -eq "$4" ] ||
        run_fail "always-on: active $1, enabled $2, app id $3: stopped $stops times, expected $4"
done

# ── An always-on agent whose program file was replaced is restarted ───────────
#
# An update puts a new file in the place of the old one; the agent that runs goes on
# with the old one, and /proc calls it deleted. The stand-in agent is a copy of
# `sleep`. Each round works with a copy of the launcher that looks for the agent's
# session file, which is there while a game runs, in the player's folder. The restart
# is asked for before the game, and the game doesn't wait for it.

# name, active, enabled, what happens, in order
for round in 'same 1 1 game' 'replaced 1 1 --user restart --no-block game' \
    'refused 1 1 --user restart --no-block game' \
    'playing 1 1 game' 'gone 1 1 game' 'no-pid 1 1 game' \
    'left-over 1 0 --user start game --user stop'; do
    # shellcheck disable=SC2086  # words on purpose
    set -- $round
    name="$1" active="$2" enabled="$3"
    shift 3
    new_player "update-$name"
    mkdir "$player_home/program" "$player_home/rigsignal"
    program="$player_home/program/sleep"
    cp "$(command -v sleep)" "$program"
    "$program" 60 &
    agent_pid=$!
    for _ in $(seq 50); do
        case "$(readlink "/proc/$agent_pid/exe")" in */program/sleep) break ;; esac
        sleep 0.1
    done
    if [ "$name" != same ]; then
        cp "$program" "$program.new"
        mv -f "$program.new" "$program"
    fi
    unit_pid="$agent_pid"
    case "$name" in
        gone)    mv "$program" "$program.away" ;;
        no-pid)  unit_pid=0 ;;
        playing) echo '{}' > "$player_home/rigsignal/session.json" ;;
    esac
    sed "s|/tmp/rigsignal/|$player_home/rigsignal/|" "$launcher" > "$player_home/launcher"
    chmod +x "$player_home/launcher"
    began="$(date +%s)"
    run_out="$(launcher="$player_home/launcher" run_game "UNIT_ACTIVE=$active" \
        "UNIT_ENABLED=$enabled" "UNIT_PID=$unit_pid" "UNIT_RESTART=$name" \
        SteamAppId=1091500)" || true
    took=$(($(date +%s) - began))
    kill "$agent_pid" 2>/dev/null || true
    wait "$agent_pid" 2>/dev/null || true
    happened="$(sed -nE 's/^ (--user )?(start|restart --no-block|restart|stop|waited|game) .*/\1\2/p' \
        "$player_home/systemctl-calls" | tr '\n' ' ')"
    [ "$happened" = "$* " ] || run_fail "update-$name: told '$happened', expected '$* ': $run_out"
    [ "$took" -lt 5 ] || run_fail "update-$name: the game had to wait: $took seconds in all"
done

# ── `rigsignal status` must name the streams that the config file switches off ──

new_player switches
mkdir -p "$player_home/.config/rigsignal"
told_off() {     # stdin = the config file; prints the line about switches, if any
    cat > "$player_home/.config/rigsignal/rigsignal.toml"
    env -i HOME="$player_home" PATH="$run_tmp/bin:/usr/bin:/bin" "$launcher" status 2>&1 |
        sed -n 's/^  Switched off in the config file: //p'
}
# The line reads the file, and an agent that runs may have read an older one.
counts="(counts from the agent's next start)"
expect_off() {   # $1 = expected, $2 = told, $3 = description
    [ "$2" = "$1" ] || run_fail "switches: $3: told '$2', expected '$1'"
}
told="$(printf '%s\n' '[elasticsearch]' 'endpoint = "https://es.example"' '[collection]' \
    'network = false       # Enable for multiplayer latency tracking' | told_off)"
expect_off "network $counts" "$told" "the file of make install up to 0.4.0"
told="$(printf '%s\n' '[collection]' 'cpu=false' 'gpu = true' 'frame_timing = false' | told_off)"
expect_off "cpu, frame_timing $counts" "$told" "two switches"
# What setup writes, and names that belong to another part of the file.
told="$(printf '%s\n' '[collection]' 'ebpf = false' 'game_detection = false' '# network = false' \
    '[privacy]' 'network = false' | told_off)"
expect_off '' "$told" "no stream is off"
[ "$run_failures" -eq 0 ] || { echo "rigsignal run and status: $run_failures checks failed" >&2; exit 1; }
echo "rigsignal launcher always-on and switches guard: PASS (20 scenarios)"
