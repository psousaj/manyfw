#!/usr/bin/env bash
# Test-only fault injector. It forwards every request to the real nft binary;
# selected batch operations are delayed or report an ambiguous post-commit error.
set -euo pipefail
real_nft=/usr/sbin/nft
mkdir -p /run/manyfw-issue24
install -d -m 0700 /var/log/manyfw-issue24
touch /run/manyfw-issue24/batches.log
touch /run/manyfw-issue24/manyfw-batches.log
chmod 0600 /run/manyfw-issue24/batches.log
chmod 0600 /run/manyfw-issue24/manyfw-batches.log
caller_cmd=$(tr '\0' ' ' </proc/"$PPID"/cmdline 2>/dev/null || true)
manyfw_caller=no
[[ "$caller_cmd" == *manyfw* ]] && manyfw_caller=yes
# A check-only invocation (`nft --check`) never commits. Two callers make one:
# the capability probe of #65 stage 6, which names only the throwaway
# `inet manyfw_probe_<digits>` table, and `apply --dry-run`, which validates the
# real change to `inet manyfw`. The archived copy of each is tagged by what
# the batch names (`CHECK-PROBE ` or `CHECK-OWNED `), so that the batch
# validator judges each against its own grammar, counts neither as a commit,
# and refuses a batch that is not what its tag says.
check_only=no
for arg in "$@"; do
    [[ "$arg" == --check || "$arg" == -c ]] && check_only=yes
done
check_tag() {
    [[ "$check_only" == yes ]] || return 0
    if grep -q 'manyfw_probe_' "$1"; then printf 'CHECK-PROBE '; else printf 'CHECK-OWNED '; fi
}
# Appends one archive record (the tag, the payload and the newline) with a
# single append under the target's lock, so that writers that overlap (the
# CLI's batches and the recovery worker's) never interleave their records.
append_record() {
    ( flock 9; cat "$2" >&9 ) 9>>"$1"
}
archive_batch() {
    local record
    record=$(mktemp /run/manyfw-issue24/.record.XXXXXX) || return 1
    { check_tag "$1"; cat "$1"; printf '\n'; } >"$record"
    append_record /run/manyfw-issue24/batches.log "$record"
    if [[ "$manyfw_caller" == yes ]]; then
        append_record /run/manyfw-issue24/manyfw-batches.log "$record"
        append_record /var/log/manyfw-issue24/production-batches.log "$record"
    fi
    rm -f "$record"
}
batch_has_table_action() {
    python3 - "$1" "$2" <<'PY'
import json, pathlib, re, sys
path, action = pathlib.Path(sys.argv[1]), sys.argv[2]
text = path.read_text(encoding="utf-8")
try:
    document = json.loads(text)
except json.JSONDecodeError:
    raise SystemExit(0 if re.search(
        rf"(?m)^\s*{re.escape(action)}\s+table\s+inet\s+manyfw(?:\s|$)", text
    ) else 1)
def matches(value):
    if isinstance(value, dict):
        candidate = value.get(action)
        if isinstance(candidate, dict):
            for entity, details in candidate.items():
                if not isinstance(details, dict):
                    continue
                if entity == "table" and details.get("family") == "inet" \
                        and details.get("name") == "manyfw":
                    return True
                # ManyFW deletes its verified table by kernel handle only, so
                # a replaced table makes the batch fail instead of deleting it.
                if action == "delete" and entity == "table" \
                        and details.get("family") == "inet" \
                        and "name" not in details \
                        and type(details.get("handle")) is int:
                    return True
                if details.get("family") == "inet" \
                        and (details.get("table") == "manyfw"
                             or details.get("name") == "manyfw"):
                    return True
        return any(matches(child) for child in value.values())
    if isinstance(value, list):
        return any(matches(child) for child in value)
    return False
raise SystemExit(0 if matches(document) else 1)
PY
}
# Atomically publish a one-line marker under /run/manyfw-issue24.
write_marker() {
    local temp
    temp=$(mktemp "/run/manyfw-issue24/.$1.XXXXXX") || return 1
    printf '%s\n' "$2" >"$temp" && mv -f "$temp" "/run/manyfw-issue24/$1"
}
# Wait without starting a child process: a child would inherit the
# transaction lock this shim holds and outlive it, so it must not exist
# while the CLI may be killed. A FIFO opened read-write never delivers data.
inline_delay() {
    local fifo delay_fd
    fifo=$(mktemp -u /run/manyfw-issue24/inline-delay.XXXXXX)
    mkfifo -m 0600 "$fifo"
    exec {delay_fd}<>"$fifo"
    rm -f "$fifo"
    read -r -t "$1" -u "$delay_fd" _ || true
    exec {delay_fd}>&-
}
# Record that the designated batch committed, for the scenario to check.
record_apply_commit() {
    : >/run/manyfw-issue24/apply-batch-committed
    printf 'shim=%s committed\n' "$1" >>/run/manyfw-issue24/apply-commits.log
}
batch_has_apply() {
    batch_has_table_action "$1" create || batch_has_table_action "$1" add
}
batch_has_flush() {
    python3 - "$1" <<'PY'
import json, pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
try:
    document = json.loads(text)
except json.JSONDecodeError:
    raise SystemExit(0 if re.search(r"(?m)^\s*flush(?:\s|$)", text) else 1)
def matches(value):
    if isinstance(value, dict):
        return "flush" in value or any(matches(child) for child in value.values())
    if isinstance(value, list):
        return any(matches(child) for child in value)
    return False
raise SystemExit(0 if matches(document) else 1)
PY
}
if [[ "$manyfw_caller" == yes && " $* " == *" flush "* ]]; then
    # One record per log, appended under the lock like every other record.
    flush_record=$(mktemp /run/manyfw-issue24/.record.XXXXXX)
    printf 'flush %s\n' "$*" >"$flush_record"
    append_record /run/manyfw-issue24/manyfw-batches.log "$flush_record"
    append_record /var/log/manyfw-issue24/production-batches.log "$flush_record"
    rm -f "$flush_record"
    printf 'issue24 test shim refused an nftables flush command\n' >&2
    exit 44
fi
batch_file=
for ((i = 1; i < $#; i++)); do
    if [[ "${!i}" == -f || "${!i}" == --file ]]; then
        next=$((i + 1))
        if [[ "${!next}" == - ]]; then batch_file=-; else batch_file=${!next}; fi
        break
    fi
done
if [[ -n "$batch_file" && "$batch_file" != - && -f "$batch_file" ]]; then
    archive_batch "$batch_file"
    if [[ "$manyfw_caller" == yes ]] \
        && batch_has_flush "$batch_file"; then
        printf 'issue24 test shim refused an nftables flush command\n' >&2
        exit 44
    fi
fi
if [[ "$batch_file" == - ]]; then
    batch=$(mktemp /run/manyfw-issue24/nft-batch.XXXXXX)
    trap 'rm -f -- "$batch"' EXIT
    cat >"$batch"
    archive_batch "$batch"
    if [[ "$manyfw_caller" == yes ]] \
        && batch_has_flush "$batch"; then
        printf 'issue24 test shim refused an nftables flush command\n' >&2
        exit 44
    fi
    # A check-only call (`nft --check`: the capability probe, `apply
    # --dry-run`'s validation) never commits, so no fault is ever injected
    # into it: not a delay, a truncation, a refused delete, a pause, nor an
    # ambiguous post-commit error, and it never consumes a marker meant for
    # the designated real submission (it runs the batch as given).
    if [[ "$check_only" == yes ]]; then
        check_args=()
        check_replace=no
        for arg in "$@"; do
            if [[ "$check_replace" == yes ]]; then
                check_args+=("$batch")
                check_replace=no
            else
                check_args+=("$arg")
                [[ "$arg" == -f || "$arg" == --file ]] && check_replace=yes
            fi
        done
        "$real_nft" "${check_args[@]}"
        exit $?
    fi
    # One-shot delay for the designated submission only: the first apply
    # batch of a `manyfw apply` CLI after a scenario created a delay file.
    # The rename consumes the file atomically, so a later batch (the CLI's or
    # the worker's rollback, which can also create the table) is never
    # delayed. The file may hold the delay in seconds; empty (touch) means 8.
    # `delay-apply` hands the batch off to a subshell that outlives the CLI;
    # `delay-apply-inline` waits in this shim, which dies with the CLI.
    delayed_apply=no
    if [[ "$manyfw_caller" == yes && "$caller_cmd" == *" apply "* ]] \
        && batch_has_apply "$batch"; then
        for mode in delay-apply delay-apply-inline; do
            if mv -f "/run/manyfw-issue24/$mode" "/run/manyfw-issue24/$mode.consumed.$$" 2>/dev/null; then
                delay=$(cat "/run/manyfw-issue24/$mode.consumed.$$" 2>/dev/null || true)
                rm -f "/run/manyfw-issue24/$mode.consumed.$$"
                [[ "$delay" =~ ^[0-9]+$ ]] || delay=8
                case "$mode" in
                    delay-apply) delayed_apply=handoff ;;
                    *) delayed_apply=inline ;;
                esac
                # This shim is the CLI's direct child: scenarios check that
                # it dies with the CLI (PR_SET_PDEATHSIG).
                write_marker apply-batch-shim "$$"
                break
            fi
        done
    fi
    if batch_has_apply "$batch" \
        && [[ -e /run/manyfw-issue24/pause-verification ]]; then
        # Arm a state-aware pause; the first table read after the durable state
        # becomes Verifying is the real backend verification boundary.
        touch /run/manyfw-issue24/pause-verification-armed
        rm -f /run/manyfw-issue24/pause-verification
    fi
    if batch_has_apply "$batch" \
        && [[ -e /run/manyfw-issue24/truncate-apply ]]; then
        truncated=$(mktemp /run/manyfw-issue24/nft-truncated.XXXXXX)
        trap 'rm -f -- "$batch" "$truncated"' EXIT
        size=$(stat -c %s "$batch")
        head -c "$((size / 2))" "$batch" >"$truncated"
        real_args=()
        replace_next=no
        for arg in "$@"; do
            if [[ "$replace_next" == yes ]]; then
                real_args+=("$truncated")
                replace_next=no
            else
                real_args+=("$arg")
                [[ "$arg" == -f || "$arg" == --file ]] && replace_next=yes
            fi
        done
        if "$real_nft" "${real_args[@]}"; then
            exit 46
        else
            result=$?
            exit "$result"
        fi
    fi
    if batch_has_table_action "$batch" delete \
        && [[ -e /run/manyfw-issue24/fail-rollback ]]; then
        exit 43
    fi
    real_args=()
    replace_next=no
    for arg in "$@"; do
        if [[ "$replace_next" == yes ]]; then
            real_args+=("$batch")
            replace_next=no
        else
            real_args+=("$arg")
            [[ "$arg" == -f || "$arg" == --file ]] && replace_next=yes
        fi
    done
    shim_pid=$$
    if [[ "$delayed_apply" == handoff ]]; then
        # ManyFW binds this shim to the CLI's life (PR_SET_PDEATHSIG), so a
        # killed CLI kills it. The delayed batch is handed to the real nft
        # from this subshell, which the signal does not reach and which
        # inherited the transaction lock: it emulates a submitter that
        # outlives the CLI, so recovery must wait for it. Its output goes to
        # a file, not the dead CLI's pipes, so SIGPIPE cannot end it. The
        # marker is written at this boundary once the real nft has committed.
        rm -f /run/manyfw-issue24/apply-batch-committed
        (
            sleep "$delay"
            "$real_nft" "${real_args[@]}"
            status=$?
            if [[ $status -eq 0 ]]; then
                record_apply_commit "$shim_pid"
            fi
            exit "$status"
        ) </dev/null >>/run/manyfw-issue24/handoff-nft.log 2>&1 &
        handoff_pid=$!
        write_marker apply-batch-handed-off "$handoff_pid"
        wait "$handoff_pid"
        result=$?
    else
        if [[ "$delayed_apply" == inline ]]; then
            rm -f /run/manyfw-issue24/apply-batch-committed
            inline_delay "$delay"
        fi
        "$real_nft" "${real_args[@]}"
        result=$?
        if [[ "$delayed_apply" == inline && $result -eq 0 ]]; then
            record_apply_commit "$shim_pid"
        fi
    fi
    if batch_has_apply "$batch" \
        && [[ $result -eq 0 && -e /run/manyfw-issue24/pause-after-commit ]]; then
        touch /run/manyfw-issue24/apply-committed
        while [[ -e /run/manyfw-issue24/hold-after-commit ]]; do sleep 0.1; done
    fi
    if batch_has_table_action "$batch" delete \
        && [[ $result -eq 0 && -e /run/manyfw-issue24/fail-after-rollback-commit ]]; then
        exit 45
    fi
    if batch_has_apply "$batch" \
        && [[ $result -eq 0 && -e /run/manyfw-issue24/fail-after-commit ]]; then
        exit 42
    fi
    exit "$result"
fi
if [[ -e /run/manyfw-issue24/pause-verification-armed \
    && " $* " == *" list table inet manyfw "* ]]; then
    if python3 - <<'PY'
import glob, json
for path in glob.glob('/var/lib/manyfw/transactions/*.json'):
    try:
        with open(path, encoding='utf-8') as source:
            if json.load(source).get('state', '').lower() == 'verifying':
                raise SystemExit(0)
    except (OSError, ValueError):
        continue
raise SystemExit(1)
PY
    then
        rm -f /run/manyfw-issue24/pause-verification-armed
        sleep 45
    fi
fi
exec "$real_nft" "$@"
