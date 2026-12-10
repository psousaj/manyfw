#!/usr/bin/env python3
"""Fail-closed validation of archived production nftables JSON batches."""

import ipaddress
import json
import pathlib
import re
import sys


ENTITY_OPERATIONS = {
    # `set` and `element` (#65 stage 5, chains-v11): the owned docker: source
    # set PAIRS, declared by Apply and restore with `flags timeout` and the
    # fixed element timeout, their elements CREATED by docker-sync (an add with
    # NLM_F_EXCL, each with a timeout: a create of an element that exists fails
    # with EEXIST, whereas a plain `add` of one updates its expiry from Linux
    # 6.12). An element is never added with `add`, never deleted, and a set is
    # never flushed: the only delete is of ManyFW's table (rollback).
    "add": {"table", "chain", "rule", "set"},
    "create": {"table", "element"},
    "delete": {"table"},
}
# An owned docker: source set: `docker_src_`, 16 hex digits, the family, and
# the slot of its pair (`_a` or `_b`).
SOURCE_SET = re.compile(r"docker_src_[0-9a-f]{16}_(v4|v6)_(a|b)")
# The kernel-enforced lifetime of every element (DOCKER_SOURCE_ELEMENT_TIMEOUT_SECS).
ELEMENT_TIMEOUT = 30
# Check-only batches (#65 stage 6): an `nft --check` never commits. The test
# shim tags the archived copy of one by what it names. A `CHECK-PROBE ` batch is
# the capability probe's, naming only the throwaway table
# `inet manyfw_probe_<digits>`; a `CHECK-OWNED ` batch is the change
# `apply --dry-run` validates, which must obey every rule of a production batch
# (ManyFW's table only, no flush). Each is judged against its own grammar,
# neither is a ManyFW transaction, and a batch that is not what its tag says
# is refused.
CHECK_PROBE_TAG = "CHECK-PROBE "
CHECK_OWNED_TAG = "CHECK-OWNED "
PROBE_TABLE = re.compile(r"manyfw_probe_[0-9]+")
ENTITY_FIELDS = {
    "table": {"family", "name", "comment", "flags", "handle"},
    "chain": {
        "family", "table", "name", "handle", "type", "hook", "prio",
        "policy", "dev", "flags", "comment",
    },
    "rule": {
        "family", "table", "chain", "handle", "index", "expr",
        "position", "position_id", "comment",
    },
    "set": {"family", "table", "name", "type", "flags", "timeout"},
    "element": {"family", "table", "name", "elem"},
}


def _source_set_family(name):
    match = SOURCE_SET.fullmatch(name) if isinstance(name, str) else None
    return None if match is None else match.group(1)


def _valid_elements(elements, family, operation):
    """Only a create exists: it names `{"elem":{"val":address,"timeout":N}}`
    exactly, N from 1 to the fixed 30 (a lease anchored to the observation it
    came from: the fixed timeout less its age; the owned sets expire what is
    not renewed). An `add` or a delete of an element is never valid."""
    if operation != "create" or not isinstance(elements, list) or not elements:
        return False
    for element in elements:
        if (not isinstance(element, dict) or set(element) != {"elem"}
                or not isinstance(element["elem"], dict)
                or set(element["elem"]) != {"val", "timeout"}
                or type(element["elem"]["timeout"]) is not int
                or not 1 <= element["elem"]["timeout"] <= ELEMENT_TIMEOUT):
            return False
        value = element["elem"]["val"]
        if not isinstance(value, str):
            return False
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return False
        if address.version != (4 if family == "v4" else 6):
            return False
    return True


def _is_production_table(name):
    return name == "manyfw"


def _is_probe_table(name):
    return isinstance(name, str) and PROBE_TABLE.fullmatch(name) is not None


def _decode_operation(command, owned=_is_production_table, by_handle=True):
    """Decodes one command of a batch whose objects live in a table `owned`
    accepts: ManyFW's own, or (for a tagged check-only batch) the probe's."""
    if not isinstance(command, dict) or len(command) != 1:
        return None
    operation, body = next(iter(command.items()))
    if operation not in ENTITY_OPERATIONS or not isinstance(body, dict) or len(body) != 1:
        return None
    entity, details = next(iter(body.items()))
    if entity not in ENTITY_OPERATIONS[operation] or not isinstance(details, dict):
        return None
    if not set(details).issubset(ENTITY_FIELDS[entity]):
        return None
    if not isinstance(details.get("family"), str) or details["family"] != "inet":
        return None
    if entity == "table":
        if operation == "delete" and "name" not in details:
            # ManyFW deletes its verified table by kernel handle only; nft
            # would resolve a present name instead of the handle. A probe
            # table is never deleted by handle: it is never created.
            if not by_handle:
                return None
            handle = details.get("handle")
            if set(details) != {"family", "handle"} or type(handle) is not int or handle <= 0:
                return None
            return operation, entity, details
        if not isinstance(details.get("name"), str) or not details["name"]:
            return None
    else:
        if not owned(details.get("table")):
            return None
        named = "chain" if entity == "rule" else "name"
        if not isinstance(details.get(named), str):
            return None
        if not details.get(named):
            return None
    if entity in {"set", "element"}:
        family = _source_set_family(details.get("name"))
        if family is None:
            return None
        if entity == "set" and (
            set(details) != {"family", "table", "name", "type", "flags", "timeout"}
            or details["type"] != ("ipv4_addr" if family == "v4" else "ipv6_addr")
            or details["flags"] != ["timeout"]
            or type(details["timeout"]) is not int
            or details["timeout"] != ELEMENT_TIMEOUT
        ):
            return None
        if entity == "element" and not _valid_elements(
            details.get("elem"), family, operation
        ):
            return None
    if entity == "chain" and "hook" in details:
        # ManyFW's filter chains (input, forward, output), and its two nat
        # chains (#65 stage 4) at exactly their hooks and priorities.
        # `hook` and `prio` come from archived JSON: only a string hook and an
        # int priority may be hashed into a set (a dict or list there is a
        # malformed batch to refuse, never a crash).
        hook, prio = details.get("hook"), details.get("prio")
        nat = (
            isinstance(hook, str)
            and type(prio) is int
            and (hook, prio) in {("prerouting", -110), ("postrouting", 90)}
        )
        if (
            details.get("policy") != "accept"
            or type(prio) is not int
            or not (
                (
                    details.get("type") == "filter"
                    and isinstance(hook, str)
                    and hook in {"input", "forward", "output"}
                )
                or (details.get("type") == "nat" and nat)
            )
        ):
            return None
    if entity == "rule" and (
        not isinstance(details.get("expr"), list) or not details["expr"]
    ):
        return None
    return operation, entity, details


def _is_manyfw_operation(operation, entity, details):
    if entity == "table":
        return details.get("name") == "manyfw"
    return details.get("table") == "manyfw"


def _is_probe_operation(operation, entity, details):
    if entity == "table":
        return _is_probe_table(details.get("name"))
    return _is_probe_table(details.get("table"))


def _validate_check_only(number, transaction):
    """A `CHECK-PROBE` batch: the capability probe, which `nft --check`
    parses and evaluates but never commits. It creates its ONE throwaway
    `inet manyfw_probe_<digits>` table exclusively (`create table`, the first
    command: it fails if the name exists), then adds objects of that table;
    it never adds (non-exclusively) or deletes the table, and nothing else is
    accepted, so the tag cannot carry ManyFW's table, a foreign one, or a
    flush."""
    tables = set()
    creates = 0
    for index, command in enumerate(transaction["nftables"]):
        decoded = _decode_operation(command, owned=_is_probe_table, by_handle=False)
        if decoded is None or not _is_probe_operation(*decoded):
            raise ValueError(
                f"production batch archive line {number} has an invalid check-only operation"
            )
        operation, entity, details = decoded
        if entity == "table":
            if operation != "create" or index != 0:
                raise ValueError(
                    f"production batch archive line {number} has an invalid check-only "
                    "operation (the probe table is created exclusively, first, and never "
                    "added or deleted)"
                )
            creates += 1
        tables.add(details["name"] if entity == "table" else details["table"])
    if creates != 1:
        raise ValueError(
            f"production batch archive line {number} has an invalid check-only operation "
            "(the probe creates its table exactly once)"
        )
    if len(tables) != 1:
        raise ValueError(
            f"production batch archive line {number} has a check-only batch of several tables"
        )


def _validate_production(number, transaction):
    """One production batch: every operation is ManyFW's own, no flush. True
    when it holds a ManyFW table operation (it always does if it is valid)."""
    has_manyfw_transaction = False
    for index, command in enumerate(transaction["nftables"]):
        if isinstance(command, dict) and "flush" in command:
            raise ValueError("production batch archive contains an nftables flush operation")
        decoded = _decode_operation(command)
        if decoded is None:
            raise ValueError(
                f"production batch archive line {number} has an invalid nftables operation"
            )
        operation, entity, details = decoded
        if operation == "delete" and entity == "table" and "name" not in details:
            # The handle was read from the verified marked inet manyfw
            # table; a replaced table makes the atomic batch fail. Accept
            # only ManyFW's shape: one handle delete leading the batch.
            if index != 0:
                raise ValueError(
                    f"production batch archive line {number} has a misplaced handle delete"
                )
            has_manyfw_transaction = True
            continue
        if not _is_manyfw_operation(*decoded):
            raise ValueError(
                f"production batch archive line {number} mutates outside inet manyfw"
            )
        has_manyfw_transaction = True
    return has_manyfw_transaction


def validate(text):
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        raise ValueError("production batch archive contains no JSON transactions")

    has_manyfw_transaction = False
    for number, line in enumerate(lines, 1):
        tag = next((t for t in (CHECK_PROBE_TAG, CHECK_OWNED_TAG) if line.startswith(t)), None)
        if tag is not None:
            line = line[len(tag):]
        try:
            transaction = json.loads(line)
        except json.JSONDecodeError as error:
            raise ValueError(
                f"production batch archive line {number} is not JSON: {error}"
            ) from error
        if (
            not isinstance(transaction, dict)
            or set(transaction) != {"nftables"}
            or not isinstance(transaction["nftables"], list)
            or not transaction["nftables"]
        ):
            raise ValueError(
                f"production batch archive line {number} has an invalid nftables batch envelope"
            )
        if tag is None:
            has_manyfw_transaction |= _validate_production(number, transaction)
            continue
        for command in transaction["nftables"]:
            if isinstance(command, dict) and "flush" in command:
                raise ValueError("production batch archive contains an nftables flush operation")
        if tag == CHECK_PROBE_TAG:
            _validate_check_only(number, transaction)
        else:
            try:
                _validate_production(number, transaction)
            except ValueError as error:
                raise ValueError(
                    f"production batch archive line {number} has an invalid check-only "
                    f"operation (a CHECK-OWNED batch must be a production batch): {error}"
                ) from error
        # No check-only batch commits anything: it is no transaction.
    if not has_manyfw_transaction:
        raise ValueError("production batch archive contains no ManyFW table operation")


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: validate-production-nft-batches.py ARCHIVE")
    try:
        validate(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        raise SystemExit(str(error)) from error


if __name__ == "__main__":
    main()
