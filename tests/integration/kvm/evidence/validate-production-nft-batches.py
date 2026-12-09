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


def _decode_operation(command):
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
            # would resolve a present name instead of the handle.
            handle = details.get("handle")
            if set(details) != {"family", "handle"} or type(handle) is not int or handle <= 0:
                return None
            return operation, entity, details
        if not isinstance(details.get("name"), str) or not details["name"]:
            return None
    else:
        if details.get("table") != "manyfw":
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


def validate(text):
    lines = [line for line in text.splitlines() if line.strip()]
    if not lines:
        raise ValueError("production batch archive contains no JSON transactions")

    has_manyfw_transaction = False
    for number, line in enumerate(lines, 1):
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
