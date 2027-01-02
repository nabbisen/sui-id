#!/usr/bin/env python3.14
"""0.103.0 stage 1 Part C item 2: is every recorded dependency decision in
`contracts/dependency-decisions.toml` still the current state of this
project's own `Cargo.toml`, and still worth a look against crates.io?

That file records every direct `[workspace.dependencies]` crate this
project has deliberately left below crates.io's newest published
version, and why (`scripts/check-direct-dependencies.py`'s own module
doc has the full schema). This script is the thing that reads it back
against the two sources it could drift from:

  1. **This project's own `Cargo.toml`** -- if the crate's pinned
     version there no longer matches `pinned_version` in the decision,
     the decision is stale: either the gap was closed (the crate caught
     up, by this decision's own fix or an unrelated one) or someone
     pinned a different version without updating this file. Either way
     the row no longer describes reality and must be updated or
     removed. This is a **refusal** (exit 1), checked with no network
     access at all.
  2. **crates.io itself**, fresh every run, the same `max_version`
     lookup `scripts/check-published-versions.py` already uses for its
     own one live-network call -- not a decision recorded anywhere this
     project publishes, which is the mistake RFC 143 stage 2 part D's
     `openssl-src` check made (comparing a crate's reported version
     against its own stale self). If crates.io now reports something
     newer than `newest_at_recording`, that is not by itself a failure
     -- the reason a gap was left open does not expire just because
     the gap widened -- but it is printed, so a reader knows the
     decision has not been re-confirmed against the current registry.

Not a CI lane (the dispatch's own instruction): no workflow calls this.
Run by hand, at release time or whenever a dependency bump is being
considered, alongside check-openssl-freshness.py and
check-published-versions.py.

Exit 0 = every decision's `pinned_version` still matches Cargo.toml (a
registry-ahead note, if any, is printed but does not fail the check).
Exit 1 = at least one decision no longer matches Cargo.toml. Exit 2 =
crates.io's index could not be reached for some crate, or the contract
or Cargo.toml could not be read or parsed at all -- distinct from a
refusal, because "could not verify" and "verified and it says no" must
never read the same to whoever is watching this.
"""

from __future__ import annotations

import argparse
import json
import sys
import tomllib
import urllib.error
import urllib.request
from pathlib import Path

USER_AGENT = "sui-id-release-check (https://github.com/nabbisen/sui-id)"


class UnreadableSourceError(Exception):
    """crates.io could not be reached, or returned something this script
    could not parse -- always exit 2, never folded into a refusal."""


def registry_max_version(crate: str, timeout: float) -> str:
    req = urllib.request.Request(
        f"https://crates.io/api/v1/crates/{crate}",
        headers={"User-Agent": USER_AGENT},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.load(resp)
        return data["crate"]["max_version"]
    except (urllib.error.URLError, TimeoutError, KeyError, json.JSONDecodeError) as exc:
        raise UnreadableSourceError(f"crates.io lookup for {crate}: {exc}") from exc


def cargo_toml_pinned_version(cargo_toml: dict, crate: str) -> str | None:
    """The version this project's own `[workspace.dependencies].<crate>`
    currently pins, or `None` if the crate is not a direct dependency at
    all any more -- either shape (`crate = "X"` or `crate = { version =
    "X", ... }`) that every real entry in the table uses."""
    entry = cargo_toml.get("workspace", {}).get("dependencies", {}).get(crate)
    if entry is None:
        return None
    if isinstance(entry, str):
        return entry
    if isinstance(entry, dict):
        return entry.get("version")
    return None


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--contract", required=True, help="path to contracts/dependency-decisions.toml")
    parser.add_argument("--cargo-toml", required=True, help="path to the workspace root Cargo.toml")
    parser.add_argument("--timeout", type=float, default=15.0)
    args = parser.parse_args(argv)

    try:
        with open(args.contract, "rb") as handle:
            contract = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        print(f"check-direct-dependencies: cannot read {args.contract}: {exc}", file=sys.stderr)
        return 2

    try:
        with open(args.cargo_toml, "rb") as handle:
            cargo_toml = tomllib.load(handle)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        print(f"check-direct-dependencies: cannot read {args.cargo_toml}: {exc}", file=sys.stderr)
        return 2

    decisions = contract.get("decision", [])
    if not decisions:
        print("check-direct-dependencies: no decisions recorded; nothing to check")
        return 0

    refusals: list[str] = []
    notes: list[str] = []

    for d in decisions:
        crate = d["crate"]
        pinned_version = d["pinned_version"]
        newest_at_recording = d["newest_at_recording"]

        actual = cargo_toml_pinned_version(cargo_toml, crate)
        if actual is None:
            refusals.append(
                f"{crate}: recorded as pinned to {pinned_version!r}, but it is no "
                f"longer a [workspace.dependencies] entry at all -- remove this row"
            )
            continue
        if actual != pinned_version:
            refusals.append(
                f"{crate}: recorded as pinned to {pinned_version!r}, but "
                f"Cargo.toml now pins {actual!r} -- update or remove this row"
            )
            continue

        try:
            max_version = registry_max_version(crate, args.timeout)
        except UnreadableSourceError as exc:
            print(f"check-direct-dependencies: could not verify: {exc}", file=sys.stderr)
            return 2

        if max_version != newest_at_recording:
            notes.append(
                f"{crate}: crates.io now reports {max_version}, recorded as "
                f"{newest_at_recording} -- still pinned to {pinned_version}, worth "
                f"a fresh look at whether the reason still holds"
            )

    if refusals:
        for r in refusals:
            print(f"check-direct-dependencies: {r}", file=sys.stderr)
        return 1

    for n in notes:
        print(f"check-direct-dependencies: {n}")

    print(f"check-direct-dependencies: all {len(decisions)} recorded decision(s) still match Cargo.toml")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
