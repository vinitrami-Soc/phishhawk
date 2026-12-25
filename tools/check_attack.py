#!/usr/bin/env python3
"""Compare src/phishhawk/attack.py with MITRE's current Enterprise ATT&CK release.

    python tools/check_attack.py                 download the release (55 MB) and compare
    python tools/check_attack.py BUNDLE.json     compare with a copy already on disk

MITRE renames, moves and revokes techniques twice a year: release 19 revoked
T1656 and split Defense Evasion in two. Prints every difference and exits 1
if there is one.
"""

from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from phishhawk import attack  # noqa: E402

BUNDLE = ("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
          "enterprise-attack/enterprise-attack.json")


def attack_id(item: dict) -> str:
    return next((r["external_id"] for r in item.get("external_references", [])
                 if r.get("source_name") == "mitre-attack"), "")


def differences(objects: list[dict]) -> list[str]:
    by_ref = {o["id"]: o for o in objects}
    matrix = next(o for o in objects if o["type"] == "x-mitre-matrix")
    tactics = tuple(by_ref[ref]["name"] for ref in matrix["tactic_refs"])
    current = {attack_id(o): o for o in objects if o["type"] == "attack-pattern"
               and not o.get("revoked") and not o.get("x_mitre_deprecated")}
    replaced = {attack_id(by_ref[r["source_ref"]]): attack_id(by_ref[r["target_ref"]]) for r in objects
                if r["type"] == "relationship" and r["relationship_type"] == "revoked-by"
                and r["source_ref"] in by_ref and r["target_ref"] in by_ref}
    found = [] if tactics == attack.ENTERPRISE_TACTICS else ["tactics are now %s" % ", ".join(tactics)]
    for technique, ours in attack.TECHNIQUES.items():
        if technique not in current:
            found.append("%s (%s) is gone%s" % (technique, ours, ", replaced by %s" % replaced[technique]
                                                if technique in replaced else ""))
            continue
        name = current[technique]["name"]
        parent = technique.split(".")[0]
        name = "%s: %s" % (current[parent]["name"], name) if "." in technique else name
        if name != ours:
            found.append("%s is now named %s, not %s" % (technique, name, ours))
        phases = [p["phase_name"] for p in current[technique]["kill_chain_phases"]]
        tactic = attack.technique_tactic(technique)
        if tactic.lower().replace(" ", "-") not in phases:
            found.append("%s is under %s, not %s" % (technique, "/".join(phases), tactic))
    return found


def main() -> int:
    if len(sys.argv) > 1:
        data = Path(sys.argv[1]).read_bytes()
    else:
        with urllib.request.urlopen(BUNDLE, timeout=300) as response:
            data = response.read()
    objects = json.loads(data)["objects"]
    release = next(o["x_mitre_version"] for o in objects if o["type"] == "x-mitre-collection")
    found = differences(objects)
    print("\n".join(found) or "every technique and tactic matches Enterprise ATT&CK %s" % release)
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
