#!/usr/bin/env python3
"""Base score and severity of a CVSS v3.1 vector.

No CVE and therefore no official score exists for the FreeType SHZ bug, so the
report scores it itself. The metric values and the formulas are the ones of the
CVSS v3.1 specification (FIRST, section 7.1); only the base metrics are scored.

    python3 tools/cvss31.py CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H
"""
import math
import re
import sys

METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
IMPACT = {"H": 0.56, "L": 0.22, "N": 0.0}
VALUES = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": IMPACT, "I": IMPACT, "A": IMPACT,
}
CHANGED_SCOPE = {"PR": {"N": 0.85, "L": 0.68, "H": 0.5}}
UNCHANGED_SCOPE = {"PR": {"N": 0.85, "L": 0.62, "H": 0.27}}


def parse(vector):
    """Return the metrics of a vector as a dict; raise ValueError for anything else."""
    if not vector.startswith("CVSS:3.1/"):
        raise ValueError("only CVSS v3.1 base vectors are supported")
    parts = [part for part in vector[len("CVSS:3.1/"):].split("/") if part]
    metrics = {}
    for part in parts:
        key, colon, value = part.partition(":")
        if not colon or key not in METRICS or key in metrics:
            raise ValueError(f"unknown or repeated metric in {part!r}")
        allowed = ("U", "C") if key == "S" else VALUES.get(key) or CHANGED_SCOPE["PR"]
        if value not in allowed:
            raise ValueError(f"{part!r} is not a valid metric value")
        metrics[key] = value
    missing = [key for key in METRICS if key not in metrics]
    if missing:
        raise ValueError(f"missing metrics: {', '.join(missing)}")
    return metrics


def roundup(value):
    """The rounding of the specification: always up to one decimal."""
    scaled = round(value * 100000)
    if scaled % 10000 == 0:
        return scaled / 100000
    return (math.floor(scaled / 10000) + 1) / 10


def impact(metrics):
    confidential, integrity, availability = (VALUES[key][metrics[key]] for key in ("C", "I", "A"))
    score = 1 - (1 - confidential) * (1 - integrity) * (1 - availability)
    if metrics["S"] == "U":
        return 6.42 * score
    return 7.52 * (score - 0.029) - 3.25 * (score - 0.02) ** 15


def base_score(vector):
    metrics = parse(vector) if isinstance(vector, str) else vector
    privileges = (CHANGED_SCOPE if metrics["S"] == "C" else UNCHANGED_SCOPE)["PR"][metrics["PR"]]
    exploitability = 8.22 * VALUES["AV"][metrics["AV"]] * VALUES["AC"][metrics["AC"]] * privileges * VALUES["UI"][metrics["UI"]]
    effect = impact(metrics)
    return 0.0 if effect <= 0 else roundup(min(effect + exploitability, 10))


def severity(score):
    for lower, name in ((9.0, "Critical"), (7.0, "High"), (4.0, "Medium"), (0.1, "Low")):
        if score >= lower:
            return name
    return "None"


def main(argv=None):
    vectors = sys.argv[1:] if argv is None else argv
    if vectors in ([], ["-h"], ["--help"]):
        print(__doc__.strip())
        print("example: python3 tools/cvss31.py CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H  ->  7.5 (High)")
        return 0 if vectors else 2
    status = 0
    for vector in vectors:
        try:
            score = base_score(vector)
            print(f"{vector}  {score:.1f} ({severity(score)})")
        except ValueError as error:
            print(f"{vector}: {error}", file=sys.stderr)
            status = 1
    return status


if __name__ == "__main__":
    sys.exit(main())
