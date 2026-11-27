"""CVSS v3.1 scoring (base + temporal), stdlib only.

Packets carry an impact string that a human typed. A typed score is not
evidence: it drifts between reports, disagrees with the vector, and hides a
wrong metric behind a plausible number. This module parses the vector, applies
the FIRST specification arithmetic in ``Decimal`` (no float artefacts at the
one-decimal rounding boundary), and returns the score the vector actually
means. Environmental metrics are rejected explicitly rather than silently
ignored.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from decimal import Decimal, ROUND_CEILING, ROUND_HALF_UP, localcontext
from typing import Any

PREFIX = "CVSS:3.1"
PREFIX_30 = "CVSS:3.0"
METRIC_ORDER = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")
TEMPORAL_ORDER = ("E", "RL", "RC")
BASE_VALUES = {
    "AV": {"N": "0.85", "A": "0.62", "L": "0.55", "P": "0.2"},
    "AC": {"L": "0.77", "H": "0.44"},
    "UI": {"N": "0.85", "R": "0.62"},
    "S": {"U": "", "C": ""},
    "C": {"H": "0.56", "L": "0.22", "N": "0.0"},
    "I": {"H": "0.56", "L": "0.22", "N": "0.0"},
    "A": {"H": "0.56", "L": "0.22", "N": "0.0"},
}
PR_VALUES = {
    "U": {"N": "0.85", "L": "0.62", "H": "0.27"},
    "C": {"N": "0.85", "L": "0.68", "H": "0.5"},
}
TEMPORAL_VALUES = {
    "E": {"X": "1.0", "U": "0.91", "P": "0.94", "F": "0.97", "H": "1.0"},
    "RL": {"X": "1.0", "O": "0.95", "T": "0.96", "W": "0.97", "U": "1.0"},
    "RC": {"X": "1.0", "U": "0.92", "R": "0.96", "C": "1.0"},
}
SEVERITY_BANDS = (
    (Decimal("9.0"), "Critical"),
    (Decimal("7.0"), "High"),
    (Decimal("4.0"), "Medium"),
    (Decimal("0.1"), "Low"),
)
ENVIRONMENTAL = {"CR", "IR", "AR", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA"}
VECTOR_RE = re.compile(r"^CVSS:3\.[01]/")
TYPED_RE = re.compile(r"^\d+(?:\.\d+)?$")


class CvssError(ValueError):
    """The vector or the requested metric set is invalid."""


def severity(score: float | Decimal | str) -> str:
    """CVSS v3.1 qualitative rating for a numeric score."""
    try:
        value = Decimal(str(score))
    except Exception as exc:  # pragma: no cover - defensive
        raise CvssError(f"invalid score {score!r}") from exc
    if value < 0 or value > 10:
        raise CvssError(f"score out of range: {score!r}")
    for floor, name in SEVERITY_BANDS:
        if value >= floor:
            return name
    return "None"


def _roundup(value: Decimal) -> Decimal:
    """Round up to one decimal, without float error at the boundary."""
    if value <= 0:
        return Decimal("0.0")
    with localcontext() as ctx:
        ctx.prec = 30
        stable = value.quantize(Decimal("0.000000001"), rounding=ROUND_HALF_UP)
        return stable.quantize(Decimal("0.1"), rounding=ROUND_CEILING)


def _metric_list(vector: str) -> tuple[str, dict[str, str]]:
    text = (vector or "").strip()
    if not text:
        raise CvssError("empty CVSS vector")
    prefix = PREFIX
    if text.startswith("CVSS:"):
        head, _, rest = text.partition("/")
        if head in (PREFIX, PREFIX_30):
            prefix = head
            text = rest
        elif head.startswith("CVSS:4"):
            raise CvssError("CVSS v4.0 vectors are not scored here; supply a v3.1 vector")
        else:
            raise CvssError(f"unsupported CVSS prefix {head!r}")
    metrics: dict[str, str] = {}
    for chunk in text.split("/"):
        if not chunk:
            continue
        key, sep, value = chunk.partition(":")
        if not sep or not key or not value:
            raise CvssError(f"malformed vector component {chunk!r}")
        key = key.strip().upper()
        value = value.strip().upper()
        if key in metrics:
            raise CvssError(f"duplicate metric {key}")
        metrics[key] = value
    return prefix, metrics


@dataclass(frozen=True, slots=True)
class CvssScore:
    vector: str
    base_score: Decimal
    base_severity: str
    temporal_score: Decimal | None = None
    temporal_severity: str | None = None
    metrics: dict[str, str] = field(default_factory=dict)
    warnings: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "vector": self.vector,
            "base_score": float(self.base_score),
            "base_severity": self.base_severity,
            "temporal_score": float(self.temporal_score) if self.temporal_score is not None else None,
            "temporal_severity": self.temporal_severity,
            "metrics": dict(self.metrics),
            "warnings": list(self.warnings),
        }


def score_vector(vector: str) -> CvssScore:
    """Validate ``vector`` and compute its CVSS v3.1 base (and temporal) score."""
    prefix, metrics = _metric_list(vector)
    environmental = sorted(set(metrics) & ENVIRONMENTAL)
    if environmental:
        raise CvssError(
            "environmental metrics are not scored here: " + ", ".join(environmental)
        )
    unknown = sorted(set(metrics) - set(METRIC_ORDER) - set(TEMPORAL_ORDER))
    if unknown:
        raise CvssError("unknown metrics: " + ", ".join(unknown))
    missing = [key for key in METRIC_ORDER if key not in metrics]
    if missing:
        raise CvssError("missing base metrics: " + ", ".join(missing))
    for key in METRIC_ORDER:
        allowed = BASE_VALUES[key] if key != "PR" else PR_VALUES["U"] | PR_VALUES["C"]
        if metrics[key] not in allowed:
            raise CvssError(f"invalid {key} value {metrics[key]!r}")
    scope = metrics["S"]
    pr_key = PR_VALUES["U" if scope == "U" else "C"]
    if metrics["PR"] not in pr_key:
        raise CvssError(f"invalid PR value {metrics['PR']!r} for S:{scope}")
    for key in TEMPORAL_ORDER:
        if key in metrics and metrics[key] not in TEMPORAL_VALUES[key]:
            raise CvssError(f"invalid {key} value {metrics[key]!r}")

    with localcontext() as ctx:
        ctx.prec = 30
        av = Decimal(BASE_VALUES["AV"][metrics["AV"]])
        ac = Decimal(BASE_VALUES["AC"][metrics["AC"]])
        ui = Decimal(BASE_VALUES["UI"][metrics["UI"]])
        pr = Decimal(pr_key[metrics["PR"]])
        confidentiality = Decimal(BASE_VALUES["C"][metrics["C"]])
        integrity = Decimal(BASE_VALUES["I"][metrics["I"]])
        availability = Decimal(BASE_VALUES["A"][metrics["A"]])
        iss = Decimal(1) - (
            (Decimal(1) - confidentiality)
            * (Decimal(1) - integrity)
            * (Decimal(1) - availability)
        )
        if scope == "U":
            impact = Decimal("6.42") * iss
        else:
            impact = Decimal("7.52") * (iss - Decimal("0.029")) - Decimal("3.25") * (
                iss - Decimal("0.02")
            ) ** 15
        exploitability = Decimal("8.22") * av * ac * pr * ui
        total = impact + exploitability
        if impact <= 0:
            base = Decimal("0.0")
        elif scope == "U":
            base = _roundup(min(total, Decimal(10)))
        else:
            base = _roundup(min(Decimal("1.08") * total, Decimal(10)))

        warnings: list[str] = []
        temporal: Decimal | None = None
        if any(key in metrics for key in TEMPORAL_ORDER):
            exploitability_factor = Decimal("1.0")
            remediation = Decimal("1.0")
            confidence = Decimal("1.0")
            if "E" in metrics:
                exploitability_factor = Decimal(TEMPORAL_VALUES["E"][metrics["E"]])
            if "RL" in metrics:
                remediation = Decimal(TEMPORAL_VALUES["RL"][metrics["RL"]])
            if "RC" in metrics:
                confidence = Decimal(TEMPORAL_VALUES["RC"][metrics["RC"]])
            temporal = _roundup(base * exploitability_factor * remediation * confidence)
            absent = [key for key in TEMPORAL_ORDER if key not in metrics]
            if absent:
                warnings.append("unspecified temporal metrics treated as X: " + ", ".join(absent))

    canonical = [f"{key}:{metrics[key]}" for key in METRIC_ORDER]
    canonical += [f"{key}:{metrics[key]}" for key in TEMPORAL_ORDER if key in metrics]
    canonical_vector = f"{prefix}/" + "/".join(canonical)
    return CvssScore(
        vector=canonical_vector,
        base_score=base,
        base_severity=severity(base),
        temporal_score=temporal,
        temporal_severity=severity(temporal) if temporal is not None else None,
        metrics={key: metrics[key] for key in METRIC_ORDER if key in metrics},
        warnings=tuple(warnings),
    )


def normalise_cvss(value: Any) -> dict[str, Any]:
    """Turn a packet's ``impact.cvss`` (score or vector) into a scored object.

    Unrecognised values return ``{"score": None, ...}`` instead of guessing: a
    report must not inherit a severity nobody can compute.
    """
    text = str(value or "").strip()
    if not text:
        return {"score": None, "severity": None, "vector": "", "valid": False, "error": "empty"}
    if text.upper().startswith("CVSS:"):
        try:
            scored = score_vector(text)
        except CvssError as exc:
            return {"score": None, "severity": None, "vector": text, "valid": False, "error": str(exc)}
        return {
            "score": float(scored.base_score),
            "severity": scored.base_severity,
            "vector": scored.vector,
            "valid": True,
            "error": "",
        }
    if TYPED_RE.fullmatch(text):
        try:
            numeric = Decimal(text)
            if numeric < 0 or numeric > 10:
                raise CvssError("score out of range")
        except (CvssError, ArithmeticError) as exc:
            return {"score": None, "severity": None, "vector": "", "valid": False, "error": str(exc)}
        return {
            "score": float(numeric),
            "severity": severity(numeric),
            "vector": "",
            "valid": True,
            "error": "",
        }
    return {
        "score": None,
        "severity": None,
        "vector": text,
        "valid": False,
        "error": "neither a CVSS vector nor a numeric score",
    }


__all__ = [
    "CvssError",
    "CvssScore",
    "METRIC_ORDER",
    "TEMPORAL_ORDER",
    "normalise_cvss",
    "score_vector",
    "severity",
]
