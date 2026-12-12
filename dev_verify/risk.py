"""Conservative, deterministic path-based risk classification."""

from dataclasses import dataclass
from pathlib import PurePosixPath

RISK_ORDER = {"R0": 0, "R1": 1, "R2": 2, "R3": 3, "R4": 4}
R4_PATTERNS = ("auth", "acl", "policy", "gate", "sandbox", "isolation",
               "permission", "token", "secret", "security")
R3_PATTERNS = ("schema", "dto", "contracts", "contract", "migration", "alembic", "models.py")
R2_PATTERNS = (".py", ".ts", ".tsx", ".js", ".jsx", ".sh", ".sql", "prompt",
               "config", ".yaml", ".yml", ".json", ".toml", ".env")
DOC_SUFFIXES = {".md", ".txt", ".rst", ".png", ".svg"}


def classify_paths(changed_paths: list[str]) -> tuple[str, list[str]]:
    risk, reasons = "R0", []
    for path in sorted(set(changed_paths)):
        lower = path.lower()
        if any(pattern in lower for pattern in R4_PATTERNS):
            level = "R4"
        elif any(pattern in lower for pattern in R3_PATTERNS):
            level = "R3"
        elif any(pattern in lower for pattern in R2_PATTERNS):
            level = "R2"
        elif PurePosixPath(lower).suffix in DOC_SUFFIXES:
            level = "R0"
        else:
            level = "R2"
        reasons.append(f"{level}:{path}")
        if RISK_ORDER[level] > RISK_ORDER[risk]:
            risk = level
    return risk, reasons


@dataclass(frozen=True)
class RiskAssessment:
    requested: str
    effective_risk: str
    escalated: bool
    downgrade_blocked: bool
    reasons: list[str]
    changed_paths: list[str]


def assess_risk(initial_risk: str, changed_paths: list[str]) -> RiskAssessment:
    if initial_risk not in RISK_ORDER:
        raise ValueError(f"unknown risk: {initial_risk}")
    observed, reasons = classify_paths(changed_paths)
    escalated = RISK_ORDER[observed] > RISK_ORDER[initial_risk]
    effective = observed if escalated else initial_risk
    return RiskAssessment(initial_risk, effective, escalated, escalated,
                          reasons, sorted(set(changed_paths)))
