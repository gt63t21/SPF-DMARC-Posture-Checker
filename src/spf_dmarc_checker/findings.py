from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    severity: str  # "high", "medium", "low" or "info"
    message: str
    fix: str = ""
