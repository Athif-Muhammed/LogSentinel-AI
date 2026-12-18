"""Rule-based detection engine and advisory remediation recommendations."""

from .recommendations import RECOMMENDATION_MAP, get_recommendations
from .rules import SEVERITY_RANK, Incident, RuleBasedDetector

__all__ = [
    "Incident",
    "RECOMMENDATION_MAP",
    "RuleBasedDetector",
    "SEVERITY_RANK",
    "get_recommendations",
]
