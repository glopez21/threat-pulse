from .rules import (
    AuthAnomalyRule,
    DataHoardingRule,
    ImpossibleTravelRule,
    SuspiciousProcessTreeRule,
)

RULES = [
    AuthAnomalyRule(),
    ImpossibleTravelRule(),
    DataHoardingRule(),
    SuspiciousProcessTreeRule(),
]

__all__ = [
    "RULES",
    "AuthAnomalyRule",
    "ImpossibleTravelRule",
    "DataHoardingRule",
    "SuspiciousProcessTreeRule",
]
