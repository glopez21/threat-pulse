from .rules import (
    C2BeaconingRule,
    CrossAxisFusionRule,
    DataHoardingRule,
    ImpossibleTravelRule,
    SuspiciousProcessTreeRule,
)

RULES = [
    ImpossibleTravelRule(),
    DataHoardingRule(),
    SuspiciousProcessTreeRule(),
    C2BeaconingRule(),
    CrossAxisFusionRule(),
]

__all__ = [
    "RULES",
    "ImpossibleTravelRule",
    "DataHoardingRule",
    "SuspiciousProcessTreeRule",
    "C2BeaconingRule",
    "CrossAxisFusionRule",
]
