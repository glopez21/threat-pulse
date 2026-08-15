from .rules import ImpossibleTravelRule, DataHoardingRule, SuspiciousProcessTreeRule, C2BeaconingRule, CrossAxisFusionRule

RULES = [
    ImpossibleTravelRule(),
    DataHoardingRule(),
    SuspiciousProcessTreeRule(),
    C2BeaconingRule(),
    CrossAxisFusionRule(),
]

__all__ = ["RULES", "ImpossibleTravelRule", "DataHoardingRule", "SuspiciousProcessTreeRule", "C2BeaconingRule", "CrossAxisFusionRule"]
