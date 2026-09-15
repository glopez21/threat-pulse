from .rules import RULES


class RuleEngine:
    def __init__(self):
        self.rules = list(RULES)

    def evaluate_all(
        self, features: dict, axis: str = "", historical: dict | None = None
    ) -> list[dict]:
        results = []
        for rule in self.rules:
            result = rule.evaluate(features, historical)
            if result:
                result["axis"] = axis
                results.append(result)
        return results

    def evaluate_rules_for_axis(
        self, features: dict, axis: str, historical: dict | None = None
    ) -> list[dict]:
        results = []
        for rule in self.rules:
            result = rule.evaluate(features, historical)
            if result:
                result["axis"] = axis
                results.append(result)
        return results
