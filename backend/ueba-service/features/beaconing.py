import math
from typing import List


class BeaconingDetector:
    def detect_periodicity(self, timestamps: List[float]) -> float:
        if len(timestamps) < 4:
            return 0.0

        timestamps = sorted(timestamps)
        diffs = [timestamps[i + 1] - timestamps[i] for i in range(len(timestamps) - 1)]

        if not diffs:
            return 0.0

        mean_interval = sum(diffs) / len(diffs)
        if mean_interval == 0:
            return 0.0

        variances = [(d - mean_interval) ** 2 for d in diffs]
        std_dev = math.sqrt(sum(variances) / len(variances))

        cv = std_dev / mean_interval
        regularity = math.exp(-cv)

        min_interval = min(diffs)
        max_interval = max(diffs)
        range_ratio = min_interval / max_interval if max_interval > 0 else 1.0

        final_score = (regularity * 0.6) + (range_ratio * 0.4)
        return min(max(final_score, 0.0), 1.0)
