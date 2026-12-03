"""Clean division guarded by an early return."""


def safe_ratio(total: int, count: int) -> float:
    if count == 0:
        return 0.0
    return total / count
