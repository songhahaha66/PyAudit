"""Clean assertion that narrows the domain."""


def positive_ratio(total: int, count: int) -> float:
    assert count != 0
    return total / count
