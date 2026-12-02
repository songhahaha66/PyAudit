"""R002: exhaustive disjunction is always true."""


def non_negative_or_negative(value: int) -> int:
    if value >= 0 or value < 0:
        return 1
    return 0
