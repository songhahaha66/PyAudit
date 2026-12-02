"""R002: impossible conjunction is always false."""


def impossible_bounds(value: int) -> int:
    if value > 5 and value < 3:
        return 1
    return 0
