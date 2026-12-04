"""R003: a single assertion has no satisfying input."""


def impossible_assert(value: int) -> int:
    assert value > 0 and value < 0
    return value
