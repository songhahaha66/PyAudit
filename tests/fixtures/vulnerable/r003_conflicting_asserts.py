"""R003: sequential assertions conflict."""


def conflicting_bounds(value: int) -> int:
    assert value > 10
    assert value < 5
    return value
