"""R003: assertion inside elif contradicts the elif guard."""


def require_even(value: int) -> int:
    if value % 2 == 0:
        return value
    elif value % 2 != 0:
        assert value % 2 == 0
    return value
