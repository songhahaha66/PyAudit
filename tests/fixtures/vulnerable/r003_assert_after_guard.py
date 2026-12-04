"""R003: assertion contradicts the enclosing guard."""


def require_positive(value: int) -> int:
    if value <= 0:
        assert value > 0, "value must be positive"
    return value
