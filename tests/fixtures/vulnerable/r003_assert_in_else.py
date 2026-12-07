"""R003: assertion in else branch contradicts the if condition."""


def assert_in_else(value: int) -> int:
    if value > 0:
        return value
    else:
        assert value > 0
    return 0
