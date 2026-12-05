"""R004: default parameter value triggers division by zero."""


def scaled(value: int, scale: int = 0) -> float:
    return value / scale
