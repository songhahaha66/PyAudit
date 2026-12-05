"""R004: composite denominator expression can be zero."""


def normalize(value: int, offset: int) -> float:
    return value / (offset + 1)
