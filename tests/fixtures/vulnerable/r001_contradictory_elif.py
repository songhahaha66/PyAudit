"""R001: elif combines mutually exclusive bounds."""


def bucket(value: int) -> int:
    if value < 0:
        return -1
    elif value >= 0 and value < 0:
        return 0
    return 1
