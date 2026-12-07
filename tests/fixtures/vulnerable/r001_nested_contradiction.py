"""R001: nested branch contradicts its enclosing guard."""


def nested(value: int) -> int:
    if value > 0:
        if value <= 0:
            return 1
    return 0
