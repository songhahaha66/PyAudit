"""R001: while condition conflicts with enclosing guard."""


def countdown(value: int) -> int:
    if value == 0:
        while value != 0:
            value -= 1
    return value
