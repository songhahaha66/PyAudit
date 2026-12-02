"""R001: nested range guard can never hold."""


def check_range(value: int) -> str:
    if value > 0 and value < 10:
        if value >= 10:
            return "outside"
    return "ok"
