"""Small demo module for end-to-end PyAudit runs."""


def divide(total: int, count: int) -> float:
    return total / count


def guarded_ratio(total: int, count: int) -> float:
    if count == 0:
        return 0.0
    return total / count


def fail_on_negative(value: int) -> int:
    if value < 0:
        raise ValueError("negative value")
    return value
