"""Clean bounded loop."""


def sum_to(limit: int) -> int:
    total = 0
    i = 0
    while i < limit:
        total += i
        i += 1
    return total
