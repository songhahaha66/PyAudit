"""Pricing and quota helpers with multi-branch threshold logic."""


def tier_discount(amount: int, coupon: int) -> int:
    if amount >= 500 and coupon == 42:
        return 100
    if amount >= 200:
        return 30
    if amount < 0:
        raise ValueError("negative amount")
    if amount == 0:
        return 0
    return 10


def validate_quota(used: int, limit: int) -> str:
    if limit <= 0:
        return "invalid"
    if used == limit:
        return "full"
    if used > limit:
        return "exceeded"
    return "ok"
