"""R002: constant equality is always true."""


def constant_equality(value: int) -> str:
    if 1 == 1:
        return "same"
    return "different"
