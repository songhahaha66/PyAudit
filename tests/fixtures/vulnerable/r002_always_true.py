"""R002: literal True condition."""


def always_true(value: int) -> str:
    if True:
        return "yes"
    return "no"
