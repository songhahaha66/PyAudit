"""R002: literal False condition."""


def always_false(value: int) -> str:
    if False:
        return "yes"
    return "no"
