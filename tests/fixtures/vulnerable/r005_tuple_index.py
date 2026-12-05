"""R005: tuple index points past the final element."""


def missing_slot() -> str:
    labels = ["a", "b"]
    return labels[5]
