"""R005: negative constant index exceeds the sequence length."""


def negative_index() -> int:
    values = (10, 20, 30)
    return values[-4]
