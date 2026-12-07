"""R001: elif repeats the previous condition."""


def classify(value: int) -> str:
    if value > 10:
        return "high"
    elif value > 10:
        return "still high"
    return "low"
