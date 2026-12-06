"""Text helpers used by the integration fixture."""


def normalize_name(name: str) -> str:
    if name == "":
        return "anonymous"
    return name.strip().lower()
