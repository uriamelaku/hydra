"""A plain module with no secrets, to confirm the scanner has no false
positives on ordinary application code.
"""


def add(a: int, b: int) -> int:
    """Add two numbers."""

    return a + b
