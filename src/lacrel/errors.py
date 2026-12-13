import re

# Control and bidi-direction characters could hide or reorder text in a
# terminal or a viewer; printable() shows each one as U+FFFD.
HIDDEN = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")


class EvidenceError(Exception):
    """A data problem the user must fix. The CLI prints it as one line, exit 1."""


def printable(text: str) -> str:
    return HIDDEN.sub("\ufffd", text)
