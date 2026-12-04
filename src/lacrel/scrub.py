"""Scrubber: regex redaction applied at the collect boundary, before any write."""
import re
from dataclasses import dataclass
from pathlib import Path

from .errors import EvidenceError

DEFAULT_PATTERNS = (
    ("email", r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    ("ssn", r"(?<!\d)\d{3}-\d{2}-\d{4}(?!\d)"),
    ("phone", r"(?<![\d-])(?:\+1[ .-]?)?(?:\(\d{3}\) ?|\d{3}[ .-])\d{3}[ .-]\d{4}(?![\d-])"),
)


@dataclass(frozen=True)
class Scrubber:
    patterns: tuple[tuple[str, re.Pattern], ...]

    @classmethod
    def default(cls) -> "Scrubber":
        return cls(tuple((n, re.compile(p)) for n, p in DEFAULT_PATTERNS))

    def with_file(self, path: Path) -> "Scrubber":
        """Add one regex per line; blank lines and '#' comments are skipped."""
        extra: list[tuple[str, re.Pattern[str]]] = []
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            if line.strip() and not line.lstrip().startswith("#"):
                try:
                    extra.append((f"custom-{len(extra) + 1}", re.compile(line)))
                except re.error as exc:
                    raise EvidenceError(f"{path}: bad pattern {line!r}: {exc}") from exc
        return Scrubber(self.patterns + tuple(extra))

    def text(self, s: str) -> str:
        for name, pattern in self.patterns:
            s = pattern.sub(f"[REDACTED:{name}]", s)
        return s

    def walk(self, obj, skip_keys: frozenset = frozenset()):
        if isinstance(obj, str):
            return self.text(obj)
        if isinstance(obj, list):
            return [self.walk(v, skip_keys) for v in obj]
        if isinstance(obj, dict):
            return {k: v if k in skip_keys else self.walk(v, skip_keys) for k, v in obj.items()}
        return obj
