"""Control mappings: mappings/*.toml files that tag events with controls.

A rule matches an event when every key in its `when` table matches; within
one key, any listed value matches. `target` values are glob patterns.
"""
import tomllib
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Literal, get_args

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

from .errors import EvidenceError
from .schema import Event

LINE = r"^[^\r\n]+$"
STRICT = ConfigDict(extra="forbid", strict=True, frozen=True)


def _allowed(field: str) -> tuple[str, ...]:
    return get_args(Event.model_fields[field].annotation)


class When(BaseModel):
    model_config = STRICT

    source: list[str] | None = None
    action: list[str] | None = None
    verdict: list[str] | None = None
    target: list[str] | None = None

    @field_validator("source", "action", "verdict", "target", mode="before")
    @classmethod
    def _one_or_many(cls, v):
        return [v] if isinstance(v, str) else v

    @field_validator("source", "action", "verdict", "target")
    @classmethod
    def _known_values(cls, v, info):
        if v is None:
            return v
        if not v or any(not s for s in v):
            raise ValueError("needs at least one non-empty value")
        if info.field_name != "target":
            allowed = _allowed(info.field_name)
            for s in v:
                if s not in allowed:
                    raise ValueError(f"unknown {info.field_name} {s!r}; allowed: {', '.join(allowed)}")
        return v

    @model_validator(mode="after")
    def _not_empty(self):
        if all(getattr(self, k) is None for k in ("source", "action", "verdict", "target")):
            raise ValueError("when needs at least one of source, action, verdict, target")
        return self


class Control(BaseModel):
    model_config = STRICT

    id: str = Field(pattern=LINE)
    title: str = Field(pattern=LINE)


class Rule(BaseModel):
    model_config = STRICT

    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    when: When
    controls: list[Control] = Field(min_length=1)

    def matches(self, event: Event) -> bool:
        w = self.when
        return ((w.source is None or event.source in w.source)
                and (w.action is None or event.action in w.action)
                and (w.verdict is None or event.verdict in w.verdict)
                and (w.target is None or any(fnmatchcase(event.target, p) for p in w.target)))


class Mapping(BaseModel):
    model_config = STRICT

    file: str
    # The exact bytes that were parsed, so the package seals what was checked.
    source: bytes = Field(repr=False, exclude=True)
    framework: str = Field(pattern=LINE)
    status: Literal["illustrative", "checked"]
    rules: list[Rule] = Field(min_length=1)

    @model_validator(mode="after")
    def _consistent(self):
        ids: set[str] = set()
        for r in self.rules:
            if r.id in ids:
                raise ValueError(f"rule id {r.id!r} appears more than once")
            ids.add(r.id)
        titles: dict[str, str] = {}
        for r in self.rules:
            for c in r.controls:
                if titles.setdefault(c.id, c.title) != c.title:
                    raise ValueError(f"control {c.id!r} has two titles")
        return self


def _load_one(path: Path) -> Mapping:
    try:
        raw = path.read_bytes()
        data = tomllib.loads(raw.decode("utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise EvidenceError(f"{path.name}: not a valid UTF-8 TOML file: {exc}") from exc
    for key in ("file", "source"):
        if key in data:
            raise EvidenceError(f"{path.name}: unknown key {key!r}")
    try:
        return Mapping.model_validate({**data, "file": path.name, "source": raw})
    except ValidationError as exc:
        err = exc.errors()[0]
        raise EvidenceError(": ".join([path.name, *_where(data, list(err["loc"])),
                                       err["msg"].removeprefix("Value error, ")])) from exc


def _where(data: dict, loc: list) -> list[str]:
    """Where an error is, naming a rule by its id (else its 1-based number)."""
    where = []
    if len(loc) >= 2 and loc[0] == "rules" and isinstance(loc[1], int):
        rules = data.get("rules")
        rule = rules[loc[1]] if isinstance(rules, list) and loc[1] < len(rules) else None
        rule_id = rule.get("id") if isinstance(rule, dict) else None
        where.append(f"rule {rule_id!r}" if isinstance(rule_id, str) else f"rule {loc[1] + 1}")
        loc = loc[2:]
    if loc:
        where.append(".".join(str(p) for p in loc))
    return where


def load(directory: Path) -> list[Mapping]:
    """Every mappings/*.toml file in `directory`, sorted by file name."""
    directory = Path(directory)
    old = sorted(p.name for p in directory.iterdir() if p.suffix in (".yaml", ".yml"))
    if old:
        raise EvidenceError(f"{old[0]}: mapping files are TOML now; convert it to {Path(old[0]).stem}.toml")
    files = sorted(directory.glob("*.toml"))
    if not files:
        raise EvidenceError(f"no *.toml files in {directory}")
    mappings = [_load_one(p) for p in files]
    first: dict[str, str] = {}
    for m in mappings:
        other = first.setdefault(m.framework, m.file)
        if other != m.file:
            raise EvidenceError(f"framework {m.framework!r} is in both {other} and {m.file}; "
                                "keep one file per framework")
    return mappings
