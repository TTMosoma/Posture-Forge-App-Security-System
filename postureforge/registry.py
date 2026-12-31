"""Where checks register themselves.

Each check belongs to an area: "web" for a running site, "code" for source code. A
cloud or network module adds its own area: it registers checks with @check(area="cloud", ...) and
passes its own context object to engine.run_checks. Nothing else has to change.
"""

from __future__ import annotations

from typing import Any, Callable

from postureforge.models import Check, Outcome

_checks: dict[str, Check] = {}


def check(**details) -> Callable[[Callable[[Any], Outcome]], Callable[[Any], Outcome]]:
    """Register the decorated function as a check."""

    def register(function):
        new = Check(run=function, **details)
        if new.id in _checks:
            raise ValueError(f"Two checks use the id {new.id}")
        if not new.references:
            raise ValueError(f"{new.id} does not cite a standard")
        _checks[new.id] = new
        return function

    return register


def all_checks(area: str | None = None) -> list[Check]:
    import postureforge.code.checks  # noqa: F401  (importing registers the checks)
    import postureforge.pentest.checks  # noqa: F401
    import postureforge.web.checks  # noqa: F401

    return sorted(
        (c for c in _checks.values() if area in (None, c.area)), key=lambda c: c.id
    )


def get_check(id: str) -> Check | None:
    return next((c for c in all_checks() if c.id == id.upper()), None)
