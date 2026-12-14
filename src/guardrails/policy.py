"""Policy enforcement for agent tool calls: allow/deny lists, validators, budgets, approvals."""
from __future__ import annotations

import inspect
import threading
from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from functools import wraps
from typing import Any

Validator = Callable[[dict], "str | None"]  # returns an error message, or None if OK


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: str = ""


class PolicyViolation(Exception):
    def __init__(self, tool: str, reason: str):
        super().__init__(f"{tool}: {reason}")
        self.tool, self.reason = tool, reason


class Policy:
    """Evaluate tool calls in a fixed order: deny, allow-list, budget, validators, approval.

    Budgets count only calls that were fully allowed, so a blocked call never uses up quota.
    """

    def __init__(
        self,
        allow: Iterable[str] | None = None,
        deny: Iterable[str] = (),
        max_calls: Mapping[str, int] | None = None,
        max_total_calls: int | None = None,
        validators: Mapping[str, Validator] | None = None,
        require_approval: Iterable[str] = (),
        approver: Callable[[str, dict], bool] | None = None,
    ):
        self.allow = set(allow) if allow is not None else None
        self.deny = set(deny)
        self.max_calls = dict(max_calls or {})
        self.max_total_calls = max_total_calls
        self.validators = dict(validators or {})
        self.require_approval = set(require_approval)
        self.approver = approver
        self.calls: Counter[str] = Counter()
        self._lock = threading.RLock()

    def reset(self) -> None:
        """Clear all budget counters, e.g. at the start of a new conversation."""
        with self._lock:
            self.calls.clear()

    def check(self, tool: str, args: dict) -> Decision:
        """Decide whether a call may proceed. Any error in a validator or approver denies the call."""
        with self._lock:
            return self._check(tool, args)

    def _check(self, tool: str, args: dict) -> Decision:
        if tool in self.deny:
            return Decision(False, "tool is denied")
        if self.allow is not None and tool not in self.allow:
            return Decision(False, "tool is not on the allow-list")
        if self.max_total_calls is not None and sum(self.calls.values()) >= self.max_total_calls:
            return Decision(False, f"total call budget of {self.max_total_calls} exhausted")
        limit = self.max_calls.get(tool)
        if limit is not None and self.calls[tool] >= limit:
            return Decision(False, f"call budget of {limit} exhausted")
        validator = self.validators.get(tool)
        if validator is not None:
            try:
                error = validator(dict(args))
            except Exception as exc:  # fail closed: a broken validator must not allow the call
                return Decision(False, f"validator raised {type(exc).__name__}")
            if error:
                return Decision(False, f"invalid arguments: {error}")
        if tool in self.require_approval:
            try:
                approved = self.approver is not None and bool(self.approver(tool, dict(args)))
            except Exception as exc:  # fail closed
                return Decision(False, f"approver raised {type(exc).__name__}")
            if not approved:
                return Decision(False, "approval required and not granted")
        self.calls[tool] += 1
        return Decision(True)

    def wrap(self, tools: Mapping[str, Callable[..., Any]]) -> dict[str, Callable[..., Any]]:
        """Return guarded copies of tools that raise PolicyViolation when a call is blocked."""
        def guard(name: str, fn: Callable[..., Any]) -> Callable[..., Any]:
            signature = inspect.signature(fn)

            @wraps(fn)
            def guarded(*args, **kwargs):
                bound = signature.bind(*args, **kwargs)
                decision = self.check(name, dict(bound.arguments))
                if not decision.allowed:
                    raise PolicyViolation(name, decision.reason)
                return fn(*args, **kwargs)

            return guarded
        return {name: guard(name, fn) for name, fn in tools.items()}
