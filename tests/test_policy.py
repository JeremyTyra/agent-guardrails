import pytest

from guardrails import Policy, PolicyViolation


def test_deny_beats_allow():
    p = Policy(allow={"a"}, deny={"a"})
    assert p.check("a", {}).reason == "tool is denied"


def test_allow_list():
    p = Policy(allow={"read"})
    assert p.check("read", {}).allowed
    assert not p.check("write", {}).allowed


def test_no_allow_list_permits_everything_not_denied():
    assert Policy().check("anything", {}).allowed


def test_per_tool_budget():
    p = Policy(max_calls={"search": 2})
    assert p.check("search", {}).allowed and p.check("search", {}).allowed
    assert not p.check("search", {}).allowed
    assert p.check("other", {}).allowed


def test_total_budget():
    p = Policy(max_total_calls=2)
    p.check("a", {})
    p.check("b", {})
    assert not p.check("c", {}).allowed


def test_blocked_calls_do_not_consume_budget():
    p = Policy(max_calls={"pay": 1}, validators={"pay": lambda a: "too large" if a["amount"] > 10 else None})
    assert not p.check("pay", {"amount": 99}).allowed
    assert p.check("pay", {"amount": 5}).allowed


def test_validator_message_is_reported():
    p = Policy(validators={"pay": lambda a: "too large" if a["amount"] > 10 else None})
    d = p.check("pay", {"amount": 50})
    assert not d.allowed and "too large" in d.reason


def test_approval_fails_closed_without_approver():
    assert not Policy(require_approval={"delete"}).check("delete", {}).allowed


def test_approval_granted_and_denied():
    assert Policy(require_approval={"delete"}, approver=lambda t, a: True).check("delete", {}).allowed
    assert not Policy(require_approval={"delete"}, approver=lambda t, a: False).check("delete", {}).allowed


def test_wrap_enforces_policy():
    tools = {"add": lambda a, b: a + b, "rm": lambda path: "removed"}
    safe = Policy(allow={"add"}, max_calls={"add": 1}).wrap(tools)
    assert safe["add"](a=1, b=2) == 3
    with pytest.raises(PolicyViolation, match="budget"):
        safe["add"](a=1, b=2)
    with pytest.raises(PolicyViolation, match="allow-list"):
        safe["rm"](path="/")
