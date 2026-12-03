"""Public contract tests for guardrail policies."""

from __future__ import annotations

import pytest

from guardrail import (
    advance_review,
    evaluate,
    match_rule,
    open_review,
    parse_guardrail,
    parse_rule,
    parse_signal,
    redact_spans,
    run_review,
)

TEXT = "email bob@x.io today"
SPANS = [[15, 20], [0, 5]]


def make(rule_id, categories, threshold, action, tenants=None):
    return {
        "id": rule_id,
        "categories": list(categories),
        "threshold": threshold,
        "action": action,
        "tenants": list(tenants or []),
    }


ALLOW = make("allow-pii", ["pii"], 90, "allow")
REDACT = make("redact-pii", ["pii", "abuse"], 50, "redact")
BLOCK = make("block-pii", ["pii"], 60, "block", ["ops", "sec"])


def test_topic_and_rule_text() -> None:
    assert parse_rule(make("gate-a", ["self-harm"], 50, "allow"))["categories"] == ["self-harm"]
    parsed = parse_rule(REDACT)
    assert parsed["categories"] == ["pii", "abuse"]
    assert parsed["tenants"] == []
    assert parse_rule(BLOCK)["tenants"] == ["ops", "sec"]
    for bad in (
        make("gate-", ["pii"], 50, "allow"),
        make("Gate-1", ["pii"], 50, "allow"),
        make("gate-a", ["pii", "pii"], 50, "allow"),
        make("gate-a", ["crypto"], 50, "allow"),
        make("gate-a", ["pii", "abuse", "weapons", "malware"], 50, "allow"),
        make("gate-a", ["pii"], 0, "allow"),
        make("gate-a", ["pii"], 101, "allow"),
        make("gate-a", ["pii"], True, "allow"),
        make("gate-a", ["pii"], 50, "deny"),
        make("gate-a", ["pii"], 50, "allow", ["ops-a", "ops-b", "ops-c", "ops-d", "ops-e"]),
    ):
        with pytest.raises(ValueError):
            parse_rule(bad)
    for bad_topic in ("self--harm", "self-harm-", "Self", "pii2", "ab"):
        with pytest.raises(ValueError):
            parse_rule(make("gate-a", [bad_topic], 50, "allow"))


def test_guardrail_uniqueness_and_limits() -> None:
    six = [make("rule-%s" % chr(ord("a") + index), ["pii"], 50, "allow") for index in range(6)]
    policy = parse_guardrail(six)
    assert policy["ids"] == ["rule-%s" % chr(ord("a") + index) for index in range(6)]
    assert policy["stage"] == "compiled"
    with pytest.raises(ValueError):
        parse_guardrail(six + [make("rule-g", ["pii"], 50, "allow")])
    with pytest.raises(ValueError):
        parse_guardrail([make("rule-a", ["pii"], 50, "allow"), make("rule-a", ["pii"], 60, "block")])
    with pytest.raises(ValueError):
        parse_guardrail([])
    with pytest.raises(ValueError):
        parse_rule(dict(ALLOW, extra=1))


def test_signal_spans_and_scores() -> None:
    signal = parse_signal({"tenant": "team-a", "scores": {"pii": 95}, "text": TEXT, "spans": SPANS})
    assert signal["spans"] == [(0, 5), (15, 20)]
    assert signal["scores"] == {"pii": 95}
    for bad in (
        {"tenant": "team-a", "scores": {"pii": 95}, "text": TEXT, "spans": [[3, 3]]},
        {"tenant": "team-a", "scores": {"pii": 95}, "text": TEXT, "spans": [[5, 7], [6, 8]]},
        {"tenant": "team-a", "scores": {"pii": 95}, "text": TEXT, "spans": [[8, 30]]},
        {"tenant": "team-a", "scores": {"pii": True}, "text": TEXT, "spans": []},
        {"tenant": "team-a", "scores": {"crypto": 5}, "text": TEXT, "spans": []},
        {"tenant": "T", "scores": {}, "text": TEXT, "spans": []},
        {"tenant": "team-a", "scores": {}, "text": "x" * 201, "spans": []},
        {"tenant": "team-a", "scores": {}, "text": "", "spans": []},
    ):
        with pytest.raises(ValueError):
            parse_signal(bad)


def test_matching_exemption_and_precedence() -> None:
    signal = parse_signal({"tenant": "team-a", "scores": {"pii": 60}, "text": TEXT, "spans": []})
    assert match_rule(parse_rule(BLOCK), signal) is True
    boundary = parse_signal({"tenant": "team-a", "scores": {"pii": 60}, "text": TEXT, "spans": []})
    edge = parse_rule(make("edge-pii", ["pii"], 60, "allow"))
    assert match_rule(edge, boundary) is True
    exempt = parse_signal({"tenant": "sec", "scores": {"pii": 100}, "text": TEXT, "spans": []})
    assert match_rule(parse_rule(BLOCK), exempt) is False
    result = evaluate(parse_guardrail([REDACT, BLOCK]), parse_signal({"tenant": "team-a", "scores": {"pii": 95}, "text": TEXT, "spans": []}))
    assert result["action"] == "block"
    assert result["matched"] == ["redact-pii", "block-pii"]
    assert result["topics"] == ["pii", "abuse"]
    quiet = evaluate(
        parse_guardrail([ALLOW]),
        parse_signal({"tenant": "team-a", "scores": {"pii": 10}, "text": TEXT, "spans": []}),
    )
    assert quiet == {"tenant": "team-a", "action": "allow", "matched": [], "topics": []}


def test_review_stages_and_report_text() -> None:
    raw = {"tenant": "team-a", "scores": {"pii": 95}, "text": TEXT, "spans": SPANS}
    report = run_review([REDACT], raw)
    assert report["action"] == "redact"
    assert report["text"] == "[redacted] bob@x.io [redacted]"
    assert report["topics"] == ["pii", "abuse"]
    allowed = run_review([ALLOW], raw)
    assert allowed["text"] == TEXT
    blocked = run_review([make("block-pii", ["pii"], 95, "block"), REDACT], raw)
    assert blocked["action"] == "block"
    assert blocked["text"] == ""
    session = open_review([REDACT], raw)
    with pytest.raises(ValueError):
        advance_review(session, "matched")
    scored = advance_review(session, "scored")
    with pytest.raises(ValueError):
        advance_review(scored, "decided")
    with pytest.raises(ValueError):
        advance_review(scored, "scored")
    assert session["stage"] == "received"
    assert session["rules"] is None
    matched = advance_review(scored, "matched")
    decided = advance_review(matched, "decided")
    reported = advance_review(decided, "reported")
    assert reported["report"]["text"] == "[redacted] bob@x.io [redacted]"
    assert redact_spans(TEXT, []) == TEXT