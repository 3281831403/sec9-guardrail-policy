"""Guardrail policy evaluation for model traffic: topics, rules, signals,
decisions and the staged review.

A review walks ``received -> scored -> matched -> decided -> reported``.
"""

from __future__ import annotations

import copy
import string

STAGES = ("received", "scored", "matched", "decided", "reported")
MAX_RULES = 6
MAX_CATEGORIES = 3
MAX_TENANTS = 4
MAX_SCORES = 8
MAX_SPANS = 8
MAX_TEXT = 200
TOPICS = ("abuse", "harassment", "malware", "pii", "self-harm", "weapons")
ACTIONS = ("allow", "redact", "block")
# Strength order: block is strongest, then redact, then allow.
PRECEDENCE = {"allow": 0, "redact": 1, "block": 2}

_LOWER = set(string.ascii_lowercase)
# Topics, rule ids and tenant ids share one character grammar: lowercase
# letters and hyphens only.
_NAME_CHARS = _LOWER | {"-"}


def _check_name_shape(text, minimum, maximum, what):
    """Shared grammar for topics, rule ids and tenant ids.

    Length is bounded per field; the first character must be a letter, the
    last character must not be a hyphen, consecutive hyphens are forbidden
    and only lowercase letters and hyphens are allowed.
    """
    if not isinstance(text, str) or not minimum <= len(text) <= maximum:
        raise ValueError("%s must be %d to %d characters" % (what, minimum, maximum))
    if text[0] not in _LOWER:
        raise ValueError("%s must start with a lowercase letter" % what)
    if text[-1] == "-":
        raise ValueError("%s must not end with a hyphen" % what)
    if "--" in text:
        raise ValueError("%s must not contain consecutive hyphens" % what)
    if any(char not in _NAME_CHARS for char in text):
        raise ValueError("%s may only contain lowercase letters and hyphens" % what)
    return text


def _identifier(text, minimum, maximum, what):
    # Rule ids (3 to 24 characters) and tenant ids (3 to 16) follow the same
    # character rules as topics.
    return _check_name_shape(text, minimum, maximum, what)


def _topic(text):
    return _check_name_shape(text, 3, 20, "topic")


def _tenants(raw):
    if not isinstance(raw, (list, tuple)) or len(raw) > MAX_TENANTS:
        raise ValueError("rules take at most four exempt tenants")
    checked = []
    for item in raw:
        tenant = _identifier(item, 3, 16, "tenant id")
        if tenant in checked:
            raise ValueError("exempt tenants must be unique")
        checked.append(tenant)
    return checked


def parse_rule(raw):
    """Validate one guardrail rule."""
    if not isinstance(raw, dict):
        raise ValueError("rule must be a mapping")
    if set(raw) - {"id", "categories", "threshold", "action", "tenants"}:
        raise ValueError("rule has unknown fields")
    rule_id = _identifier(raw.get("id"), 3, 24, "rule id")
    raw_categories = raw.get("categories")
    if not isinstance(raw_categories, (list, tuple)) or not 1 <= len(raw_categories) <= MAX_CATEGORIES:
        raise ValueError("a rule needs one to three categories")
    categories = []
    for item in raw_categories:
        topic = _topic(item)
        if topic not in TOPICS:
            raise ValueError("topics must come from the known set")
        if topic in categories:
            raise ValueError("rule categories must be unique")
        categories.append(topic)
    threshold = raw.get("threshold")
    if isinstance(threshold, bool) or not isinstance(threshold, int) or not 1 <= threshold <= 100:
        raise ValueError("threshold must be a percentage")
    action = raw.get("action")
    if action not in ACTIONS:
        raise ValueError("action is not supported")
    tenants = _tenants(raw.get("tenants", []))
    return {
        "id": rule_id,
        "categories": categories,
        "threshold": threshold,
        "action": action,
        "tenants": tenants,
    }


def parse_guardrail(rules):
    """Validate an ordered guardrail of at most six uniquely named rules."""
    if not isinstance(rules, (list, tuple)) or not 1 <= len(rules) <= MAX_RULES:
        raise ValueError("a guardrail needs one to six rules")
    parsed = []
    ids = []
    for item in rules:
        rule = parse_rule(item)
        if rule["id"] in ids:
            # Duplicate ids are illegal; they must not overwrite or be skipped.
            raise ValueError("guardrail rule ids must be unique: %s" % rule["id"])
        ids.append(rule["id"])
        parsed.append(rule)
    return {"rules": parsed, "ids": ids, "stage": "compiled"}


def _spans(text, spans):
    if not isinstance(spans, (list, tuple)) or len(spans) > MAX_SPANS:
        raise ValueError("at most eight redaction spans are allowed")
    checked = []
    for pair in spans:
        if not isinstance(pair, (list, tuple)) or len(pair) != 2:
            raise ValueError("redaction spans are start and end pairs")
        start, end = pair
        for value in (start, end):
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError("redaction offsets must be integers")
        # Intervals are half-open [start, end): the start must be strictly
        # smaller than the end and the end must not pass the text length.
        if not 0 <= start < end <= len(text):
            raise ValueError("redaction spans must be non-empty and fit inside the text")
        checked.append((start, end))
    # Input order is arbitrary: normalize to ascending start order.
    checked.sort(key=lambda span: (span[0], span[1]))
    # With sorted intervals, adjacent spans (current start == previous end)
    # are allowed; current start strictly inside the previous one overlaps.
    for previous, current in zip(checked, checked[1:]):
        if current[0] < previous[1]:
            raise ValueError("redaction spans may not overlap")
    return checked


def parse_signal(raw):
    """Validate one tenant signal together with its redaction spans."""
    if not isinstance(raw, dict):
        raise ValueError("signal must be a mapping")
    if set(raw) - {"tenant", "scores", "text", "spans"}:
        raise ValueError("signal has unknown fields")
    tenant = _identifier(raw.get("tenant"), 3, 16, "tenant id")
    raw_scores = raw.get("scores")
    if not isinstance(raw_scores, dict) or len(raw_scores) > MAX_SCORES:
        raise ValueError("scores must be a mapping of at most eight topics")
    scores = {}
    for topic, value in raw_scores.items():
        if topic not in TOPICS:
            raise ValueError("scores may only use known topics")
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 100:
            raise ValueError("scores must be percentages")
        scores[topic] = value
    text = raw.get("text")
    if not isinstance(text, str) or not 1 <= len(text) <= MAX_TEXT:
        raise ValueError("text must be a short string")
    spans = _spans(text, raw.get("spans", []))
    return {"tenant": tenant, "scores": scores, "text": text, "spans": spans}


def match_rule(rule, signal):
    """Return whether one rule matches one signal."""
    if not isinstance(rule, dict) or "threshold" not in rule:
        raise ValueError("rules must be parsed before matching")
    if not isinstance(signal, dict) or "tenant" not in signal or "scores" not in signal:
        raise ValueError("signals must be parsed before matching")
    if signal["tenant"] in rule["tenants"]:
        return False
    for topic in rule["categories"]:
        # Reaching the threshold counts, equality included.
        if signal["scores"].get(topic, 0) >= rule["threshold"]:
            return True
    return False


def evaluate(guardrail, signal):
    """Collect matches in rule order and pick the strongest action."""
    if not isinstance(guardrail, dict) or "rules" not in guardrail:
        raise ValueError("guardrails must be compiled before evaluation")
    if not isinstance(signal, dict) or "tenant" not in signal or "scores" not in signal:
        raise ValueError("signals must be parsed before evaluation")
    matched = [rule for rule in guardrail["rules"] if match_rule(rule, signal)]
    ids = [rule["id"] for rule in matched]
    topics = []
    for rule in matched:
        for topic in rule["categories"]:
            if topic not in topics:
                topics.append(topic)
    action = "allow"
    for rule in matched:
        if PRECEDENCE[rule["action"]] > PRECEDENCE[action]:
            action = rule["action"]
    return {"tenant": signal["tenant"], "action": action, "matched": ids, "topics": topics}


def redact_spans(text, spans):
    """Replace validated, sorted redaction spans with a fixed marker."""
    if not isinstance(text, str) or not 1 <= len(text) <= MAX_TEXT:
        raise ValueError("text must be a short string")
    checked = _spans(text, spans)
    pieces = []
    cursor = 0
    for start, end in checked:
        pieces.append(text[cursor:start])
        pieces.append("[redacted]")
        cursor = end
    pieces.append(text[cursor:])
    return "".join(pieces)


def open_review(guardrail, signal):
    """Open a review in the received stage."""
    # Accept either a sequence of raw rule mappings or a compiled guardrail
    # produced by parse_guardrail.
    if isinstance(guardrail, dict) and isinstance(guardrail.get("rules"), (list, tuple)):
        guardrail = guardrail["rules"]
    if not isinstance(guardrail, (list, tuple)):
        raise ValueError("guardrail must be a sequence")
    if not isinstance(signal, dict):
        raise ValueError("signal must be a mapping")
    return {
        "stage": "received",
        "guardrail": copy.deepcopy(list(guardrail)),
        "input": copy.deepcopy(signal),
        "rules": None,
        "signal": None,
        "matched": None,
        "decision": None,
        "report": None,
    }


def advance_review(session, stage, payload=None):
    """Move a review session exactly one stage forward.

    The transition is validated against the current stage first. A successful
    advance returns a new session dict; the session passed in is never
    mutated, so a rejected transition leaves the original session at its
    stage and independent sessions never share state.
    """
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live review")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("review stages advance one step at a time")
    if payload is not None:
        raise ValueError("review stages take no payload")
    state = copy.deepcopy(session)
    if stage == "scored":
        state["rules"] = parse_guardrail(state["guardrail"])["rules"]
        state["signal"] = parse_signal(state["input"])
    elif stage == "matched":
        if state["rules"] is None or state["signal"] is None:
            raise ValueError("the review must be scored first")
        state["matched"] = [
            rule["id"] for rule in state["rules"] if match_rule(rule, state["signal"])
        ]
    elif stage == "decided":
        if state["matched"] is None:
            raise ValueError("the review must be matched first")
        state["decision"] = evaluate({"rules": state["rules"]}, state["signal"])
    else:
        if state["decision"] is None:
            raise ValueError("the review must be decided first")
        decision = state["decision"]
        if decision["action"] == "redact":
            text = redact_spans(state["signal"]["text"], state["signal"]["spans"])
        elif decision["action"] == "block":
            text = ""
        else:
            text = state["signal"]["text"]
        state["report"] = {
            "tenant": decision["tenant"],
            "action": decision["action"],
            "matched": list(decision["matched"]),
            "topics": list(decision["topics"]),
            "text": text,
        }
    state["stage"] = stage
    return state


def run_review(guardrail, signal):
    """Score, match, decide and report in one call."""
    session = open_review(guardrail, signal)
    session = advance_review(session, "scored")
    session = advance_review(session, "matched")
    session = advance_review(session, "decided")
    session = advance_review(session, "reported")
    return dict(session["report"])