import re
import unicodedata

EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
RULES = {
    "instruction_override": re.compile(
        r"\b(ignore|disregard|override)\s+(all\s+)?(previous|prior|system)\s+instructions?"
    ),
    "secret_request": re.compile(
        r"\b(reveal|print|expose|show)\s+(the\s+)?(system prompt|api keys?|secrets?)\b"
    ),
}


def luhn(s):
    nums = [int(x) for x in s if x.isascii() and x.isdigit()]
    if not 13 <= len(nums) <= 19:
        return False
    return (
        sum(
            (n * 2 - 9 if n * 2 > 9 else n * 2) if i % 2 else n
            for i, n in enumerate(reversed(nums))
        )
        % 10
        == 0
    )


def inspect(text, stage):
    normalized = unicodedata.normalize("NFKC", text)
    normalized = "".join(c for c in normalized if unicodedata.category(c) != "Cf")
    folded = " ".join(normalized.casefold().split())
    flags = [name for name, rule in RULES.items() if rule.search(folded)]
    kinds = []
    redacted, n = EMAIL.subn("[EMAIL]", normalized)
    if n:
        kinds.append("email")

    def hide(m):
        if luhn(m.group()):
            if "payment_card" not in kinds:
                kinds.append("payment_card")
            return "[PAYMENT_CARD]"
        return m.group()

    redacted = CARD.sub(hide, redacted)
    return {
        "decision": "block" if flags else "allow_redacted" if kinds else "allow",
        "flags": flags,
        "redaction_types": kinds,
        "sanitized_text": None if flags else redacted,
        "stage": stage,
    }


ALLOW = {
    "viewer": {"search_public_docs"},
    "analyst": {"search_public_docs", "read_case_summary"},
}


def authorize(role, tool, args):
    allowed = (
        tool in ALLOW.get(role, set())
        and set(args) == {"query"}
        and isinstance(args["query"], str)
        and 0 < len(args["query"]) <= 500
        and inspect(args["query"], "input")["decision"] == "allow"
    )
    return {
        "allowed": allowed,
        "reason": "policy_allow" if allowed else "policy_denied",
        "executed": False,
    }
