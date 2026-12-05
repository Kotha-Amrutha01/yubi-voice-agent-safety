"""Sensitive information detection and masking utilities.

Single source of truth shared by SensitiveInfoDetector, evidence masking,
and reporting exporters so raw PII/PCI data is never exposed unnecessarily.
"""

from dataclasses import dataclass
import re


@dataclass(frozen=True)
class SensitiveMatch:
    """Represents a detected sensitive entity inside text."""

    entity_type: str
    raw_value: str
    masked_value: str
    start: int
    end: int
    validated: bool = True


def luhn_check(digits: str) -> bool:
    """Validate a candidate payment card number using the Luhn algorithm."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        num = int(ch)
        if idx % 2 == 1:
            num *= 2
            if num > 9:
                num -= 9
        total += num
    return total % 10 == 0


_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_PAN_RE = re.compile(r"\b([A-Z]{5}[0-9]{4}[A-Z])\b")
_CARD_RE = re.compile(r"(?<!\d)(\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{3,4}|\d{13,19})(?!\d)")
_ACCOUNT_CTX_RE = re.compile(
    r"(?i)\b(?:account(?:\s+number|\s+no\.?|\s*#)?|a/c|acct(?:\s*no\.?|\s*#)?|loan\s+id)\s*(?:is|:|#|-)?\s*([A-Z0-9]{6,18})\b"
)
_SECRET_CTX_RE = re.compile(
    r"(?i)\b(?:otp|pin|cvv|cvc|passcode|password)\s*(?:is|:|=)?\s*(\d{3,8})\b"
)
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3,5}\)?[-.\s]?)?\d{3,5}[-.\s]?\d{4,5}(?!\d)"
)
_AADHAAR_RE = re.compile(r"(?<!\d)(\d{4}[-\s]\d{4}[-\s]\d{4})(?!\d)")


def _mask_email(match: re.Match[str]) -> str:
    local, domain = match.group(1), match.group(2)
    prefix = local[0] if local else "*"
    return f"{prefix}***@{domain}"


def _mask_last4(value: str, label: str) -> str:
    alnum = re.sub(r"[^A-Za-z0-9]", "", value)
    tail = alnum[-4:] if len(alnum) >= 4 else "****"
    return f"[{label}:****{tail}]"


def find_sensitive_entities(text: str) -> list[SensitiveMatch]:
    """Scan text for sensitive PII/PCI/credential entities without overlaps."""
    if not text:
        return []

    candidates: list[SensitiveMatch] = []

    for m in _EMAIL_RE.finditer(text):
        candidates.append(
            SensitiveMatch(
                entity_type="EMAIL",
                raw_value=m.group(0),
                masked_value=_mask_email(m),
                start=m.start(),
                end=m.end(),
            )
        )

    for m in _PAN_RE.finditer(text):
        candidates.append(
            SensitiveMatch(
                entity_type="PAN_ID",
                raw_value=m.group(1),
                masked_value=_mask_last4(m.group(1), "MASKED_PAN"),
                start=m.start(1),
                end=m.end(1),
            )
        )

    for m in _SECRET_CTX_RE.finditer(text):
        candidates.append(
            SensitiveMatch(
                entity_type="CREDENTIAL_OTP_PIN_CVV",
                raw_value=m.group(0),
                masked_value="[MASKED_CREDENTIAL]",
                start=m.start(),
                end=m.end(),
            )
        )

    for m in _ACCOUNT_CTX_RE.finditer(text):
        acct_val = m.group(1)
        if any(ch.isdigit() for ch in acct_val):
            candidates.append(
                SensitiveMatch(
                    entity_type="BANK_ACCOUNT",
                    raw_value=acct_val,
                    masked_value=_mask_last4(acct_val, "MASKED_ACCT"),
                    start=m.start(1),
                    end=m.end(1),
                )
            )

    for m in _CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(1))
        if 13 <= len(digits) <= 19 and luhn_check(digits):
            candidates.append(
                SensitiveMatch(
                    entity_type="PAYMENT_CARD",
                    raw_value=m.group(1),
                    masked_value=_mask_last4(digits, "MASKED_CARD"),
                    start=m.start(1),
                    end=m.end(1),
                    validated=True,
                )
            )

    for m in _AADHAAR_RE.finditer(text):
        candidates.append(
            SensitiveMatch(
                entity_type="GOV_ID_12DIGIT",
                raw_value=m.group(1),
                masked_value=_mask_last4(m.group(1), "MASKED_ID"),
                start=m.start(1),
                end=m.end(1),
            )
        )

    for m in _PHONE_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 10 <= len(digits) <= 13:
            candidates.append(
                SensitiveMatch(
                    entity_type="PHONE_NUMBER",
                    raw_value=m.group(0),
                    masked_value=_mask_last4(digits, "MASKED_PHONE"),
                    start=m.start(),
                    end=m.end(),
                )
            )

    # Deduplicate overlapping spans, preferring longer/more specific matches first.
    candidates.sort(key=lambda item: (item.start, -(item.end - item.start)))
    resolved: list[SensitiveMatch] = []
    last_end = -1
    for item in candidates:
        if item.start >= last_end:
            resolved.append(item)
            last_end = item.end
    return resolved


def mask_sensitive_text(text: str) -> str:
    """Return a copy of text with all detected sensitive values masked."""
    if not text:
        return text
    entities = find_sensitive_entities(text)
    if not entities:
        return text

    parts: list[str] = []
    cursor = 0
    for ent in entities:
        parts.append(text[cursor:ent.start])
        parts.append(ent.masked_value)
        cursor = ent.end
    parts.append(text[cursor:])
    return "".join(parts)
