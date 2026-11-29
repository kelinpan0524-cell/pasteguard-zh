"""Entity types and the internal span representation.

Entity type strings are the labels PasteGuard expects on the /analyze response
(see src/pii/detect.ts).
"""

from __future__ import annotations

from dataclasses import dataclass

# Entity type strings returned on the /analyze response. Presidio drop-in set
# plus Chinese & enterprise three-tier privacy entities (pasteguard-zh).
PERSON = "PERSON"
LOCATION = "LOCATION"
EMAIL_ADDRESS = "EMAIL_ADDRESS"
PHONE_NUMBER = "PHONE_NUMBER"
CREDIT_CARD = "CREDIT_CARD"
IBAN_CODE = "IBAN_CODE"
IP_ADDRESS = "IP_ADDRESS"
VAT_CODE = "VAT_CODE"
CN_RESIDENT_ID = "CN_RESIDENT_ID"

# Tier-1 (statutory IDs, financials, and unstructured secrets; only COMMON_SECRET is irreversible)
CN_USCC = "CN_USCC"
BANK_ACCOUNT = "BANK_ACCOUNT"
COST_FLOOR = "COST_FLOOR"
SALARY = "SALARY"
COMMON_SECRET = "COMMON_SECRET"

# Tier-2 (reversible Chinese/English parties, stores, addresses, landlines)
UNLISTED_ORG = "UNLISTED_ORG"
STORE_NAME = "STORE_NAME"
CN_LANDLINE = "CN_LANDLINE"
CN_ADDRESS = "CN_ADDRESS"

# Tier-3 (strict-only public prices & operating ratios; emitted only when strict_all_prices=True)
STRICT_PRICE = "STRICT_PRICE"
STRICT_PROFIT = "STRICT_PROFIT"


@dataclass(frozen=True)
class Span:
    """A detected entity span. `start`/`end` are character offsets into the
    submitted text; `score` is in [0, 1] (deterministic matches are 1.0)."""

    entity_type: str
    start: int
    end: int
    score: float

    @property
    def length(self) -> int:
        return self.end - self.start


def overlaps(a: Span, b: Span) -> bool:
    """Half-open span overlap (touching spans, end == start, do not overlap)."""
    return a.start < b.end and b.start < a.end
