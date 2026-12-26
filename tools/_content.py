"""Shared text rules for scan-extension.py and sanitize-content.py.

Only the invisible-character set lives here: it is a fixed Unicode property
list, not a technique catalogue. Everything that grows with new techniques
(hidden-CSS rules, phrases, domains) lives in patterns/*.txt.
"""
from __future__ import annotations

import re

# Zero-width, bidi controls and isolates, invisible operators, BOM, Unicode
# Tags (ASCII smuggling), Arabic letter mark, Mongolian vowel separator, soft
# hyphen. U+2066-U+2069 (bidi isolates, "Trojan Source") are included on top
# of the U+2060-U+2064 range on purpose.
INVISIBLE_RE = re.compile(
    "[\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202f\u2060-\u206f\ufeff\U000e0000-\U000e007f]"
)
TAG_RUN_RE = re.compile("[\U000e0000-\U000e007f]+")


def decode_tags(text: str) -> str:
    """Decode Unicode Tag characters (U+E0020-U+E007E) to the ASCII they smuggle."""
    return "".join(chr(ord(c) - 0xE0000) for c in text if 0xE0020 <= ord(c) <= 0xE007E)


def show(text: str, limit: int = 120) -> str:
    """Printable excerpt: invisible and control characters become <U+XXXX>."""
    out = INVISIBLE_RE.sub(lambda m: f"<U+{ord(m.group(0)):04X}>", text)
    out = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", lambda m: f"<U+{ord(m.group(0)):04X}>", out).strip()
    return out if len(out) <= limit else out[: limit - 3] + "..."
