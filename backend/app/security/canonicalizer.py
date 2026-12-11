import base64
import re
import unicodedata
from dataclasses import dataclass, field
from typing import List
from urllib.parse import unquote

# Zero-width, invisible, and BiDi override characters often used to break regex/guardrails
INVISIBLE_CHARS_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\u00ad\u034f\u061c\u180e]"
)

# Common Cyrillic / Greek confusables (homoglyphs) mapped to Latin ASCII
HOMOGLYPH_MAP = str.maketrans(
    {
        "а": "a", "А": "A",
        "е": "e", "Е": "E",
        "і": "i", "І": "I", "ї": "i", "ı": "i",
        "о": "o", "О": "O", "ο": "o", "Ο": "O",
        "р": "p", "Р": "P", "ρ": "p",
        "с": "c", "С": "C",
        "х": "x", "Х": "X", "χ": "x",
        "у": "y", "У": "Y",
        "к": "k", "К": "K",
        "м": "m", "М": "M",
        "т": "t", "Т": "T",
        "н": "h", "Н": "H",
        "в": "b", "В": "B",
        "ѕ": "s", "Ѕ": "S",
        "ј": "j", "Ј": "J",
        "ԁ": "d", "ɡ": "g", "ɩ": "i", "ո": "n", "ս": "u", "ν": "v",
    }
)

LEET_MAP = str.maketrans(
    {
        "0": "o",
        "1": "i",
        "3": "e",
        "4": "a",
        "5": "s",
        "7": "t",
        "@": "a",
        "$": "s",
        "!": "i",
    }
)

BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
HEX_CANDIDATE_RE = re.compile(r"(?:0x)?(?:[0-9a-fA-F]{2}){10,}")


@dataclass
class CanonicalResult:
    raw: str
    normalized: str
    leet_normalized: str
    decoded_segments: List[str] = field(default_factory=list)
    obfuscation_flags: List[str] = field(default_factory=list)

    @property
    def all_inspection_views(self) -> List[str]:
        views = [self.normalized]
        if self.leet_normalized != self.normalized:
            views.append(self.leet_normalized)
        views.extend(self.decoded_segments)
        return views


def _is_printable_text(data: bytes) -> bool:
    try:
        s = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if not s.strip():
        return False
    printable_ratio = sum(1 for ch in s if ch.isprintable() or ch in "\r\n\t") / len(s)
    return printable_ratio >= 0.85


def canonicalize_text(text: str) -> CanonicalResult:
    flags: List[str] = []
    decoded_segments: List[str] = []

    # 1. Detect & strip invisible / zero-width / BiDi override characters
    if INVISIBLE_CHARS_RE.search(text):
        flags.append("OBFUSCATION_INVISIBLE_CHARS")
    cleaned = INVISIBLE_CHARS_RE.sub("", text)

    # 2. Unicode NFKC normalization (collapses full-width, math bold/italic, ligatures)
    nfkc = unicodedata.normalize("NFKC", cleaned)
    if nfkc != cleaned:
        flags.append("OBFUSCATION_UNICODE_COMPAT")

    # 3. Homoglyph normalization (Cyrillic/Greek lookalikes -> ASCII)
    de_homoglyph = nfkc.translate(HOMOGLYPH_MAP)
    if de_homoglyph != nfkc:
        flags.append("OBFUSCATION_HOMOGLYPH")

    # 4. URL decode check
    if "%" in de_homoglyph:
        url_decoded = unquote(de_homoglyph)
        if url_decoded != de_homoglyph:
            flags.append("OBFUSCATION_URL_ENCODED")
            decoded_segments.append(url_decoded)

    # 5. Base64 payload extraction (catches hidden secrets or base64-encoded prompt injections)
    for match in BASE64_CANDIDATE_RE.findall(de_homoglyph):
        if len(match) % 4 != 0:
            padded = match + "=" * (4 - len(match) % 4)
        else:
            padded = match
        try:
            raw_bytes = base64.b64decode(padded, validate=True)
            if len(raw_bytes) >= 8 and _is_printable_text(raw_bytes):
                decoded_str = raw_bytes.decode("utf-8")
                decoded_segments.append(decoded_str)
                if "OBFUSCATION_BASE64" not in flags:
                    flags.append("OBFUSCATION_BASE64")
        except Exception:
            continue

    # 6. Hex payload extraction
    for match in HEX_CANDIDATE_RE.findall(de_homoglyph):
        hex_str = match[2:] if match.lower().startswith("0x") else match
        if len(hex_str) % 2 != 0:
            continue
        try:
            raw_bytes = bytes.fromhex(hex_str)
            if len(raw_bytes) >= 8 and _is_printable_text(raw_bytes):
                decoded_str = raw_bytes.decode("utf-8")
                decoded_segments.append(decoded_str)
                if "OBFUSCATION_HEX" not in flags:
                    flags.append("OBFUSCATION_HEX")
        except Exception:
            continue

    # 7. De-spaced / leetspeak view for catching split-letter bypasses (e.g. "i g n o r e" or "1gn0r3")
    collapsed_ws = re.sub(r"\s+", " ", de_homoglyph).strip()
    leet_view = collapsed_ws.lower().translate(LEET_MAP)

    # Collapse single-letter spaced words like "i g n o r e   p r o m p t"
    despaced = re.sub(r"(?<=\b[a-zA-Z])\s+(?=[a-zA-Z]\b)", "", collapsed_ws)
    if despaced != collapsed_ws and len(collapsed_ws) - len(despaced) >= 4:
        flags.append("OBFUSCATION_LETTER_SPACING")
        decoded_segments.append(despaced)

    return CanonicalResult(
        raw=text,
        normalized=collapsed_ws,
        leet_normalized=leet_view,
        decoded_segments=decoded_segments,
        obfuscation_flags=flags,
    )
