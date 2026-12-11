import re
from app.security.tier1_engine import redact_sensitive_text

SYSTEM_LEAK_RE = re.compile(
    r"(?i)(?:<UNTRUSTED_USER_CONTENT>|<POLICY_CONTEXT>|STRICT SECURITY RULES|Enterprise Data Loss Prevention \(DLP\) Compliance Classifier)"
)
MARKDOWN_IMG_EXFIL_RE = re.compile(r"!\[[^\]]*\]\(https?://[^)]+\)", re.I)
HTML_SCRIPT_RE = re.compile(r"(?is)<\s*(?:script|iframe|object|embed)\b[^>]*>.*?<\s*/\s*(?:script|iframe|object|embed)\s*>|<\s*(?:script|iframe|img)\b[^>]*>")


def sanitize_output(text: str) -> str:
    """
    Output Guardrail:
    - Prevents accidental system prompt leakage
    - Strips external markdown image exfiltration and HTML/XSS tags
    - Redacts any residual PII/secrets before returning to client
    """
    if not text:
        return ""
    cleaned = SYSTEM_LEAK_RE.sub("[REDACTED_INTERNAL]", text)
    cleaned = MARKDOWN_IMG_EXFIL_RE.sub("[BLOCKED_EXTERNAL_IMAGE]", cleaned)
    cleaned = HTML_SCRIPT_RE.sub("[BLOCKED_HTML]", cleaned)
    cleaned = redact_sensitive_text(cleaned)
    return cleaned
