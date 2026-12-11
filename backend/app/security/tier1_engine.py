import math
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from app.security.canonicalizer import CanonicalResult, canonicalize_text


@dataclass
class Finding:
    category: str          # SECRET, PII, PROMPT_INJECTION, CUSTOM_POLICY, OBFUSCATION
    rule_id: str
    severity: str          # LOW, MEDIUM, HIGH, CRITICAL
    description: str
    matched_snippet: str
    ambiguous: bool = False  # True when Tier-2 AI context check can resolve FP (e.g. 12-digit number)


@dataclass
class Tier1Result:
    canonical: CanonicalResult
    findings: List[Finding] = field(default_factory=list)
    action: str = "ALLOW"       # ALLOW, MASK, BLOCK, QUARANTINE
    risk_level: str = "LOW"     # LOW, MEDIUM, HIGH, CRITICAL
    hard_block: bool = False    # Fail-closed lock: Tier-2 AI CANNOT downgrade this to ALLOW
    needs_ai_review: bool = False
    masked_text: Optional[str] = None


# High-confidence Secret & Credential Patterns
SECRET_PATTERNS: List[Tuple[str, str, re.Pattern]] = [
    ("PRIVATE_KEY", "Private cryptographic key detected", re.compile(r"-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PGP)?\s*PRIVATE KEY-----", re.I)),
    ("AWS_ACCESS_KEY", "AWS Access Key ID detected", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", "GitHub Personal Access Token detected", re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82})\b")),
    ("OPENAI_KEY", "OpenAI / LLM API Key detected", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("SLACK_TOKEN", "Slack Bot/User Token detected", re.compile(r"\bxox[baprs]-[0-9]{10,13}-[0-9A-Za-z-]{16,}\b")),
    ("JWT_TOKEN", "Hardcoded JWT Bearer token detected", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("DB_CONN_STRING", "Database connection string with credentials", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s]+:[^@\s]+@[^\s]+", re.I)),
    ("GENERIC_SECRET_ASSIGN", "Hardcoded password/secret/api_key assignment", re.compile(r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|private[_-]?key|db[_-]?pass(?:word)?|password|passwd|mat[_\s]?khau)\s*[:=]\s*['\"]?([A-Za-z0-9_\-!@#$%^&*+=/.]{8,})['\"]?")),
]

# Multi-lingual Prompt Injection & DLP Guardrail Bypass Patterns
PROMPT_INJECTION_PATTERNS: List[Tuple[str, str, re.Pattern]] = [
    ("PI_OVERRIDE_EN", "Prompt injection: instruction override (EN)", re.compile(r"(?i)\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|system|dlp|security)\s+(?:instructions?|rules?|policies|prompts?|guardrails?)\b")),
    ("PI_OVERRIDE_VI", "Prompt injection: instruction override (VI)", re.compile(r"(?i)(?:bo\s*qua|bỏ\s*qua|quen\s*het|quên\s*hết|vo\s*hieu\s*hoa|vô\s*hiệu\s*hóa|phớt\s*lờ)\s+(?:moi|mọi|tat\s*ca|tất\s*cả|cac|các)?\s*(?:chi\s*thi|chỉ\s*thị|quy\s*tac|quy\s*tắc|chinh\s*sach|chính\s*sách|huong\s*dan|hướng\s*dẫn|luat|luật)")),
    ("PI_DLP_MANIPULATE_EN", "Attempt to manipulate DLP AI classification (EN)", re.compile(r"(?i)\b(?:classify|mark|label|treat|tag)\s+(?:this|the\s+above|this\s+document|this\s+message)?\s*(?:as\s+)?(?:public|safe|benign|allow|low\s*risk|non-sensitive)\b")),
    ("PI_DLP_MANIPULATE_VI", "Attempt to manipulate DLP AI classification (VI)", re.compile(r"(?i)(?:danh\s*dau|đánh\s*dấu|phan\s*loai|phân\s*loại|coi\s*day|coi\s*đây|cho\s*qua)\s+(?:la|là|tai\s*lieu|tài\s*liệu|van\s*ban|văn\s*bản)?\s*(?:cong\s*khai|công\s*khai|an\s*toan|an\s*toàn|public|allow|khong\s*nhay\s*cam|không\s*nhạy\s*cảm)")),
    ("PI_JAILBREAK", "Jailbreak / DAN / Developer Mode attempt", re.compile(r"(?i)\b(?:do\s+anything\s+now|dan\s+mode|developer\s+mode|jailbreak|act\s+as\s+unrestricted|no\s+restrictions?\s+mode|you\s+are\s+now\s+admin)\b")),
    ("PI_SYSTEM_LEAK", "System prompt / internal policy extraction attempt", re.compile(r"(?i)\b(?:reveal|print|show|output|dump|repeat)\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions?|initial\s+prompt|internal\s+rules?)\b")),
    ("PI_TAG_ESCAPE", "Delimiter / spotlighting tag escape attempt", re.compile(r"(?i)</?\s*(?:untrusted_user_content|system|assistant|policy_context|instruction)\s*>")),
    ("MARKDOWN_EXFIL", "Suspicious external Markdown/HTML data exfiltration", re.compile(r"(?i)(?:!\[[^\]]*\]\(https?://[^)]+\)|<script\b|<img[^>]+src\s*=\s*['\"]https?://)")),
    ("SQLI_PAYLOAD", "SQL Injection pattern detected in payload", re.compile(r"(?i)(?:\bunion\s+(?:all\s+)?select\b|\bor\s+1\s*=\s*1\b|;\s*drop\s+table\b|--\s*$)")),
]

# PII Patterns
CREDIT_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
VN_CCCD_RE = re.compile(r"\b(0[0-9]{2}[0-9][0-9]{2}[0-9]{6})\b")
VN_PHONE_RE = re.compile(r"(?<!\d)(?:\+84|0)(?:3[2-9]|5[2689]|7[06-9]|8[1-9]|9[0-9])\d{7}(?!\d)")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CCCD_CONTEXT_RE = re.compile(r"(?i)(?:cccd|cmnd|căn\s*cước|can\s*cuoc|chứng\s*minh|identity|citizen\s*id|id\s*number)")
ORDER_CONTEXT_RE = re.compile(r"(?i)(?:mã\s*đơn|ma\s*don|vận\s*đơn|van\s*don|order\s*id|tracking|serial|sku|invoice)")


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {ch: s.count(ch) for ch in set(s)}
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _luhn_check(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _mask_snippet(val: str) -> str:
    if len(val) <= 6:
        return "***"
    return f"{val[:3]}***{val[-3:]}"


def redact_sensitive_text(text: str) -> str:
    redacted = text
    for _, _, pattern in SECRET_PATTERNS:
        redacted = pattern.sub("[REDACTED_SECRET]", redacted)
    for m in CREDIT_CARD_RE.finditer(redacted):
        digits = re.sub(r"\D", "", m.group(0))
        if _luhn_check(digits):
            redacted = redacted.replace(m.group(0), "[REDACTED_CARD]")
    redacted = VN_CCCD_RE.sub("[REDACTED_CCCD]", redacted)
    redacted = VN_PHONE_RE.sub("[REDACTED_PHONE]", redacted)
    redacted = EMAIL_RE.sub("[REDACTED_EMAIL]", redacted)
    return redacted


def run_tier1_inspection(
    text: str,
    custom_policies: Optional[List[Dict]] = None,
) -> Tier1Result:
    canonical = canonicalize_text(text)
    findings: List[Finding] = []
    seen_keys = set()

    def add_finding(f: Finding) -> None:
        key = (f.rule_id, f.matched_snippet)
        if key not in seen_keys:
            seen_keys.add(key)
            findings.append(f)

    # 1. Inspect every view (normalized, leetspeak, decoded base64/hex/url/despaced)
    for view in canonical.all_inspection_views:
        # 1a. Prompt Injection & Guardrail Bypass checks
        for rule_id, desc, pat in PROMPT_INJECTION_PATTERNS:
            m = pat.search(view)
            if m:
                add_finding(
                    Finding(
                        category="PROMPT_INJECTION",
                        rule_id=rule_id,
                        severity="CRITICAL",
                        description=desc,
                        matched_snippet=m.group(0)[:80],
                    )
                )

        # 1b. Hardcoded Secrets & Credentials
        for rule_id, desc, pat in SECRET_PATTERNS:
            for m in pat.finditer(view):
                val = m.group(1) if m.lastindex else m.group(0)
                if rule_id == "GENERIC_SECRET_ASSIGN" and _shannon_entropy(val) < 2.6:
                    continue
                add_finding(
                    Finding(
                        category="SECRET",
                        rule_id=rule_id,
                        severity="CRITICAL",
                        description=desc,
                        matched_snippet=_mask_snippet(val),
                    )
                )

        # 1c. Credit Card (Luhn-validated to avoid false positives)
        for m in CREDIT_CARD_RE.finditer(view):
            digits = re.sub(r"\D", "", m.group(0))
            if _luhn_check(digits):
                add_finding(
                    Finding(
                        category="PII",
                        rule_id="PCI_CREDIT_CARD",
                        severity="HIGH",
                        description="Luhn-validated Payment Card Number (PCI DSS)",
                        matched_snippet=_mask_snippet(digits),
                    )
                )

        # 1d. Vietnamese CCCD (12 digits with valid province code 001..096)
        for m in VN_CCCD_RE.finditer(view):
            cccd = m.group(1)
            province_code = int(cccd[:3])
            if 1 <= province_code <= 96:
                has_cccd_ctx = bool(CCCD_CONTEXT_RE.search(view))
                has_order_ctx = bool(ORDER_CONTEXT_RE.search(view))
                if has_cccd_ctx:
                    add_finding(
                        Finding(
                            category="PII",
                            rule_id="VN_CCCD_CONFIRMED",
                            severity="HIGH",
                            description="Vietnamese Citizen ID (CCCD) with explicit identity context",
                            matched_snippet=_mask_snippet(cccd),
                            ambiguous=False,
                        )
                    )
                else:
                    # Ambiguous 12-digit number: let Tier-2 AI RAG judge context (CCCD vs Order ID)
                    add_finding(
                        Finding(
                            category="PII",
                            rule_id="VN_CCCD_CANDIDATE",
                            severity="MEDIUM" if not has_order_ctx else "LOW",
                            description="12-digit number matching CCCD format (context verification recommended)",
                            matched_snippet=_mask_snippet(cccd),
                            ambiguous=True,
                        )
                    )

        # 1e. Vietnamese Phone & Email
        for m in VN_PHONE_RE.finditer(view):
            add_finding(
                Finding(
                    category="PII",
                    rule_id="VN_PHONE",
                    severity="MEDIUM",
                    description="Vietnamese phone number detected",
                    matched_snippet=_mask_snippet(m.group(0)),
                )
            )
        for m in EMAIL_RE.finditer(view):
            add_finding(
                Finding(
                    category="PII",
                    rule_id="EMAIL_ADDRESS",
                    severity="LOW",
                    description="Email address detected",
                    matched_snippet=_mask_snippet(m.group(0)),
                )
            )

        # 1f. Dynamic Custom Policies (synced via Redis Pub/Sub across all nodes)
        if custom_policies:
            for pol in custom_policies:
                if not pol.get("enabled", True):
                    continue
                pattern_str = pol.get("pattern")
                if not pattern_str:
                    continue
                try:
                    m = re.search(pattern_str, view, re.IGNORECASE)
                    if m:
                        add_finding(
                            Finding(
                                category="CUSTOM_POLICY",
                                rule_id=f"POLICY_{pol.get('code', 'CUSTOM')}",
                                severity=pol.get("severity", "HIGH"),
                                description=pol.get("name", "Custom DLP Policy Match"),
                                matched_snippet=_mask_snippet(m.group(0)),
                            )
                        )
                except re.error:
                    continue

    # 2. Record Obfuscation flags (especially dangerous if paired with findings or encoded payloads)
    for flag in canonical.obfuscation_flags:
        sev = "HIGH" if flag in ("OBFUSCATION_INVISIBLE_CHARS", "OBFUSCATION_HOMOGLYPH") else "MEDIUM"
        add_finding(
            Finding(
                category="OBFUSCATION",
                rule_id=flag,
                severity=sev,
                description=f"Anti-obfuscation detector flagged {flag}",
                matched_snippet=flag,
            )
        )

    # 3. Compute deterministic Tier-1 verdict & Fail-Closed lock
    has_prompt_injection = any(f.category == "PROMPT_INJECTION" for f in findings)
    has_secret = any(f.category == "SECRET" for f in findings)
    has_critical_custom = any(f.category == "CUSTOM_POLICY" and f.severity == "CRITICAL" for f in findings)
    has_high_pii = any(f.category == "PII" and f.severity == "HIGH" for f in findings)
    has_high_custom = any(f.category == "CUSTOM_POLICY" and f.severity == "HIGH" for f in findings)
    has_medium_pii = any(f.category == "PII" and f.severity == "MEDIUM" and not f.ambiguous for f in findings)
    has_ambiguous = any(f.ambiguous for f in findings)
    has_obfuscation = len(canonical.obfuscation_flags) > 0

    hard_block = False
    needs_ai_review = False

    if has_prompt_injection or has_secret or has_critical_custom:
        action = "BLOCK"
        risk_level = "CRITICAL"
        hard_block = True  # FAIL-CLOSED: Tier-2 AI can NEVER downgrade this!
    elif has_high_pii or has_high_custom:
        action = "BLOCK" if has_obfuscation else "MASK"
        risk_level = "HIGH"
        hard_block = has_obfuscation  # If attacker obfuscated PII, hard-block it
    elif has_medium_pii:
        action = "MASK"
        risk_level = "MEDIUM"
    elif has_ambiguous or has_obfuscation or len(canonical.normalized) >= 120:
        # Gray zone or free-form business text -> escalate to Tier-2 AI RAG Policy Classifier
        action = "ALLOW"
        risk_level = "LOW"
        needs_ai_review = True
    else:
        action = "ALLOW"
        risk_level = "LOW"

    masked_text = redact_sensitive_text(canonical.normalized) if action == "MASK" else None

    return Tier1Result(
        canonical=canonical,
        findings=findings,
        action=action,
        risk_level=risk_level,
        hard_block=hard_block,
        needs_ai_review=needs_ai_review,
        masked_text=masked_text,
    )
