import re

# ---------- Luhn check for credit cards ----------
def _luhn_ok(s):
    d = [int(c) for c in re.sub(r"\D", "", s)]
    if not 13 <= len(d) <= 19:
        return False
    total = 0
    for i, n in enumerate(reversed(d)):
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0

# ---------- Secret patterns (run BEFORE Presidio) ----------
# A group named "val" means only that part is masked (keeps "password:" readable).
# (?!\[[A-Z_]+_\d+\]) stops already-masked placeholders from matching again.
SECRET_PATTERNS = [
    ("PASSWORD",    re.compile(r"(?i)\b(?:password|passwd|pwd|secret|token|api[_-]?key)\b\s*[:=]\s*(?P<val>(?!\[[A-Z_]+_\d+\])\S+)")),
    ("API_KEY",     re.compile(r"\b(?:sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,})")),
    ("SSN",         re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("CVV",         re.compile(r"(?i)\bcvv2?\b\s*[:=]?\s*(?P<val>\d{3,4})\b")),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]?){13,19}\b")),   # Luhn-checked
    ("AADHAAR",     re.compile(r"\b\d{4}\s\d{4}\s\d{4}\b")),
    ("PAN",         re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")),
]

CRITICAL_LABELS = {"PASSWORD", "API_KEY", "SSN", "CVV", "CREDIT_CARD", "AADHAAR", "PAN",
                   "IBAN_CODE", "US_PASSPORT", "US_BANK_NUMBER"}

# Presidio entities kept (URL, DATE_TIME, NRP, LOCATION are too noisy)
PRESIDIO_ENTITIES = ["PERSON", "EMAIL_ADDRESS", "PHONE_NUMBER", "IP_ADDRESS",
                     "IBAN_CODE", "US_PASSPORT", "US_BANK_NUMBER"]
MINOR_WEIGHTS = {"PERSON": 5, "EMAIL_ADDRESS": 10, "PHONE_NUMBER": 10, "IP_ADDRESS": 10}

# ---------- Risk settings ----------
CRITICAL_BASE = 85      # first critical item
CRITICAL_STEP = 5       # each additional critical item
MINOR_CAP = 55          # PII alone can never reach 60 (LOCAL)

# ---------- Presidio (lazy, optional) ----------
_analyzer = None
def _get_analyzer():
    global _analyzer
    if _analyzer is None:
        try:
            from presidio_analyzer import AnalyzerEngine
            _analyzer = AnalyzerEngine()
        except Exception as e:
            print(f"[privacy] Presidio unavailable, regex-only mode: {e}", flush=True)
            _analyzer = False
    return _analyzer


def _label_of(placeholder):
    return re.sub(r"^\[|_\d+\]$", "", placeholder)


def process_and_mask(text):
    """Returns (sanitized_text, vault) where vault maps '[LABEL_n]' -> original value."""
    vault, counters = {}, {}

    def new_placeholder(label, value):
        counters[label] = counters.get(label, 0) + 1
        ph = f"[{label}_{counters[label]}]"
        vault[ph] = value
        return ph

    # Pass 1: secrets
    for label, rx in SECRET_PATTERNS:
        def repl(m, label=label, rx=rx):
            if label == "CREDIT_CARD" and not _luhn_ok(m.group(0)):
                return m.group(0)
            if "val" in rx.groupindex:
                s, e = m.span("val")
                full, off = m.group(0), m.start()
                return full[:s - off] + new_placeholder(label, m.group("val")) + full[e - off:]
            return new_placeholder(label, m.group(0))
        text = rx.sub(repl, text)

    # Pass 2: Presidio for names / emails / phones
    analyzer = _get_analyzer()
    if analyzer:
        try:
            results = analyzer.analyze(text=text, language="en", entities=PRESIDIO_ENTITIES)
            results = [r for r in results if r.score >= 0.4]
            results.sort(key=lambda r: r.start, reverse=True)
            last_start = len(text) + 1
            for r in results:
                if r.end > last_start:        # skip overlaps
                    continue
                last_start = r.start
                ph = new_placeholder(r.entity_type, text[r.start:r.end])
                text = text[:r.start] + ph + text[r.end:]
        except Exception as e:
            print(f"[privacy] Presidio error: {e}", flush=True)

    return text, vault


def rehydrate(text, vault):
    for ph, val in vault.items():
        text = text.replace(ph, val)
    return text


def calculate_risk(vault):
    """
    Returns (risk_score 0-100, route).
      - any critical secret  -> 85 (+5 per extra, max 100), route LOCAL
      - only minor PII       -> sum of small weights, max 55, route CLOUD
    """
    labels = [_label_of(ph) for ph in vault]
    critical = [l for l in labels if l in CRITICAL_LABELS]
    if critical:
        return min(100, CRITICAL_BASE + CRITICAL_STEP * (len(critical) - 1)), "LOCAL"
    minor = sum(MINOR_WEIGHTS.get(l, 5) for l in labels)
    return min(MINOR_CAP, minor), "CLOUD"


def verify_egress(sanitized_text, vault):
    """Last check before anything leaves: no vault value or secret pattern may remain."""
    leaked = [v for v in vault.values() if v and v in sanitized_text]
    for label, rx in SECRET_PATTERNS:
        for m in rx.finditer(sanitized_text):
            if label == "CREDIT_CARD" and not _luhn_ok(m.group(0)):
                continue
            leaked.append(f"{label}:pattern")
    return (len(leaked) == 0), leaked