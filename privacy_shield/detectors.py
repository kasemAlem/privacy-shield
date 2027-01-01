"""Mathematically checksum-verified & locale-driven global PII detectors (pure Python stdlib)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .config import ShieldConfig, load_all_rules


@dataclass
class Detection:
    start: int
    end: int
    entity_type: str
    value: str
    rule_id: str


def _digits_only(raw: str) -> str:
    return "".join(ch for ch in raw if ch.isdigit())


def _luhn_check(digits: str) -> bool:
    total = 0
    parity = len(digits) % 2
    for idx, ch in enumerate(digits):
        d = int(ch)
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def luhn_valid(digits: str) -> bool:
    """Standard Luhn mod-10 checksum for payment cards (13-19 digits)."""
    d = _digits_only(digits)
    if len(d) < 13 or len(d) > 19 or len(set(d)) == 1:
        return False
    return _luhn_check(d)


def israeli_id_valid(raw: str) -> bool:
    """Israeli Teudat Zehut (9-digit Luhn-variant checksum, rejecting trivial repeats)."""
    digits = _digits_only(raw)
    if len(digits) < 8 or len(digits) > 9:
        return False
    padded = digits.zfill(9)
    if len(set(padded)) == 1 or padded in {"123456789", "012345678"}:
        return False
    total = 0
    for idx, ch in enumerate(padded):
        val = int(ch) * (1 if idx % 2 == 0 else 2)
        if val > 9:
            val -= 9
        total += val
    return total % 10 == 0


def iban_valid(raw: str) -> bool:
    """ISO 13616 IBAN mod-97 checksum (80+ countries worldwide)."""
    cleaned = re.sub(r"\s+", "", raw).upper()
    if len(cleaned) < 15 or len(cleaned) > 34 or not cleaned[:2].isalpha() or not cleaned[2:4].isdigit():
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    expanded = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    try:
        return int(expanded) % 97 == 1
    except ValueError:
        return False


def canadian_sin_valid(raw: str) -> bool:
    """Canadian Social Insurance Number (9-digit Luhn; cannot start with 0 or 8)."""
    d = _digits_only(raw)
    if len(d) != 9 or d[0] in {"0", "8"} or len(set(d)) == 1:
        return False
    # Canada SIN uses weights 1,2,1,2,1,2,1,2,1 (same as Israeli ID)
    total = 0
    for idx, ch in enumerate(d):
        v = int(ch) * (1 if idx % 2 == 0 else 2)
        total += (v - 9) if v > 9 else v
    return total % 10 == 0


def saudi_id_valid(raw: str) -> bool:
    """Saudi National ID (starts with 1) or Iqama (starts with 2): 10-digit Luhn-variant."""
    d = _digits_only(raw)
    if len(d) != 10 or d[0] not in {"1", "2"} or len(set(d)) == 1:
        return False
    total = 0
    for idx, ch in enumerate(d):
        v = int(ch) * (2 if idx % 2 == 0 else 1)
        total += (v // 10) + (v % 10)
    return total % 10 == 0


# Verhoeff tables for Indian Aadhaar (12 digits, first digit 2-9)
_V_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_V_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)


def aadhaar_verhoeff_valid(raw: str) -> bool:
    """Indian 12-digit Aadhaar checksum (Verhoeff dihedral D5 algorithm, starts with 2-9)."""
    d = _digits_only(raw)
    if len(d) != 12 or d[0] in {"0", "1"} or len(set(d)) == 1:
        return False
    c = 0
    for idx, ch in enumerate(reversed(d)):
        c = _V_D[c][_V_P[idx % 8][int(ch)]]
    return c == 0


def brazil_cpf_valid(raw: str) -> bool:
    """Brazilian 11-digit CPF (dual Mod-11 check digits)."""
    d = _digits_only(raw)
    if len(d) != 11 or len(set(d)) == 1:
        return False
    nums = [int(ch) for ch in d]
    s1 = sum(nums[i] * (10 - i) for i in range(9))
    r1 = (s1 * 10) % 11
    c1 = 0 if r1 == 10 else r1
    if c1 != nums[9]:
        return False
    s2 = sum(nums[i] * (11 - i) for i in range(10))
    r2 = (s2 * 10) % 11
    c2 = 0 if r2 == 10 else r2
    return c2 == nums[10]


def brazil_cnpj_valid(raw: str) -> bool:
    """Brazilian 14-digit CNPJ (dual weighted Mod-11 check digits)."""
    d = _digits_only(raw)
    if len(d) != 14 or len(set(d)) == 1:
        return False
    nums = [int(ch) for ch in d]
    w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    w2 = [6, 5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    r1 = sum(a * b for a, b in zip(nums[:12], w1)) % 11
    c1 = 0 if r1 < 2 else (11 - r1)
    if c1 != nums[12]:
        return False
    r2 = sum(a * b for a, b in zip(nums[:13], w2)) % 11
    c2 = 0 if r2 < 2 else (11 - r2)
    return c2 == nums[13]


def french_nir_valid(raw: str) -> bool:
    """French 15-character INSEE/NIR Social Security Number (Mod-97 control key)."""
    cleaned = re.sub(r"[\s.-]+", "", raw).upper()
    if len(cleaned) != 15 or cleaned[0] not in {"1", "2"}:
        return False
    base_str = cleaned[:13].replace("2A", "19").replace("2B", "18")
    key_str = cleaned[13:]
    if not base_str.isdigit() or not key_str.isdigit():
        return False
    expected_key = 97 - (int(base_str) % 97)
    return expected_key == int(key_str)


def dutch_bsn_valid(raw: str) -> bool:
    """Dutch 9-digit Burgerservicenummer (11-proef weighted checksum)."""
    d = _digits_only(raw)
    if len(d) != 9 or len(set(d)) == 1:
        return False
    nums = [int(ch) for ch in d]
    total = sum(nums[i] * (9 - i) for i in range(8)) - nums[8]
    return total > 0 and total % 11 == 0


def spanish_dni_nie_valid(raw: str) -> bool:
    """Spanish DNI (8 digits + letter) or NIE ([XYZ] + 7 digits + letter) Mod-23 checksum."""
    cleaned = re.sub(r"[\s-]+", "", raw).upper()
    if len(cleaned) != 9:
        return False
    letters = "TRWAGMYFPDXBNJZSQVHLCKE"
    prefix_map = {"X": "0", "Y": "1", "Z": "2"}
    body = prefix_map.get(cleaned[0], cleaned[0]) + cleaned[1:8]
    if not body.isdigit():
        return False
    return cleaned[8] == letters[int(body) % 23]


def german_steuer_id_valid(raw: str) -> bool:
    """German 11-digit Steueridentifikationsnummer (ISO 7064 Mod 11,10 + digit-frequency rule)."""
    d = _digits_only(raw)
    if len(d) != 11 or d[0] == "0":
        return False
    first10 = d[:10]
    counts = [first10.count(str(x)) for x in range(10)]
    # Exactly one digit appears 2 or 3 times; all other appearing digits appear once
    multi = [c for c in counts if c >= 2]
    if len(multi) != 1 or multi[0] not in {2, 3}:
        return False
    product = 10
    for ch in first10:
        s = (int(ch) + product) % 10
        if s == 0:
            s = 10
        product = (2 * s) % 11
    check = 11 - product
    if check == 10:
        check = 0
    return check == int(d[10])


VALIDATORS = {
    "luhn_card": luhn_valid,
    "israeli_id": israeli_id_valid,
    "iban": iban_valid,
    "canadian_sin": canadian_sin_valid,
    "saudi_id": saudi_id_valid,
    "aadhaar_verhoeff": aadhaar_verhoeff_valid,
    "brazil_cpf": brazil_cpf_valid,
    "brazil_cnpj": brazil_cnpj_valid,
    "french_nir": french_nir_valid,
    "dutch_bsn": dutch_bsn_valid,
    "spanish_dni_nie": spanish_dni_nie_valid,
    "german_steuer_id": german_steuer_id_valid,
}


class PIIDetector:
    """Fast deterministic PII detector supporting checksums, locale packs, and custom terms."""

    def __init__(self, cfg: ShieldConfig, resolved_locales: list[str] | None = None) -> None:
        self.cfg = cfg
        self.active_locales = resolved_locales if resolved_locales is not None else [
            loc for loc in cfg.locales if loc != "auto"
        ]
        if "global" not in self.active_locales:
            self.active_locales = ["global", *self.active_locales]

        raw_patterns, self.sensitive_columns = load_all_rules(cfg, self.active_locales)
        self.compiled_rules: list[tuple[dict, re.Pattern[str]]] = []
        for rule in raw_patterns:
            flags = re.IGNORECASE if rule.get("ignore_case", True) else 0
            self.compiled_rules.append((rule, re.compile(rule["regex"], flags)))

        self.custom_rules: list[tuple[str, re.Pattern[str]]] = []
        for entity_type, terms in cfg.custom_terms.items():
            for term in sorted(terms, key=len, reverse=True):
                cleaned = term.strip()
                if len(cleaned) >= 2:
                    self.custom_rules.append((entity_type, re.compile(re.escape(cleaned), re.IGNORECASE)))

    def detect(self, text: str) -> list[Detection]:
        if not text:
            return []

        hits: list[Detection] = []

        # 1. User custom terms (highest priority)
        for entity_type, pattern in self.custom_rules:
            for m in pattern.finditer(text):
                hits.append(Detection(m.start(), m.end(), entity_type, m.group(0), "custom_term"))

        # 2. Locale & global rules
        for rule, pattern in self.compiled_rules:
            group_idx = int(rule.get("group", 0))
            validator_name = rule.get("validator")
            validator = VALIDATORS.get(validator_name) if validator_name else None
            entity_type = str(rule["entity_type"]).upper()
            rule_id = str(rule.get("id", entity_type))

            for m in pattern.finditer(text):
                try:
                    val = m.group(group_idx)
                    start, end = m.span(group_idx)
                except IndexError:
                    continue
                if not val or start < 0:
                    continue
                if validator and not validator(val):
                    continue
                hits.append(Detection(start, end, entity_type, val, rule_id))

        hits.sort(key=lambda d: (d.start, -(d.end - d.start)))
        merged: list[Detection] = []
        for h in hits:
            if merged and h.start < merged[-1].end:
                continue
            merged.append(h)
        return merged

    def is_sensitive_column(self, header: str) -> str | None:
        """Return an entity type if a spreadsheet column header explicitly denotes PII."""
        low = header.strip().lower()
        if not low:
            return None
        for hint in self.sensitive_columns:
            if hint in low:
                if any(k in low for k in ("id", "זהות", "ssn", "sin", "cpf", "cnpj", "dni", "nie", "bsn", "aadhaar", "pan", "nir", "steuer", "هوية", "اقامة", "إقامة", "ת.ז")):
                    return "ID"
                if any(k in low for k in ("account", "חשבון", "iban", "konto", "compte", "cuenta", "conta", "حساب")):
                    return "ACCT"
                if any(k in low for k in ("card", "כרטיס", "carte", "karte", "tarjeta", "cartão", "بطاقة")):
                    return "CARD"
                if any(k in low for k in ("policy", "פוליסה", "אסמכתא", "reference")):
                    return "REF"
                if any(k in low for k in ("phone", "טלפון", "mobile", "נייד", "tel", "هاتف", "جوال")):
                    return "PHONE"
                if any(k in low for k in ("email", "דוא", "mail", "بريد")):
                    return "EMAIL"
                if any(k in low for k in ("לטובת", "שם העובד", "שם המבוטח", "beneficiary", "recipient", "employee name", "account holder", "full name", "payee")):
                    return "PERSON"
                return "PII"
        return None
