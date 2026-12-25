"""Personal data in text: national IDs, bank details, phone numbers and hardware addresses.

IDs are only reported when their checksum is valid, and ambiguous formats also need a telling word on
the same line. Without that, every build number would be an identity card.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

_MOCK = re.compile(r"(?i)example|dummy|fake|sample|placeholder|test|\be\.?g\.|help_?text|\bvd ?:|\bz\.? ?b\.|\bp\.? ?ex")
# One cheap pass decides whether a file can hold any of these at all: seven digits in a row, give or take spacing.
_NUMBER_HINT = re.compile(r"\d(?:[ .()-]{0,2}\d){6}")
_WIFI_HINT = re.compile(r"(?i)ssid|wifi:")
_MAC_HINT = re.compile(r"(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}")


@dataclass(frozen=True)
class PiiRule:
    rule_id: str
    name: str
    severity: str
    pattern: re.Pattern[str]
    valid: Callable[[str], bool]
    context: re.Pattern[str] | None = None  # must match on the same line
    standalone: bool = False  # the context word must stand on its own, not inside a code name
    hints: tuple[str, ...] = ()  # plain lowercase words, one of which must be in the file: much cheaper than the regex


@dataclass(frozen=True)
class PiiMatch:
    rule: PiiRule
    value: str
    start: int


def _digits(value: str) -> str:
    return re.sub(r"\D", "", value)


def valid_nric(value: str) -> bool:
    """Singapore NRIC/FIN check letter."""
    prefix, digits, check = value[0], value[1:8], value[8]
    offset = {"T": 4, "G": 4, "M": 3}.get(prefix, 0)
    letters = {"S": "JZIHGFEDCBA", "T": "JZIHGFEDCBA", "M": "XWUTRQPNJLK"}.get(prefix, "XWUTRQPNMLK")
    total = sum(int(d) * w for d, w in zip(digits, (2, 7, 6, 5, 4, 3, 2), strict=True)) + offset
    return digits not in ("1234567", "0000000") and letters[total % 11] == check


def _valid_date(year: int, month: int, day: int) -> bool:
    try:
        dt.date(year, month, day)
    except ValueError:
        return False
    return True


def valid_mykad(value: str) -> bool:
    """Malaysian MyKad: a real birth date and an assigned place-of-birth code."""
    d = _digits(value)
    unassigned = {0, 17, 18, 19, 20, 69, 70, 73, 80, 81, 94, 95, 96, 97}
    return len(d) == 12 and _valid_date(2000 + int(d[:2]), int(d[2:4]), int(d[4:6])) and int(d[6:8]) not in unassigned


def valid_china_id(value: str) -> bool:
    """Chinese resident ID: birth date plus ISO 7064 check character."""
    if not _valid_date(int(value[6:10]), int(value[10:12]), int(value[12:14])) or not 1900 <= int(value[6:10]) <= 2100:
        return False
    total = sum(int(c) * pow(2, 17 - i, 11) for i, c in enumerate(value[:17]))
    return "10X98765432"[total % 11] == value[17].upper()


def valid_taiwan_id(value: str) -> bool:
    code = "ABCDEFGHJKLMNPQRSTUVXYWZIO".index(value[0]) + 10
    digits = [code // 10, code % 10, *map(int, value[1:])]
    return value[1:] != "123456789" and sum(d * w for d, w in zip(digits, (1, 9, 8, 7, 6, 5, 4, 3, 2, 1, 1), strict=True)) % 10 == 0


def valid_ssn(value: str) -> bool:
    area, group, serial = value.split("-")
    return area not in ("000", "666") and area < "900" and group != "00" and serial != "0000" and value not in (
        "123-45-6789", "078-05-1120")


def valid_iban(value: str) -> bool:
    text = value.replace(" ", "")
    lengths = {"GB": 22, "DE": 22, "FR": 27, "NL": 18, "ES": 24, "IT": 27, "BE": 16, "CH": 21, "AT": 20, "PL": 28,
               "PT": 25, "IE": 22, "SE": 24, "NO": 15, "DK": 18, "FI": 18}
    if lengths.get(text[:2]) != len(text) or text in ("GB82WEST12345698765432", "DE89370400440532013000"):
        return False
    return int("".join(str(int(c, 36)) for c in text[4:] + text[:4])) % 97 == 1


def valid_card(value: str) -> bool:
    d = _digits(value)
    if len(set(d)) < 5 or d.startswith(("424242", "411111", "400000", "555555", "123456")):
        return False
    total = sum(int(c) if i % 2 == 0 else sum(divmod(int(c) * 2, 10)) for i, c in enumerate(reversed(d)))
    return total % 10 == 0


def valid_phone(value: str) -> bool:
    d = _digits(value)
    return 9 <= len(d) <= 15 and len(set(d)) > 3 and not d.startswith("1555") and "0000" not in d and "23456" not in d


def valid_mac(value: str) -> bool:
    octets = [int(o, 16) for o in re.split("[:-]", value)]
    if octets[0] & 1 or octets[0] & 2 or len(set(octets)) < 5:  # multicast, software-made, or a pattern
        return False
    return value.lower().replace("-", ":")[:8] not in ("00:11:22", "12:34:56", "aa:bb:cc", "00:00:00", "00:15:5d", "08:00:27")


_SSID_PLACEHOLDER = re.compile(r"(?i)^(?:my|your|the|home)?[ _-]?(?:ssid|wifi|wi-fi|network|net|wlan)(?:[ _-]?name)?$|example|placeholder|changeme|test|\$|\{|<"
                               r"|^(?:guests?|visitors?|public|free[ _-]?wi-?fi)(?:[ _-]?(?:wifi|wi-fi|network|net|5g))?$"
                               # the emergency hotspot an ESPHome or Tasmota device opens itself, named after the device
                               r"|fallback(?:[ _-]?hotspot)?$|[ _-]ap$|^tasmota[ _-]|[ _-]esp(?:home)?$|^esphome[ _-]|^your|^[\W_]+$")


def valid_ssid(value: str) -> bool:
    name = _ssid_value(value).split("#")[0].strip()
    return 2 <= len(name) <= 32 and not _SSID_PLACEHOLDER.search(name) and not name.isdigit()


def _ssid_value(match: str) -> str:
    if match[:5].upper() == "WIFI:":  # the text inside a Wi-Fi QR code: WIFI:T:WPA;S:<name>;P:…;;
        return match.rpartition("S:")[2].replace("\\;", ";")
    value = re.split(r"[=:]", match, maxsplit=1)[1].strip()
    return value[1:-1] if value[:1] in "\"'" else value.split("#")[0].strip()


_WORLD_PHONE_WORDS = (r"(?i)phone|mobile|\btel\b|tel:|whatsapp|\bcell\b|\bsms\b|telegram|t[ée]l[ée]phone|\bportable\b|"
                      r"\btelefon\b|\bhandy\b|\bmobil\b|celular|telefone|m[óo]vil|\bno\.?\s*hp\b|\bhp\s*[:=]|ponsel")
_WORLD_PHONE_HINTS = ("phone", "mobile", "tel", "whatsapp", "cell", "sms", "telegram", "portable", "handy", "mobil",
                      "celular", "móvil", "movil", "ponsel", "no hp", "no.hp", "hp:", "hp :", "hp=")
# Numbers set aside for films and examples, and toll-free business lines.
_FICTIONAL_PHONE = ("07700900", "0491570", "063998")


def valid_local_mobile(value: str) -> bool:
    d = _digits(value)
    if not valid_phone(value) or d.startswith(_FICTIONAL_PHONE):
        return False
    if len(d) == 10 and d[0] in "23456789" and not value.startswith(("04", "06", "07", "08", "09")):  # North American
        return d[3:6] != "555" and d[:3] not in ("800", "833", "844", "855", "866", "877", "888", "900") and d[1:3] != "11"
    return True


_CJK_SAMPLE_PHONES = {"13800138000", "13888888888", "13900139000", "09012345678", "01012345678"}  # the usual samples
_CJK_PHONE_WORDS = r"手机|手機|电话|電話|联系方式|聯絡方式|微信|携帯|電話番号|휴대폰|핸드폰|전화|연락처"


def valid_korea_rrn(value: str) -> bool:
    """YYMMDD-G… with a real date. The check digit is not tested: numbers issued since October 2020 have none."""
    d = _digits(value)
    month, day = int(d[2:4]), int(d[4:6])
    return 1 <= month <= 12 and 1 <= day <= 31 and len(set(d[7:])) > 2 and "1234567" not in d


def valid_my_number(value: str) -> bool:
    d = _digits(value)
    if len(d) != 12 or len(set(d)) < 4:
        return False
    total = sum(int(d[10 - n]) * (n + 2 if n <= 5 else n - 4) for n in range(11))
    check = 0 if total % 11 <= 1 else 11 - total % 11
    return check == int(d[11])


# National ID numbers for more countries. Each must pass its own check digit (or, with no check digit, carry a real
# birth date) and sit next to the word people use for it. Well-known sample numbers from official docs are left out.
_SAMPLE_IDS = {"11144477735", "046454286", "111222333", "123456782", "44051401359", "12345678Z", "A1234563",
               "RSSMRA85T10A562S", "8001015009087", "86095742719", "2550814168025", "8112189876", "199001011234"}


def _boring(d: str) -> bool:
    return len(set(d)) < 3 or any(run in d for run in ("1234567", "2345678", "3456789", "9876543", "0000000"))


def _luhn(d: str) -> bool:
    total = sum(int(c) if i % 2 == 0 else sum(divmod(int(c) * 2, 10)) for i, c in enumerate(reversed(d)))
    return total % 10 == 0


_VERHOEFF_D = ((0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 2, 3, 4, 0, 6, 7, 8, 9, 5), (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
               (3, 4, 0, 1, 2, 8, 9, 5, 6, 7), (4, 0, 1, 2, 3, 9, 5, 6, 7, 8), (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
               (6, 5, 9, 8, 7, 1, 0, 4, 3, 2), (7, 6, 5, 9, 8, 2, 1, 0, 4, 3), (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
               (9, 8, 7, 6, 5, 4, 3, 2, 1, 0))
_VERHOEFF_P = ((0, 1, 2, 3, 4, 5, 6, 7, 8, 9), (1, 5, 7, 6, 2, 8, 3, 0, 9, 4), (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
               (8, 9, 1, 6, 0, 4, 3, 5, 2, 7), (9, 4, 5, 3, 1, 2, 6, 8, 7, 0), (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
               (2, 7, 9, 3, 8, 0, 6, 4, 1, 5), (7, 0, 4, 6, 9, 1, 3, 2, 5, 8))


def valid_aadhaar(value: str) -> bool:
    """India's Aadhaar: 12 digits, Verhoeff check digit."""
    d = _digits(value)
    if len(d) != 12 or d[0] in "01" or _boring(d):
        return False
    c = 0
    for i, n in enumerate(reversed(d)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(n)]]
    return c == 0


def valid_pan(value: str) -> bool:
    return value not in ("ABCDE1234F", "AAAPA1234A") and "1234" not in value


def valid_cpf(value: str) -> bool:
    """Brazil's CPF: two check digits."""
    d = _digits(value)
    if len(d) != 11 or _boring(d) or d in _SAMPLE_IDS:
        return False
    n = [int(c) for c in d]
    first = sum(n[i] * (10 - i) for i in range(9)) * 10 % 11 % 10
    second = sum(n[i] * (11 - i) for i in range(10)) * 10 % 11 % 10
    return n[9] == first and n[10] == second


def valid_sin(value: str) -> bool:
    """Canada's Social Insurance Number: Luhn."""
    d = _digits(value)
    return len(d) == 9 and d[0] not in "08" and not _boring(d) and d not in _SAMPLE_IDS and _luhn(d)


def valid_bsn(value: str) -> bool:
    """The Netherlands' BSN: the eleven test."""
    d = _digits(value)
    if len(d) != 9 or _boring(d) or d in _SAMPLE_IDS:
        return False
    return (sum(int(d[i]) * (9 - i) for i in range(8)) - int(d[8])) % 11 == 0


def valid_pesel(value: str) -> bool:
    """Poland's PESEL: a birth date (the month carries the century) and a check digit."""
    d = _digits(value)
    if len(d) != 11 or _boring(d) or d in _SAMPLE_IDS:
        return False
    month = int(d[2:4])
    century = {0: 1900, 1: 2000, 2: 2100, 3: 2200, 4: 1800}.get(month // 20)
    if century is None or not _valid_date(century + int(d[:2]), month % 20, int(d[4:6])):
        return False
    total = sum(int(c) * w for c, w in zip(d[:10], (1, 3, 7, 9, 1, 3, 7, 9, 1, 3), strict=True))
    return (10 - total % 10) % 10 == int(d[10])


def valid_dni(value: str) -> bool:
    """Spain's DNI or NIE: the check letter."""
    v = value.upper().replace("-", "").replace(" ", "")
    if v in _SAMPLE_IDS or _boring(v[:-1]):
        return False
    number = (str("XYZ".index(v[0])) + v[1:-1]) if v[0] in "XYZ" else v[:-1]
    return "TRWAGMYFPDXBNJZSQVHLCKE"[int(number) % 23] == v[-1]


_CF_ODD = dict(zip("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                   (1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12,
                    14, 16, 10, 22, 25, 24, 23), strict=True))


def valid_codice_fiscale(value: str) -> bool:
    """Italy's codice fiscale: the check letter."""
    v = value.upper()
    if v in _SAMPLE_IDS:
        return False
    total = sum(_CF_ODD[c] if i % 2 == 0 else (int(c) if c.isdigit() else ord(c) - 65) for i, c in enumerate(v[:15]))
    return chr(65 + total % 26) == v[15]


def valid_nir(value: str) -> bool:
    """France's social security number (NIR): a real month and the two-digit key."""
    d = _digits(value)
    if len(d) != 15 or _boring(d) or d[:13] in _SAMPLE_IDS:
        return False
    month = int(d[3:5])
    return (1 <= month <= 12 or 20 <= month <= 42 or 50 <= month <= 99) and 97 - int(d[:13]) % 97 == int(d[13:])


def valid_belgian_nn(value: str) -> bool:
    """Belgium's national register number: a birth date and the mod-97 check (born from 2000: with a 2 in front)."""
    d = _digits(value)
    if len(d) != 11 or _boring(d):
        return False
    base, check = int(d[:9]), int(d[9:])
    return check in (97 - base % 97, 97 - (2_000_000_000 + base) % 97) and int(d[2:4]) <= 12


def valid_personnummer(value: str) -> bool:
    """Sweden's personnummer: a birth date and Luhn over the last ten digits."""
    d = _digits(value)[-10:]
    if len(d) != 10 or _boring(d) or d in _SAMPLE_IDS or not 1 <= int(d[2:4]) <= 12:
        return False
    return 1 <= int(d[4:6]) <= 91 and _luhn(d)


def valid_hkid(value: str) -> bool:
    """Hong Kong ID: one or two letters, six digits and a check character."""
    v = re.sub(r"[()\s]", "", value.upper())
    if v in _SAMPLE_IDS or _boring(v[-7:-1]):
        return False
    body, check = v[:-1], v[-1]
    if len(body) == 7:
        body = " " + body
    vals = [36 if c == " " else (ord(c) - 55 if c.isalpha() else int(c)) for c in body]
    rem = sum(x * w for x, w in zip(vals, range(9, 1, -1), strict=True)) % 11
    want = "0" if rem == 0 else ("A" if rem == 1 else str(11 - rem))
    return want == check


def valid_thai_id(value: str) -> bool:
    """Thailand's national ID: 13 digits with a check digit."""
    d = _digits(value)
    if len(d) != 13 or d[0] in "09" or _boring(d):
        return False
    return (11 - sum(int(d[i]) * (13 - i) for i in range(12)) % 11) % 10 == int(d[12])


def valid_nik(value: str) -> bool:
    """Indonesia's NIK: no check digit, but a birth date inside (women's day plus 40)."""
    d = _digits(value)
    if len(d) != 16 or _boring(d):
        return False
    day, month = int(d[6:8]), int(d[8:10])
    return (1 <= day <= 31 or 41 <= day <= 71) and 1 <= month <= 12 and d[12:] != "0000"


def valid_tfn(value: str) -> bool:
    """Australia's tax file number: weighted check."""
    d = _digits(value)
    if len(d) != 9 or _boring(d) or d in _SAMPLE_IDS:
        return False
    return sum(int(c) * w for c, w in zip(d, (1, 4, 3, 7, 5, 8, 6, 9, 10), strict=True)) % 11 == 0


_CURP_CHARS = "0123456789ABCDEFGHIJKLMNÑOPQRSTUVWXYZ"


def valid_curp(value: str) -> bool:
    """Mexico's CURP: a birth date and the check digit."""
    v = value.upper()
    if not _valid_date(1900 + int(v[4:6]), int(v[6:8]), int(v[8:10])) and not _valid_date(2000 + int(v[4:6]), int(v[6:8]), int(v[8:10])):
        return False
    total = sum(_CURP_CHARS.index(c) * (18 - i) for i, c in enumerate(v[:17]))
    return (10 - total % 10) % 10 == int(v[17])


def valid_steuer_id(value: str) -> bool:
    """Germany's tax ID (Steuer-ID): ISO 7064 MOD 11,10 check digit."""
    d = _digits(value)
    if len(d) != 11 or d[0] == "0" or _boring(d) or d in _SAMPLE_IDS:
        return False
    product = 10
    for c in d[:10]:
        s = (int(c) + product) % 10 or 10
        product = s * 2 % 11
    return (11 - product) % 10 == int(d[10])


def valid_sa_id(value: str) -> bool:
    """South Africa's ID number: a birth date and Luhn."""
    d = _digits(value)
    if len(d) != 13 or _boring(d) or d in _SAMPLE_IDS or d[10] not in "01":
        return False
    return 1 <= int(d[2:4]) <= 12 and 1 <= int(d[4:6]) <= 31 and _luhn(d)


def valid_uk_nino(value: str) -> bool:
    """UK National Insurance number: no check digit, so only the letters that are never issued are ruled out."""
    v = value.upper().replace(" ", "")
    return v[:2] not in ("BG", "GB", "NK", "KN", "TN", "NT", "ZZ") and v[2:8] not in ("123456", "000000") and not _boring(v[2:8])


def _rule(rule_id: str, name: str, severity: str, pattern: str, valid: Callable[[str], bool], context: str = "",
          *, standalone: bool = False) -> PiiRule:
    return PiiRule(rule_id, name, severity, re.compile(pattern), valid, re.compile(context) if context else None, standalone)


def _id(rule_id: str, name: str, pattern: str, valid: Callable[[str], bool], context: str, hints: str) -> PiiRule:
    rule = _rule(rule_id, name, "error", pattern, valid, context, standalone=True)
    # No plain words: the ID mixes letters and digits, so it is woken by _WORDY_KEYS only, never by the digit hint.
    return PiiRule(rule.rule_id, rule.name, rule.severity, rule.pattern, rule.valid, rule.context, True,
                   tuple(hints.split("|")) if hints else ("\x00",))


PII_RULES: tuple[PiiRule, ...] = (
    _rule("personal-id-singapore", "Singapore NRIC/FIN", "error",
          r"(?<![A-Za-z0-9])[STFGM]\d{7}[A-Z](?![A-Za-z0-9])", valid_nric),
    _rule("personal-id-malaysia", "Malaysian MyKad", "error",
          r"(?<![A-Za-z0-9-])\d{6}-\d{2}-\d{4}(?![A-Za-z0-9-])", valid_mykad),
    _rule("personal-id-malaysia", "Malaysian MyKad", "error",
          r"(?<![A-Za-z0-9-])\d{12}(?![A-Za-z0-9-])", valid_mykad, r"(?i)\b(?:mykad|nric|ic\s*no|malaysian? ic)\b"),
    _rule("personal-id-china", "Chinese resident ID", "error",
          r"(?<![A-Za-z0-9.])[1-9]\d{16}[\dXx](?![A-Za-z0-9])", valid_china_id),
    _rule("personal-id-taiwan", "Taiwanese ID", "error", r"(?<![A-Za-z0-9])[A-Z][1289]\d{8}(?![A-Za-z0-9])",
          valid_taiwan_id, r"(?i)身分證|身份證|national[ _-]?id|\bid[ _-]?(?:no|number|card)"),
    _rule("personal-id-us-ssn", "US Social Security number", "error", r"(?<![\w-])\d{3}-\d{2}-\d{4}(?![\w-])",
          valid_ssn, r"(?i)\bssn\b|social[ _-]security"),
    _rule("personal-iban", "Bank account (IBAN)", "warning",
          r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?(?![A-Za-z0-9])", valid_iban),
    _rule("personal-card-number", "Payment card number", "warning",
          r"(?<![\w.-])(?:4\d{3}|5[1-5]\d{2}|3[47]\d{2}|6011)[ -]?\d{4}[ -]?\d{4}[ -]?\d{3,4}(?![\w.-])", valid_card,
          r"(?i)\bcard|visa|mastercard|amex|\bpan\b|credit"),
    _rule("personal-phone", "Phone number", "warning", r"(?<![\w+./-])(?:\+|00)[1-9]\d{0,2}[ .()-]{0,2}\d(?:[ .()-]{0,2}\d){6,12}(?!\w)",
          valid_phone, r"(?i)phone|mobile|\btel\b|tel:|whatsapp|\bcall\b|\bcell\b|\bsms\b|telegram|" + _CJK_PHONE_WORDS),
    # A Singapore mobile number written without +65, next to a word that says it is a phone number.
    _rule("personal-phone", "Phone number", "warning", r"(?<![\w+./-])[89]\d{3}[ -]?\d{4}(?![\w.-])",
          lambda v: len(set(_digits(v))) > 3 and "2345" not in v and "0000" not in v,
          r"(?i)phone|mobile|\btel\b|tel:|whatsapp|\bcell\b|\bsms\b|telegram|\bh/?p\b|\bhp\s*(?:no|:)|paynow"),
    # A Malaysian mobile number written without +60 (012-345 6789), next to a phone word.
    _rule("personal-phone", "Phone number", "warning", r"(?<![\w+./-])01[0-9]-?\d{3,4}[ -]?\d{4}(?![\w.-])",
          lambda v: len(set(_digits(v))) > 3 and "2345678" not in _digits(v) and "0000" not in v,
          r"(?i)phone|mobile|\btel\b|tel:|whatsapp|\bcell\b|\bsms\b|telegram|\bh/?p\b|\bhp\s*(?:no|:)|duitnow"),
    # Mobile numbers written the local way in China, Taiwan, Japan and Korea, next to a phone word in that language.
    _rule("personal-phone", "Phone number", "warning",
          r"(?<![\w+./-])(?:1[3-9]\d[ -]?\d{4}[ -]?\d{4}|09\d{2}-?\d{3}-?\d{3}|0[789]0-?\d{4}-?\d{4}|01[016789]-?\d{3,4}-?\d{4})(?![\w.-])",
          lambda v: valid_phone(v) and len(_digits(v)) in (10, 11) and _digits(v) not in _CJK_SAMPLE_PHONES
          and not _digits(v).startswith(("1380013800", "1380013900")),
          r"(?i)phone|mobile|\btel\b|" + _CJK_PHONE_WORDS),
    # Mobile numbers written the local way in more countries (US/Canada, UK, India, Australia, France, Germany, Brazil,
    # Indonesia, the Philippines, Spain), next to a word that says it is a phone number. Fictional and toll-free
    # ranges stay quiet.
    PiiRule("personal-phone", "Phone number", "warning", re.compile(
        r"(?<![\w+./-])(?:\(?[2-9]\d{2}\)?[ .-]?[2-9]\d{2}[ .-]\d{4}|07\d{3} ?\d{3} ?\d{3}|04\d{2} ?\d{3} ?\d{3}"
        r"|0[67](?:[ .-]?\d{2}){4}|01[567]\d[ /-]?\d{7,8}|\(?[1-9]{2}\)? ?9\d{4}-?\d{4}|08\d{2}[ -]?\d{3,4}[ -]?\d{3,5}"
        r"|09\d{2}[ -]?\d{3}[ -]?\d{4}|[6-9]\d{4}[ -]?\d{5}|[67]\d{2} \d{3} \d{3})(?![\w.-])"),
        lambda v: valid_local_mobile(v), re.compile(_WORLD_PHONE_WORDS), hints=_WORLD_PHONE_HINTS),
    _rule("personal-id-korea", "Korean resident registration number", "error",
          r"(?<![\w-])\d{6}-[1-4]\d{6}(?![\w-])", valid_korea_rrn, r"주민등록번호|주민번호|resident registration|\brrn\b"),
    _rule("personal-id-japan", "Japanese My Number", "error",
          r"(?<![\w-])\d{4}[ -]?\d{4}[ -]?\d{4}(?![\w-])", valid_my_number, r"マイナンバー|個人番号|my ?number"),
    # National ID numbers for more countries: each needs its check digit (or a real birth date) and its usual name nearby.
    _id("personal-id-india", "Indian Aadhaar number",
          r"(?<![\w-])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![\w-])", valid_aadhaar, r"(?i)aadhaa?r|आधार|\buidai\b", "aadha|आधार"),
    _id("personal-id-india", "Indian PAN (tax ID)",
          r"(?<![A-Za-z0-9])[A-Z]{3}[PCHFATBLJG][A-Z]\d{4}[A-Z](?![A-Za-z0-9])", valid_pan,
          r"(?i)\bpan\s*(?:no\.?|number|card|:)|permanent account number", ""),
    _id("personal-id-brazil", "Brazilian CPF",
          r"(?<![\w.-])\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?![\w.-])", valid_cpf, r"(?i)\bcpf\b", "cpf"),
    _id("personal-id-canada", "Canadian Social Insurance Number",
          r"(?<![\w-])\d{3}[ -]?\d{3}[ -]?\d{3}(?![\w-])", valid_sin, r"(?i)\bsin\s*(?:no\.?|number|#|:)|social insurance|assurance sociale", "surance|sin n|sin:|sin #"),
    _id("personal-id-netherlands", "Dutch BSN",
          r"(?<![\w.-])(?:\d{9}|\d{4}\.\d{2}\.\d{3})(?![\w.-])", valid_bsn, r"(?i)\bbsn\b|burgerservicenummer|sofi-?nummer", "bsn|nummer"),
    _id("personal-id-poland", "Polish PESEL", r"(?<![\w-])\d{11}(?![\w-])", valid_pesel, r"(?i)\bpesel\b", "pesel"),
    _id("personal-id-spain", "Spanish DNI/NIE",
          r"(?<![A-Za-z0-9])(?:\d{8}|[XYZ]-?\d{7})-?[A-HJ-NP-TV-Z](?![A-Za-z0-9])", valid_dni,
          r"(?i)\bdni\b|\bnie\b|\bnif\b|documento nacional", "dni|nie|nif|documento nacional"),
    _id("personal-id-italy", "Italian codice fiscale",
          r"(?<![A-Za-z0-9])[A-Z]{6}\d{2}[A-EHLMPR-T]\d{2}[A-Z]\d{3}[A-Z](?![A-Za-z0-9])", valid_codice_fiscale,
          r"(?i)codice\s+fiscale|cod\.?\s*fisc\b", ""),
    _id("personal-id-france", "French social security number (NIR)",
          r"(?<![\w-])[12] ?\d{2} ?\d{2} ?\d{2} ?\d{3} ?\d{3} ?\d{2}(?![\w-])", valid_nir,
          r"(?i)s[ée]curit[ée]\s+sociale|\bnir\b|num[ée]ro\s+de\s+s[ée]cu|\binsee\b|carte\s+vitale", "sociale|nir|écu|secu|insee|vitale"),
    _id("personal-id-belgium", "Belgian national register number",
          r"(?<![\w.-])\d{2}\.?\d{2}\.?\d{2}-?\d{3}\.?\d{2}(?![\w.-])", valid_belgian_nn,
          r"(?i)rijksregister(?:nummer)?|registre\s+national|national\s+(?:register|number)|num[ée]ro\s+national|\binsz\b|\bniss\b", "rijksregister|registre|national|insz|niss"),
    _id("personal-id-sweden", "Swedish personnummer",
          r"(?<![\w-])(?:19|20)?\d{6}[-+]?\d{4}(?![\w-])", valid_personnummer, r"(?i)personnummer|samordningsnummer", "nummer"),
    _id("personal-id-hong-kong", "Hong Kong ID",
          r"(?<![A-Za-z0-9])[A-Z]{1,2}\d{6} ?\(?[0-9A]\)?(?![A-Za-z0-9])", valid_hkid,
          r"(?i)\bhkid\b|香港身份證|身份證號碼|hong\s+kong\s+id(?:entity)?(?:\s+card)?\b", ""),
    _id("personal-id-thailand", "Thai national ID",
          r"(?<![\w-])\d[ -]?\d{4}[ -]?\d{5}[ -]?\d{2}[ -]?\d(?![\w-])", valid_thai_id,
          r"(?i)บัตรประชาชน|เลขประจำตัวประชาชน|thai\s+(?:national\s+)?id|citizen\s+id", "thai|citizen|เลขประจำตัว|บัตรประชาชน"),
    _id("personal-id-indonesia", "Indonesian NIK", r"(?<![\w-])\d{16}(?![\w-])", valid_nik,
          r"(?i)\bnik\b|nomor\s+induk\s+kependudukan|\bktp\b", "nik|ktp|nomor induk"),
    _id("personal-id-australia", "Australian tax file number",
          r"(?<![\w-])\d{3} ?\d{3} ?\d{3}(?![\w-])", valid_tfn, r"(?i)\btfn\b|tax\s+file\s+number", "tfn|tax file"),
    _id("personal-id-mexico", "Mexican CURP",
          r"(?<![A-Za-z0-9])[A-Z]{4}\d{6}[HMX][A-Z]{5}[0-9A-Z]\d(?![A-Za-z0-9])", valid_curp, r"(?i)\bcurp\b", ""),
    _id("personal-id-germany", "German tax ID (Steuer-ID)",
          r"(?<![\w-])[1-9]\d ?\d{3} ?\d{3} ?\d{3}(?![\w-])", valid_steuer_id,
          r"(?i)steuer-?\s?id|steuer(?:liche)?\s*identifikationsnummer|\bidnr\b|tax\s+id", "steuer|idnr|tax id"),
    _id("personal-id-south-africa", "South African ID number", r"(?<![\w-])\d{13}(?![\w-])", valid_sa_id,
          r"(?i)south\s+african?\b|\b(?:sa|rsa)\s*id\b", "africa|sa id|said"),
    _id("personal-id-uk", "UK National Insurance number",
          r"(?<![A-Za-z0-9])[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z] ?\d{2} ?\d{2} ?\d{2} ?[A-D](?![A-Za-z0-9])", valid_uk_nino,
          r"(?i)national\s+insurance|\bnino\b|\bni\s*(?:no\b\.?|number\b)", ""),
    # A home address introduced as one, in Chinese, Japanese or Korean: it needs a house or flat number to count.
    _rule("personal-address", "Home address", "warning",
          r"(?:家庭住址|家庭地址|现住址|現住址|居住地址|我住在|我家住在|我家在|自宅住所|住所|자택\s*주소|집\s*주소)\s*[：:]?\s*"
          r"([^\n]{0,40}?(?:省|市|区|區|县|縣|都|道|府|県|구|시|동)[^\n]{0,40}?\d{1,5}\s*(?:号|號|番地?|丁目|번지|호|室|楼|樓|-\d))",
          lambda v: not re.search(r"(?:示例|例如|某某|XX|xx|○○|〇〇)", v)),
    _rule("personal-birth-date", "Date of birth", "warning",
          r"(?:出生日期|出生年月日?|生日|生年月日|誕生日|생년월일|생일)\s*[：:]?\s*"
          r"((?:19|20)\d{2}\s*(?:年|[-/.])\s*\d{1,2}\s*(?:月|[-/.])\s*\d{1,2}\s*日?|(?:19|20)\d{2}년\s*\d{1,2}월\s*\d{1,2}일)",
          lambda v: not re.search(r"(?:19|20)00\D+0?1\D+0?1|1970", v)),
    _rule("personal-passport", "Passport number", "warning",
          r"(?i)\bpassport\s*(?:no\.?|number|#)?\s*[:=-]\s*([A-Z]{1,2}\d{6,8}[A-Z]?)\b",
          lambda v: not re.search(r"(\d)\1{4}|1234567|0000", v)),
    _rule("personal-home-location", "Home location (map coordinates)", "warning",
          r"(?i)\b(?:home|my\s+(?:house|place|flat|apartment))\b[^\n\d-]{0,20}[:=]?\s*[\[(]?\s*-?\d{1,2}\.\d{4,},\s*-?\d{1,3}\.\d{4,}",
          lambda v: not re.search(r"(?:^|\D)0\.0+,|37\.42\d*,\s*-122\.08|51\.50\d*,\s*-0\.12", v)),
    _rule("personal-address", "Home address", "warning",
          r"(?i)\b(?:i\s+live\s+at|my\s+(?:home\s+)?address\s+is|home\s+address\s*[:=-])\s*\d{1,5}[a-z]?\s+[A-Za-z][^\n]{4,60}",
          lambda v: not re.search(r"(?i)123 main|1 infinite|1600 amphitheatre|742 evergreen|example|your ", v)),
    _rule("personal-birth-date", "Date of birth", "warning",
          r"(?i)\b(?:d\.?o\.?b\.?|date\s+of\s+birth|birth\s*date|birthday|born(?:\s+on)?)\s*[:=-]?\s*"
          r"(?:\d{1,2}[/.-]\d{1,2}[/.-](?:19|20)\d{2}|(?:19|20)\d{2}-\d{2}-\d{2}"
          r"|\d{1,2}(?:st|nd|rd|th)?\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?,?\s+(?:19|20)\d{2}"
          r"|(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+\d{1,2}(?:st|nd|rd|th)?,?\s+(?:19|20)\d{2})",
          lambda v: not re.search(r"(?:01[/.-]01[/.-]|-01-01)(?:19|20)?\d{2}|1970|2000-01-01|01/01/2000", v)),
    # A home in a public housing block: "Blk <block> <street> #<floor>-<unit>". Shops and offices give a street address.
    _rule("personal-address-singapore", "Home address (Singapore HDB flat)", "warning",
          r"(?i)\b(?:blk|block)\s*\d{1,4}[a-z]?\b[^\n#]{3,60}#\d{1,3}-\d{2,5}\b",
          lambda v: not re.search(r"(?i)\b(?:blk|block)\s*123\b|#00-|#12-34\b|#01-01\b", v)),
    _rule("personal-email", "Personal email address", "warning",
          r"(?i)(?<![\w.+-])[a-z0-9][a-z0-9._+-]{1,63}@(?:gmail|googlemail|outlook|hotmail|live|yahoo|icloud|me|"
          r"proton|protonmail|pm|gmx|mail|yandex|qq|163|126|aol|zoho)\.(?:com|me|ch|de|net|ru|cn)(?![\w.-])",
          lambda v: not re.match(r"(?i)(?:you|your|user|name|me|example|test|foo|john\.?doe|jane\.?doe|someone|"
                                 r"alice|bob|carol|charlie|dave|eve|mallory|"
                                 r"first\.?last|username|email|my[._-]?e?mail|your[._-]?e?mail|noreply|no-reply|abc|xyz)[._+-]?\d*@", v)),
    _rule("personal-wifi-name", "Wi-Fi network name (findable on public maps)", "warning",
          r"(?i)(?<![\w.-])(?:ssid|wifi[_-]?ssid|wlan[_-]?ssid)\s*[=:]\s*(?:\"[^\"\n]{1,32}\"|'[^'\n]{1,32}'|[^\s\"'#;,(){}.]{2,32}\s*(?:#.*)?$)"
          r"|(?i:(?<![\w-])WIFI:(?:[TPHIR]:(?:[^;\\\n]|\\.)*;)*?S:(?:[^;\\\n]|\\.){1,32}(?=;))",
          valid_ssid),
    _rule("personal-mac-address", "Hardware (MAC) address", "warning",
          r"(?<![0-9A-Fa-f:-])[0-9A-Fa-f]{2}([:-])(?:[0-9A-Fa-f]{2}\1){4}[0-9A-Fa-f]{2}(?![0-9A-Fa-f:-])", valid_mac,
          r"(?i)\bmac\b|mac_?addr|bssid|hwaddr|hw_?address|ether(?:net)?\b|wlan|wi-?fi|bluetooth"),
)


def rules_in(text: str) -> tuple[PiiRule, ...]:
    if "@" in text and _EMAIL_HINT.search(text):
        base = rules_in_without_email(text)
        return (*base, *(r for r in PII_RULES if r.rule_id == "personal-email"))
    return rules_in_without_email(text)


_EMAIL_HINT = re.compile(r"(?i)@(?:gmail|googlemail|outlook|hotmail|live|yahoo|icloud|me|proton|protonmail|pm|gmx|mail|yandex|qq|163|126|aol|zoho)\.")


# Rules for things with fewer than seven digits in a row (a birth date, a block number, map coordinates): each wakes on
# its own words, checked as plain text because a regex over every file costs more than the rules themselves.
_WORDY_KEYS: dict[str, tuple[str, ...]] = {
    "personal-birth-date": ("birth", "born", "dob", "d.o.b", "出生", "生日", "生年月日", "誕生日", "생년월일", "생일"),
    "personal-address-singapore": ("blk", "block"),
    "personal-home-location": ("home", "house", "flat", "apartment", "place"),
    "personal-address": ("live at", "address", "住址", "地址", "我住在", "我家", "住所", "주소"),
    # IDs that mix letters and digits, so they have fewer than seven digits in a row.
    "personal-id-india": ("pan no", "pan number", "pan card", "pan:", "permanent account"),
    "personal-id-italy": ("codice", "fisc"),
    "personal-id-hong-kong": ("hkid", "身份證", "hong kong id"),
    "personal-id-mexico": ("curp",),
    "personal-id-uk": ("national insurance", "nino", "ni no", "ni number"),
}


def rules_in_without_email(text: str) -> tuple[PiiRule, ...]:
    numbers = _NUMBER_HINT.search(text) is not None
    low = text.lower()
    wanted = {rule_id for rule_id, keys in _WORDY_KEYS.items() if any(k in low for k in keys)}
    wordy = tuple(r for r in PII_RULES if r.rule_id in wanted and r.pattern.search(text))
    base = _rules_by_hint(text, numbers)
    return (*wordy, *(r for r in base if r not in wordy)) if wordy else base


def _rules_by_hint(text: str, numbers: bool) -> tuple[PiiRule, ...]:
    wifi = _WIFI_HINT.search(text) is not None
    if not numbers and not wifi and not _MAC_HINT.search(text):
        return ()
    low = text.lower()
    return tuple(r for r in PII_RULES if r.rule_id != "personal-email"
                 and (numbers or r.rule_id in ("personal-mac-address", "personal-wifi-name"))
                 and (wifi or r.rule_id != "personal-wifi-name") and (not r.hints or any(h in low for h in r.hints))
                 and r.pattern.search(text) and (r.context is None or r.context.search(text)))


def _labelled(context: re.Pattern[str], line: str) -> bool:
    """The telling word stands on its own: not inside a code name such as validatePersonnummer( or CodiceFiscale.from."""
    pos = 0
    while (m := context.search(line, pos)) is not None:
        pos = m.start() + 1
        before, after = line[m.start() - 1:m.start()], line[m.end():m.end() + 2]
        if (before and (before.isascii() and (before.isalnum() or before in "_$@"))) or (
                after[:1].isascii() and (after[:1].isalnum() or after[:1] in "_(")) or after in ("->", "::") or (
                after[:1] == "." and after[1:2].isascii() and after[1:2].isalpha()):
            continue
        return True
    return False


def find_pii(line: str, rules: tuple[PiiRule, ...] = PII_RULES) -> Iterator[PiiMatch]:
    taken: set[int] = set()
    for rule in rules:
        if rule.context and not (_labelled(rule.context, line) if rule.standalone else rule.context.search(line)):
            continue
        for m in rule.pattern.finditer(line):
            if m.start() not in taken and rule.valid(m.group(0)):
                taken.add(m.start())
                value = _ssid_value(m.group(0)) if rule.rule_id == "personal-wifi-name" else m.group(0)
                yield PiiMatch(rule, value, m.start() + m.group(0).find(value))


def mask_pii(value: str, rule_id: str = "") -> str:
    """Keep the ends so the owner can recognise it; the middle stays private."""
    if rule_id in ("personal-wifi-name", "personal-email"):
        return value  # useless masked, and harmless in the owner's own report
    compact = value.strip()
    keep = 4 if compact.startswith("+") else 2
    return compact[:keep] + "•" * 6 + compact[-2:]


def is_mock_line(line: str) -> bool:
    return _MOCK.search(line) is not None
