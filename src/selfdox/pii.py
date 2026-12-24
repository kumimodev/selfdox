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


def _rule(rule_id: str, name: str, severity: str, pattern: str, valid: Callable[[str], bool], context: str = "") -> PiiRule:
    return PiiRule(rule_id, name, severity, re.compile(pattern), valid, re.compile(context) if context else None)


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
    _rule("personal-id-korea", "Korean resident registration number", "error",
          r"(?<![\w-])\d{6}-[1-4]\d{6}(?![\w-])", valid_korea_rrn, r"주민등록번호|주민번호|resident registration|\brrn\b"),
    _rule("personal-id-japan", "Japanese My Number", "error",
          r"(?<![\w-])\d{4}[ -]?\d{4}[ -]?\d{4}(?![\w-])", valid_my_number, r"マイナンバー|個人番号|my ?number"),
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
    return tuple(r for r in PII_RULES if r.rule_id != "personal-email"
                 and (numbers or r.rule_id in ("personal-mac-address", "personal-wifi-name"))
                 and (wifi or r.rule_id != "personal-wifi-name") and r.pattern.search(text) and (r.context is None or r.context.search(text)))


def find_pii(line: str, rules: tuple[PiiRule, ...] = PII_RULES) -> Iterator[PiiMatch]:
    taken: set[int] = set()
    for rule in rules:
        if rule.context and not rule.context.search(line):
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
