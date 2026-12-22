"""What file names alone give away: the phone, the computer, the apps and the language a computer is set to.

Phones, chat apps and screenshot tools each name files their own way, and screenshot names are translated into the
language of the computer. None of this needs the file's contents.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable

_PIC = r"\.(?:jpe?g|png|heic|heif|webp|gif|mp4|mov)$"
# These names are distinctive: a sidecar or copy (.xmp, (2).png) tells the same. macOS puts a narrow no-break
# space before PM.
_ANY = r"(?:[ _.(\u00a0\u202f][\w ().\u00a0\u202f-]*)?$"

DEVICES: tuple[tuple[re.Pattern[str], str], ...] = tuple((re.compile(p, re.IGNORECASE), what) for p, what in (
    (rf"^PXL_\d{{8}}_\d{{6,9}}{_ANY}", "a Google Pixel phone"),
    (r"^IMG_E?\d{4}\.(?:heic|heif)$", "an iPhone"),
    (rf"^IMG_\d{{8}}_\d{{6}}(?:_\d+)?{_PIC}", "an Android phone"),
    (rf"^Screenshot_\d{{8}}[-_]\d{{6}}{_PIC}", "an Android phone"),
    (rf"^Screenshot_\d{{8}}[-_]\d{{6}}_[\w.]+{_PIC}", "an Android phone"),
    (rf"^Screen ?[Ss]hot \d{{4}}-\d{{2}}-\d{{2}} at \d{{1,2}}\.\d{{2}}\.\d{{2}}{_ANY}", "a Mac"),
    (rf"^Screenshot \d{{4}}-\d{{2}}-\d{{2}} \d{{6}}{_ANY}", "a Windows PC"),
    (rf"^Screenshot from \d{{4}}-\d{{2}}-\d{{2}} \d{{2}}-\d{{2}}-\d{{2}}{_ANY}", "a Linux desktop"),
    (rf"^WhatsApp (?:Image|Video) \d{{4}}-\d{{2}}-\d{{2}} at \d{{1,2}}[.:]\d{{2}}{_ANY}", "WhatsApp"),
    (rf"^signal-\d{{4}}-\d{{2}}-\d{{2}}-\d{{6}}{_ANY}", "Signal"),
    (rf"^photo_\d{{4}}-\d{{2}}-\d{{2}}_\d{{2}}-\d{{2}}-\d{{2}}{_ANY}", "Telegram"),
))

# The words macOS, Windows, GNOME and phones use for "screenshot", by language. English is not a clue.
LANGUAGES: tuple[tuple[re.Pattern[str], str], ...] = tuple((re.compile(p, re.IGNORECASE), lang) for p, lang in (
    (r"^Bildschirmfoto\b", "German"), (r"^Capture d[’']écran\b", "French"), (r"^Captura de pantalla\b", "Spanish"),
    (r"^Captura de [Tt]ela\b", "Portuguese"), (r"^Schermafbeelding\b", "Dutch"), (r"^(?:Istantanea schermo|Schermata)\b", "Italian"),
    (r"^Skärmavbild\b", "Swedish"), (r"^Skærmbillede\b", "Danish"), (r"^Skjermbilde\b", "Norwegian"),
    (r"^Näyttökuva\b", "Finnish"), (r"^Zrzut ekranu\b", "Polish"), (r"^Snímek obrazovky\b", "Czech"),
    (r"^Снимок экрана", "Russian"), (r"^Знімок екрана", "Ukrainian"), (r"^Ekran (?:Resmi|görüntüsü)\b", "Turkish"),
    (r"^スクリーンショット", "Japanese"), (r"^(?:截屏|屏幕截图|螢幕擷取畫面|截圖)", "Chinese"), (r"^스크린샷", "Korean"),
    (r"^Képernyőkép\b", "Hungarian"), (r"^Στιγμιότυπο", "Greek"), (r"^צילום מסך", "Hebrew"), (r"^لقطة شاشة", "Arabic"),
))


def clues(paths: Iterable[str]) -> tuple[Counter[str], Counter[str]]:
    """(devices and apps, languages), each counted by the number of files that show it."""
    devices: Counter[str] = Counter()
    languages: Counter[str] = Counter()
    for path in paths:
        name = path.rsplit("/", 1)[-1]
        if len(name) > 200:
            continue
        for rx, what in DEVICES:
            if rx.search(name):
                devices[what] += 1
                break
        for rx, lang in LANGUAGES:
            if rx.search(name):
                languages[lang] += 1
                break
    return devices, languages
