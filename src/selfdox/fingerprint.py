"""Behavioural fingerprints: what links two of your projects even when no name, email or key does.

Removing your name is not enough to stay anonymous. People link accounts through habits:
commits made minutes apart, a file copied from one project to the other, a sentence written
the same way twice, the same quirks in commit messages. This module looks for those in your
own repositories, so you can see them before someone else does. Nothing leaves the computer.
"""

from __future__ import annotations

import datetime as dt
import re
import subprocess
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

_WINDOW_SECONDS = 15 * 60
_MAX_FILES = 3000
_MAX_FILE_BYTES = 200_000
_MAX_TOTAL_BYTES = 30_000_000

# Files that are the same everywhere because a tool or template wrote them.
_COMMON_FILE = re.compile(
    r"(?i)(?:^|/)(?:licen[cs]e|copying|notice|\.gitignore|\.gitattributes|\.editorconfig|\.npmignore|\.dockerignore|"
    r"\.prettierrc|\.eslintrc|\.nvmrc|\.python-version|py\.typed|__init__\.py|code_of_conduct|security\.md|"
    r"[^/]*\.lock|package-lock\.json|pnpm-lock\.yaml|go\.sum|requirements[^/]*\.txt|gradlew(?:\.bat)?|"
    r"gradle-wrapper\.(?:jar|properties)|mvnw(?:\.cmd)?|favicon\.ico|robots\.txt)(?:\.[a-z]+)?$"
    r"|(?:^|/)(?:node_modules|vendor|third_party|external|dist|build|\.venv|venv|\.github)/|\.min\.(?:js|css)$"
    r"|\.(?:woff2?|ttf|otf|eot|map)$"
)
_PICTURE = re.compile(r"(?i)\.(?:jpe?g|png|gif|webp|heic|svg|bmp|tiff?)$")
_TEXT = re.compile(
    r"(?i)\.(?:md|markdown|rst|txt|py|js|jsx|ts|tsx|mjs|go|rs|java|kt|swift|rb|php|c|h|cc|cpp|hpp|cs|sh|bash|zsh|"
    r"ps1|lua|pl|r|scala|ex|exs|hs|ml|vue|svelte|html?|css|scss|ya?ml|toml|ini|conf|cfg|sql|tf|nix|el|vim)$"
    r"|(?:^|/)(?:dockerfile|makefile|readme|justfile)$"
)
# Whole-line comments, by the comment marks each kind of file uses.
_HASH = r"^\s*#+\s*(.+?)\s*$"
_SLASH = r"^\s*(?://+|/\*+|\*+)\s*(.+?)\s*(?:\*/)?\s*$"
_COMMENT_BY_EXT = {
    **dict.fromkeys("py sh bash zsh rb pl r yaml yml toml conf cfg nix tf ex exs ps1 dockerfile makefile justfile".split(), _HASH),
    **dict.fromkeys("js jsx ts tsx mjs go rs java kt swift c h cc cpp hpp cs php scala css scss vue svelte".split(), _SLASH),
    **dict.fromkeys("sql lua hs".split(), r"^\s*--+\s*(.+?)\s*$"),
    **dict.fromkeys("html htm".split(), r"^\s*<!--\s*(.+?)\s*-->\s*$"),
    **dict.fromkeys("ini el vim".split(), r"^\s*[;\"]+\s*(.+?)\s*$"),
}
_COMMENT = {ext: re.compile(rx) for ext, rx in _COMMENT_BY_EXT.items()}
_PROSE_FILE = re.compile(r"(?i)\.(?:md|markdown|rst|txt)$|(?:^|/)readme$")
# Sentences that tools and templates put in thousands of projects.
_BOILERPLATE = re.compile(  # matched against lower-cased text: 5x faster than (?i) on this many alternatives
    r"licen[cs]e|warranty|copyright|permission is hereby|redistribut|generated|do not edit|auto-?gen|"
    r"bootstrapped|create react app|project directory|runs the app|learn more|getting started|npm (?:run|start|install)|"
    r"yarn |pip install|eslint|prettier|noqa|type: ?ignore|pylint|rubocop|istanbul|@ts-|shellcheck|"
    r"https?://|www\.|this file (?:is|was)|see the|for more (?:info|details)|lorem ipsum|"
    r"you can (?:start editing|use)|the following|table of contents|pull requests? (?:are|is) welcome"
)
_COMMON_FIRST_WORDS = frozenset(
    "add added adds update updated updates fix fixed fixes remove removed initial merge refactor change changed create "
    "created delete deleted improve improved feat chore docs doc bump wip test tests use make move moved rename renamed "
    "clean cleanup implement implemented the a revert release version first set support allow minor more new".split()
)
_EMOJI = re.compile(r":[a-z_]+:|[\u2600-\u27bf\U0001f300-\U0001faff]")
_CONVENTIONAL = re.compile(r"^(?:feat|fix|chore|docs|refactor|test|style|perf|ci|build|revert)(?:\([^)]*\))?!?:")


@dataclass
class Print:
    """What one repository says about the habits of the person who wrote it."""

    times: list[int] = field(default_factory=list)  # author time of each of your commits, sorted
    files: dict[str, str] = field(default_factory=dict)  # blob id -> path, for files worth comparing
    phrases: dict[str, str] = field(default_factory=dict)  # normalised sentence -> where it was written
    habits: set[str] = field(default_factory=set)
    languages: Counter[str] = field(default_factory=Counter)  # language -> lines you wrote in it
    commits: int = 0


@dataclass
class Clue:
    kind: str  # timing, same_file, same_picture, phrase or habit
    summary: str
    repos: list[str]
    examples: list[str]
    strong: bool


def _git(repo: Path, *args: str, data: bytes | None = None) -> bytes:
    try:
        proc = subprocess.run(["git", "-C", str(repo), *args], input=data, capture_output=True, check=False, timeout=120)
    except (OSError, subprocess.TimeoutExpired):
        return b""
    return proc.stdout if proc.returncode == 0 else b""


def normalise(sentence: str) -> str:
    return " ".join(re.sub(r"[^\w\s]", " ", sentence.lower()).split())


def _sentences(path: str, text: str) -> list[tuple[str, str]]:
    found = []
    prose = _PROSE_FILE.search(path) is not None
    name = path.rsplit("/", 1)[-1].lower()
    comment = _COMMENT.get(name.rsplit(".", 1)[-1] if "." in name else name)
    if not prose and comment is None:
        return found
    for line in text.splitlines():
        if prose:
            body = re.sub(r"^\s*(?:[#>*+-]+|\d+\.)\s*", "", line).strip()
            parts = re.split(r"(?<=[.!?])\s+", body)
        else:
            m = comment.match(line) if comment else None
            parts = [m.group(1)] if m else []
        for part in parts:
            norm = normalise(part)
            words = [w for w in norm.split() if w.isalpha() and len(w) > 1]
            if (len(norm) >= 32 and len(words) >= 6 and part.count(" ") >= 5 and len(words) >= 0.7 * len(norm.split())
                    and not _BOILERPLATE.search(part.lower())):
                found.append((norm, part.strip()[:160]))
    return found


_SCRIPTS = (  # (language, characters); Japanese before Chinese, because Japanese also uses Chinese characters
    ("Japanese", re.compile(r"[\u3040-\u30ff]")), ("Korean", re.compile(r"[\uac00-\ud7af]")),
    ("Chinese", re.compile(r"[\u4e00-\u9fff]")), ("Thai", re.compile(r"[\u0e00-\u0e7f]")),
    ("Arabic or Persian", re.compile(r"[\u0600-\u06ff]")), ("Hebrew", re.compile(r"[\u0590-\u05ff]")),
    ("Hindi or another Devanagari language", re.compile(r"[\u0900-\u097f]")), ("Greek", re.compile(r"[\u0370-\u03ff]")),
    ("Russian, Ukrainian or another Cyrillic language", re.compile(r"[\u0400-\u04ff]")),
)
_WORDS = {  # common words that are rare in English and in the other languages listed
    "English": "the and of to is for with this that it on are be not from by a an in when add fix",
    "Spanish": "el los las del que para con una por es como más pero está esto también cuando hay sin la de en y se lo al todos añadir nuevo",
    "Portuguese": "não que para com uma os do da dos das em é mais isso também está quando você ao a de e o no na se novo",
    "French": "le les des est une pour avec dans pas qui sur ce cette mais plus être sont du au la de et en un ajout nouveau",
    "German": "der die das und ist nicht mit ein eine für auf auch wenn noch wird werden den dem zu von im neue",
    "Italian": "il della che per una non con sono gli anche questo quando più è nel alla la di e in un nuovo",
    "Dutch": "het een van niet voor met zijn ook wordt maar deze dat naar bij nog de en in te nieuwe",
    "Indonesian or Malay": "yang dan untuk dengan ini itu tidak ada dari akan bisa sudah juga kita saya boleh",
    "Turkish": "bir ve bu için ile değil daha olarak gibi çok ama",
    "Polish": "nie się jest na że jak ale dla przez czy tylko",
    "Vietnamese": "của và các là không được cho này với những một",
}
_WORD_SETS = {lang: set(words.split()) for lang, words in _WORDS.items()}
# A word shared by several languages counts less for each.
_WEIGHT = {w: 1 / sum(w in o for o in _WORD_SETS.values()) for s in _WORD_SETS.values() for w in s}
_TOKEN = re.compile(r"[^\W\d_]+")


_TRANSLATION = re.compile(
    r"(?i)(?:^|/)(?:i18n|l10n|locales?|translations?|lang|langs)/"
    r"|(?:^|/)(?:zh|ja|ko|es|fr|de|pt|ru|it|nl|id|ms|tr|pl|vi|ar|he|hi|th|uk)(?:[-_][a-z]{2,4})?/"
    r"|[._-](?:zh|ja|ko|es|fr|de|pt|ru|it|nl|id|ms|tr|pl|vi|ar|he|hi|th|uk|cn|tw|jp|kr|br)(?:[-_][a-z]{2,4})?\.\w+$")


def _written_lines(path: str, text: str) -> list[str]:
    """Comments and prose lines: what a person wrote in words, not code. Translations are skipped."""
    if _TRANSLATION.search(path):
        return []
    name = path.rsplit("/", 1)[-1].lower()
    if _PROSE_FILE.search(path):
        return [line for line in text.splitlines()[:2000] if line.strip()]
    comment = _COMMENT.get(name.rsplit(".", 1)[-1] if "." in name else name)
    if comment is None:
        return []
    return [m.group(1) for line in text.splitlines()[:5000] if (m := comment.match(line))]


def language_of(line: str) -> str | None:
    for lang, chars in _SCRIPTS:
        if len(chars.findall(line)) >= 4:
            return lang
    words = [w.lower() for w in _TOKEN.findall(line)]
    if len(words) < 4:
        return None
    hits = {lang: sum(_WEIGHT[w] for w in set(words) if w in s) for lang, s in _WORD_SETS.items()}
    best = max(hits, key=hits.get)
    ranked = sorted(hits.values(), reverse=True)
    if hits[best] >= 1.5 and ranked[0] >= 1.4 * ranked[1]:
        return best
    return None


def languages(lines: list[str]) -> Counter[str]:
    return Counter(lang for line in lines if (lang := language_of(line)))


def _habits(subjects: list[str], texts: list[str]) -> set[str]:
    habits: set[str] = set()
    real = [s.strip() for s in subjects if s.strip() and not s.startswith(("Merge ", "Revert "))]
    if len(real) >= 10:
        share = lambda test: sum(1 for s in real if test(s)) / len(real)  # noqa: E731
        if share(lambda s: s[0].islower()) >= 0.8:
            habits.add("commit messages start in lower case")
        if share(lambda s: s.endswith(".")) >= 0.5:
            habits.add("commit messages end with a full stop")
        if share(lambda s: _EMOJI.search(s) is not None) >= 0.3:
            habits.add("emoji in commit messages")
        if share(lambda s: re.match(r"\w+ed\b", s, re.I) is not None) >= 0.5:
            habits.add("commit messages in the past tense (\u201cadded\u201d)")
        if share(lambda s: re.match(r"\w+ing\b", s, re.I) is not None) >= 0.4:
            habits.add("commit messages start with \u201c-ing\u201d words")
        if share(lambda s: "!" in s) >= 0.2:
            habits.add("exclamation marks in commit messages")
        words = Counter(s.split()[0].lower().strip(":,.") for s in real if s.split())
        word, count = words.most_common(1)[0]
        if count / len(real) >= 0.2 and word not in _COMMON_FIRST_WORDS and len(word) > 2 and word.isalpha():
            habits.add(f"favourite first word \u201c{word}\u201d")
    code = [t for t in texts if t]
    indented = [ln for t in code for ln in t.splitlines() if ln[:1] in (" ", "\t") and ln.strip()]
    if len(indented) >= 200:
        if sum(ln.startswith("\t") for ln in indented) / len(indented) >= 0.7:
            habits.add("indents with tabs")
        widths = Counter(len(ln) - len(ln.lstrip(" ")) for ln in indented if not ln.startswith("\t"))
        if widths and widths.most_common(1)[0][0] == 3:
            habits.add("indents with 3 spaces")
    lines = sum(t.count("\n") for t in code)
    if lines >= 500 and sum(t.count("\r\n") for t in code) / lines >= 0.5:
        habits.add("Windows line endings")
    return habits


def collect(repo: Path, your_emails: set[str]) -> Print:
    """Read one repository's fingerprint. Only your own commits count."""
    p = Print()
    log = _git(repo, "log", "--all", "--no-merges", "--format=%at%x1f%ae%x1f%s").decode("utf-8", "replace")
    subjects = []
    for line in log.splitlines():
        parts = line.split("\x1f", 2)
        if len(parts) == 3 and parts[0].isdigit() and (not your_emails or parts[1].lower() in your_emails):
            p.times.append(int(parts[0]))
            subjects.append(parts[2])
            for norm, original in _sentences("commit.txt", parts[2]) if len(parts[2].split()) >= 6 else []:
                p.phrases.setdefault(norm, f"commit message: {original}")
    p.times.sort()
    p.commits = len(p.times)
    listing = _git(repo, "ls-tree", "-r", "-l", "-z", "HEAD").decode("utf-8", "replace")
    wanted: list[tuple[str, str]] = []
    for line in listing.split("\0"):
        meta, _, path = line.partition("\t")
        fields = meta.split()
        if len(fields) != 4 or fields[1] != "blob" or not fields[3].isdigit() or _COMMON_FILE.search(path):
            continue
        size = int(fields[3])
        if size >= 256:
            p.files.setdefault(fields[2], path)
        if _TEXT.search(path) and size <= _MAX_FILE_BYTES and len(wanted) < _MAX_FILES:
            wanted.append((fields[2], path))
    texts = _read_blobs(repo, wanted)
    for (_, path), text in zip(wanted, texts, strict=True):
        for norm, original in _sentences(path, text):
            p.phrases.setdefault(norm, f"{path}: {original}")
    written = list(subjects)
    for (_, path), text in zip(wanted, texts, strict=True):
        written += _written_lines(path, text)
    p.languages = languages(written)
    code = [t for (_, path), t in zip(wanted, texts, strict=True) if not _PROSE_FILE.search(path)]
    p.habits = _habits(subjects, code)
    return p


def _read_blobs(repo: Path, wanted: list[tuple[str, str]]) -> list[str]:
    if not wanted:
        return []
    raw = _git(repo, "cat-file", "--batch", data="".join(f"{sha}\n" for sha, _ in wanted).encode())
    texts, pos, total = [], 0, 0
    for _ in wanted:
        end = raw.find(b"\n", pos)
        header = raw[pos:end].split() if end >= 0 else []
        if len(header) != 3 or not header[2].isdigit():
            texts.append("")
            pos = end + 1 if end >= 0 else len(raw)
            continue
        size = int(header[2])
        body = raw[end + 1 : end + 1 + size]
        pos = end + 1 + size + 1
        total += size
        texts.append("" if total > _MAX_TOTAL_BYTES or b"\0" in body[:2000] else body.decode("utf-8", "replace"))
    return texts


def _close_commits(a: list[int], b: list[int]) -> tuple[int, int, int]:
    """How many commits in `a` have one in `b` within the window; the closest gap and when it was."""
    count, best, when, j = 0, _WINDOW_SECONDS + 1, 0, 0
    for t in a:
        while j < len(b) and b[j] < t - _WINDOW_SECONDS:
            j += 1
        k, nearest = j, None
        while k < len(b) and b[k] <= t + _WINDOW_SECONDS:
            gap = abs(b[k] - t)
            nearest = gap if nearest is None else min(nearest, gap)
            k += 1
        if nearest is not None:
            count += 1
            if nearest < best:
                best, when = nearest, t
    return count, best, when


def _timing(a: list[int], b: list[int]) -> tuple[int, float, int, int]:
    """Close commits, and how many to expect by chance from the same two schedules shifted by whole days."""
    small, big = (a, b) if len(a) <= len(b) else (b, a)
    count, gap, when = _close_commits(small, big)
    shifts = [d * 86_400 for d in (-9, -7, -5, -3, -2, 2, 3, 5, 7, 9)]
    chance = sum(_close_commits([t + s for t in small], big)[0] for s in shifts) / len(shifts)
    return count, chance, gap, when


def compare(name_a: str, a: Print, name_b: str, b: Print) -> list[Clue]:
    clues: list[Clue] = []
    pair = [name_a, name_b]
    if a.times and b.times:
        count, chance, gap, when = _timing(a.times, b.times)
        if count >= 3 and count >= 3 * chance + 2:
            minutes = max(1, round(gap / 60))
            day = dt.datetime.fromtimestamp(when, dt.UTC).strftime("%d %b %Y")
            expected = f"about {chance:.0f} expected by chance" if chance >= 0.5 else "almost none expected by chance"
            clues.append(Clue("timing", f"{count} times, {minutes} min apart", pair,
                              [f"{count} commits within 15 minutes of one in the other project, the closest on {day}",
                               expected], strong=count >= 5 and count >= 5 * chance))
    same = sorted(set(a.files) & set(b.files), key=lambda sha: a.files[sha])
    pictures = [a.files[s] if a.files[s] == b.files[s] else f"{a.files[s]} = {b.files[s]}"
                for s in same if _PICTURE.search(a.files[s])]
    others = [a.files[s] if a.files[s] == b.files[s] else f"{a.files[s]} = {b.files[s]}"
              for s in same if not _PICTURE.search(a.files[s])]
    if pictures:
        clues.append(Clue("same_picture", f"{len(pictures)} identical picture{'s' * (len(pictures) > 1)}", pair,
                          pictures[:3], strong=True))
    if others:
        clues.append(Clue("same_file", f"{len(others)} identical file{'s' * (len(others) > 1)}",
                          pair, ["copied from one to the other, or from the same template", *others[:3]],
                          strong=len(others) >= 2 or not re.search(r"(?i)\.(?:ya?ml|json|toml|cfg|ini)$", others[0])))
    shared = sorted(set(a.phrases) & set(b.phrases), key=len, reverse=True)
    if shared:
        clues.append(Clue("phrase", f"{len(shared)} sentence{'s' * (len(shared) > 1)} written the same way", pair,
                          [a.phrases[s] for s in shared[:3]], strong=len(shared) >= 2 or len(shared[0].split()) >= 10))
    habits = sorted(a.habits & b.habits)
    if len(habits) >= 2:
        clues.append(Clue("habit", ", ".join(habits), pair, [], strong=len(habits) >= 3))
    return clues
