"""Behavioural fingerprints: linking two of your repositories without any shared name, email or key."""

from __future__ import annotations

import random
import subprocess
from pathlib import Path

from selfdox import fingerprint
from selfdox.fingerprint import Print, compare

DAY = 86_400
START = 1_735_689_600  # 1 Jan 2025


def evenings(seed: int, days: int = 60) -> list[int]:
    rng = random.Random(seed)
    return sorted(START + d * DAY + rng.randint(18 * 3600, 23 * 3600) for d in range(days) if rng.random() < 0.6)


def test_commits_minutes_apart_link_two_projects() -> None:
    work = evenings(1)
    rng = random.Random(2)
    anon = sorted([t + rng.randint(120, 540) for t in work[::2]] + evenings(3, 30))
    (clue,) = [c for c in compare("work", Print(times=work), "anon", Print(times=anon)) if c.kind == "timing"]
    assert clue.strong and clue.summary.endswith("min apart") and "within 15 minutes" in clue.examples[0]


def test_two_strangers_with_the_same_evening_routine_are_not_linked() -> None:
    clues = compare("a", Print(times=evenings(10, 300)), "b", Print(times=evenings(11, 300)))
    assert not [c for c in clues if c.kind == "timing"]


def test_identical_picture_and_sentence_and_habits() -> None:
    a = Print(files={"abc": "img/me.jpg"}, phrases={"quick hack so the retry loop stops hammering the api": "util.py: x"},
              habits={"commit messages end with a full stop", "favourite first word “tweaked”"})
    b = Print(files={"abc": "assets/header.jpg"}, phrases={"quick hack so the retry loop stops hammering the api": "main.js: x"},
              habits={"commit messages end with a full stop", "favourite first word “tweaked”", "indents with tabs"})
    kinds = {c.kind: c for c in compare("work", a, "anon", b)}
    assert kinds["same_picture"].examples == ["img/me.jpg = assets/header.jpg"]
    assert kinds["phrase"].examples == ["util.py: x"]
    assert not kinds["habit"].strong  # two habits are a hint, not proof


def test_sentences_ignore_code_licences_and_templates() -> None:
    found = [n for n, _ in fingerprint._sentences("a.py", "# quick hack so the retry loop stops hammering the api\n"
                                                    "x = '# not a comment but a string with many words in it'\n"
                                                    "# Licensed under the Apache License, Version 2.0 (the License)\n")]
    assert found == ["quick hack so the retry loop stops hammering the api"]
    assert fingerprint._sentences("a.go", '"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured/a/b/c"\n') == []
    assert fingerprint._sentences("data.json", "// a long sentence that json has no comments for at all\n") == []


def test_habits_from_commit_messages() -> None:
    habits = fingerprint._habits([f"tweaked the parser bit {i}." for i in range(12)], [])
    assert habits == {"commit messages start in lower case", "commit messages end with a full stop",
                      "commit messages in the past tense (“added”)", "favourite first word “tweaked”"}
    assert fingerprint._habits([f"Add feature {i}" for i in range(12)], []) == set()


def git(repo: Path, *args: str, when: int | None = None) -> None:
    env = {"GIT_AUTHOR_DATE": f"@{when} +0800", "GIT_COMMITTER_DATE": f"@{when} +0800"} if when else {}
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True,
                   env={**__import__("os").environ, **env})


def test_collect_reads_only_your_commits_and_tracked_files(tmp_path: Path) -> None:
    repo = tmp_path / "r"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "user.name", "Me")
    git(repo, "config", "user.email", "me@example.dev")
    (repo / "util.py").write_text("# quick hack so the retry loop stops hammering the api at night\n" + "x = 1\n" * 50)
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "first", when=START)
    git(repo, "-c", "user.email=other@example.dev", "commit", "-q", "--allow-empty", "-m", "theirs", when=START + 60)
    fp = fingerprint.collect(repo, {"me@example.dev"})
    assert fp.times == [START] and list(fp.files.values()) == ["util.py"]
    assert "quick hack so the retry loop stops hammering the api at night" in fp.phrases


def exposure(repo_name: str, /, **facts: dict[str, int]):
    from collections import Counter

    from selfdox.exposure import RepoExposure
    from selfdox.models import ScanResult

    repo = RepoExposure(name=repo_name, path=Path("."), result=ScanResult())
    for kind, values in facts.items():
        repo.facts[kind] = Counter(values)
    return repo


def test_dossier_writes_plain_sentences_with_sources() -> None:
    from collections import Counter

    from selfdox import dossier

    work = exposure("portfolio", name={"Marjorie Quill": 3}, username={"mquill": 1})
    anon = exposure("secret-blog", name={"nightowl": 5}, username={"mquill": 1}, place={"48.9, -2.3": 1})
    anon.timezones = Counter({"+0800": 40})
    anon.hours = Counter({h: 5 for h in range(8, 24)})
    anon.office = Counter({False: 30, True: 5})
    text = {x.section: [] for x in dossier.write([work, anon])}
    for x in dossier.write([work, anon]):
        text[x.section].append(dossier.plain(x.text))
    assert text["Who"] == ["Goes by nightowl and Marjorie Quill."]  # most used first
    assert "Singapore" in text["Where"][1] and "48.9, -2.3" in text["Where"][0]
    assert text["Daily life"] == ["Is usually asleep from about 00:00 to 06:00.",
                                  "Makes 86% of commits in the evenings or at weekends, so probably has a day job."]
    assert text["What you own"] == ["Logs in to the computer as mquill."]
    assert text["Accounts"] == ["Owns both portfolio and secret-blog: the same computer username mquill."]
    assert dossier.write([work, anon])[1].source == "48.9, -2.3 in secret-blog"


def test_dossier_in_the_html_report_blurs_values_and_sources() -> None:
    from selfdox.report_html import render_html

    page = render_html([exposure("a", email={"mq@quill.example.dev": 1})])
    assert "What a stranger could write about you" in page
    assert "Can be emailed at <span class=v>mq@quill.example.dev</span>." in page
    assert "<small class='mute v'>from mq@quill.example.dev in a</small>" in page


def test_dossier_names_the_usual_place() -> None:
    from selfdox import dossier

    repo = exposure("photos", place={"1.3, 103.8": 4, "48.9, 2.3": 1})
    lines = [dossier.plain(x.text) for x in dossier.write([repo]) if x.section == "Where"]
    assert lines == ["Took 4 photos within a few kilometres of 1.3, 103.8: probably home or work.",
                     "Was within a few kilometres of 48.9, 2.3 when a photo was taken."]


def test_dossier_spots_trips_but_not_summer_time_or_utc() -> None:
    from selfdox import dossier

    repo = exposure("travel")
    repo.timezones.update({"+0100": 40, "+0900": 5})
    repo.days = ([(f"2026-01-{d:02d}", "+0100") for d in range(1, 30)]
                 + [(f"2026-07-{d:02d}", "+0200") for d in range(1, 9)]       # summer time: not a trip
                 + [("2026-03-03", "+0900"), ("2026-03-05", "+0900"), ("2026-03-10", "+0900")]
                 + [("2026-04-01", "+0000"), ("2026-04-02", "+0000")])       # UTC: CI or a rebase
    lines = [dossier.plain(x.text) for x in dossier.write([repo]) if x.section == "Where"]
    assert lines[-1] == "Was in time zone UTC+09:00 (Japan, Korea) from 3 to 10 March 2026: probably travelling (commits on 3 days)."
    assert len([x for x in lines if "travelling" in x]) == 1


def test_dossier_reads_email_domains() -> None:
    from selfdox.dossier import _domains

    lines = [text for text, _ in _domains(
        ["m@quill.dev", "mq@cs.uni-somewhere.ac.uk", "m@gmail.com", "m.quill@acme-maps.io"], ["Marjorie Quill"])]
    assert lines == ["Owns the domain ⟦quill.dev⟧: it matches the name ⟦quill⟧.",
                     "Studies or works at ⟦cs.uni-somewhere.ac.uk⟧, a university or school."]
    assert _domains(["m@acme-maps.io", "x@users.noreply.github.com", "y@host.local"], ["nightowl"]) == [
        ("Probably works at ⟦acme-maps.io⟧, or owns it: the address is not from a free email service.", ["m@acme-maps.io"])]


def test_languages_from_commits_and_comments(tmp_path) -> None:
    from selfdox import dossier, fingerprint

    repo = tmp_path / "r"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "user.name", "Me")
    git(repo, "config", "user.email", "me@example.dev")
    (repo / "app.py").write_text("# arreglar el error cuando no hay usuario\nx = 1\n")
    (repo / "README.zh-CN.md").write_text("这是一个用于测试的翻译文件内容\n" * 20, encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "first", when=START)
    for i, msg in enumerate(["corregir el error de la página cuando no hay datos", "añadir la lista de usuarios para el panel",
                             "quitar los archivos que no se usan en el proyecto", "mejorar el texto de la portada para todos",
                             "fix the bug in the login page for users"]):
        git(repo, "commit", "-q", "--allow-empty", "-m", msg, when=START + 60 * (i + 1))
    p = fingerprint.collect(repo, set())
    assert p.languages["Spanish"] >= 5 and "Chinese" not in p.languages
    r = exposure("r")
    r.fp = p
    (line,) = [dossier.plain(x.text) for x in dossier.write([r]) if x.text.startswith("Writes")]
    assert line.startswith("Writes in Spanish (")


def test_a_few_busy_days_say_nothing_about_sleep() -> None:
    from collections import Counter

    from selfdox import dossier

    repo = exposure("weekend")
    repo.hours = Counter({h: 5 for h in range(15, 24)})
    repo.office = Counter({False: 45})
    repo.days = [("2026-12-21", "+0800"), ("2026-12-22", "+0800")] * 20
    assert not [x for x in dossier.write([repo]) if x.section == "Daily life"]
    repo.days = [(f"2026-11-{d:02d}", "+0800") for d in range(1, 29)]
    assert len([x for x in dossier.write([repo]) if x.section == "Daily life"]) == 2


def test_dossier_lists_a_name_once_whatever_its_capitals() -> None:
    from selfdox import dossier

    repo = exposure("r", name={"Marjorie Quill": 9, "Marjorie QUILL": 2, "nightowl": 1})
    (line,) = [dossier.plain(x.text) for x in dossier.write([repo]) if x.text.startswith("Goes by")]
    assert line == "Goes by Marjorie Quill and nightowl."


def test_file_names_in_chinese_or_with_accents_are_read(tmp_path: Path) -> None:
    repo = tmp_path / "r"
    repo.mkdir()
    git(repo, "init", "-q")
    git(repo, "config", "user.name", "Me")
    git(repo, "config", "user.email", "me@example.dev")
    (repo / "游戏.py").write_text("# 修复登录页面的错误问题\n" * 20 + "x = 1\n", encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "first", when=START)
    fp = fingerprint.collect(repo, {"me@example.dev"})
    assert "游戏.py" in fp.files.values() and fp.languages["Chinese"] >= 5


def test_new_files_with_accented_names_are_labelled_as_not_committed(tmp_path: Path) -> None:
    from selfdox import exposure as exp
    from selfdox.models import Finding, ScanResult

    repo = tmp_path / "r"
    repo.mkdir()
    git(repo, "init", "-q")
    (repo / "notes-café.txt").write_text("x\n")
    finding = Finding(checker="x", rule_id="r", severity="warning", file_path="notes-café.txt", line_number=1, message="m")
    exp.collect("r", repo, ScanResult(findings=[finding]))
    assert finding.metadata.get("untracked") is True


def test_the_same_trip_in_two_projects_links_them() -> None:
    from selfdox.exposure import find_links

    def project(name: str, trips_: list[list[str]]):
        repo = exposure(name)
        repo.timezones.update({"+0100": 40})
        repo.days = [(f"2026-01-{d:02d}", "+0100") for d in range(1, 29)]
        for days in trips_:
            repo.days += [(d, "+0900") for d in days]
        return repo

    one = [["2026-03-16", "2026-03-18"]]
    two = [["2026-03-16", "2026-03-18"], ["2026-08-02", "2026-08-04"]]
    weak = [x for x in find_links([project("a", one), project("b", [["2026-03-17", "2026-03-19"]])]) if x.kind == "same_trip"]
    assert len(weak) == 1 and not weak[0].strong
    strong = [x for x in find_links([project("c", two), project("d", two)]) if x.kind == "same_trip"]
    assert strong[0].strong and strong[0].value.startswith("2 trips: UTC+09:00 around 16 Mar 2026")
    assert not [x for x in find_links([project("e", one), project("f", [["2026-05-01", "2026-05-03"]])]) if x.kind == "same_trip"]
