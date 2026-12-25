"""Public profiles named in files. All handles are made up for the tests."""

from __future__ import annotations

from pathlib import Path

import pytest

from selfdox import dossier, exposure
from selfdox.config import load_config
from selfdox.models import ScanResult
from selfdox.profiles import find_profiles, orcid_ok
from selfdox.rules_engine import CustomRulesEngine


def synthetic_orcid() -> str:
    """An ORCID with a valid check digit from a range ORCID never issues."""
    base = "000000000000001"
    total = 0
    for d in base:
        total = (total + int(d)) * 2
    result = (12 - total % 11) % 11
    digits = base + ("X" if result == 10 else str(result))
    return "-".join(digits[i:i + 4] for i in range(0, 16, 4))


@pytest.mark.parametrize(("line", "found"), [
    ("[LinkedIn](https://www.linkedin.com/in/marjorie-quill-42/)", "linkedin.com/in/marjorie-quill-42"),
    ("Follow [@nightowl](https://twitter.com/nightowl)", "x.com/nightowl"),
    ("Toot me @nightowl@hachyderm.io", "@nightowl@hachyderm.io"),
    ("https://fosstodon.org/@nightowl", "@nightowl@fosstodon.org"),
    ("keybase.io/nightowl", "keybase.io/nightowl"),
    ("bsky.app/profile/nightowl.bsky.social", "bsky.app/profile/nightowl.bsky.social"),
    ("youtube.com/@NightOwlDraws", "youtube.com/@nightowldraws"),
    ("linkedin.com/company/acme", None), ("linkedin.com/in/your-name", None), ("twitter.com/username", None),
    ("https://twitter.com/intent/tweet?text=x", None), ("https://x.com/home", None), ("email me@foo.social", None),
    ("ORCID 0000-0002-1825-0097", None),  # ORCID's own fictional example
    ("Create a bot with https://t.me/BotFather", None),
    ("https://steamcommunity.com/id/nightowl_gg", "steamcommunity.com/id/nightowl_gg"),
    ("[![ko-fi](badge.svg)](https://ko-fi.com/nightowl)", "ko-fi.com/nightowl"),
    ("https://ko-fi.com/s/abc123", None),  # a shop item, not a person
    ("Support me on patreon.com/nightowl", "patreon.com/nightowl"),
    ("https://www.patreon.com/join/nightowl", None),
    ("https://www.buymeacoffee.com/nightowl", "buymeacoffee.com/nightowl"),
    ("github.com/sponsors/nightowl", "github.com/sponsors/nightowl"),
    ("https://ko-fi.com/yourname", None),
    ("Try it: https://t.me/weather_helper_bot", None),
    ("orcid.org/0000-0000-0000-0010", None),  # wrong check digit
])
def test_profiles(line: str, found: str | None) -> None:
    assert [p for _, p, _ in find_profiles(line)] == ([found] if found else [])


def test_orcid_check_digit() -> None:
    good = synthetic_orcid()
    assert orcid_ok(good)
    assert [p for _, p, _ in find_profiles(f"orcid: https://orcid.org/{good}")] == [f"orcid.org/{good}"]


def test_a_profile_is_a_note_a_dossier_line_and_a_link(tmp_path: Path) -> None:
    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    repos = []
    for name in ("portfolio", "secret-blog"):
        found = engine.scan_bytes("README.md", b"Say hi: https://www.linkedin.com/in/marjorie-quill-42\n")[0]
        assert [(f.rule_id, f.severity) for f in found] == [("public-profile", "info")]
        r = exposure.RepoExposure(name=name, path=tmp_path, result=ScanResult())
        exposure.add_facts(r.facts, found)
        repos.append(r)
    assert [x.strong for x in exposure.find_links(repos) if x.kind == "profile"] == [True]
    text = " ".join(line.text for line in dossier.write(repos))
    assert "Has public profiles at ⟦linkedin.com/in/marjorie-quill-42⟧" in text


def test_long_lines_stay_fast() -> None:
    import time

    start = time.perf_counter()
    list(find_profiles("@" * 19000 + "a@b.social"))
    list(find_profiles(("twitter.com/" + "a" * 14) * 1300))
    assert time.perf_counter() - start < 1.0


@pytest.mark.parametrize(("line", "zone"), [
    ("      TZ: Asia/Singapore", "Asia/Singapore"), ("TZ=Europe/Berlin", "Europe/Berlin"),
    ('timezone: "America/Argentina/Buenos_Aires"', "America/Argentina/Buenos_Aires"),
    ('"timeZone": "Europe/London"', "Europe/London"),
    ("spring.jackson.time-zone=Asia/Tokyo", "Asia/Tokyo"),
    ("  - TZ=${TZ:-Etc/UTC}", None), ("TIMEZONE=UTC", None), ("see https://example.com/Asia/Tokyo", None),
])
def test_time_zone_settings(line: str, zone: str | None) -> None:
    from selfdox.profiles import find_timezone

    assert (find_timezone(line) or (None,))[0] == zone


def test_the_dossier_names_a_city_only_for_one_clear_zone(tmp_path: Path) -> None:
    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    one = exposure.RepoExposure(name="homelab", path=tmp_path, result=ScanResult())
    exposure.add_facts(one.facts, engine.scan_bytes("compose.yaml", b"    environment:\n      TZ: Asia/Kuala_Lumpur\n")[0])
    assert "probably lives in or near Kuala Lumpur" in " ".join(line.text for line in dossier.write([one]))
    assert engine.scan_bytes("tests/test_dates.py", b"TZ = 'Asia/Tokyo'\n")[0] == []
    mixed = exposure.RepoExposure(name="app", path=tmp_path, result=ScanResult())
    for zone in ("Asia/Tokyo", "Europe/Berlin", "America/Chicago"):
        exposure.add_facts(mixed.facts, engine.scan_bytes("config.yaml", f"timezone: {zone}\n".encode())[0])
    assert "probably lives" not in " ".join(line.text for line in dossier.write([mixed]))


@pytest.mark.parametrize(("path", "line", "found"), [
    ("go.mod", "module github.com/nightowl/secret-blog", "github.com/nightowl"),
    ("package.json", '  "repository": {"url": "git+https://github.com/nightowl/blog.git"},', "github.com/nightowl"),
    ("pyproject.toml", 'Homepage = "https://github.com/nightowl/tool"', "github.com/nightowl"),
    ("package.json", '  "homepage": "https://nightowl.github.io/blog"', "github.com/nightowl"),
    (".github/CODEOWNERS", "* @nightowl", "github.com/nightowl"),
    (".github/FUNDING.yml", "github: [nightowl]", "github.com/nightowl"),
    (".github/FUNDING.yml", "ko_fi: nightowl", "ko-fi.com/nightowl"),
    ("package.json", '    "leaflet": "github:Leaflet/Leaflet#v1"', None),
    ("README.md", "See https://github.com/pallets/flask/issues", None),
    ("README.md", "Blog: https://someone.github.io/notes", None),
    ("compose.yaml", "image: ghcr.io/someone/app:latest", None),
    (".github/CODEOWNERS", "* @alice @bob @acme/devs", None),
    ("Cargo.toml", 'repository = "https://gitlab.com/your-username/x"', None),
])
def test_accounts_a_project_names_as_its_own(path: str, line: str, found: str | None) -> None:
    from selfdox.profiles import find_owner_accounts

    assert [a for _, a, _ in find_owner_accounts(path, line)] == ([found] if found else [])


def test_github_audit_links_repos_that_name_your_login(tmp_path: Path) -> None:
    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    profile = exposure.profile_exposure("nightowl", "77", {}, [])
    anon = exposure.RepoExposure(name="anon", path=tmp_path, result=ScanResult())
    exposure.add_facts(anon.facts, engine.scan_bytes("go.mod", b"module github.com/NightOwl/anon\n")[0])
    assert [x.repos for x in exposure.find_links([profile, anon]) if x.kind == "profile"] == [["GitHub profile", "anon"]]


@pytest.mark.parametrize(("line", "found"), [
    ("google_analytics: UA-48211673-2", "UA-48211673"),
    ("gtag('config', 'G-7K3QX9PL2M');", "G-7K3QX9PL2M"),
    ("GTM-WX4P7KQ", "GTM-WX4P7KQ"),
    ('data-ad-client="ca-pub-8817264530918273"', "ca-pub-8817264530918273"),
    ("fbq('init', '492837561029384');", "492837561029384"),
    ("https://www.amazon.com/dp/B000?tag=nightowlblog-20", "nightowlblog-20"),
    ("UA-XXXXX-Y", None), ("G-XXXXXXXXXX", None), ("GTM-XXXX", None), ("UA-12345678-1", None),
    ("ca-pub-0000000000000000", None), ('data-ad-client="ca-pub-3940256099942544"', None),  # Google's test ID
    ("G-ANALYTICSX", None), ("BUG-1234", None), ("flag=x&tag=v1.2", None),
])
def test_tracking_ids(line: str, found: str | None) -> None:
    from selfdox.profiles import find_trackers

    assert [v for _, v, _ in find_trackers(line)] == ([found] if found else [])


def test_two_sites_with_one_analytics_account_are_linked(tmp_path: Path) -> None:
    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    repos = []
    for name, prop in (("portfolio", 1), ("secret-blog", 7)):  # two properties of one account
        r = exposure.RepoExposure(name=name, path=tmp_path, result=ScanResult())
        exposure.add_facts(r.facts, engine.scan_bytes("_config.yml", f"google_analytics: UA-48211673-{prop}\n".encode())[0])
        repos.append(r)
    assert [x.strong for x in exposure.find_links(repos) if x.kind == "trackerid"] == [True]
    assert "Runs the tracking or ad account ⟦UA-48211673 (Google Analytics)⟧" in " ".join(
        line.text for line in dossier.write(repos))


@pytest.mark.parametrize(("path", "line", "found"), [
    ("CNAME", "www.nightowl.dev", "nightowl.dev"),
    ("hugo.toml", 'baseURL = "https://nightowl.dev/"', "nightowl.dev"),
    ("config/_default/config.toml", 'baseURL = "https://nightowl.dev/"', "nightowl.dev"),
    ("_config.yml", 'url: "https://quill.example.dev"', "quill.example.dev"),
    ("mkdocs.yml", "site_url: https://docs.nightowl.dev/", "docs.nightowl.dev"),
    ("astro.config.mjs", "  site: 'https://nightowl.dev',", "nightowl.dev"),
    ("docs/CNAME", "example.com", None),
    ("package.json", '  "homepage": "https://nightowl.github.io/blog"', None),
    ("README.md", "url: https://nightowl.dev", None),
    (".github/ISSUE_TEMPLATE/config.yml", "    url: https://discord.gg/abc", None),
    ("app/config.yml", "url: https://api.nightowl.dev", None),
])
def test_site_domains(path: str, line: str, found: str | None) -> None:
    from selfdox.profiles import find_site_domain

    assert (find_site_domain(path, line) or (None,))[0] == found


def test_your_site_in_one_repo_links_an_address_at_it_in_another(tmp_path: Path) -> None:
    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    blog = exposure.RepoExposure(name="blog", path=tmp_path, result=ScanResult())
    exposure.add_facts(blog.facts, engine.scan_bytes("CNAME", b"nightowl.dev\n")[0])
    anon = exposure.RepoExposure(name="anon", path=tmp_path, result=ScanResult())
    anon.facts["email"]["hi@nightowl.dev"] += 1
    work = exposure.RepoExposure(name="work", path=tmp_path, result=ScanResult())
    work.facts["email"]["ann@acme.example"] += 1
    other = exposure.RepoExposure(name="other", path=tmp_path, result=ScanResult())
    other.facts["email"]["bob@acme.example"] += 1
    links = [(x.value, x.repos) for x in exposure.find_links([blog, anon, work, other]) if x.kind == "domain"]
    assert links == [("nightowl.dev", ["blog", "anon"])]
    assert "Runs the website ⟦nightowl.dev⟧" in " ".join(line.text for line in dossier.write([blog]))


def test_a_gravatar_picture_is_matched_to_your_email(tmp_path: Path) -> None:
    import hashlib

    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    digest = hashlib.md5(b"marjorie@quill.example.dev", usedforsecurity=False).hexdigest()  # a made-up address
    found = engine.scan_bytes("about.html", f'<img src="https://www.gravatar.com/avatar/{digest}?s=80">\n'.encode())[0]
    assert [(f.rule_id, f.severity) for f in found] == [("gravatar-hash", "info")]
    r = exposure.RepoExposure(name="blog", path=tmp_path, result=ScanResult())
    exposure.add_facts(r.facts, found)
    r.facts["email"]["marjorie@quill.example.dev"] += 1
    assert "Gravatar picture that belongs to ⟦marjorie@quill.example.dev⟧" in " ".join(
        line.text for line in dossier.write([r]))
    assert engine.scan_bytes("a.html", b"https://gravatar.com/avatar/d41d8cd98f00b204e9800998ecf8427e\n")[0] == []


@pytest.mark.parametrize(("line", "telegram", "found"), [
    ("OWNER_ID = 274351876502831104", False, "274351876502831104"),
    ("owner_ids: [274351876502831104, 512983746102938475]", False, "274351876502831104"),
    ("Pinging <@!274351876502831104>", False, None),  # a mention: the bot itself, or anyone
    ("ADMIN_ID=123456789012345678", False, None),  # a sample number
    ("version = 274351876502831104", False, None),
    ("owner_id = 99999999999999999999", False, None),  # its built-in date is in the future
    ("channel_id = 274351876502831104", False, None),
    ("ADMIN_ID = 548213977", True, "548213977"),
    ("ADMIN_ID = 548213977", False, None),  # a short number counts only in Telegram bot code
    ("admin_id = 123456789", True, None),
])
def test_chat_account_ids(line: str, telegram: bool, found: str | None) -> None:
    from selfdox.profiles import find_chat_ids

    assert [v for _, v, _ in find_chat_ids(line, telegram)] == ([found] if found else [])


def test_a_bot_owner_id_is_a_dossier_line_and_a_link(tmp_path: Path) -> None:
    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    repos = []
    for name in ("music-bot", "anon-bot"):
        r = exposure.RepoExposure(name=name, path=tmp_path, result=ScanResult())
        found = engine.scan_bytes("config.py", b"import discord\nOWNER_ID = 274351876502831104\n")[0]
        assert [(f.rule_id, f.severity) for f in found] == [("chat-account-id", "info")]
        exposure.add_facts(r.facts, found)
        repos.append(r)
    assert [x.strong for x in exposure.find_links(repos) if x.kind == "chatid"] == [True]
    assert "Has the chat account ⟦Discord 274351876502831104⟧" in " ".join(line.text for line in dossier.write(repos))
    assert [p for _, p, _ in __import__("selfdox.profiles", fromlist=["x"]).find_profiles(
        "Contact: https://t.me/nightowl_dev")] == ["t.me/nightowl_dev"]


# Benign unit-test mock: a checksum-valid Bitcoin address built from the bytes 60..79, owned by nobody.
MOCK_BTC = "16VWum1AZSv9aYGh5262edbJmyrSh35cUu"


@pytest.mark.parametrize(("line", "funding", "found"), [
    (f"Donate BTC: {MOCK_BTC}", False, MOCK_BTC),
    (f"custom: ['bitcoin:{MOCK_BTC}']", True, MOCK_BTC),
    (f"BTC: {MOCK_BTC}", False, None),  # a coin name alone does not say it is yours to receive
    (f"BTC: {MOCK_BTC[:-1]}v", False, None),  # a broken checksum
    (f"build id {MOCK_BTC}", False, None),  # nothing says it is for money
    ("Donate: bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", False, None),  # Bitcoin's own example
    ("Donate BTC: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", False, None),  # the famous first address
    ("ETH tips: 0x52908400098527886E0F7030069857D2E4169EE7", False, "0x52908400098527886e0f7030069857d2e4169ee7"),
    ("token address = 0x52908400098527886E0F7030069857D2E4169EE7", False, None),
    ("ETH 0x0000000000000000000000000000000000000000", False, None),
    ("eth,0x52908400098527886E0F7030069857D2E4169EE7,ether.fi,app", False, None),  # data, not a donation
])
def test_donation_wallets(line: str, funding: bool, found: str | None) -> None:
    from selfdox.profiles import find_wallets

    assert [v for _, v, _ in find_wallets(line, funding)] == ([found] if found else [])


def test_one_wallet_in_two_projects_links_them(tmp_path: Path) -> None:
    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    repos = []
    for name in ("portfolio", "secret-blog"):
        r = exposure.RepoExposure(name=name, path=tmp_path, result=ScanResult())
        found = engine.scan_bytes("README.md", f"Tips welcome (BTC): {MOCK_BTC}\n".encode())[0]
        assert [(f.rule_id, f.severity) for f in found] == [("crypto-wallet", "info")]
        exposure.add_facts(r.facts, found)
        repos.append(r)
    assert [x.strong for x in exposure.find_links(repos) if x.kind == "wallet"] == [True]
    assert f"Takes donations at ⟦{MOCK_BTC} (Bitcoin)⟧" in " ".join(line.text for line in dossier.write(repos))


@pytest.mark.parametrize(("path", "text", "found"), [
    # Benign unit-test mocks: a public landmark, not anyone's home.
    ("configuration.yaml", "homeassistant:\n  name: Home\n  latitude: 48.85731\n  longitude: 2.29412\n", (48.85731, 2.29412, True)),
    ("weather.env", "LAT=1.28677\nLON=103.85456\n", (1.28677, 103.85456, False)),
    ("configuration.yaml", "homeassistant:\n  latitude: 52.3731339\n  longitude: 4.8903147\n", None),  # the docs' example
    ("map.js", 'const cfg = {lat: 51.505, lng: -0.09}\n', None),  # Leaflet's first example
    ("cities.json", "\n".join(f'{{"lat": {i}.1234, "lng": {i}.5678}}' for i in range(10)), None),  # data
    ("README.md", "latitude: 48.85731\nlongitude: 2.29412\n", None),
    ("app.py", "lat = 12.000\nlon = 11.111\n", None),
])
def test_places_in_settings(path: str, text: str, found: tuple[float, float, bool] | None) -> None:
    from selfdox.profiles import find_config_location

    got = find_config_location(path, text)
    assert (got and (got[0], got[1], got[4])) == found or (got is None and found is None)


def test_a_place_in_settings_is_a_dossier_line(tmp_path: Path) -> None:
    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    found = engine.scan_bytes("configuration.yaml", b"homeassistant:\n  latitude: 48.85731\n  longitude: 2.29412\n")[0]
    assert [(f.rule_id, f.severity) for f in found] == [("config-location", "warning")]
    r = exposure.RepoExposure(name="homelab", path=tmp_path, result=ScanResult())
    exposure.add_facts(r.facts, found)
    assert "Typed the coordinates ⟦48.9, 2.3⟧ into a settings file" in " ".join(line.text for line in dossier.write([r]))
    assert engine.scan_bytes("tests/fixtures/configuration.yaml", b"latitude: 48.85731\nlongitude: 2.29412\n")[0] == []


@pytest.mark.parametrize(("path", "line", "zone"), [
    ("server/notification-providers/sms.js", '                timeZone: "Asia/Tehran",', None),
    ("src/date.ts", "const opts = { timeZone: 'Europe/Paris' };", None),
    ("app/settings.py", "TIME_ZONE = 'Asia/Singapore'", "Asia/Singapore"),
    ("src/server.js", "process.env.TZ = 'Asia/Tokyo'", "Asia/Tokyo"),
    ("src/config.js", "timeZone: 'Europe/Berlin',", "Europe/Berlin"),
    ("compose.yaml", "      TZ: Asia/Kuala_Lumpur", "Asia/Kuala_Lumpur"),
])
def test_time_zone_in_code_counts_only_as_a_setting(path: str, line: str, zone: str | None) -> None:
    from selfdox.profiles import find_timezone

    assert (find_timezone(line, path) or (None,))[0] == zone


@pytest.mark.parametrize(("line", "found"), [
    ("\t\t\t\tDEVELOPMENT_TEAM = Q7XK2M9PLA;", "Q7XK2M9PLA"),  # Xcode project
    ("\t\t\t\t\t\tDevelopmentTeam = Q7XK2M9PLA;", "Q7XK2M9PLA"),
    ('team_id("Q7XK2M9PLA")', "Q7XK2M9PLA"),  # fastlane Appfile
    ("<key>teamID</key><string>Q7XK2M9PLA</string>", "Q7XK2M9PLA"),  # ExportOptions.plist
    ('DEVELOPMENT_TEAM = "";', None), ("DEVELOPMENT_TEAM = $(TEAM_ID);", None), ("DEVELOPMENT_TEAM = ABCDE12345;", None),
    ("team_id = 1234567890", None), ("teamID: process.env.TEAM_ID", None), ("TEAM_ID = PLACEHOLDR", None),
])
def test_apple_team_ids(line: str, found: str | None) -> None:
    from selfdox.profiles import find_trackers

    assert [v for _, v, _ in find_trackers(line)] == ([found] if found else [])


def test_two_apps_signed_by_one_apple_account_are_linked(tmp_path: Path) -> None:
    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    repos = []
    for name in ("portfolio-app", "anon-app"):
        r = exposure.RepoExposure(name=name, path=tmp_path, result=ScanResult())
        exposure.add_facts(r.facts, engine.scan_bytes("ios/App.xcodeproj/project.pbxproj",
                                                      b"\t\t\t\tDEVELOPMENT_TEAM = Q7XK2M9PLA;\n")[0])
        repos.append(r)
    assert [x.strong for x in exposure.find_links(repos) if x.kind == "trackerid"] == [True]
    text = " ".join(line.text for line in dossier.write(repos))
    assert "Signs apps with ⟦Q7XK2M9PLA (Apple developer team)⟧" in text
    assert "tracking or ad account" not in text


@pytest.mark.parametrize(("path", "line", "found"), [
    ("ProjectSettings/ProjectSettings.asset", "  organizationId: nightowl-games", "nightowl-games"),
    ("ProjectSettings/ProjectSettings.asset", "  organizationId: ", None),  # not linked to Unity's services
    ("ProjectSettings/ProjectSettings.asset", "  companyName: DefaultCompany", None),
    ("config/settings.yaml", "  organizationId: nightowl-games", None),  # only Unity's own settings file
])
def test_unity_organisation(path: str, line: str, found: str | None) -> None:
    from selfdox.profiles import find_trackers

    assert [v for _, v, _ in find_trackers(line, path)] == ([found] if found else [])


def test_two_games_in_one_unity_organisation_are_linked(tmp_path: Path) -> None:
    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    repos = []
    for name in ("jam-game", "anon-game"):
        r = exposure.RepoExposure(name=name, path=tmp_path, result=ScanResult())
        exposure.add_facts(r.facts, engine.scan_bytes("ProjectSettings/ProjectSettings.asset",
                                                      b"PlayerSettings:\n  organizationId: nightowl-games\n")[0])
        repos.append(r)
    assert [x.strong for x in exposure.find_links(repos) if x.kind == "trackerid"] == [True]
    text = " ".join(line.text for line in dossier.write(repos))
    assert "Makes games in the Unity organisation ⟦nightowl-games (Unity organisation)⟧" in text
    assert "tracking or ad account" not in text
