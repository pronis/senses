"""The Web door check: its figures, its alerts raised and cleared, and that nothing about a visitor
survives into a figure. Inputs are shaped as Caddy's access log, `systemctl show`, oauth2-proxy's
auth log and a real certificate (made with openssl) come."""

import gzip
import json
import os
import shutil
import sqlite3
import subprocess
import time
from pathlib import Path

import pytest
from test_network_checks import raised

from senses.checks import Context, web
from senses.checks.web import Web

DOMAIN = "door.example.org"
MINE = "198.51.100.4"
FRIEND_IP, FRIEND_MAIL = "203.0.113.7", "friend@example.org"


def caddy_line(why="country", ip=FRIEND_IP, status=403, ago=60.0, peer=None):
    """One line as the door's Caddyfile writes refused.log: Caddy's JSON access log with
    `request>headers`, `request>tls` and `resp_headers` deleted and `reason` appended. `peer` is
    the socket's address when it is not the visitor's (a trusted private proxy in front)."""
    return json.dumps(
        {
            "level": "info", "ts": time.time() - ago, "logger": "http.log.access.log0",
            "msg": "handled request",
            "request": {
                "remote_ip": peer or ip, "remote_port": "41342", "client_ip": ip,
                "proto": "HTTP/2.0", "method": "GET", "host": DOMAIN, "uri": "/chat",
            },
            "bytes_read": 0, "user_id": "", "duration": 0.000929675, "size": 0,
            "status": status, "reason": why,
        }
    )  # fmt: skip


AUTH_LOG = (
    f"{FRIEND_IP} - 4b1d3e0a - {FRIEND_MAIL} [2026/12/19 09:14:03] [AuthSuccess] Authenticated "
    f"via OAuth2: Session{{email:{FRIEND_MAIL} user:{FRIEND_MAIL} token:true}}\n"
    f"{FRIEND_IP} - 7c2e9f - {FRIEND_MAIL} [2026/12/19 09:15:00] [AuthSuccess] Authenticated "
    "via OAuth2: Session{}\n"
    "203.0.113.9 - 51aa07 - - [2026/12/19 09:20:11] [AuthFailure] Invalid authentication via "
    "OAuth2: unauthorized\n"
    "2026/12/19 09:20:12 oauthproxy.go:900: some other line\n"
    f"{FRIEND_IP} - 8d3c - {FRIEND_MAIL} [2026/12/19 09:21:00] [AuthFailure] Invalid authorization "
    "via session (unauthorized): removing session Session{}\n"
    "&{GET /x HTTP/1.1} [AuthSuccess] a request dump that only mentions the tag\n"
)


AUTH_FAILURE = (
    "203.0.113.9 - 51aa{n:02d} - - [2026/12/19 09:20:11] [AuthFailure] Invalid authentication "
    "via OAuth2: unauthorized\n"
)


def certificate(path, days):
    """A real certificate that ends in `days` days."""
    path.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
         "-nodes", "-keyout", os.devnull, "-out", str(path), "-days", str(days),
         "-subj", f"/CN={DOMAIN}"],
        check=True, capture_output=True,
    )  # fmt: skip
    return path


def systemctl(web_state="active", auth_state="active", environment=""):
    return (
        f"Id=pronis-web.service\nActiveState={web_state}\nEnvironment={environment}\n\n"
        f"Id=pronis-web-auth.service\nActiveState={auth_state}\nEnvironment=\n"
    )


@pytest.fixture
def door(home, monkeypatch):
    """The site on, both units running, a certificate, a matching address, a log and a journal."""
    (home / ".config/pronis").mkdir(parents=True)

    class Door:
        shown, journal = systemctl(), AUTH_LOG
        mine, found = MINE, {MINE}

        def on(self, on=True, **more):
            text = json.dumps({"on": on, "domain": DOMAIN, "countries": ["BE"]} | more)
            (home / ".config/pronis/web.json").write_text(text)

        log = home / ".local/state/pronis/web/refused.log"

        def lines(self, *lines):
            self.log.parent.mkdir(parents=True, exist_ok=True)
            self.log.write_text("".join(line + "\n" for line in lines))

        def cert(self, days, base=None):
            base = base or home / ".local/share"
            return certificate(base / f"caddy/certificates/acme-v02/{DOMAIN}/{DOMAIN}.crt", days)

        def read(self, check=None, **ctx):
            check = check or Web()
            check._address = lambda: self.mine
            check._signins = lambda: web.sign_ins()
            return only_values(check, Context(**ctx))

    d = Door()

    def fake(argv, timeout_s=8.0):
        if argv[0] == "systemctl":
            return d.shown
        return journalctl(d, argv) if argv[0] == "journalctl" else None

    monkeypatch.setattr(web, "output", fake)
    monkeypatch.setattr(web, "addresses", lambda domain: d.found)
    d.on()
    d.cert(40)
    d.lines(caddy_line("country"))
    return d


def journalctl(door, argv):
    """What journalctl 259 does with the arguments the check passes, for the parts it uses: it
    refuses `--since` beside `--cursor-file` (exit 1, so None), a cursor file that is not a
    cursor, `-n0` reads nothing but leaves the cursor at the last entry, and a cursor file is
    read from and written to. The cursor here is `i=<lines read, hex>`."""
    if door.journal is None:
        return None
    lines = door.journal.splitlines(keepends=True)
    given = [a.split("=")[0] for a in argv if a.startswith("--")]
    if "--since" in given and "--cursor-file" in given:
        return None
    file = next((Path(a.split("=", 1)[1]) for a in argv if a.startswith("--cursor-file=")), None)
    if file is None:
        return "".join(lines)
    start = 0
    if file.exists():
        text = file.read_text()
        if not text.startswith("s=") or "i=" not in text:
            return None
        start = int(text.split("i=")[1].split(";")[0], 16)
    shown = [] if "-n0" in argv else lines[start:]
    file.write_text(f"s=00;i={len(lines):x};b=00\n")
    return "".join(shown)


def only_values(check, ctx):
    (reading,) = check.read(ctx)
    return reading.values


# -- a box without the site -----------------------------------------------------------------------


@pytest.mark.parametrize("on", ["yes", 1, "true", None])
def test_only_a_true_on_switches_the_site_on(door, on):
    door.on(on)  # install's own reading: `on` is True or the site is off
    assert door.read() == {"site_on": 0}


def test_a_box_without_the_site_says_it_is_off_and_raises_nothing(door, home, monkeypatch):
    asked = []
    monkeypatch.setattr(web, "output", lambda argv, *_: asked.append(argv))
    door.on(False)
    assert door.read() == {"site_on": 0}
    (home / ".config/pronis/web.json").unlink()
    assert door.read() == {"site_on": 0}
    assert asked == []  # not one command run for a site that is not there
    assert raised(Web(), {"site_on": 0}, 7200) == {}


# -- the figures ----------------------------------------------------------------------------------


def test_every_figure_on_a_running_site(door):
    door.lines(
        caddy_line("country"), caddy_line("country"), caddy_line("blocklist"),
        caddy_line("rate", status=429), caddy_line("rate", status=429, ago=900),
        caddy_line("country", ago=2 * 3600),
    )  # fmt: skip
    values = door.read(usual=lambda *_: 2.0)
    assert values["site_on"] == 1 and values["caddy_up"] and values["auth_up"]
    assert 39.9 < values["cert_days"] <= 40
    assert values["dns_ok"] == 1
    assert (values["refused_country_h"], values["refused_blocklist_h"]) == (2, 1)
    assert values["refused_rate_h"] == 2 and values["refused_h"] == 5
    assert values["refused_x"] == 2.5  # 5 against a usual 2
    assert values["burst_429"] == 1  # the older 429 is outside the 10 minutes
    assert (values["signins_day"], values["failed_day"]) == (2, 1)
    assert set(values) <= set(Web.metrics)


def test_refusals_are_compared_to_a_fixed_usual_while_the_real_one_is_unknown(door):
    door.lines(*[caddy_line("country") for _ in range(200)])
    assert door.read()["refused_x"] == 10  # 200 an hour against the 20 an hour stood in
    assert door.read(usual=lambda *_: None)["refused_x"] == 10
    assert door.read(usual=lambda *_: 100.0)["refused_x"] == 2  # a learned usual replaces it


def test_two_hundred_turned_away_in_an_hour_warns_before_a_usual_is_learned(door):
    def standing(count, **ctx):
        door.lines(*[caddy_line("country") for _ in range(count)])
        return raised(Web(), door.read(**ctx), 600)

    assert standing(199) == {}
    assert standing(200) == {"refused_x": 1}
    # once a usual exists, 200 is judged against it: twice a usual of 100 is nothing
    assert standing(200, usual=lambda *_: 100.0) == {}


def test_probes_are_counted_by_their_own_reason_and_kept_out_of_the_refusals(door):
    door.lines(
        caddy_line("probe", status=404), caddy_line("probe", status=404), caddy_line("country")
    )
    values = door.read()
    assert (values["refused_probe_h"], values["refused_h"]) == (2, 1)
    assert values["probe_x"] == 0.1  # 2 against the 20 an hour stood in for a usual


def test_one_scanner_pass_does_not_warn_but_two_hundred_probes_an_hour_do(door):
    def standing(count, **ctx):
        door.lines(*[caddy_line("probe", status=404) for _ in range(count)])
        return raised(Web(), door.read(**ctx), 600)

    assert standing(60) == {}  # a scanner's routine pass over the usual paths
    assert standing(199) == {}
    assert standing(200) == {"probe_x": 1}
    # a box scanned 100 times an hour as a rule is not told about 200
    assert standing(200, usual=lambda *_: 100.0) == {}


def test_a_probe_storm_does_not_also_raise_the_refusals_alert(door):
    door.lines(*[caddy_line("probe", status=404) for _ in range(500)])
    assert raised(Web(), door.read(), 600) == {"probe_x": 1}


def test_five_failed_sign_ins_in_a_day_warn_and_four_do_not(door):
    check = Web()
    four = "".join(AUTH_FAILURE.format(n=n) for n in range(4))
    door.journal = AUTH_LOG + four
    assert door.read(check)["failed_day"] == 5  # one in AUTH_LOG, four here
    door.journal = AUTH_LOG + four + AUTH_FAILURE.format(n=9)
    values = door.read(check)
    assert values["failed_day"] == 6
    got = raised(check, values, 0)
    assert got == {"failed_day": 1}
    assert check.rules[-1].text.format(**values) == "6 sign-ins failed today"
    assert raised(check, {"failed_day": 4}, 0) == {}
    (rule,) = [r for r in check.rules if r.metric == "failed_day"]
    assert rule.remind_s == 24 * 3600


def test_the_addresses_the_domain_has_must_include_the_public_one(door):
    door.found = {"192.0.2.55"}
    assert door.read()["dns_ok"] == 0
    door.found = {"192.0.2.55", MINE}  # a record with two addresses, one of them ours
    assert door.read()["dns_ok"] == 1


def test_the_domain_is_looked_up_at_most_every_five_minutes(door, monkeypatch):
    asked = []
    monkeypatch.setattr(web, "addresses", lambda domain: asked.append(domain) or door.found)
    check = Web()
    door.read(check)
    door.read(check)
    assert asked == [DOMAIN]  # a resolver that hangs costs one pass in five minutes, not every pass


@pytest.mark.parametrize("which", ["mine", "found"])
def test_an_address_that_cannot_be_learned_is_not_guessed(door, which):
    setattr(door, which, None if which == "mine" else set())
    assert "dns_ok" not in door.read()


# -- the certificate ------------------------------------------------------------------------------


def test_the_certificate_is_found_where_caddy_was_told_to_keep_it(door, home):
    elsewhere = home / "caddy-data"
    door.cert(5, base=elsewhere)
    unit = systemctl(environment=f"LANG=C XDG_DATA_HOME={elsewhere}")
    door.shown = unit
    assert 4.9 < door.read()["cert_days"] <= 5


def test_a_renewed_certificate_beside_an_old_one_counts_by_the_newest(door, home):
    certificate(home / f".local/share/caddy/certificates/other-ca/{DOMAIN}/{DOMAIN}.crt", 2)
    assert door.read()["cert_days"] > 39


def test_expiry_is_read_from_both_kinds_of_date(tmp_path):
    soon = web.days_left(certificate(tmp_path / "a.crt", 20))  # a two-digit year
    far = web.days_left(certificate(tmp_path / "b.crt", 365 * 40))  # past 2049: four digits
    assert 19.9 < soon <= 20
    assert 365 * 40 - 0.1 < far <= 365 * 40


def test_a_chain_file_is_read_by_its_first_certificate(tmp_path):
    """Caddy writes the site's certificate followed by the issuer chain in one .crt."""
    leaf = certificate(tmp_path / "leaf.crt", 20).read_text()
    issuer = certificate(tmp_path / "issuer.crt", 365 * 5).read_text()
    (tmp_path / "chain.crt").write_text(leaf + issuer + issuer)
    assert 19.9 < web.days_left(tmp_path / "chain.crt") <= 20


def test_a_file_that_is_no_certificate_gives_no_days(tmp_path, door):
    cut = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
    (tmp_path / "bad.crt").write_text(cut)
    (tmp_path / "text.crt").write_text("not a certificate")
    assert web.days_left(tmp_path / "bad.crt") is None
    assert web.days_left(tmp_path / "text.crt") is None
    assert web.days_left(tmp_path / "missing.crt") is None
    (door.cert(1).parent / f"{DOMAIN}.crt").write_text((tmp_path / "bad.crt").read_text())
    assert "cert_days" not in door.read()


# -- the services ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "shown",
    [systemctl(web_state="inactive"), systemctl(auth_state="failed"),
     "Id=pronis-web-auth.service\nActiveState=active\nEnvironment=\n"],  # Caddy's unit not there
)  # fmt: skip
def test_a_stopped_unit_shows_as_not_running_and_raises_nothing_of_its_own(door, shown):
    # the services check alerts on every pronis unit; a second alert here would double it
    door.shown = shown
    values = door.read(now=1000.0)
    assert (values["caddy_up"], values["auth_up"]) != (1, 1)
    assert raised(Web(), values, 7200) == {}


# -- the other alerts -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("days", "level"), [(30, None), (14.5, None), (13, 1), (3.5, 1), (2, 2)]
)  # fmt: skip
def test_certificate_lines_are_14_and_3_days(days, level):
    got = raised(Web(), {"cert_days": days}, 0)
    assert got == ({"cert_days": level} if level else {})


def test_a_certificate_alert_clears_after_a_renewal():
    check = Web()
    assert raised(check, {"cert_days": 2}, 60) == {"cert_days": 2}
    assert raised(check, {"cert_days": 89}, 60) == {}


def test_a_wrong_address_is_critical_only_after_ten_minutes():
    check = Web()
    assert raised(check, {"dns_ok": 0}, 540) == {}
    assert raised(check, {"dns_ok": 0}, 600) == {"dns_ok": 2}
    assert raised(check, {"dns_ok": 1}, 6000) == {}


def test_ten_times_the_usual_refusals_warns_but_not_before_ten_minutes_or_without_a_crowd():
    check = Web()
    crowd = {"refused_x": 12, "refused_h": 60}
    assert raised(check, crowd, 540) == {}
    assert raised(check, crowd, 600) == {"refused_x": 1}
    assert raised(check, {"refused_x": 12, "refused_h": 12}, 6000) == {}  # ten times nothing
    assert raised(check, {"refused_x": 9, "refused_h": 90}, 6000) == {}
    assert raised(check, {"refused_x": 1, "refused_h": 90}, 6000) == {}  # and it clears


def test_a_burst_of_429s_from_one_address_warns_at_a_hundred_by_default():
    check = Web()
    assert raised(check, {"burst_429": 99}, 0) == {}
    assert raised(check, {"burst_429": 100}, 0) == {"burst_429": 1}
    assert raised(check, {"burst_429": 3}, 0) == {}


def test_the_busiest_address_is_counted_not_the_total(door):
    door.lines(*[caddy_line("rate", status=429, ip=f"203.0.113.{n}") for n in range(1, 120)])
    assert door.read()["burst_429"] == 1
    door.lines(*[caddy_line("rate", status=429, ip=FRIEND_IP) for _ in range(130)])
    assert door.read()["burst_429"] == 130


def test_every_limit_can_be_moved_in_watching():
    for rule in Web.rules:
        assert rule.warn is not None or rule.critical is not None
    assert {rule.alert for rule in Web.rules} == {
        "cert",
        "dns",
        "refused",
        "burst",
        "probe",
        "signin",
    }


# -- the log: missing, garbled, rolled ------------------------------------------------------------


def test_a_missing_log_gives_no_refusal_figures_but_the_rest(door):
    door.log.unlink()
    values = door.read()
    assert not {key for key in values if key.startswith(("refused", "burst"))}
    assert values["cert_days"] and values["dns_ok"] == 1


def test_an_empty_log_is_zero_and_one_of_garbage_is_not_available(door):
    door.log.write_text("")
    assert door.read()["refused_h"] == 0
    door.log.write_text("\x00\x00garbage\n{not json\n[1, 2]\n")
    assert "refused_h" not in door.read()


def test_a_line_cut_off_halfway_costs_only_itself(door):
    whole = caddy_line("blocklist")
    door.lines(caddy_line("country"), whole[: len(whole) // 2], caddy_line("country"))
    assert door.read()["refused_h"] == 2


def test_a_line_of_the_wrong_shape_costs_only_itself(door):
    odd_request, odd_ip = json.loads(caddy_line(status=429)), json.loads(caddy_line(status=429))
    odd_request["request"] = "GET /"
    odd_ip["request"]["client_ip"] = {"not": "an address"}
    odd = (json.dumps(odd_request), json.dumps(odd_ip))
    door.lines(caddy_line("country"), *odd, caddy_line("country"))
    assert door.read()["refused_h"] == 2


def test_an_unknown_reason_or_a_line_without_one_is_not_counted(door):
    odd = json.loads(caddy_line())
    del odd["reason"]
    door.lines(caddy_line("country"), json.dumps(odd), caddy_line("surprise"))
    assert door.read()["refused_h"] == 1


def test_a_rolled_log_still_counts_what_it_holds_and_an_old_one_does_not(door):
    stamp = "2026-12-19T10-00-00.000"
    door.log.parent.mkdir(parents=True, exist_ok=True)
    (door.log.parent / f"refused-{stamp}.log").write_text(caddy_line("rate") + "\n")
    with gzip.open(door.log.parent / f"refused-{stamp}.log.gz", "wt") as packed:
        packed.write(caddy_line("blocklist") + "\n")
    old = door.log.parent / "refused-2026-12-01T10-00-00.000.log"
    old.write_text(caddy_line("country", ago=10) + "\n")
    long_ago = time.time() - 3 * 86400
    os.utime(old, (long_ago, long_ago))
    values = door.read()
    assert (values["refused_rate_h"], values["refused_blocklist_h"]) == (1, 1)
    assert values["refused_country_h"] == 1  # only the live file's own line


def test_a_log_cut_short_between_two_reads_is_read_as_it_is_then(door):
    door.lines(*[caddy_line("country") for _ in range(50)])
    check = Web()
    assert door.read(check)["refused_h"] == 50
    door.lines(caddy_line("country"))  # Caddy rolled and started again
    assert door.read(check)["refused_h"] == 1


def test_the_log_is_where_xdg_state_home_puts_the_door_state(door, home, monkeypatch):
    elsewhere = home / "state-home"
    monkeypatch.setenv("XDG_STATE_HOME", str(elsewhere))
    assert "refused_h" not in door.read()  # nothing there yet
    log = elsewhere / "pronis/web/refused.log"
    log.parent.mkdir(parents=True)
    log.write_text(caddy_line("rate", status=429) + "\n")
    assert door.read()["refused_rate_h"] == 1


def test_a_429_is_counted_for_the_visitor_not_for_the_proxy_in_front(door):
    door.lines(*[caddy_line("rate", status=429, ip=f"203.0.113.{n}", peer="192.168.1.1")
                 for n in range(1, 120)])  # fmt: skip
    assert door.read()["burst_429"] == 1
    door.lines(*[caddy_line("rate", status=429, ip=FRIEND_IP, peer="192.168.1.1")
                 for _ in range(130)])  # fmt: skip
    assert door.read()["burst_429"] == 130


# -- sign-ins and the journal ---------------------------------------------------------------------


def test_a_failed_sign_in_logged_on_two_lines_counts_once(door):
    """oauth2-proxy writes a detail line before its verdict for a callback without the right
    CSRF cookie: two AuthFailure lines, one failed attempt (lines as it wrote them 2026-12-22)."""
    pair = (
        "127.0.0.1 - 0f1e - - [2026/12/22 10:19:15] [AuthFailure] CSRF cookie _oauth2_proxy_csrf "
        "was found in OAuth callback, but it is not the expected one "
        "(_oauth2_proxy_C062q0dP_csrf).\n"
        "127.0.0.1 - 0f1e - - [2026/12/22 10:19:15] [AuthFailure] Invalid authentication via "
        "OAuth2: unable to obtain CSRF cookie: CSRF cookie with name "
        "'_oauth2_proxy_C062q0dP_csrf' was not found\n"
        "127.0.0.1 - 0f1f - - [2026/12/22 12:24:54] [AuthFailure] No cookies were found in OAuth "
        "callback.\n"
        "127.0.0.1 - 0f1f - - [2026/12/22 12:24:54] [AuthFailure] Invalid authentication via "
        "OAuth2: unable to obtain CSRF cookie: CSRF cookie with name "
        "'_oauth2_proxy_YX9BjwUP_csrf' was not found\n"
    )
    door.journal = AUTH_LOG + pair
    assert door.read()["failed_day"] == 3  # one in AUTH_LOG, two here


def test_a_journal_that_cannot_be_read_gives_no_sign_in_figures(door):
    door.journal = None
    values = door.read()
    assert "signins_day" not in values and "failed_day" not in values


# -- privacy --------------------------------------------------------------------------------------


def test_no_address_or_email_is_in_any_figure_alert_text_or_history(door):
    door.lines(*[caddy_line("rate", status=429, ip=FRIEND_IP) for _ in range(150)])
    values = door.read(usual=lambda *_: 1.0)
    assert values["burst_429"] == 150  # the population is real: the busiest address was seen
    assert values["signins_day"] == 2
    assert all(isinstance(number, (int, float)) for number in values.values())
    check = Web()
    texts = [repr(values), repr(sorted(values)), check.about, check.title]
    for rule in check.rules:
        texts += [rule.title, rule.text.format(**values)]
    for text in texts:
        assert FRIEND_IP not in text and "203.0.113" not in text
        assert "friend" not in text and "example.org" not in text.replace(DOMAIN, "")


# -- who signed in, told in Activity ------------------------------------------------------------

TEST_MAIL = "test-harness@example.invalid"


def auth_line(tag, text, mail=TEST_MAIL, at="2026/12/22 10:14:53"):
    """One line as the proxy's auth log writes it: `<client> - <id> - <user> [<time>] [<tag>] ...`;
    an address the sign-in did not name is `-`."""
    return f"127.0.0.1 - 4b1d3e0a-7c2e-4f00-9a61-0d3c5e7b1a22 - {mail} [{at}] [{tag}] {text}\n"


SUCCESS = auth_line(
    "AuthSuccess",
    f"Authenticated via OAuth2: Session{{email:{TEST_MAIL} user:109629917220171436260 "
    "PreferredUsername: token:true id_token:true created:2026-12-22 09:22:39.37 +0100 CET "
    "expires:2026-12-22 10:22:37.37 +0100 CET refresh_token:false}",
)
REFUSED = auth_line("AuthFailure", "Invalid authentication via OAuth2: unauthorized")
CSRF = auth_line(
    "AuthFailure", "Invalid authentication via OAuth2: CSRF token mismatch, potential attack"
)
NO_ADDRESS = auth_line(
    "AuthFailure",
    "Invalid authentication via OAuth2: unable to obtain CSRF cookie: CSRF cookie with name "
    "'_oauth2_proxy_C062q0dP_csrf' was not found",
    mail="-",
)
SESSION_CUT = auth_line(
    "AuthFailure", "Invalid authorization via session (unauthorized): removing session Session{}"
)


class Told:
    """What the check says in Activity."""

    def __init__(self, door, seeded=True):
        self.door, self.said, self.ok, self.check = door, [], True, Web()
        door.journal = ""
        if seeded:
            self.read("")  # the first look, which only marks where the journal ends

    def say(self, title, body, quiet=False):
        self.said.append((title, body, quiet))
        return self.ok

    def read(self, journal=None, now=1000.0, **settings):
        """One pass at `now`; `journal` is all of the journal so far."""
        if journal is not None:
            self.door.journal = journal
        if settings:
            (self.door.home / ".config/pronis/senses.json").write_text(
                json.dumps({"checks": {"web": settings}})
            )
        self.check._now = lambda: now
        self.door.read(self.check, say=self.say)
        return self.said


@pytest.fixture
def told(door, home):
    door.home = home
    return Told(door)


@pytest.fixture
def first(door, home):
    door.home = home
    return Told(door, seeded=False)


def test_a_signed_in_address_is_one_quiet_row_with_its_email(told):
    said = told.read(SUCCESS)
    assert said == [(f"Web sign-in: {TEST_MAIL}", "Signed in at 10:14.", True)]


def test_a_refusal_is_a_popup_that_does_not_claim_more_than_the_proxy_says(told):
    ((title, body, quiet),) = told.read(REFUSED)
    assert title == f"Web sign-in: {TEST_MAIL}"
    assert body == "Refused at 10:14: not let in, most likely not on the Sharing list."
    assert quiet is False


def test_a_failed_sign_in_says_why_in_words_and_never_in_the_proxys_own(told):
    ((_, body, quiet),) = told.read(CSRF)
    assert body == "Sign-in failed at 10:14: the sign-in page was reopened or timed out."
    assert quiet is False
    assert "CSRF" not in body


def test_an_unknown_reason_is_not_copied(told):
    line = auth_line("AuthFailure", "Invalid authentication via OAuth2: code=4/0AfJoh state=abc")
    ((_, body, _),) = told.read(line)
    assert body == "Sign-in failed at 10:14."


def test_no_token_or_session_text_reaches_a_row(told):
    told.read(SUCCESS + REFUSED + CSRF)
    text = " ".join(" ".join(map(str, row)) for row in told.said)
    for secret in ("109629917220171436260", "4b1d3e0a", "token:", "expires", "Session{"):
        assert secret not in text


def test_lines_naming_no_address_and_a_session_cut_say_nothing(told):
    assert told.read(NO_ADDRESS + SESSION_CUT + "2026/12/22 10:00:00 oauthproxy.go: other\n") == []


@pytest.mark.parametrize(
    "who", ["a\x1b[2Jb@example.invalid", "a\u202eb@example.invalid", "a\x00b@example.invalid"]
)
def test_an_address_with_control_or_direction_characters_is_not_shown(told, who):
    line = auth_line("AuthFailure", "Invalid authentication via OAuth2: unauthorized", who)
    assert told.read(line) == []


def test_the_same_address_and_outcome_within_ten_minutes_is_told_once(told):
    told.read(SUCCESS)
    assert len(told.read(SUCCESS * 2, now=1000.0 + 599)) == 1
    assert len(told.read(SUCCESS * 3, now=1000.0 + 601)) == 2


def test_another_outcome_or_address_is_not_a_repeat(told):
    told.read(SUCCESS + REFUSED)
    other = SUCCESS.replace(TEST_MAIL, "other-harness@example.invalid")
    assert len(told.read(SUCCESS + REFUSED + other)) == 3


def test_the_repeat_window_is_a_setting(told):
    told.read(SUCCESS, signin_repeat_s=60)
    assert len(told.read(SUCCESS * 2, now=1000.0 + 61)) == 2


def test_the_first_look_does_not_replay_the_journal_and_the_next_reads_only_what_is_new(first):
    """Journalctl refuses --since beside --cursor-file, and today's journal holds many attempts."""
    history = SUCCESS + REFUSED + CSRF
    assert first.read(history) == []
    assert (first.door.home / ".local/state/pronis/senses/web-signins.cursor").exists()
    other = REFUSED.replace(TEST_MAIL, "later-harness@example.invalid")
    said = first.read(history + other, now=1100.0)
    assert [row[0] for row in said] == ["Web sign-in: later-harness@example.invalid"]
    assert first.read(history + other, now=1200.0) == said  # nothing is read twice


def test_a_cursor_file_that_is_not_a_cursor_is_replaced_and_said(told, caplog):
    told.read(SUCCESS)
    cursor = told.door.home / ".local/state/pronis/senses/web-signins.cursor"
    cursor.write_text("Failed to seek\n")
    other = REFUSED.replace(TEST_MAIL, "later-harness@example.invalid")
    assert len(told.read(SUCCESS + other, now=1100.0)) == 1  # reseeded: `other` is not replayed
    assert "cursor" in caplog.text
    mail = "x@example.invalid"
    said = told.read(SUCCESS + other + CSRF.replace(TEST_MAIL, mail), now=1200.0)
    assert [row[0] for row in said][1:] == [f"Web sign-in: {mail}"]


def test_a_journal_that_cannot_be_read_says_nothing_and_loses_nothing(told):
    told.read(SUCCESS)
    told.door.journal = None
    before = len(told.said)
    assert len(told.read(journal=None, now=1100.0)) == before
    assert (told.door.home / ".local/state/pronis/senses/web-signins.cursor").exists()


def test_a_box_with_nothing_to_say_to_makes_no_journal_call(first):
    first.door.journal = SUCCESS
    first.check._now = lambda: 1000.0
    first.door.read(first.check)  # no `say`: a runner that has no sender
    assert first.said == []
    assert not (first.door.home / ".local/state/pronis/senses/web-signins.cursor").exists()


def test_a_sender_that_refuses_is_asked_once_a_pass_and_then_left_alone_for_a_while(told):
    told.ok = False  # an older notify.py that does not know --quiet answers every call with 2
    many = SUCCESS + "".join(SUCCESS.replace(TEST_MAIL, f"p{n}@example.invalid") for n in range(5))
    told.read(many)
    assert len(told.said) == 1
    told.read(now=1030.0)
    assert len(told.said) == 1  # backing off: no call at all
    told.ok = True
    told.read(now=1000.0 + 3600)
    assert len(told.said) == 1 + 6  # everything held is told once it works again


@pytest.mark.parametrize(
    "saved",
    [
        {"told": 5},
        {"popups": "x"},
        {"unsent": {"a": 1}},
        {"hold": "later"},
        {"told": [["only-two", "x"]]},
        {"unsent": [["title", "body"]]},
        {"popups": [None]},
        [1, 2],
    ],
)
def test_saved_state_of_the_wrong_shape_is_set_aside_and_the_lines_go_on(told, saved):
    file = told.door.home / ".local/state/pronis/senses/web-signins.json"
    file.write_text(json.dumps(saved))
    assert len(told.read(SUCCESS)) == 1
    assert file.with_name(file.name + ".bad").exists()


def test_a_disk_that_cannot_be_written_does_not_stop_the_check(told, monkeypatch, caplog):
    write = Path.write_text

    def refuse(self, *args, **kwargs):
        if self.name == "web-signins.json.tmp":
            raise OSError("No space left on device")
        return write(self, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", refuse)
    assert len(told.read(SUCCESS)) == 1  # said, though not kept
    assert "No space" in caplog.text


@pytest.mark.parametrize(
    "text",
    [
        '{"told": [], "unsent": [], "popups": [], "hold": NaN}',
        '{"told": [], "unsent": [], "popups": [], "hold": 1e999}',
        '{"told": [], "unsent": [], "popups": [NaN], "hold": 0}',
        pytest.param("[" * 100000, id="deeply-nested"),
    ],
)
def test_state_that_would_silence_or_crash_the_check_is_set_aside(told, text):
    file = told.door.home / ".local/state/pronis/senses/web-signins.json"
    file.write_text(text)
    assert len(told.read(SUCCESS)) == 1  # said at once, not held for ever
    assert file.with_name(file.name + ".bad").exists()


def test_a_clock_stepped_back_keeps_the_held_lines_and_the_repeats(told):
    told.ok = False
    told.read(SUCCESS)  # held until 1300
    told.ok = True
    again = Told(told.door)
    again.read(SUCCESS + SUCCESS, now=995.0)  # NTP stepped the clock back 5 s
    assert again.said == []  # still backing off, nothing lost
    again.read(now=995.0 + 300)
    assert [row[1] for row in again.said] == ["Signed in at 10:14."]
    file = told.door.home / ".local/state/pronis/senses/web-signins.json"
    assert not file.with_name(file.name + ".bad").exists()


def test_a_lowered_retry_setting_keeps_a_live_hold(told):
    told.ok = False
    told.read(SUCCESS)
    told.ok = True
    again = Told(told.door)
    again.read(SUCCESS, now=1000.0, signin_retry_s=10)
    assert again.said == []
    again.read(now=1010.0)
    assert [row[1] for row in again.said] == ["Signed in at 10:14."]


def test_a_clock_stepped_back_two_hours_keeps_state(told):
    told.read(SUCCESS)
    again = Told(told.door)
    assert again.read(SUCCESS * 2, now=1000.0 - 7200) == []  # the repeat is still known
    file = told.door.home / ".local/state/pronis/senses/web-signins.json"
    assert not file.with_name(file.name + ".bad").exists()


BAD_NUMBERS = [float("nan"), float("inf"), "nan", "inf", -5, 10**400]


@pytest.mark.parametrize("bad", BAD_NUMBERS, ids=lambda v: repr(v)[:12])
def test_a_bad_retry_setting_still_lets_a_held_line_go(told, bad):
    told.ok = False
    told.read(SUCCESS, signin_retry_s=bad)
    told.ok = True
    again = Told(told.door)  # a restart: the stored hold must load, and end
    again.read(None, now=1000.0 + 300)
    assert [row[1] for row in again.said] == ["Signed in at 10:14."]
    file = told.door.home / ".local/state/pronis/senses/web-signins.json"
    assert not file.with_name(file.name + ".bad").exists()


@pytest.mark.parametrize("bad", BAD_NUMBERS, ids=lambda v: repr(v)[:12])
def test_a_bad_repeat_setting_falls_back_to_ten_minutes(told, bad):
    told.read(SUCCESS, signin_repeat_s=bad)
    assert len(told.read(SUCCESS * 2, now=1500.0)) == 1  # inside ten minutes: once
    assert len(told.read(SUCCESS * 3, now=1700.0)) == 2  # past them: again


@pytest.mark.parametrize("bad", BAD_NUMBERS, ids=lambda v: repr(v)[:12])
def test_a_bad_popup_cap_setting_falls_back_to_ten(told, bad):
    many = "".join(REFUSED.replace(TEST_MAIL, f"p{n}@example.invalid") for n in range(12))
    said = told.read(many, signin_popups_per_hour=bad)
    assert [row[2] for row in said] == [False] * 10 + [True] * 2


def test_a_cursor_file_that_cannot_be_read_skips_the_pass(told, monkeypatch, caplog):
    read = Path.read_text

    def refuse(self, *args, **kwargs):
        if self.name == "web-signins.cursor":
            raise OSError("Input/output error")
        return read(self, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", refuse)
    assert told.read(SUCCESS) == []
    assert "Input/output" in caplog.text


def test_state_that_cannot_be_set_aside_is_replaced_and_the_lines_go_on(told, caplog):
    file = told.door.home / ".local/state/pronis/senses/web-signins.json"
    file.write_text("not json")
    file.with_name(file.name + ".bad").mkdir()  # the rename onto a directory fails
    assert len(told.read(SUCCESS)) == 1
    assert "web sign-ins" in caplog.text


def test_a_failed_save_leaves_no_temp_file(told, monkeypatch):
    write = Path.write_text

    def half(self, *args, **kwargs):
        if self.name == "web-signins.json.tmp":
            write(self, "{")
            raise OSError("No space left on device")
        return write(self, *args, **kwargs)

    monkeypatch.setattr(Path, "write_text", half)
    told.read(SUCCESS)
    assert not (told.door.home / ".local/state/pronis/senses/web-signins.json.tmp").exists()


def test_a_state_folder_that_cannot_be_made_skips_the_pass(told, monkeypatch, caplog):
    def refuse(self, *args, **kwargs):
        raise OSError("Read-only file system")

    monkeypatch.setattr(Path, "mkdir", refuse)
    assert told.read(SUCCESS) == []
    assert "Read-only" in caplog.text


def test_a_row_held_for_a_dead_cockpit_survives_a_restart_of_the_check(told):
    told.ok = False
    told.read(SUCCESS)
    told.ok = True
    again = Told(told.door)  # a new check, as after a restart of the service
    again.read(SUCCESS + SUCCESS, now=1100.0)  # still backing off, and the repeat is known
    assert again.said == []
    again.read(now=1000.0 + 3600)
    assert [row[1] for row in again.said] == ["Signed in at 10:14."]


def test_popups_are_capped_across_all_addresses_and_the_rest_are_quiet_rows(told):
    many = "".join(REFUSED.replace(TEST_MAIL, f"p{n}@example.invalid") for n in range(12))
    said = told.read(many)
    assert [row[2] for row in said] == [False] * 10 + [True] * 2
    later = many.replace("p", "q")
    assert told.read(many + later, now=1000.0 + 3601)[12][2] is False  # an hour later


def test_the_popup_cap_is_a_setting(told):
    many = "".join(REFUSED.replace(TEST_MAIL, f"p{n}@example.invalid") for n in range(3))
    assert [row[2] for row in told.read(many, signin_popups_per_hour=1)] == [False, True, True]


# -- the arguments are ones the real journalctl accepts --------------------------------------------


@pytest.mark.skipif(shutil.which("journalctl") is None, reason="needs the journalctl binary")
def test_the_real_journalctl_accepts_what_the_check_asks_it(tmp_path):
    """An empty journal directory: the arguments are parsed for real, none of this box is read."""
    folder = tmp_path / "journal"
    folder.mkdir()
    cursor = tmp_path / "cursor"
    for argv in (
        web.journal_argv(cursor=cursor, seed=True),
        web.journal_argv(since=1766400000),
        web.journal_argv(cursor=cursor),
    ):
        argv = [argv[0], f"--directory={folder}", *argv[1:]]
        argv.remove("--user")
        done = subprocess.run(argv, capture_output=True, text=True, timeout=20)
        assert done.returncode == 0, (argv, done.stderr)


def test_the_arguments_never_ask_for_a_cursor_file_beside_since(tmp_path):
    with pytest.raises(ValueError):
        web.journal_argv(cursor=tmp_path / "c", since=5)


# The table as context's `reviews.py` creates it: a report is kept there without its login.
REVIEWS_TABLE = (
    "CREATE TABLE reviews (question TEXT NOT NULL, answer TEXT NOT NULL, model TEXT NOT NULL, "
    "app_version TEXT NOT NULL, hour TEXT NOT NULL, conversation TEXT NOT NULL DEFAULT '', "
    "note TEXT NOT NULL DEFAULT '', flagged INTEGER)"
)
REPORT_SAID = (
    "Feedback from a friend",
    "A friend sent a chat as a problem report. It is kept for up to 72 hours.",
    False,
)


def report_store(home):
    path = home / ".local/share/pronis/context/guest-reviews.sqlite3"
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as db:
        db.execute(REVIEWS_TABLE)

    def add(hour="2026-12-22T15:00:00+00:00"):
        with sqlite3.connect(path) as db:
            db.execute(
                "INSERT INTO reviews VALUES ('', '', 'Qwen4-35B-A3B', '', ?, '[]', "
                "'The issue is with the approvals', 6)",
                (hour,),
            )

    def empty():
        with sqlite3.connect(path) as db:
            db.execute("DELETE FROM reviews")

    return add, empty


def test_a_new_report_is_one_popup_that_names_no_one(first):
    add, _ = report_store(first.door.home)
    add()
    assert first.read() == []  # the first look marks the reports already there
    add()
    assert first.read() == [REPORT_SAID]
    assert first.read() == [REPORT_SAID]  # told once


def test_a_report_after_the_store_emptied_is_still_told(first):
    add, empty = report_store(first.door.home)
    add(), add()
    first.read()
    empty()
    first.read()
    add()
    assert first.read() == [REPORT_SAID]


def test_a_report_is_told_while_the_web_site_is_off(told):
    add, _ = report_store(told.door.home)
    told.door.on(False)
    told.read()
    add()
    assert told.read() == [REPORT_SAID]


def test_many_reports_in_one_pass_are_one_line(told):
    add, _ = report_store(told.door.home)
    told.read()
    for _ in range(40):
        add()
    assert told.read() == [(
        "Feedback from a friend",
        "Friends sent 40 chats as problem reports. Each is kept for up to 72 hours.",
        False,
    )]


def test_a_store_that_empties_and_refills_to_the_same_ids_is_still_told(first):
    add, empty = report_store(first.door.home)
    add(), add()
    first.read()
    empty()
    add("2026-12-25T16:00:00+00:00"), add("2026-12-25T16:00:00+00:00")  # ids 1 and 2 again
    assert first.read() == [REPORT_SAID[:1] + ("Friends sent 2 chats as problem reports. "
                                              "Each is kept for up to 72 hours.", False)]


def test_a_store_made_after_the_first_look_has_its_first_report_told(told):
    told.read()  # no store yet
    add, _ = report_store(told.door.home)
    add()
    assert told.read() == [REPORT_SAID]


def test_an_unusable_cursor_tells_every_stored_report(first):
    add, _ = report_store(first.door.home)
    add()
    first.read()
    (first.door.home / ".local/state/pronis/senses/friend-reports.cursor").write_text("junk")
    assert first.read() == [REPORT_SAID]


def test_popups_past_the_hourly_cap_are_quiet_rows(told):
    add, _ = report_store(told.door.home)
    told.read()
    for minute in range(4):
        add()
        told.read(now=1000.0 + 60 * minute, report_popups_per_hour=2)
    assert [quiet for _, _, quiet in told.said] == [False, False, True, True]


def test_the_last_told_report_expiring_before_a_newer_one_is_read_tells_it_once(first):
    add, _ = report_store(first.door.home)
    add("2026-12-20T09:00:00+00:00"), add("2026-12-20T10:00:00+00:00")
    first.read()  # the first look: both already there
    add("2026-12-23T11:00:00+00:00")
    path = first.door.home / ".local/share/pronis/context/guest-reviews.sqlite3"
    with sqlite3.connect(path) as db:
        db.execute("DELETE FROM reviews WHERE rowid IN (1, 2)")  # expiry, oldest first
    assert first.read() == [REPORT_SAID]
    assert first.read() == [REPORT_SAID]  # the next pass adds nothing


def test_a_relative_report_store_path_is_a_warning_not_a_lost_pass(first, monkeypatch):
    add, _ = report_store(first.door.home)
    add()
    monkeypatch.chdir(first.door.home)  # the relative path names a store that exists
    monkeypatch.setenv("PRONIS_GUEST_REVIEWS", ".local/share/pronis/context/guest-reviews.sqlite3")
    assert first.read() == []
