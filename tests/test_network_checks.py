"""The checks on the way to the internet, what goes through it and the graphics chips, on fake
/proc and /sys trees and on what ping, iw and nvidia-smi print."""

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from test_checks import write

from senses.checks import Context, graphics, network, speed, wire
from senses.checks.graphics import Graphics
from senses.checks.network import Answer, Network, pinged
from senses.checks.speed import Speed
from senses.checks.traffic import Traffic
from senses.checks.wire import Route, default_route
from senses.health import Latch, Runner
from senses.history import History
from senses.state import state_path

# A laptop on a cable and on Wi-Fi at once, with a VPN device that is not the way out.
ROUTES = """\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
wlo1\t00000000\t0180A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0
eth0\t00000000\t0180A8C0\t0003\t0\t0\t101\t00000000\t0\t0\t0
eth0\t0080A8C0\t00000000\t0001\t0\t0\t101\t00FEFFFF\t0\t0\t0
myst0\t0000B60A\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0
"""


ROUTER = "192.168.128.1 0x1 0x2 d4:d8:53:8b:b5:55 * {}\n"


def connected(root, routes=ROUTES, hardware="d4:d8:53:8b:b5:55"):
    write(root, "proc/net/route", routes)
    neighbours = "".join(ROUTER.format(device) for device in ("eth0", "wlo1"))
    heading = "IP address HW type Flags HW address Mask Device\n"
    write(root, "proc/net/arp", heading + neighbours.replace("d4:d8:53:8b:b5:55", hardware))


HOTSPOT = "02:00:00:00:00:01"


def lived(days=5, place="d4:d8:53:8b:b5:55", reads=1000):
    """This computer was on that network on each of the last days, today left out."""
    on = lambda n: time.strftime("%Y-%m-%d", time.localtime(time.time() - n * 86400))  # noqa: E731
    file = state_path("networks.json")
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(json.dumps({place: {on(n): reads for n in range(1, days + 1)}}))


def only(check, ctx):
    (reading,) = check.read(ctx)
    return reading.values


def raised(check, values, seconds):
    """The rules that stand after `values` was read every minute for this long."""
    latches = {rule.metric: Latch() for rule in check.rules}
    for moment in range(0, seconds + 1, 60):
        for rule in check.rules:
            latches[rule.metric].update(rule, {1: rule.warn, 2: rule.critical}, values, moment)
    return {metric: latch.level for metric, latch in latches.items() if latch.level}


# -- the way out ---------------------------------------------------------------------------------


def test_the_way_out_is_the_default_route_with_the_lowest_metric(tmp_path):
    assert default_route(tmp_path) is None
    connected(tmp_path)
    assert default_route(tmp_path) == Route("eth0", "192.168.128.1")
    connected(tmp_path, ROUTES.splitlines()[0] + "\n")  # unplugged: the heading is all there is
    assert default_route(tmp_path) is None


def test_a_connection_with_ipv6_only_is_not_called_offline(tmp_path):
    none, via = "0" * 32, "fe80" + "0" * 27 + "1"
    unreachable = f"{none} 00 {none} 00 {none} ffffffff 00000001 00000000 00200200       lo\n"
    write(tmp_path, "proc/net/ipv6_route", unreachable)
    (offline,) = Network().read(Context(root=tmp_path))
    assert offline.values["online"] == 0
    way_out = f"{none} 00 {none} 00 {via} 00000064 00000001 00000000 00000003     eth0\n"
    write(tmp_path, "proc/net/ipv6_route", unreachable + way_out)
    for check in (Network(), Traffic(), Speed()):
        with pytest.raises(RuntimeError, match="IPv6"):
            check.read(Context(root=tmp_path))


# -- quality -------------------------------------------------------------------------------------

PINGED = """\
PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.

--- 1.1.1.1 ping statistics ---
10 packets transmitted, 9 received, 10% packet loss, time 1808ms
rtt min/avg/max/mdev = 8.244/8.833/9.241/0.298 ms
"""
SILENT = """\
PING 10.0.0.9 (10.0.0.9) 56(84) bytes of data.

--- 10.0.0.9 ping statistics ---
10 packets transmitted, 0 received, +3 errors, 100% packet loss, time 1845ms
"""


def test_what_ping_prints():
    answer = pinged(PINGED)
    assert (answer.sent, answer.came, answer.ms, answer.spread_ms) == (10, 9, 8.833, 0.298)
    assert (pinged(SILENT).sent, pinged(SILENT).came) == (10, 0)
    assert pinged("ping: connect: Network is unreachable\n") is None


@pytest.fixture
def line(tmp_path, monkeypatch):
    """A connection whose router and outside address answer as the test says."""
    connected(tmp_path)
    lived()
    write(tmp_path, "sys/class/net/eth0/speed", "1000\n")
    (tmp_path / "sys/class/net/eth0/device").mkdir()

    class Line:
        router, outside, opens = Answer(10, 10, 0.7, 0.1), Answer(10, 10, 9.0, 0.3), True
        usual = {}
        root, check = tmp_path, Network()

        def read(self, **ctx):
            usual = lambda metric, _: self.usual.get(metric)  # noqa: E731
            return only(self.check, Context(root=tmp_path, usual=usual, **ctx))

    line = Line()
    answers = {"192.168.128.1": "router", "1.1.1.1": "outside"}
    monkeypatch.setattr(network, "ping", lambda address: getattr(line, answers[address]))
    monkeypatch.setattr(network, "connects", lambda address: line.opens)
    return line


def test_a_good_connection_is_told_in_figures_and_alerts_nobody(line):
    values = line.read()
    assert values == {
        "online": 1, "router_up": 1, "router_ms": 0.7, "router_loss_pct": 0, "delay_ms": 9.0,
        "jitter_ms": 0.3, "loss_pct": 0, "link_mbps": 1000,
    }  # fmt: skip
    assert raised(line.check, values, 3600) == {}


def test_whose_fault_an_outage_is(line):
    line.read()
    line.outside, line.opens = Answer(10, 0), False
    values = line.read()
    assert (values["router_up"], values["online"]) == (1, 0)
    assert "loss_pct" not in values
    assert raised(line.check, values, 60) == {}  # a minute without is nothing
    assert raised(line.check, values, 120) == {"online": 2}

    line.router = Answer(10, 0)
    assert raised(line.check, line.read(), 120) == {"router_up": 2, "online": 2}
    assert [rule.metric for rule in line.check.rules][:2] == ["router_up", "online"]  # its title

    connected(line.root, "Iface\n")  # the cable is out
    values = line.read()
    assert values == {"router_up": 0, "online": 0}


def test_an_outage_does_not_read_as_lost_packets_once_it_is_over(line):
    for _ in range(3):
        line.read()
    good, line.outside, line.opens = line.outside, Answer(10, 0), False
    for _ in range(5):
        line.read()
    line.outside, line.opens = good, True
    assert line.read()["loss_pct"] == 0


def test_a_network_that_drops_pings_is_not_an_outage(line):
    line.router = line.outside = Answer(10, 0)
    values = line.read()
    assert (values["online"], values["router_up"]) == (1, 1)
    assert not {"delay_ms", "loss_pct", "router_loss_pct"} & set(values)
    # And when it does go down, a router that never answered a ping is not blamed.
    line.opens = False
    assert line.read()["online"] == 0
    assert "router_up" not in line.read()


def test_one_bad_minute_is_not_a_bad_connection_but_ten_are(line):
    line.usual = {"delay_ms": 9.0}
    for _ in range(9):
        line.read()
    good, line.outside = line.outside, Answer(10, 8, 200.0, 50.0)
    values = line.read()
    assert (values["delay_ms"], values["loss_pct"]) == (9.0, 2.0)
    for _ in range(9):
        values = line.read()
    assert values["delay_x"] == pytest.approx(200 / 9)
    assert raised(line.check, values, 240) == {}
    assert raised(line.check, values, 300) == {"delay_x": 1, "delay_ms": 1}
    assert raised(line.check, values, 660) == {"loss_pct": 1, "delay_x": 1, "delay_ms": 1}
    line.outside = good


@pytest.mark.parametrize("clean", [0, 10])
def test_one_minute_of_lost_packets_is_told_to_nobody(line, clean):
    latches = {rule.metric: Latch() for rule in line.check.rules}
    good, bad = line.outside, Answer(10, 5, 9.0, 0.3)
    worst = 0
    for minute in range(clean + 30):
        line.router = line.outside = bad if minute == clean else good
        values = line.read()
        worst = max(worst, values["loss_pct"])
        for rule in line.check.rules:
            latch = latches[rule.metric]
            latch.update(rule, {1: rule.warn, 2: rule.critical}, values, minute * 60)
            assert not latch.level
    assert worst >= 5


def test_pings_that_stop_coming_back_take_their_figures_with_them(line):
    line.read()
    line.outside = Answer(10, 0)  # a VPN that drops them; the connection itself works
    values = line.read()
    assert values["online"] == 1
    assert not {"delay_ms", "loss_pct"} & set(values)


def test_another_network_is_not_held_against_the_usual_one(line, monkeypatch):
    day = [time.time()]
    monkeypatch.setattr(wire.time, "time", lambda: day[0])
    line.usual = {"delay_ms": 9.0, "router_ms": 0.7}
    past = lambda *_: [(n * 86400, 1000) for n in range(10)]  # noqa: E731
    for _ in range(3):
        assert {"delay_x", "router_x", "link_x"} <= set(line.read(past=past))
        day[0] += 86400
    # The same address, another router: a phone's hotspot or the office.
    connected(line.root, hardware=HOTSPOT)
    line.router, line.outside = Answer(10, 10, 35.0, 5), Answer(10, 10, 60.0, 9)
    line.check = Network()
    (reading,) = line.check.read(Context(root=line.root, past=past))
    values = reading.values
    assert values["router_ms"] == 35
    assert not reading.fresh  # and they do not become part of what is usual at home
    assert not {"delay_x", "router_x", "link_x"} & set(values)
    # Living there now, it becomes the usual one.
    for _ in range(8):
        day[0] += 86400
        values = line.read(past=past)
    assert "router_x" in values
    connected(line.root, hardware="00:00:00:00:00:00")  # no answer from the router yet
    assert "router_x" not in line.read(past=past)


def test_figures_are_kept_while_no_network_leads_yet_but_are_held_against_nothing(line):
    state_path("networks.json").unlink()
    line.usual = {"delay_ms": 9.0}
    usual = lambda metric, _: line.usual.get(metric)  # noqa: E731
    (reading,) = line.check.read(Context(root=line.root, usual=usual))
    assert reading.fresh
    assert "delay_x" not in reading.values


def test_the_usual_network_is_the_one_router_by_cable_and_by_wifi(tmp_path):
    lived()
    connected(tmp_path)
    assert wire.usual_place(tmp_path, default_route(tmp_path))
    connected(tmp_path, "\n".join(ROUTES.splitlines()[:2]) + "\n")
    assert default_route(tmp_path).device == "wlo1"
    assert wire.usual_place(tmp_path, default_route(tmp_path))


def test_two_networks_on_as_many_days_are_neither_of_them_the_usual_one(tmp_path):
    lived(days=4)
    connected(tmp_path)
    assert wire.usual_place(tmp_path, default_route(tmp_path))
    lived(days=1, place=HOTSPOT)
    assert wire.usual_place(tmp_path, default_route(tmp_path)) is None


@pytest.mark.parametrize("router", ["00000000", "0100080A"])
def test_a_vpn_used_every_day_is_usual_at_home_and_does_not_hide_a_hotspot(tmp_path, router):
    tunnel = f"tun0\t00000000\t{router}\t0003\t0\t0\t50\t00000000\t0\t0\t0\n"
    write(tmp_path, "sys/class/net/tun0/flags", "0x10d1\n")
    lived(place="tun0 d4:d8:53:8b:b5:55")
    connected(tmp_path, ROUTES + tunnel)
    assert default_route(tmp_path).device == "tun0"
    assert wire.usual_place(tmp_path, default_route(tmp_path)) is True
    connected(tmp_path, ROUTES + tunnel, hardware=HOTSPOT)
    assert wire.usual_place(tmp_path, default_route(tmp_path)) is False


@pytest.mark.parametrize(
    ("vpn_days", "reads", "usual"),
    [(5, 300, False), (5, 1000, False), (2, 1440, False), (5, 1400, True)],
)
def test_home_is_usual_the_way_it_is_used_for_longer(tmp_path, vpn_days, reads, usual):
    """Both were on as many days, so neither led, and nothing was ever compared or measured.
    Then home without the VPN led, though it was read once a day, before the VPN was up."""
    write(tmp_path, "sys/class/net/tun0/flags", "0x10d1\n")
    tunnel = "tun0\t00000000\t00000000\t0003\t0\t0\t50\t00000000\t0\t0\t0\n"
    lived(days=vpn_days, place="tun0 d4:d8:53:8b:b5:55", reads=reads)
    file = state_path("networks.json")
    vpn = json.loads(file.read_text())
    lived(days=5)
    file.write_text(json.dumps({**json.loads(file.read_text()), **vpn}))
    connected(tmp_path, ROUTES + tunnel)
    assert wire.usual_place(tmp_path, default_route(tmp_path)) is usual
    connected(tmp_path)
    assert wire.usual_place(tmp_path, default_route(tmp_path)) is not usual


def test_a_vpn_every_other_day_leaves_one_way_usual(tmp_path, monkeypatch):
    """Counted over an odd number of days, the way that was off today always led by one."""
    write(tmp_path, "sys/class/net/tun0/flags", "0x10d1\n")
    tunnel = "tun0\t00000000\t00000000\t0003\t0\t0\t50\t00000000\t0\t0\t0\n"
    start, said = time.time(), []
    for day in range(60):
        monkeypatch.setattr(wire.time, "time", lambda day=day: start + day * 86400)
        connected(tmp_path, ROUTES + tunnel * (day % 2))
        said.append(wire.usual_place(tmp_path, default_route(tmp_path)))
    assert said[30:] == [True, False] * 15


def test_a_full_disk_does_not_stop_the_network_check(line, monkeypatch):
    def full(*_):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(wire.settings, "save", full)
    line.outside, line.opens = Answer(10, 0), False
    assert line.read()["online"] == 0


def test_three_times_almost_nothing_is_still_almost_nothing(line):
    line.usual = {"delay_ms": 9.0, "router_ms": 0.5}
    line.router, line.outside = Answer(10, 10, 4.0, 1), Answer(10, 10, 35.0, 1)
    values = line.read()
    assert values["router_x"] == 8
    assert raised(line.check, values, 3600) == {}


def test_a_cable_that_fell_back_to_a_tenth_of_its_speed(line):
    write(line.root, "sys/class/net/eth0/speed", "100\n")
    days = [(day * 86400, 1000) for day in range(10)]
    assert "link_x" not in line.read(past=lambda *_: days[:1])
    values = line.read(past=lambda *_: days)
    assert values["link_x"] == 0.1
    assert raised(line.check, values, 300) == {"link_x": 1}


def test_on_wifi_the_signal_is_read_and_no_cable_speed(line, monkeypatch):
    connected(line.root, "\n".join(ROUTES.splitlines()[:2]) + "\n")
    (line.root / "sys/class/net/wlo1/wireless").mkdir(parents=True)
    said = "Connected to d4:d8:53:8b:b5:55 (on wlo1)\n\tfreq: 2462\n\tsignal: -90 dBm\n"
    monkeypatch.setattr(network, "output", lambda argv: said)
    values = line.read()
    assert values["wifi_pct"] == 20
    assert "link_mbps" not in values
    assert raised(line.check, values, 300) == {"wifi_pct": 1}
    monkeypatch.setattr(network, "output", lambda argv: None)  # no `iw` on this computer
    assert "wifi_pct" not in line.read()


def test_what_had_to_be_sent_again(line):
    tcp = "Tcp: RtoMin OutSegs RetransSegs\nTcp: 200 {} {}\n"
    write(line.root, "proc/net/snmp", "Ip: A\nIp: 1\n" + tcp.format(10_000, 500))
    assert "again_pct" not in line.read()
    write(line.root, "proc/net/snmp", tcp.format(10_500, 600))
    assert "again_pct" not in line.read()  # too few to say
    write(line.root, "proc/net/snmp", tcp.format(14_000, 600))
    assert line.read()["again_pct"] == 2.5


# -- traffic -------------------------------------------------------------------------------------


def moved(root, device, received, sent):
    write(root, f"sys/class/net/{device}/statistics/rx_bytes", f"{received}\n")
    write(root, f"sys/class/net/{device}/statistics/tx_bytes", f"{sent}\n")


def test_what_a_node_passes_on_for_others_is_not_this_computers_use(tmp_path):
    connected(tmp_path)
    check, mb = Traffic(), 10**6
    moved(tmp_path, "eth0", 5000 * mb, 900 * mb)
    moved(tmp_path, "myst0", 100 * mb, 700 * mb)
    assert only(check, Context(root=tmp_path, now=100)) == {}

    # A visitor downloads 60 MB and uploads 15: 75 in and 75 out on the line, beside our own.
    moved(tmp_path, "eth0", 5105 * mb, 990 * mb)
    moved(tmp_path, "myst0", 115 * mb, 745 * mb)
    moved(tmp_path, "myst1", 0, 15 * mb)  # came since
    values = only(check, Context(root=tmp_path, now=160))
    assert values == {
        "down_mbps": pytest.approx(4), "up_mbps": pytest.approx(2), "up_busy_mbps": 1.5,
        "visitors_mbps": pytest.approx(10),
        "month_down_gb": 0.03, "month_up_gb": 0.015, "month_visitors_gb": 0.075,
        "day_down_gb": 0.03, "day_up_gb": 0.015, "day_visitors_gb": 0.075,
        "day_line_gb": 0.195,  # 105 MB in and 90 out: what a data allowance counts
    }  # fmt: skip


def test_far_more_than_usual_has_to_last_and_to_be_much(tmp_path):
    connected(tmp_path)
    check = Traffic()
    usual = {"down_mbps": 0.01, "up_mbps": 0.2}

    def rate(down, up):
        moved(tmp_path, "eth0", 0, 0)
        check._before = None
        check.read(Context(root=tmp_path, now=0))
        moved(tmp_path, "eth0", int(down * 60 / 8e-6), int(up * 60 / 8e-6))
        return only(check, Context(root=tmp_path, now=60, usual=lambda metric, _: usual[metric]))

    upload = rate(down=1, up=8)
    assert (upload["down_x"], upload["up_x"]) == (pytest.approx(10), pytest.approx(40))
    # What usual is, so the panel can say how much its line is (never under LEAST_USUAL).
    assert (upload["down_usual_mbps"], upload["up_usual_mbps"]) == (0.1, 0.2)
    assert raised(check, rate(down=1, up=1.5), 840) == {}
    assert raised(check, rate(down=1, up=1.5), 900) == {"up_x": 1}
    assert raised(check, rate(down=2, up=1.4), 7200) == {}  # twice little is little
    usual["up_mbps"] = 4
    assert raised(check, rate(down=1, up=8), 1800) == {"up_x": 1}  # twice what is usual
    assert raised(check, rate(down=1, up=7.9), 1800) == {}


@pytest.mark.parametrize(("mbps", "minutes"), [(1.5, 15), (3, 7.5), (6, 3.75), (60, 0)])
def test_the_faster_it_sends_the_sooner_it_is_told(mbps, minutes):
    (rule,) = (rule for rule in Traffic.rules if rule.metric == "up_x")
    latch, step = Latch(), 7.5
    quiet = {"up_x": 1, "up_mbps": 0.2, "up_busy_mbps": 1.5}
    latch.update(rule, {1: 2, 2: None}, quiet, 0)
    now = 0.0
    while not latch.level:
        now += step
        latch.update(rule, {1: 2, 2: None}, {**quiet, "up_x": 500, "up_mbps": mbps}, now)
    assert now == pytest.approx(minutes * 60, abs=30)
    latch.update(rule, {1: 2, 2: None}, quiet, now + step)
    assert not latch.level  # and over as soon as it stops


def test_time_without_a_figure_does_not_count_as_sending():
    (rule,) = (rule for rule in Traffic.rules if rule.metric == "up_x")
    latch, lines = Latch(), {1: 2, 2: None}
    latch.update(rule, lines, {"up_x": 1, "up_mbps": 0.2, "up_busy_mbps": 1.5}, 0)
    latch.update(rule, lines, {}, 60)
    latch.update(rule, lines, {"up_x": 50, "up_mbps": 6, "up_busy_mbps": 1.5}, 3600)
    assert not latch.level


@pytest.mark.parametrize(
    ("values", "seconds"),
    [
        # Busy is 10 here: three times that is told in 5 minutes, and 9 never is.
        ({"up_x": 50, "up_mbps": 10, "up_busy_mbps": 10}, 900),
        ({"up_x": 50, "up_mbps": 30, "up_busy_mbps": 10}, 300),
        ({"up_x": 50, "up_mbps": 9, "up_busy_mbps": 10}, None),
        # Usual is 20 here, so 40 is the line: far past busy makes it no sooner.
        ({"up_x": 2, "up_mbps": 40, "up_busy_mbps": 10}, 900),
        ({"up_x": 4, "up_mbps": 80, "up_busy_mbps": 10}, 480),
    ],
)
def test_how_soon_it_is_told_is_against_this_computers_own_line(values, seconds):
    check = Traffic()
    if seconds is None:
        assert raised(check, values, 7200) == {}
        return
    assert raised(check, values, seconds) == {"up_x": 1}
    assert raised(check, values, seconds - 60) == {}


@pytest.mark.parametrize(
    ("minutes", "busy"),
    [
        ([0.1] * 2000, 1.5),  # twice very little is very little
        ([0.1] * 1900 + [12.0] * 100, 12.0),  # often busy
        ([0.1] * 1995 + [60.0] * 5, 1.5),  # one upload of five minutes is not often
        ([12.0] * 1439, 1.5),  # not a day's worth yet
        ([], 1.5),
    ],
)
def test_busy_is_what_this_computer_passes_one_minute_in_a_hundred(tmp_path, minutes, busy):
    connected(tmp_path)
    check, asked = Traffic(), []

    def past(*what):
        asked.append(what)
        return list(enumerate(minutes))

    for now in (0, 60, 120, 3600, 3720):
        moved(tmp_path, "eth0", now, now)
        values = only(check, Context(root=tmp_path, now=now, past=past))
    assert values["up_busy_mbps"] == busy
    # A minute each, and once an hour: it is two weeks of rows.
    assert asked == [("up_mbps", "", 336, 20160)] * 2


USER_UNITS = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/"
#: What `ss -tinpOH state established` prints, cut short after the count.
SS = """\
0      0      192.0.2.1:55042  198.51.100.9:22000 users:(("syncthing",pid=10,fd=87)) cubic rto:234 bytes_sent:{sync} bytes_retrans:157 bytes_acked:5
0      0      [2001:db8::2]:37262  [2001:db8:1::3]:443 users:(("pronis-context",pid=11,fd=26)) cubic bytes_sent:{door} bytes_acked:5
0      0      192.0.2.6:40000  203.0.113.4:443 users:(("git-remote-http",pid=12,fd=3)) cubic bytes_sent:{git} bytes_acked:5
0      0      192.0.2.6:40001  203.0.113.5:443 users:(("Your bank: call",pid=13,fd=3)) cubic bytes_sent:{own} bytes_acked:5
0      0      192.0.2.6:38613  203.0.113.9:4222 cubic bytes_sent:{near} bytes_acked:5
0      0      127.0.0.1:44016      127.0.0.1:18701 users:(("strix",pid=13,fd=6)) cubic bytes_sent:{near} bytes_acked:5
0      0      [::ffff:127.0.0.1]:1 [::ffff:127.0.0.1]:2 users:(("strix",pid=13,fd=7)) cubic bytes_sent:{near} bytes_acked:5
0      0      172.17.0.1:5000      172.17.0.5:3000 users:(("strix",pid=13,fd=8)) cubic bytes_sent:{near} bytes_acked:5
"""  # noqa: E501


def test_the_alert_names_the_program_that_sent_most_of_it(tmp_path, monkeypatch):
    connected(tmp_path, ROUTES + "docker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\n")
    for pid, unit, exe in (
        (10, "syncthing.service", "/home/sam/.local/bin/syncthing"),
        (11, "pronis-context.service", "/home/sam/.venv/bin/python"),
        (12, "app-Terminal-77.scope", "/usr/lib/git-core/git-remote-http"),
        (13, "tmux-spawn-1.scope", "/home/sam/strix"),
    ):
        write(tmp_path, f"proc/{pid}/cgroup", f"1:net_cls:/\n{USER_UNITS}{unit}\n")
        (tmp_path / f"proc/{pid}/exe").symlink_to(exe)
    check, mb, printed = Traffic(), 10**6, {}
    monkeypatch.setattr("senses.checks.senders.output", lambda argv: SS.format(**printed))
    told = []
    runner = Runner(
        [check], History(tmp_path / "h.db"), tmp_path / "senses.json", root=tmp_path,
        notify=lambda alert: told.append(alert["text"]) or True, start=lambda job: job(),
    )  # fmt: skip
    monkeypatch.setattr(runner, "_usual", lambda _: lambda metric, subject: 0.2)
    for minute in range(18):
        printed.update(
            sync=5 * mb + minute * mb, door=70 * mb + minute * 12 * mb,
            git=minute * 2 * mb, own=minute * 3 * mb, near=minute * 900 * mb,
        )  # fmt: skip
        moved(tmp_path, "eth0", 0, minute * 20 * mb)
        runner.tick({}, now=100.0 + 60 * minute, at=time.time())
        # 2.7 Mbit/s is 1.8 times the line: 15 minutes are over after 8.4, from the first rate on.
        assert bool(told) == (minute >= 10)

    assert told == [
        "It sends 2.7 Mbit/s, 13 times what is usual at this time. Most of it: pronis-context"
    ]
    # Three at most, largest first; one that is no service and not installed gives no name.
    shown = {r.subject: r.values for r in runner._watches["traffic"].readings if r.subject}
    assert list(shown) == ["pronis-context", "programs in your own folders", "git-remote-http"]
    assert shown["pronis-context"] == {"program_up_mbps": pytest.approx(1.6)}


def test_no_program_is_named_for_what_none_of_them_sent(tmp_path, monkeypatch):
    connected(tmp_path)
    check, printed = Traffic(), {"sync": 0, "door": 0, "git": 0, "own": 0, "near": 0}
    monkeypatch.setattr("senses.checks.senders.output", lambda argv: SS.format(**printed))
    moved(tmp_path, "eth0", 0, 0)
    check.read(Context(root=tmp_path, now=0))
    printed["sync"] = 4 * 10**6  # of the 20 MB that left: the rest is a system service, or UDP
    moved(tmp_path, "eth0", 0, 20 * 10**6)
    main, program = check.read(Context(root=tmp_path, now=60))
    assert main.facts == {"most": ""}
    assert program.subject == "programs in your own folders"  # its process is gone by now


def test_the_months_total_adds_up_survives_a_restart_and_starts_again_next_month(
    tmp_path, monkeypatch
):
    from senses.checks import traffic

    connected(tmp_path)
    gb, clock = 10**9, [time.mktime((2026, 12, 31, 23, 50, 0, 0, 0, -1))]
    monkeypatch.setattr(traffic.time, "time", lambda: clock[0])
    check = Traffic()
    moved(tmp_path, "eth0", 0, 0)
    moved(tmp_path, "myst0", 0, 0)
    assert only(check, Context(root=tmp_path, now=0)) == {}
    moved(tmp_path, "eth0", 3 * gb, 1 * gb)
    moved(tmp_path, "myst0", gb // 4, gb // 4)  # half a GB on the line each way
    values = only(check, Context(root=tmp_path, now=60))
    assert (values["month_down_gb"], values["month_up_gb"]) == (2.5, 0.5)
    assert values["month_visitors_gb"] == 0.5

    restarted = Traffic()  # what the kernel counted meanwhile is lost, the month is not
    assert only(restarted, Context(root=tmp_path, now=70)) == {}
    moved(tmp_path, "eth0", 5 * gb, 2 * gb)
    values = only(restarted, Context(root=tmp_path, now=130))
    assert (values["month_down_gb"], values["month_up_gb"]) == (4.5, 1.5)

    clock[0] += 3600  # January
    moved(tmp_path, "eth0", 6 * gb, 2 * gb)
    values = only(restarted, Context(root=tmp_path, now=190))
    assert (values["month_down_gb"], values["month_up_gb"]) == (1, 0)
    assert values["month_visitors_gb"] == 0


def test_the_days_total_starts_again_at_midnight_and_survives_a_restart(tmp_path, monkeypatch):
    from senses.checks import traffic

    connected(tmp_path)
    gb, clock = 10**9, [time.mktime((2026, 12, 15, 23, 50, 0, 0, 0, -1))]
    monkeypatch.setattr(traffic.time, "time", lambda: clock[0])
    check = Traffic()
    moved(tmp_path, "eth0", 0, 0)
    only(check, Context(root=tmp_path, now=0))
    moved(tmp_path, "eth0", 2 * gb, gb)
    values = only(check, Context(root=tmp_path, now=60))
    assert (values["day_down_gb"], values["day_up_gb"]) == (2, 1)
    assert "day_visitors_gb" not in values

    clock[0] += 1200  # the 16th
    restarted = Traffic()
    only(restarted, Context(root=tmp_path, now=70))
    moved(tmp_path, "eth0", 3 * gb, gb)
    values = only(restarted, Context(root=tmp_path, now=130))
    assert (values["day_down_gb"], values["day_up_gb"]) == (1, 0)
    assert (values["month_down_gb"], values["month_up_gb"]) == (3, 1)
    clock[0] += 60
    moved(tmp_path, "eth0", 4 * gb, gb)
    values = only(restarted, Context(root=tmp_path, now=190))
    assert values["day_down_gb"] == 2


@pytest.mark.parametrize("kept", ['{"month_down_gb": NaN}', '{"day_up_gb": Infinity}', "[1]", "{"])
def test_a_spoiled_saved_total_counts_from_now(tmp_path, kept):
    from senses.checks.traffic import state_path

    state_path("traffic.json").parent.mkdir(parents=True, exist_ok=True)
    now = {"month": time.strftime("%Y-%m"), "day": time.strftime("%Y-%m-%d")}
    state_path("traffic.json").write_text(kept.replace("{", "{" + json.dumps(now)[1:-1] + ", ", 1))
    connected(tmp_path)
    check = Traffic()
    moved(tmp_path, "eth0", 0, 0)
    only(check, Context(root=tmp_path, now=0))
    moved(tmp_path, "eth0", 10**9, 10**9)
    values = only(check, Context(root=tmp_path, now=60))
    totals = ("month_down_gb", "month_up_gb", "day_down_gb", "day_up_gb")
    assert [values[m] for m in totals] == [1] * 4


def test_a_model_box_download_counts_once_finished_and_offline_keeps_the_days_line(
    tmp_path, monkeypatch
):
    from senses.checks import traffic

    gb = 10**9
    box = {"listed": None}
    monkeypatch.setattr(traffic, "installed_on_boxes", lambda: box["listed"])
    connected(tmp_path)
    check = Traffic()
    moved(tmp_path, "eth0", 0, 0)
    moved(tmp_path, "myst0", 0, 0)
    check.read(Context(root=tmp_path, now=0))
    # What the box holds when first seen is not today's download.
    box["listed"] = {"tiiny": {"box/tiiny/a": 20 * gb}}
    moved(tmp_path, "eth0", 3 * gb, 1 * gb)
    moved(tmp_path, "myst0", gb, 0)  # a visitor's 1 GB: on the line twice
    assert only(check, Context(root=tmp_path, now=300)) == {
        "down_mbps": pytest.approx(53.33, abs=0.01), "up_mbps": 0, "up_busy_mbps": 1.5,
        "visitors_mbps": pytest.approx(26.67, abs=0.01),
        "month_down_gb": 2, "month_up_gb": 0, "month_visitors_gb": 1, "month_boxes_gb": 0,
        "day_down_gb": 2, "day_up_gb": 0, "day_visitors_gb": 1, "day_boxes_gb": 0, "day_line_gb": 4,
    }  # fmt: skip
    box["listed"] = {"tiiny": {"box/tiiny/a": 20 * gb, "box/tiiny/b": 5 * gb}}
    assert only(check, Context(root=tmp_path, now=600))["day_boxes_gb"] == 0  # asked every 10 min
    assert only(check, Context(root=tmp_path, now=900))["day_boxes_gb"] == 5
    box["listed"] = None  # context not answering: nothing counted, nothing forgotten
    assert only(check, Context(root=tmp_path, now=1500))["day_boxes_gb"] == 5
    box["listed"] = {"tiiny": {"box/tiiny/b": 5 * gb}}  # a removed
    write(tmp_path, "proc/net/route", "Iface\tDestination\tGateway\n")  # the cable is out
    offline = only(check, Context(root=tmp_path, now=2100))
    assert (offline["day_boxes_gb"], offline["day_line_gb"]) == (5, 9)
    for at in range(2700, 5700, 600):  # missing for an hour: taken as deleted
        only(check, Context(root=tmp_path, now=at))
    # Downloaded again, a removed model counts again, after a restart too.
    box["listed"] = {"tiiny": {"box/tiiny/a": 20 * gb, "box/tiiny/b": 5 * gb}}
    assert only(Traffic(), Context(root=tmp_path, now=1))["day_boxes_gb"] == 25


@pytest.mark.parametrize("models", [2, 4])
def test_a_model_box_starting_again_is_not_a_download(tmp_path, monkeypatch, models):
    """A box that is starting lists only the model it loaded so far: the others coming back
    in the next listing were never downloaded."""
    from senses.checks import traffic

    gb = 10**9
    held = {f"box/tiiny/{n}": 10 * gb for n in "abcd"[:models]}
    box = {"listed": {"tiiny": held}}
    monkeypatch.setattr(traffic, "installed_on_boxes", lambda: box["listed"])
    check = Traffic()
    assert only(check, Context(root=tmp_path, now=0))["day_boxes_gb"] == 0
    assert len(held) == models
    box["listed"] = {"tiiny": {"box/tiiny/a": 10 * gb}}
    assert only(check, Context(root=tmp_path, now=600))["day_boxes_gb"] == 0
    box["listed"] = {"tiiny": held}
    assert only(check, Context(root=tmp_path, now=1200))["day_boxes_gb"] == 0


def test_traffic_without_a_connection_or_after_another_cable(tmp_path):
    check = Traffic()
    offline = only(check, Context(root=tmp_path, now=1))
    assert offline == {
        "down_mbps": 0, "up_mbps": 0, "month_down_gb": 0, "month_up_gb": 0, "day_down_gb": 0,
        "day_up_gb": 0, "day_line_gb": 0,
    }  # fmt: skip
    connected(tmp_path)
    moved(tmp_path, "eth0", 9000, 9000)
    assert only(check, Context(root=tmp_path, now=2)) == {}
    moved(tmp_path, "eth0", 10, 10)  # plugged in again: it counts from zero
    assert only(check, Context(root=tmp_path, now=3)) == {}


# -- speed ---------------------------------------------------------------------------------------


class Server(BaseHTTPRequestHandler):
    def do_GET(self):
        size = int(self.path.partition("bytes=")[2])
        self.server.asked.append(("down", size, self.headers["user-agent"]))
        if self.server.refuses:
            self.send_error(403)
            return
        self.send_response(200)
        self.send_header("content-length", str(size))
        self.end_headers()
        self.wfile.write(bytes(size))

    def do_POST(self):
        size = int(self.headers["content-length"])
        self.server.asked.append(("up", size, self.headers["user-agent"]))
        if self.server.refuses_uploads:
            self.connection.close()
            return
        self.rfile.read(size)

    def log_message(self, *_):
        pass


@pytest.fixture
def server(tmp_path, monkeypatch):
    connected(tmp_path)
    lived()
    monkeypatch.setattr(speed, "DOWN_BYTES", 2_000_000)
    monkeypatch.setattr(speed, "UP_BYTES", 1_000_000)
    with ThreadingHTTPServer(("127.0.0.1", 0), Server) as server:
        server.asked, server.refuses, server.refuses_uploads = [], False, False
        threading.Thread(target=server.serve_forever, daemon=True).start()
        monkeypatch.setenv(
            "PRONIS_SENSES_SPEED_SERVER", f"http://127.0.0.1:{server.server_address[1]}"
        )
        yield server
        server.shutdown()


def test_a_real_download_and_upload_are_measured_and_no_name_is_given(tmp_path, server):
    (reading,) = Speed().read(Context(root=tmp_path))
    assert reading.fresh
    assert reading.values["down_mbps"] > 0 and reading.values["up_mbps"] > 0
    until = time.monotonic() + 5
    while len(server.asked) < 2 and time.monotonic() < until:
        time.sleep(0.01)  # an upload does not wait for an answer, so it can end before it is noted
    assert [(way, size) for way, size, _ in server.asked] == [
        ("down", 2_000_000), ("up", 1_000_000)
    ]  # fmt: skip
    assert {agent for _, _, agent in server.asked} == {"desktop-senses"}


def test_a_refused_test_waits_an_hour_before_the_next(tmp_path, server):
    server.refuses, check = True, Speed()
    with pytest.raises(RuntimeError, match="403"):
        check.read(Context(root=tmp_path, now=0))
    with pytest.raises(RuntimeError, match="tried again later"):
        check.read(Context(root=tmp_path, now=600))
    assert len(server.asked) == 1
    server.refuses = False
    assert only(check, Context(root=tmp_path, now=3600))


def test_a_server_that_refuses_all_day_is_asked_three_times(tmp_path, server):
    server.refuses, check = True, Speed()
    for now in range(0, 12 * 3600, 600):
        with pytest.raises(RuntimeError):
            check.read(Context(root=tmp_path, now=now))
    assert len(server.asked) == 3


def test_a_refused_upload_does_not_repeat_the_download(tmp_path, server, monkeypatch):
    monkeypatch.setattr(speed, "UP_BYTES", 50_000_000)  # more than the two sockets hold unread
    server.refuses_uploads, check = True, Speed()
    known = lambda *_: BEFORE  # noqa: E731
    for now in range(0, 8 * 3600, 600):
        values = only(check, Context(root=tmp_path, now=now, past=known))
        assert values["down_mbps"] > 0
        assert "up_mbps" not in values
    assert [way for way, *_ in server.asked] == ["down", "up"]


def nmcli(monkeypatch, said):
    monkeypatch.setattr(speed, "output", lambda argv: said)


def test_another_network_than_the_usual_one_is_not_measured(tmp_path, server, monkeypatch):
    nmcli(monkeypatch, "no (guessed)\n")
    connected(tmp_path, hardware=HOTSPOT)
    with pytest.raises(RuntimeError, match="usual network"):
        Speed().read(Context(root=tmp_path))
    assert server.asked == []


@pytest.mark.parametrize(
    ("said", "why"),
    [("yes (guessed)\n", "metered"), ("unknown\n", "once your usual"), (None, "once your usual")],
)  # fmt: skip
def test_in_the_first_days_a_network_that_may_be_paid_for_is_not_measured(
    tmp_path, server, monkeypatch, said, why
):
    state_path("networks.json").unlink()
    nmcli(monkeypatch, said)
    with pytest.raises(RuntimeError, match=why):
        Speed().read(Context(root=tmp_path))
    assert server.asked == []


def test_in_the_first_days_an_unmetered_network_is_measured_and_nothing_is_told(
    tmp_path, server, monkeypatch
):
    state_path("networks.json").unlink()
    nmcli(monkeypatch, "no (guessed)\n")
    usual = lambda *_: [(day * 86400, 1e6) for day in range(9)]  # noqa: E731
    values = only(Speed(), Context(root=tmp_path, past=usual))
    assert values["down_mbps"] > 0
    assert "down_x" not in values  # a million times slower than before, and still not judged
    day = speed.day_start(time.time())
    today = lambda *_: [*usual(), (day + 60, 1.0), (day + 4000, 1.0)]  # noqa: E731
    again = only(Speed(), Context(root=tmp_path, past=today))  # after a restart
    assert again == {"down_mbps": 1.0, "up_mbps": 1.0}


def test_a_slow_result_found_after_a_restart_in_the_first_days_is_not_measured_again(
    tmp_path, server, monkeypatch
):
    state_path("networks.json").unlink()
    nmcli(monkeypatch, "no (guessed)\n")
    begun = speed.day_start(time.time())
    past = lambda *_: [*[(day * 86400, 50.0) for day in range(9)], (begun, 1.0)]  # noqa: E731
    late = Context(root=tmp_path, past=past, now=2 * 3600)
    assert only(Speed(), late) == {"down_mbps": 1.0, "up_mbps": 1.0}
    assert server.asked == []


def test_a_router_that_has_not_answered_yet_is_not_called_another_network(tmp_path, server):
    connected(tmp_path, hardware="00:00:00:00:00:00")
    with pytest.raises(RuntimeError, match="no result yet"):
        Speed().read(Context(root=tmp_path))
    assert server.asked == []


def test_being_offline_does_not_use_up_the_days_tests(tmp_path, server):
    check, heading = Speed(), ROUTES.splitlines()[0] + "\n"
    connected(tmp_path, heading)
    for now in range(0, 6 * 3600, 600):
        with pytest.raises(RuntimeError):
            check.read(Context(root=tmp_path, now=now))
    connected(tmp_path)
    assert only(check, Context(root=tmp_path, now=6 * 3600))["down_mbps"] > 0


def test_a_restart_does_not_give_the_day_three_more_tests(tmp_path, server):
    server.refuses = True
    for start in range(4):
        check = Speed()
        for now in range(0, 4 * 3600, 600):
            with pytest.raises(RuntimeError):
                check.read(Context(root=tmp_path, now=start * 20_000 + now))
    assert len(server.asked) == 3


def test_a_result_is_found_again_in_the_real_history(tmp_path, server, monkeypatch):
    """Averaged down as a line in the panel is, today's result sat in a slot that began before
    today did, and two tests an hour apart were one."""
    day = speed.day_start(time.time())
    clock = [day + 5 * 3600]
    monkeypatch.setattr(speed.time, "time", lambda: clock[0])
    history = History(tmp_path / "health.db")
    for n in range(1, 10):
        history.add_minute(day - n * 86400 + 300, {"speed.down_mbps": (50.0, 50.0)})
    history.add_minute(day + 300, {"speed.down_mbps": (20.0, 20.0)})
    history.add_minute(day + 4200, {"speed.down_mbps": (21.0, 21.0)})
    past = Runner([], history, tmp_path / "senses.json")._past("speed")
    values = only(Speed(), Context(root=tmp_path, past=past))
    assert values == {"down_mbps": 21.0, "down_x": pytest.approx(0.42, abs=0.01)}
    assert server.asked == []


class Line:
    """The speed check on a line whose results are given, one per test; None is a failed one."""

    def __init__(self, monkeypatch, results, before):
        self.results, self.tests, self.told = list(results), 0, []
        self.kept = {"down_mbps": list(before), "up_mbps": list(before)}
        self.check, self.latches = Speed(), {}
        monkeypatch.setattr(speed, "measure", self.measure)
        monkeypatch.setattr(speed, "usual_place", lambda *_: True)
        state_path("speed.json").unlink(missing_ok=True)

    def measure(self, ctx, server):
        self.tests += 1
        result = self.results.pop(0)
        if result is None:
            raise RuntimeError("refused")
        return dict(zip(("down_mbps", "up_mbps"), result, strict=True))

    def past(self, metric, subject, hours, points):
        return list(self.kept[metric])

    def run(self, hours, start=0):
        for now in range(int(start * 3600), int((start + hours) * 3600), 600):
            try:
                (reading,) = self.check.read(Context(now=now, past=self.past))
            except RuntimeError:
                continue
            for metric, kept in self.kept.items():
                if reading.fresh:
                    kept.append((time.time(), reading.values[metric]))
            for rule in self.check.rules:
                latch = self.latches.setdefault(rule.metric, Latch())
                latch.update(rule, {1: rule.warn}, reading.values, now)
                if latch.level and (rule.metric, self.tests) not in self.told:
                    self.told.append((rule.metric, self.tests))
        return self


BEFORE = [(day * 86400, 50.0) for day in range(9)]
GOOD, SLOW = (50.0, 50.0), (20.0, 50.0)


def test_a_slow_result_is_measured_once_more_and_told_only_if_slow_again(monkeypatch):
    fine = Line(monkeypatch, [SLOW, GOOD], BEFORE).run(8)
    assert (fine.tests, fine.told) == (2, [])
    slow = Line(monkeypatch, [SLOW, SLOW], BEFORE).run(8)
    assert (slow.tests, slow.told) == (2, [("down_x", 2)])
    assert Line(monkeypatch, [GOOD], BEFORE).run(8).tests == 1


def test_slow_one_way_and_then_the_other_is_not_slow_twice(monkeypatch):
    line = Line(monkeypatch, [SLOW, (50.0, 20.0), GOOD], BEFORE).run(8)
    assert (line.tests, line.told) == (3, [])


def test_a_second_test_that_fails_is_tried_again_and_tells_nothing_meanwhile(monkeypatch):
    line = Line(monkeypatch, [SLOW, None, SLOW], BEFORE).run(1.9)
    assert (line.tests, line.told) == (2, [])
    assert line.run(8, start=1.9).told == [("down_x", 3)]


def test_the_first_results_have_no_usual_and_are_not_judged_later_either(monkeypatch):
    line = Line(monkeypatch, [SLOW], BEFORE[:4]).run(8)
    assert (line.tests, line.told) == (1, [])


def test_five_results_within_a_day_are_no_usual_yet(monkeypatch):
    within = [(hour * 3600, 50.0) for hour in range(5)]
    assert Line(monkeypatch, [SLOW, SLOW], within).run(2).told == []


def test_going_offline_does_not_end_the_alert_about_a_slow_line(tmp_path, monkeypatch):
    line = Line(monkeypatch, [SLOW, SLOW], BEFORE).run(2)
    monkeypatch.setattr(speed, "usual_place", lambda *_: None)
    (reading,) = line.check.read(Context(root=tmp_path, now=8000, past=line.past))
    assert reading.values["down_x"] == pytest.approx(0.4)


def test_a_vpn_does_not_hide_that_it_runs_over_a_hotspot(tmp_path, monkeypatch):
    vpn = "tun0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\t0\t0\t0\n"
    write(tmp_path, "sys/class/net/tun0/flags", "0x1091\n")
    said = lambda argv: {"tun0": "no (guessed)\n", "wlo1": "yes (guessed)\n"}.get(argv[-1])  # noqa: E731
    monkeypatch.setattr(speed, "output", said)
    heading, wifi = ROUTES.splitlines(keepends=True)[:2]
    connected(tmp_path, heading + wifi + vpn)
    assert speed.metered(tmp_path) is True
    connected(tmp_path, heading + vpn)  # the VPN took the other way out of the list
    assert speed.metered(tmp_path) is None


def test_what_was_measured_elsewhere_before_home_was_known_is_not_held_against_home(
    tmp_path, server, monkeypatch
):
    nmcli(monkeypatch, "no (guessed)\n")
    state_path("networks.json").unlink()
    connected(tmp_path, hardware="aa:00:00:00:00:01")  # a cafe with a fast line
    only(Speed(), Context(root=tmp_path))
    kept = lambda *_: [*[(day * 86400, 50.0) for day in range(5)], (time.time(), 1e9)]  # noqa: E731
    connected(tmp_path)
    with pytest.raises(RuntimeError, match="no result yet"):  # the cafe's is not shown as home's
        Speed().read(Context(root=tmp_path, past=kept))
    connected(tmp_path, hardware="aa:00:00:00:00:01")
    assert only(Speed(), Context(root=tmp_path, past=kept))["down_mbps"] == 1e9


def test_until_there_is_a_usual_a_day_has_three_tests(monkeypatch):
    assert Line(monkeypatch, [GOOD] * 4, []).run(12).tests == 3
    assert Line(monkeypatch, [GOOD] * 4, BEFORE[:3]).run(12).tests == 2


def test_a_restart_between_the_two_tests_still_needs_both(monkeypatch):
    line = Line(monkeypatch, [SLOW, SLOW], BEFORE).run(0.5)
    line.check, line.latches = Speed(), {}
    line.run(0.9, start=0.5)
    assert (line.tests, line.told) == (1, [])
    line.run(2, start=1.4)
    assert (line.tests, line.told) == (2, [("down_x", 2)])
    # And one after both remembers that they were two.
    line.check, line.latches, line.told = Speed(), {}, []
    assert line.run(2, start=4).told == [("down_x", 2)]


def test_a_restart_does_not_measure_again_and_an_old_result_is_not_kept_twice(monkeypatch):
    line = Line(monkeypatch, [], [*BEFORE, (time.time(), 48.0)]).run(1)
    assert line.tests == 0
    assert len(line.kept["down_mbps"]) == 10


def test_the_days_test_starts_at_five():
    at = lambda *clock: time.mktime((2026, 12, 15, *clock, 0, 0, 0, -1))  # noqa: E731
    assert speed.day_start(at(4, 59)) == at(5, 0) - 86400
    assert speed.day_start(at(5, 0)) == at(5, 0)


def test_the_speed_is_taken_once_the_line_is_up_to_speed():
    slow_start = [(0.1, 1), (1.0, 250_000), (1.5, 625_000), (2.0, 1_000_000)]
    assert speed.rate(slow_start) == pytest.approx(6)
    assert speed.rate([(0.1, 5)]) is None


# -- graphics ------------------------------------------------------------------------------------


def nvidia_card(root, memory):
    write(root, "sys/bus/pci/devices/0000:01:00.0/vendor", "0x10de\n")
    write(root, "sys/bus/pci/devices/0000:01:00.0/class", "0x030000\n")
    write(
        root, "proc/driver/nvidia/gpus/0000:01:00.0/power",
        "Runtime D3 status:          Enabled (fine-grained)\n"
        f"Video Memory:               {memory}\n\nGPU Hardware Support:\n"
        " Video Memory Self Refresh: Supported\n Video Memory Off:          Supported\n",
    )  # fmt: skip


def test_a_sleeping_card_is_never_asked(tmp_path, monkeypatch):
    monkeypatch.setattr(graphics, "output", lambda argv: pytest.fail("this wakes the card"))
    nvidia_card(tmp_path, "Off")
    (reading,) = Graphics().read(Context(root=tmp_path))
    assert (reading.subject, dict(reading.values)) == (
        "NVIDIA", {"busy_pct": 0, "awake": 0}
    )  # fmt: skip


def test_of_two_cards_only_the_awake_one_is_asked(tmp_path, monkeypatch):
    nvidia_card(tmp_path, "Off")
    write(tmp_path, "proc/driver/nvidia/gpus/0000:02:00.0/power", "Video Memory: Active\n")
    asked = []
    monkeypatch.setattr(graphics, "output", lambda argv: asked.append(argv) or "60, 5, 1, 2\n")
    readings = Graphics().read(Context(root=tmp_path))
    assert [(r.subject, r.values["awake"]) for r in readings] == [("NVIDIA 1", 0), ("NVIDIA 2", 1)]
    assert [argv[argv.index("-i") + 1] for argv in asked] == ["0000:02:00.0"]


def test_an_awake_card_tells_its_heat_and_memory(tmp_path, monkeypatch):
    nvidia_card(tmp_path, "Active")
    monkeypatch.setattr(graphics, "output", lambda argv: "88, 97, 3000, 6000\n")
    (reading,) = Graphics().read(Context(root=tmp_path))
    assert reading.subject == "NVIDIA"
    assert reading.values == {"card_c": 88, "busy_pct": 97, "memory_pct": 50, "awake": 1}
    assert raised(Graphics(), reading.values, 120) == {"card_c": 1}
    monkeypatch.setattr(graphics, "output", lambda argv: "45, [N/A], [N/A], 6141\n")
    (reading,) = Graphics().read(Context(root=tmp_path))
    assert reading.values == {"card_c": 45, "awake": 1}


@pytest.mark.parametrize("file", graphics.IDLE)
def test_an_intel_chip_is_busy_for_as_long_as_it_did_not_sleep(tmp_path, file):
    write(tmp_path, "sys/class/drm/card1/device/vendor", "0x8086\n")
    write(tmp_path, f"sys/class/drm/card1/{file}", "5000\n")
    write(tmp_path, "sys/class/drm/card1-DP-1/status", "connected\n")
    check = Graphics()
    check.read(Context(root=tmp_path, now=10))
    write(tmp_path, f"sys/class/drm/card1/{file}", "50000\n")
    (reading,) = check.read(Context(root=tmp_path, now=70))
    assert (reading.subject, reading.values["busy_pct"]) == ("Intel", pytest.approx(25))


def test_a_computer_with_neither_has_no_graphics_reading(tmp_path):
    assert Graphics().read(Context(root=tmp_path)) == []


def test_a_speed_row_without_a_network_says_so(tmp_path):
    with pytest.raises(RuntimeError, match="offline"):
        speed.Speed().read(Context(root=tmp_path))


def test_a_card_without_its_driver_answers_only_to_end_an_alert(tmp_path):
    """No answer at all left an alert about its heat standing for good, and an answer without
    figures showed a card nothing can read as fine."""
    nvidia_card(tmp_path, "Active")
    (tmp_path / "proc/driver/nvidia/gpus/0000:01:00.0/power").unlink()
    assert Graphics().read(Context(root=tmp_path)) == []
    (reading,) = Graphics().read(Context(root=tmp_path, standing={"graphics:NVIDIA": 60.0}))
    assert (reading.subject, reading.values) == ("NVIDIA", {})
