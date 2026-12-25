"""A From line that breaks the address grammar still names its sender to the
reader. Python's strict parser answers "no address" for all of these, which
switched off every sender check: one comma was a complete bypass."""

import base64
import time

import pytest

from phishhawk.pipeline import triage_bytes


def triage(sender, *headers):
    lines = ["From: " + sender, "To: sam@example.org", "Subject: hello", *headers, "", "hello"]
    return triage_bytes("\n".join(lines).encode(), "x.eml")


@pytest.mark.parametrize("line, display, address", [
    ("PayPal, Service <x@evil.top>", "PayPal, Service", "x@evil.top"),
    ("Fressnapf friends, <service@shop.example>", "Fressnapf friends", "service@shop.example"),
    ("Home Warranty  ,_<a@b.example>", "Home Warranty", "a@b.example"),
    ('"Schoonheden Online"<>69496118<Info@h.example>', "Schoonheden Online", "info@h.example"),
    ("Kyc<real@evil.top>gp@nhs.example", "Kyc", "real@evil.top"),
    ("Keto, <e@n.example.>,\n\t<e@n.example>", "Keto", "e@n.example"),
    ('"Anna@Hofer", <service@shop.example>', "Anna@Hofer", "service@shop.example"),
])
def test_the_sender_is_read_from_a_line_a_strict_parser_rejects(line, display, address):
    a = triage(line)
    assert (a.from_display, a.from_address) == (display, address)
    assert a.from_domain == address.split("@")[1]


def test_a_comma_does_not_switch_off_the_sender_checks():
    labels = [s.label for s in triage("PayPal, Service <x@evil.top>").signals]
    assert any("display name claims 'paypal'" in label for label in labels)
    assert triage("Billing, <x@paypa1.com>").lookalikes
    assert "x@evil.top" in {i["value"] for i in triage("PayPal, Service <x@evil.top>").iocs()}


def test_the_broken_line_is_a_finding_of_its_own():
    broken = [s for s in triage("Prize, jehd <x@shop.example>").signals if "From line" in s.label]
    assert [s.severity for s in broken] == ["medium"]
    for fine in ('"Smith, John" <j@x.example>', "=?UTF-8?Q?M=C3=BCller=2C_Jan?= <j@x.example>", "j@x.example",
                 "John Smith <j@x.example>", "j@x.example (John Smith)"):
        assert not any("From line" in s.label for s in triage(fine).signals), fine


def test_two_senders_are_legal_and_not_a_broken_line():
    a = triage("Ann <ann@shop.example>, bob@shop.example")  # RFC 5322 allows several authors
    assert a.from_address == "ann@shop.example" and a.from_display == "Ann"
    assert not any("From line" in s.label for s in a.signals)


def test_reply_to_is_read_the_same_way():
    a = triage("Ann <ann@shop.example>", "Reply-To: Ann, Sales <x@evil.top>")
    assert a.reply_to_domain == "evil.top"


def test_a_line_with_no_address_stays_empty():
    a = triage("Mail Delivery, System <>")
    assert a.from_address == "" and a.from_display == "Mail Delivery, System"


def test_a_very_long_line_is_read_quickly():
    started = time.perf_counter()
    for line in ("<" * 100_000, "a," * 50_000 + "<x@evil.top>", "<a@" * 40_000):
        triage(line)
    assert time.perf_counter() - started < 5


def test_no_decoration_around_the_address_hides_the_sender():
    """Every way to dress up the line that a mail client still shows as x@evil.top."""
    names = ("PayPal", '"PayPal"', '"PayPal, Inc"', "PayPal, Inc", "PayPal (service)", "Pay: Pal;", "PayPal <>",
             "", "=?UTF-8?Q?PayPal=2C_Inc?=", "PayPal\\", '"PayPal', "PayPal [1]", "a@b.example")
    between = ("", " ", ", ", " ,_", ";", "<>1 ", ",,, ")
    for name in names:
        for gap in between:
            for tail in ("", " ", ",", ", jehd", ";", " x", " <>"):
                line = "%s%s<x@evil.top>%s" % (name, gap, tail)
                assert triage(line).from_domain == "evil.top", line


def encoded(name):
    return "=?UTF-8?B?%s?= <x@shop.example>" % base64.b64encode(name.encode()).decode()


def test_invisible_characters_in_the_name_count_like_those_in_the_subject():
    labels = [s.label for s in triage(encoded("Car\u034fre\u034ffo\u034fur")).signals]
    assert any("invisible characters inside the display name ('Carrefour')" in label for label in labels)
    # the joiners of one family emoji, and of a Persian word, hide nothing
    for name in ("Fam \U0001f468\u200d\U0001f469\u200d\U0001f467\u200d\U0001f466",
                 "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645 \u0645\u06cc\u200c\u0631\u0648\u0645"):
        assert not any("invisible" in s.label for s in triage(encoded(name)).signals)
