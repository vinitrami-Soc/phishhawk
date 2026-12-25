from phishhawk.pipeline import triage_bytes, triage_file

from conftest import build_eml, sample


def labels(a):
    return [s.label for s in a.signals]


def test_classic_phish():
    a = triage_file(sample("sample_phish.eml"))
    assert a.verdict == "LIKELY PHISHING"
    assert {"T1566.002", "T1684.001", "T1036", "T1036.007", "T1583.001"} <= set(a.techniques)
    assert any("homoglyph lookalike of microsoft" in label for label in labels(a))
    assert any("link text/href mismatch" in label for label in labels(a))


def test_benign_mail_is_quiet():
    a = triage_file(sample("sample_benign.eml"))
    assert a.verdict == "NO STRONG INDICATORS"
    assert a.signals == []
    assert a.iocs() == []


def test_bec_with_passing_auth_is_still_caught():
    a = triage_file(sample("sample_bec_smuggling.eml"))
    assert a.auth == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    assert a.verdict == "LIKELY PHISHING"
    assert {"T1027.006", "T1036.008", "T1598.002", "T1036.007"} <= set(a.techniques)
    own = [h for h in a.lookalikes if h.target == "example-corp.co.uk"]
    assert own and own[0].method == "homoglyph"


def test_signals_are_deduplicated():
    a = triage_file(sample("sample_phish.eml"))
    assert len(labels(a)) == len(set(labels(a)))


def test_credential_path_on_a_trusted_domain_is_not_flagged():
    a = triage_bytes(build_eml(text="Sign in at https://login.microsoftonline.com/common/login"))
    assert not any("credential-harvesting" in label for label in labels(a))


def test_rtl_override_filename():
    name = "invoice‮fdp.exe"
    a = triage_bytes(build_eml(attachments=[(b"MZ", "application", "octet-stream", name)]))
    assert "T1036.002" in a.techniques


def test_reply_to_diversion():
    eml = build_eml(headers=[("Reply-To", "ceo.private@proton.me")], sender='"CEO" <ceo@corp.example>')
    a = triage_bytes(eml)
    assert ("high", "Reply-To domain (proton[.]me) differs from From domain (corp[.]example)") in \
        [(s.severity, s.label) for s in a.signals]


def severity_of(a, prefix):
    return [s.severity for s in a.signals if s.label.startswith(prefix)]


def test_a_mailing_list_replying_to_itself_is_not_diversion():
    # Real list mail (SpamAssassin ham): the list sets Reply-To to its own address.
    a = triage_bytes(build_eml(sender='"Tim" <timc@2ubh.example>', headers=[
        ("Reply-To", "forteana@yahoogroups.example"),
        ("Mailing-List", "list forteana@yahoogroups.example; contact forteana-owner@yahoogroups.example")]))
    assert a.mailing_list and a.list_domains == ["yahoogroups.example"]
    assert severity_of(a, "Reply-To goes to the mailing list") == ["low"]
    assert severity_of(a, "Reply-To domain") == []
    assert a.verdict == "NO STRONG INDICATORS"


def test_a_list_elsewhere_or_a_bulk_sender_keeps_reply_to_diversion():
    elsewhere = triage_bytes(build_eml(sender='"News" <news@site.example>', headers=[
        ("Reply-To", "person@other.example"), ("List-Post", "<mailto:list@lists.site.example>")]))
    assert severity_of(elsewhere, "Reply-To domain") == ["medium"]
    # List-Id and Precedence: bulk are set by every bulk-mail service, the ones phishers rent included.
    rented = triage_bytes(build_eml(sender='"Bank" <alerts@bank.example>', headers=[
        ("Reply-To", "help@attacker.example"), ("List-Id", "<123.xt.local>"), ("Precedence", "bulk")]))
    assert not rented.mailing_list
    assert severity_of(rented, "Reply-To domain") == ["high"]


def test_a_missing_authentication_header_is_not_scored():
    a = triage_bytes(build_eml())
    assert a.auth == {}
    assert not any("Authentication" in label for label in labels(a))


def mismatch(a):
    return severity_of(a, "link text/href mismatch")


def test_a_click_tracker_is_a_medium_mismatch_and_counts_once():
    html = "".join('<a href="http://clickthru.tracker.example/c?%d">%s</a> ' % (i, site)
                   for i, site in enumerate(("news.example", "builder.example", "shop.example")))
    a = triage_bytes(build_eml(html=html))
    assert mismatch(a) == ["medium"]


def test_a_mismatch_borrowing_a_brand_or_going_somewhere_suspect_is_high():
    brand = triage_bytes(build_eml(html='<a href="https://secure.pay-help.example/">paypal.com</a>'))
    assert mismatch(brand) == ["high"]
    government = triage_bytes(build_eml(html='<a href="https://x.example/">detran.gov.br</a>'))
    assert mismatch(government) == ["high"]
    suspect = triage_bytes(build_eml(html='<a href="https://pay.example.top/">shop.example</a>'))
    assert mismatch(suspect) == ["high"]


def test_an_address_in_link_text_is_not_a_claimed_website():
    a = triage_bytes(build_eml(
        html='This was sent to <a href="http://lists.example/unsubscribe">you@example-corp.co.uk</a>'))
    assert mismatch(a) == []


def test_iocs_skip_trusted_shorteners_and_freemail_domains():
    a = triage_file(sample("sample_phish.eml"))
    values = {(i["type"], i["value"]) for i in a.iocs()}
    assert ("domain", "micros0ft-verify-support.top") in values
    assert ("url", "https://bit.ly/3xQvErT") in values           # the URL is blockable...
    assert ("domain", "bit.ly") not in values                     # ...the shortener is not
    assert not any("microsoftonline" in v for _, v in values)     # the decoy stays out
    assert ("ipv4", "185.243.115.22") in values
    assert any(t == "sha256" for t, _ in values)


def test_iocs_leave_out_the_address_a_link_only_pretends_to_open():
    # The link text names a real company site and the link goes elsewhere: the
    # named site is the disguise, and blocking it would block the company itself.
    a = triage_bytes(build_eml(html=(
        '<p>Or sign in at https://pay-portal.top/login</p>'
        '<a href="https://payroll-check.top/s">https://hr.northwind-traders.com/payroll</a>')))
    values = {(i["type"], i["value"]) for i in a.iocs()}
    assert ("url", "https://payroll-check.top/s") in values
    assert ("url", "https://pay-portal.top/login") in values  # written out for the reader: kept
    assert not any("northwind-traders" in v for _, v in values)


def test_iocs_leave_out_hosts_that_cannot_exist_on_the_internet():
    a = triage_bytes(build_eml(html=(
        '<a href="https://185.243.115.22/s">Open the statement</a>'
        '<p>Copies: https://files.company-intranet.internal/q3 and http://nas.local/q3</p>')))
    values = {(i["type"], i["value"]) for i in a.iocs()}
    assert ("url", "https://185.243.115.22/s") in values
    assert not any(".internal" in v or ".local" in v for _, v in values)


def test_a_message_without_links_is_judged_on_its_words():
    # No link and no attachment is as common in legitimate mail as in phishing,
    # so that alone is not scored; the payment request still is.
    a = triage_bytes(build_eml(text="Can you process a wire transfer today? Reply asap."))
    assert not any("possible BEC" in label for label in labels(a))
    assert any(label.startswith("payment lure wording") for label in labels(a))


def test_a_return_path_elsewhere_is_not_scored():
    a = triage_bytes(build_eml(sender="news@shop.example", headers=[("Return-Path", "<bounce@esp.example>")]))
    assert a.return_path_domain == "esp.example"
    assert not any("Return-Path" in label for label in labels(a))


def test_iocs_leave_out_the_mail_service_a_phish_was_sent_through():
    # A phish sent through a bulk-mail service: its bounce domain and its
    # unsubscribe tracker are the service's, shared with every customer.
    # Blocking them would block legitimate mail; the phishing link is blocked.
    a = triage_bytes(build_eml(
        subject="Keep your cover active - renew online",
        sender='"TVLicensing" <donotreply-tvlicensing-support@inside.crevax-mail.top>',
        html='<p>Your licence expires today.</p><a href="https://renew-licence.top/pay">Pay Now</a>',
        headers=[("Return-Path", "<bounces+user=example-corp.co.uk@phx1.rp.oracleemaildelivery.com>"),
                 ("List-Unsubscribe", "<https://cell0.track.email.us-phoenix-1.oci.oraclecloud.com/20221014/"
                                      "track/unsubscribe?V=20&H=AAGZLwZVm1LJ>")]))
    assert a.verdict != "NO STRONG INDICATORS"
    values = {(i["type"], i["value"]) for i in a.iocs()}
    assert ("url", "https://renew-licence.top/pay") in values
    assert ("domain", "inside.crevax-mail.top") in values
    assert not any("oracleemaildelivery" in v or "oraclecloud" in v for _, v in values)


def _sent_through(ip, helo, mailfrom, own="crevax-mail.top"):
    return triage_bytes(build_eml(
        subject="Keep your cover active - renew online",
        sender='"TVLicensing" <donotreply-tvlicensing-support@inside.%s>' % own,
        html='<p>Your licence expires today.</p><a href="https://renew-licence.top/pay">Pay Now</a>',
        headers=[("Authentication-Results",
                  "mx.google.com; spf=pass (google.com: domain of %s designates %s as permitted sender) "
                  "smtp.mailfrom=%s; dkim=pass header.i=@inside.%s" % (mailfrom, ip, mailfrom, own)),
                 ("Received", "from %s (%s. [%s]) by mx.google.com with ESMTPS id x1; Tue, 03 Nov 2026 01:20:08 "
                  "-0800" % (helo, helo, ip))]))


def test_the_sending_ip_of_a_shared_mail_service_is_not_offered_for_blocking():
    # SPF passed for the service's own bounce domain from this address: the
    # address is the service's, and blocking it blocks all its customers.
    a = _sent_through("192.29.103.188", "aib29ajc188.phx1.oracleemaildelivery.com",
                      "bounces@phx1.rp.oracleemaildelivery.com")
    assert a.originating_ip == "192.29.103.188" and a.verdict != "NO STRONG INDICATORS"
    values = {(i["type"], i["value"]) for i in a.iocs()}
    assert ("url", "https://renew-licence.top/pay") in values
    assert not any(t == "ipv4" for t, _ in values)


def test_a_free_mail_provider_s_sending_ip_is_not_offered_for_blocking():
    a = _sent_through("209.85.220.65", "mail-sor-f65.google.com", "talent.4471@gmail.com")
    assert a.originating_ip == "209.85.220.65"
    assert not any(i["type"] == "ipv4" for i in a.iocs())


def test_a_phish_s_own_server_is_still_offered_for_blocking():
    a = _sent_through("185.243.115.22", "mail.crevax-mail.top", "bounce@crevax-mail.top")
    assert ("ipv4", "185.243.115.22") in {(i["type"], i["value"]) for i in a.iocs()}


def test_a_helo_name_alone_does_not_make_an_address_a_mail_service_s():
    # Anyone can say "mail-sor-f65.google.com" when connecting; only SPF passing
    # for the service's domain from that address says it is the service's.
    a = _sent_through("185.243.115.22", "mail-sor-f65.google.com", "bounce@crevax-mail.top")
    assert ("ipv4", "185.243.115.22") in {(i["type"], i["value"]) for i in a.iocs()}
