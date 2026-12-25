# Security policy

PhishHawk reads hostile input by design, so bugs in how it handles that input
matter. Thank you for reporting them responsibly.

## Supported versions

| Version | Supported |
|---|---|
| 3.3.x | Yes |
| 3.2.x | Upgrade: 3.3.0 reads the sender from a From line that breaks the address format. Before it, one comma (`PayPal, Service <x@evil.top>`) switched off every sender check |
| 3.1.x | Upgrade to 3.3.0. 3.2.0 no longer offers the addresses and domains that mail services and clouds share among their customers for blocking, where blocking them would block legitimate mail |
| 3.0.x | Upgrade to 3.3.0. 3.1.0 keeps the one-time setup code out of the server's log, where anyone who reads the log could claim a server no one has set up yet |
| 2.2.x | Upgrade to 3.3.0. 3.0.0 stopped an IMAP server that understates a message's size from making `phishhawk imap` read past the limit (#67 in [the security review](docs/SECURITY-REVIEW.md)) |
| 2.1.x | No: upgrade to 3.3.0. 2.2.0 stops `graph` and `gmail` paging for ever when an API keeps offering empty pages, and `scan --json` crashing on a file name that is not UTF-8 (#53 and #57 in [the security review](docs/SECURITY-REVIEW.md)) |
| 2.0.x | No: upgrade to 3.3.0. 2.1.0 fixed two crashes and a hang on hostile mail that 2.0 has (#32, #34 and #52 in [the security review](docs/SECURITY-REVIEW.md)) |
| 1.x | No: upgrade to 3.3.0. 2.0.0 fixed the issues in [the security review](docs/SECURITY-REVIEW.md) |
| Earlier prototypes (`phishtriage`, the single-file extractor) | No |

## Reporting a vulnerability

**Please do not open a public issue.** Report it privately through GitHub:
[Security → Report a vulnerability](https://github.com/vinitrami-Soc/phishhawk/security/advisories/new).

Include:

- what an attacker can do, and under what conditions;
- a minimal reproducer. Build the message synthetically where possible, and never
  send live malware;
- the PhishHawk version (`phishhawk -V`), Python version and operating system.

You should get an acknowledgement within 7 days. Once the issue is confirmed, a
fix will be prepared in a private advisory and released as quickly as the
severity warrants, and you will be credited unless you prefer not to be.

## In scope

- Code execution, file writes or network access triggered by a crafted email or
  attachment.
- Denial of service: a message that makes parsing take far longer than
  linear time, or exhausts memory despite the archive and PDF caps.
- Script execution, network requests or clickable malicious links in the HTML
  report, despite its Content-Security-Policy and escaping.
- Terminal control sequences from a message reaching the analyst's terminal, or
  live links, images or HTML from a message appearing in the Markdown note.
- A way to make PhishHawk trust forged authentication results, or analyse a
  harmless part of a message instead of the phish.
- Formula injection through the CSV export.
- Data leaks: protected domains, message bodies, attachments or recipient
  addresses sent to a third-party service.
- Leaking API keys through output, reports, logs or the cache.

## Out of scope

- A phishing email that PhishHawk does not detect, or a false positive. These
  are detection-quality issues: please open a
  [detection report](https://github.com/vinitrami-Soc/phishhawk/issues/new/choose) instead.
- Vulnerabilities in VirusTotal, urlscan.io, RDAP servers or AbuseIPDB.
- Issues that need an attacker who can already change your PhishHawk
  installation, configuration or environment variables.

## Hardening tips for users

- Keep API keys in environment variables, not on the command line.
- Analyse untrusted mail inside the Docker image, which runs as a non-root user
  and supports `--network none` with a read-only mount.
- Set `PHISHHAWK_TRUSTED_AUTHSERV` to your mail server's authserv-id (for
  example `mx.google.com`), so only its `Authentication-Results` are believed.
- Use `--offline` for mail that must not leave your organisation.
