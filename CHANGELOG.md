# Changelog

All notable changes to PhishHawk are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[semantic versioning](https://semver.org/): the command line, the exit codes and
the JSON and STIX output are the public interface.

## [Unreleased]

### Added

- **Attacks where the link is real.** A message that asks the reader to enter
  a device code at Microsoft's, Google's or GitHub's own page, to approve an
  app that can read their mail and files, or to paste a command into Windows
  Run or a terminal (ClickFix) scored 0: every link in it is genuine. The
  request itself is now read, in the message and in HTML attachments, and
  the code or app ID is quoted for the sign-in log. `redirect_uri` in a
  sign-in link is followed and checked like any other link.
- The next steps fit those attacks. They no longer send an analyst to
  detonate a genuine Microsoft page in a sandbox, and say what a password
  reset does not undo: sessions, registered devices, approved apps and a
  command that already ran. The web app's plain-words view tells a person who
  already did it what to do.
- A new signal family, `access`, in the JSON report and its schema.

### Security

- Minimum versions raised so pip can no longer keep or choose a release with
  published advisories: `requests` 2.33, `cryptography` 50.0,
  `python-multipart` 0.0.31 and Pillow 13.0. A fresh install already got
  safe releases; an existing environment could keep old ones.
- Python 3.10 is no longer supported. It reached end of life in October 2026,
  and on 3.10 pip can only install Pillow 12.3, which has 42 published
  advisories (Pillow 13 needs 3.11). CI now tests Python 3.11 to 3.14, and
  both Docker images are built on `python:3.13-slim`.

### Changed

- The web app's analysis page answers first. The findings and, beside them,
  the recommended actions come right after the verdict, the five most serious
  findings before a "Show all"; "Was this verdict right?" is asked after the
  evidence, and the report ID, SHA-256, submitter and limitations come last.
  The first finding was 1,117 pixels down on a 900-pixel laptop screen and
  1,573 on an 844-pixel phone; it is now on the first screen of both.

- ATT&CK mapping moved to Enterprise release 20. MITRE revoked T1656
  Impersonation in April 2026 in favour of **T1684.001** and replaced the
  Defense Evasion tactic with **Stealth** and **Defense Impairment**; every
  report, STIX and MISP export and `phishhawk techniques` still used the old
  ones. A rule or dashboard that matches `T1656` in PhishHawk's output needs
  the new ID. `python tools/check_attack.py` compares the mapping with
  MITRE's current release, so the next change is one command to find.

- The Help page's title, in the browser tab and for search engines, is
  "How to check an email for phishing (.eml) · PhishHawk" instead of
  "Help · PhishHawk": the page answers that search, and the title now says
  so. The server's title for the page changes with it, so the two stay
  equal. The page's heading and text are unchanged.

### Fixed

- **A comma in the From line no longer hides the sender.** For
  `PayPal, Service <x@evil.top>` Python's strict address parser answers "no
  address", and every sender check was skipped without a word: lookalikes,
  brand names, Reply-To, the block list, domain age and the sender's
  indicators. 513 of the 2,500 tuning phishing emails are written this way,
  and none of the 2,625 legitimate ones. The address a mail client shows is
  now read, also from half-closed quotes, `<>` decoys and trailing junk, and
  the broken line is a medium signal of its own. Of the 5,714 held-out
  phishing emails, 1,155 are written this way: 58.8% of the set is now called
  likely phishing instead of 47.7%, and 82.5% flagged instead of 81.4%. No
  verdict changed on the 5,945 held-out legitimate emails.
- Invisible characters count in the display name as they do in the subject,
  and the joiners inside one emoji or a Persian word no longer count.
- `docs/api/openapi.json` marks uploads `"format": "binary"` beside their
  `contentMediaType`, and the document no longer depends on which FastAPI
  release is installed. FastAPI 0.165.1 began writing the mark and earlier
  releases did not, so the published document matched the routes on
  Python 3.10 and failed the check on 3.11 and later.

- Opening the site no longer flashes three half-made screens before the
  product page: the page's summary for search engines in plain unstyled
  text, then "Checking your session", then grey placeholder boxes. The
  summary is inside `<noscript>`, read by whatever does not run the page's
  script and never painted by a browser that does; the session check shows
  plain background, announced only to screen readers; and the product page
  keeps its screen-tall space while its code loads, without boxes it does
  not have.

- The report pictures on the product and sign-in pages and in the README
  show the current report, labelled 3.2.0. They were taken from 2.2.0 and
  still showed that version. All are new screenshots from
  `tools/make_report_shots.py`; the site's are the same pictures as lossless
  WebP.

- The product page quotes 3.2's evaluation: 81.4% of 5,714 held-out phishing
  emails flagged and 47.8% called likely phishing, 45 of 5,945 legitimate
  emails flagged, a median of 6 ms a message, measured with the 3.2 engine. It
  quoted 2.2's. A frontend test now checks the page against
  `eval/results.json`, so a new evaluation cannot leave it behind.

- The terminal report wraps its next step, and with `--verbose` every
  recommended action, inside its 74-column frame, each action's own lines
  indented two more than the next one's first. 3.2's first action, "Search
  every mailbox for copies ...", is 156 characters and ran past the edge of
  a narrow terminal on one line. The README's demo image, recorded again
  with `tools/make_demo.py`, shows 3.2's output at the width it had.

### Changed

- The README's headline numbers, charts and evaluation table, and
  `eval/results.json`, are 3.2's: 81.4% of the 5,714 held-out phishing emails
  flagged and 47.8% called likely phishing, 45 of the 5,945 held-out
  legitimate emails flagged, and 1,200 tests. They showed 2.2's. The two
  200-message samples of the first evaluation cannot be rebuilt from the
  pinned split, so they keep their 2.2 results in `eval/results.json` and
  leave the README's table and chart.
- The README's banner, recorded from a real run by `tools/make_demo.py`, shows
  3.2.0 and the `sandbox` and `server` commands. It showed 2.2.0.

## [3.2.0] - 2026-11-06

PhishHawk now asks DNS whether the sender's domain exists and can receive
mail, says who holds the originating IP, and reads domains written in the
text without a link. It flags a web page kept on cloud storage, a job offered
from a free-mail address, and short sign-in words in a link; the held-out
evaluation in `eval/README.md` gives the effect. Indicators to block no longer
include addresses and domains that mail services and clouds share among their
customers. The command line can submit sandbox packs to a self-hosted CAPE and
sign in to Microsoft Graph with a device code. Existing commands, options and
exit codes are unchanged.

### Added

- `PHISHHAWK_OPERATOR_HOSTING` says where a server runs, such as "a cloud
  server in London, behind Cloudflare", and the privacy page shows it, so the
  people who use a PhishHawk someone else runs know where their mail goes.
  `deploy/setup.sh` asks for it.

- A link to a web page kept on cloud storage, an `.html`, `.htm`, `.svg` or
  similar file in a storage bucket, is flagged as a medium signal: a bucket
  holds files, and a page there is one someone uploaded, the commonest way to
  put up a phishing page without a website. Object storage at Oracle Cloud,
  DigitalOcean Spaces, Backblaze B2, Wasabi, Linode, IBM Cloud, Alibaba Cloud,
  Supabase and bucket names on Google Cloud Storage is now recognised as well
  as Amazon S3 and Azure; a TV Licensing phish's "Pay Now" button on Oracle
  Cloud storage was not flagged. On the tuning sets 32 phishing messages move
  from SUSPICIOUS to LIKELY PHISHING and 5 more are flagged; no legitimate
  message changed, though those sets are from before cloud storage was common.

- A job offered from a personal free-mail address is a medium signal,
  "recruitment-scam pattern", and job-offer wording ("recruitment
  opportunity", "talent partner", "send your CV" ...) is a lure category. A
  recruitment scam opens with nothing to click and springs its trap after the
  reply: a reported one, from a numbered Gmail address with no subject, was
  NO STRONG INDICATORS with a score of 0 and is now SUSPICIOUS. A recruiter
  writing from a company's own domain does not get the pattern. The tuning
  sets hold no recruitment scams; four legitimate messages there gained a
  low job-wording signal and none changed verdict.
- 163.com, 126.com, yeah.net, QQ, Foxmail, Sina, Naver, Daum, Hanmail,
  web.de, Libero, Seznam, Rambler and Mail.ru's inbox.ru, bk.ru and list.ru
  are known as free mail.

- RDAP now also says who holds the originating IP (network, holder,
  country: "Oracle Corporation, US, network 192.29.0.0/16"), shown beside
  the address in every report and as `ip_owner` in JSON. It needs no key and
  is part of the RDAP provider, so it is off with `--no-rdap` or offline.
- Domains written in the text without a link, such as a website in a
  signature, are collected (`named_domains`, at most five) and their age is
  looked up over RDAP. One registered under 30 days ago is a medium signal,
  under 90 days low: named, not linked or sending, it is weaker evidence
  than a new sender domain. A recruitment scam's signature named a website
  registered weeks before; offline it is listed, not scored.

- `phishhawk sandbox submit --cape URL PACK.zip ...` sends the packs written
  with `--sandbox` to a self-hosted CAPE sandbox through its REST API
  (`POST /apiv2/tasks/create/file/`, with the option `password=infected`) and
  prints the task ids. The token comes from `PHISHHAWK_CAPE_TOKEN` and is
  sent only over HTTPS or to a local or private address.
- `phishhawk graph --sign-in` signs in to Microsoft Graph with the device
  code flow: a code to enter in a browser on any device, a token kept in
  memory for that run only. It needs the client id of an app registration of
  your own (`--client-id` or `PHISHHAWK_GRAPH_CLIENT_ID`) and takes
  `--tenant`.

- A DNS provider: whether the sender's domain exists and can receive mail,
  asked of Cloudflare's resolver (1.1.1.1) over DNS over HTTPS. A sender
  domain that does not exist is a medium signal; one with neither an MX nor
  an A record, which cannot receive a reply, is low. Only the sender's
  domain is sent, never for free mail, brands or your own domains. Turn it
  on in Settings ("DNS") or skip it with `--no-dns`; the product and privacy
  pages list it with the other providers. Settings now calls RDAP "RDAP
  (domain age, IP holder)".

### Changed

- `deploy/update.sh` removes the untagged images each build leaves behind
  (`docker image prune`), which otherwise fill a small server's disk one
  deploy at a time, and ends by printing the commit deployed and the disk
  space left.
- `eval/README.md` has the held-out results of the detection changes in this
  release, scored once after tuning: of 5,714 held-out phishing emails from
  2022 to 2026, 81.4% are flagged (was 81.3%) and 47.8% called likely
  phishing (was 46.9%); of 5,945 held-out legitimate emails, 45 are flagged
  (was 46).
- The advice for a message with nothing to click or open (no link, no file,
  no QR code; images and header links aside) is about replying, not
  clicking. With no warning sign it no longer says "close as benign" without
  more: it says such a message can only do harm through a reply, so a request
  for money, documents or personal details is confirmed through another
  channel first. A suspicious one is no longer sent to a sandbox with nothing
  to detonate: the advice is not to reply, call or send anything until the
  sender is confirmed, to quarantine it and to search for copies.
- The simple view says not to reply, too: "Don't click links, open
  attachments or reply yet" for a suspicious message, and the wording reason
  now names a reply with your details, since a scam with nothing to click is
  answered by a reply.

### Fixed

- The originating IP is no longer offered for blocking when it is a shared
  mail service's: when the receiving server's SPF check passed for Gmail,
  Outlook, Oracle Email Delivery, SendGrid or another such service's domain
  from that very address. A TV Licensing phish sent through Oracle Email
  Delivery listed Oracle's server, and a recruitment scam from Gmail listed
  Google's; blocking either would block every other customer's mail. A HELO
  name alone does not count: anyone can claim to be mail-sor-f65.google.com.
- RDAP no longer looks up the domains of shared mail services and clouds
  (oracleemaildelivery.com, oraclecloud.com and the like): their age says
  nothing about the phish.
- The HTML report's reason for a wording finding now names a reply with the
  reader's details, not only signing in, paying or hurrying: a recruitment
  scam's trap is the reply.
- The product, sign-in, help and privacy pages no longer say more than is
  true. They said mail is analysed "on a server your organisation runs" and
  "not in someone else's cloud", which is not so for anyone using a PhishHawk
  someone else runs; that there is no sign-up and no password reset by email,
  though both exist; that everyone who can sign in sees every analysis, though
  each workspace sees only its own; and that every action is audited, though
  reading an analysis is not. The privacy page now also says that email for
  address confirmation and password reset goes out through the operator's mail
  provider, that a network in front of the server, such as Cloudflare, may set
  cookies of its own, and its terms fit someone checking their own mail.
- The product, privacy and help pages no longer jump as they load: the footer
  showed under the loading placeholder and was then pushed away. PageSpeed
  measured a layout shift of 0.35; Chromium now measures none.
- The "Sign in" button's liquid metal effect no longer runs where WebGL is
  drawn by the processor (SwiftShader, llvmpipe), such as a computer or
  virtual desktop without a graphics card; the button is drawn still there.
  Each frame blocked the page: PageSpeed measured 11 to 27 seconds of blocking
  time on the product page.
- The originating IP is no longer read out of other numbers in a Received
  header. A mail server's version, "8.1.0.1.20240909", gave a TV Licensing
  phish the originating IP 8.1.0.1, and the time inside a Google SMTP id
  ("...2023.09.17.18.25.00") gave five of the 2,500 phishing tuning messages
  addresses such as 09.17.18.25. A dotted number that is part of a longer one
  is no longer taken for an address.
- Short sign-in words in a link ("sso", "mfa", "otp", "owa", "o365") count
  only as a word of their own, or numbered as a kit numbers its pages
  ("otp1.php"), not inside a click tracker's random token. A Transport for
  London newsletter got "credential-harvesting path" from "sso" and "mfa" in
  its tracking codes. On the tuning sets 31 phishing messages lost a signal
  that fired by chance, which moved three verdicts down (two out of
  SUSPICIOUS); no legitimate message changed verdict.
- Indicators to block no longer include the bounce domain or the unsubscribe
  link of a mail service the phish was sent through (Oracle Email Delivery,
  SendGrid, Mailgun, Mailchimp and others), nor any domain of those services
  or of Oracle Cloud: they are shared by every customer, and blocking them
  would block legitimate mail. The phish's own links stay blockable one by
  one.

## [3.1.0] - 2026-10-26

PhishHawk now speaks plainly to someone checking their own mail: an
individual account sees the verdict in plain words, why, and what to do, with
a guide to getting the email out of Gmail, Outlook or Apple Mail, and a switch
back to the full technical pages. A public server can let search engines find
its product, privacy and help pages, each with its own title, description and
link preview, and a sitemap. The setup code no longer goes to the server's
log. The command line, its options and its exit codes are unchanged.

### Added

- **A simple view for someone checking their own mail.** An individual
  account's analysis page shows the verdict in plain words, up to three
  reasons and what to do now, including what to do after clicking a link or
  sharing card details. Its upload page explains how to get the email out of
  Gmail, Outlook or Apple Mail. Its top bar has "Check an email" and "My
  emails", without Campaigns, Audit and the admin pages. "Show technical
  details" brings back the full pages and the full top bar while the tab is
  open. Organization accounts are unchanged.
- **Search engines can find a public PhishHawk.** With
  `PHISHHAWK_INDEX_PUBLIC_PAGES=true`, the site's own address is the product
  page for a visitor without a session, and the product, privacy and help
  pages are sent with their own title, description, canonical address and
  link preview, plus a schema.org `WebSite` block with the site's name and a
  summary of the product page in the HTML itself. `robots.txt` lets search
  engines fetch those pages, their files and the answers they read before
  sign-in, so a search engine that draws a page sees the page and not an
  error. With `PHISHHAWK_PUBLIC_URL` set, `/sitemap.xml` lists them, and
  `robots.txt` names it and lets search engines fetch it. The link-preview image
  is `frontend/public/brand/og-image.png` (`tools/make_og_image.py`). Every
  other page and answer stays out of search engines, and with the setting off
  nothing changes.
- **The Help page shows how to download an email as .eml** from Gmail, Outlook
  and Apple Mail, and what to do on a phone. Its sign-in answer now mentions
  Forgot password?, which a server that sends email offers.
- `/robots.txt`, `/sitemap.xml` and `/healthz` answer HEAD as well as GET:
  uptime monitors and some crawlers ask with HEAD.

### Changed

- The server does not start when `PHISHHAWK_PUBLIC_URL` is anything but the
  site's address, such as `https://phishhawk.example.org` (a missing
  `https://`, a path or a login), and says so: links in mail, the sitemap and
  the public pages' addresses are built from it.

### Security

- The server no longer writes the one-time setup code to its log. Logs are
  often copied to other systems, and whoever enters the code first owns the
  server. At start, a server no one has an account on now says to run
  `phishhawk server setup-code`, which prints the code on the operator's own
  terminal. Docker installs already used that command.

## [3.0.0] - 2026-10-25

PhishHawk is now a web app as well as a command line: the same engine behind
a browser and a REST API, for a SOC team on a server it controls. Analysts
submit reported mail by upload, by paste or from a read-only report mailbox
(IMAP, Microsoft 365 or Gmail), and every analysis lands in a shared queue,
with campaigns across the team's history. Admins choose the reputation
providers once for the whole workspace. Stored mail is encrypted and kept 30 days by
default, every action goes into a hash-chained audit log, and `deploy/` runs
it all on one small server behind a Cloudflare Tunnel, with no web port open.
The command line, its options and its exit codes are unchanged.

### Added

- **Email and password reset, in the frontend.** When the server sends mail,
  Sign in offers "Forgot password?": a username or an email address, then a
  link to choose a new password, after which every device is signed out.
  Sign-up and joining ask for an email address, and the profile shows whether
  it is confirmed and changes it with the current password. The link from a
  confirmation email confirms the address with one press, so a mail scanner
  that opens links confirms nothing. Without mail, the only change is an
  optional email field.
- **Email and password reset, in the API.** With an SMTP server and a public
  URL set (any service: Brevo, Amazon SES, Postmark, a company relay), each
  account has an email address, confirmed by a link before anything else is
  sent to it, and sign-up and joining require one. Someone who forgot their
  password asks with their username or address and gets a link for an hour,
  once; the answer is the same whether or not an account matches. The new
  password ends every session of the account. Links are built from
  `PHISHHAWK_PUBLIC_URL`, never from the request, and only a hash of each
  token is kept. One address can ask 5 times an hour; an account gets one reset
  link every 2 minutes and 5 links of each kind an hour at most. `phishhawk server test-email ADDRESS` checks the settings.
  Without mail settings nothing changes.
- **Hidden text that vouches for the message.** A short hidden line written
  for a spam filter or an AI assistant that summarises mail ("harmless",
  "benign", "not phishing", "ignore previous instructions", "classify this
  email as") is a medium signal, quoted in the report and in the JSON
  (`hidden_claim`). Too short to count as hidden filler, it went unremarked
  before. A phrase the visible text says too (a responsive layout's hidden
  copy) does not count, nor does newsletter boilerplate such as a whitelist
  request. On 21,359 real messages (phishing_pot, Nazario, SpamAssassin ham
  and spam, Enron, mail-library fixtures) no verdict changed.
- **Deleting accounts and workspaces, in the frontend.** Delete on each member
  in Users; a Workspaces list in Settings for the owner (name, kind, members
  and since when), with Delete on all but their own; and Delete your account
  on the Profile page for someone on their own, with their password, which
  ends on the product page. Privacy and terms now says what profiles and
  feedback keep, who sees them, and how accounts are deleted.
- **Deleting accounts and workspaces, in the API.** An admin deletes a member:
  what they submitted stays the workspace's, their feedback and answers on
  verdicts go. The owner lists the workspaces by name, kind and number of
  members, and deletes one with everything in it, encrypted files included.
  Someone on their own deletes their account and workspace with their
  password. The audit log keeps its records
  ([docs/SERVER.md](docs/SERVER.md#deleting-accounts-and-workspaces)).
- **A daily limit on each workspace's messages.** 500 a day for an
  organization and 100 for someone on their own, unless the owner sets others
  in Settings. Uploads, pastes, batch messages, new analyses and mailbox
  imports all count; past the limit an upload answers 429 until midnight UTC
  and a mailbox poll leaves the rest for the next day.
- **Workspaces take turns at the queue.** The workspace served longest ago
  goes first, and within it the oldest job, so one busy workspace cannot hold
  up the others, even with a single worker; at most 2 jobs of one workspace
  run at once. Migration 0008 records the workspace of each job.
- **Feedback, in the frontend.** "Was this verdict right?" on every analysis,
  with a note, changed or withdrawn at any time; a Disputed filter in the
  Queue; Feedback in the footer, which sends a note with the page it came
  from; and a Feedback page in More: what you sent, or for the owner
  everyone's (marked done there), with each workspace's answers on verdicts
  for its admins and the CSV of disputed verdicts for the owner.
- **Feedback, in the API.** Anyone signed in sends the server's owner a bug,
  an idea, a question or anything else, with the page it came from (10 an hour
  at most); the owner reads all of it and marks it done. On any analysis, each
  person answers "Was this verdict right?" (right, missed or false alarm, with
  an optional note) and can change it. The Queue gains a Disputed filter
  (`?disputed=true`), admins a summary of their workspace's answers, and the
  owner a CSV of every workspace's disputed verdicts without messages, notes
  or people. Migration 0007 adds the two tables
  ([docs/SERVER.md](docs/SERVER.md#feedback)).
- **A short setup after sign-up.** The console opens it once (`/app/welcome`)
  for an account made by setup, sign-up or an invitation. An organization's
  admin invites the team with links, connects a report mailbox and chooses
  reputation providers; someone on their own chooses providers; everyone gets
  a five-card tour of Triage, the Queue, an analysis, Campaigns and Audit.
  Every step can be skipped, and so can all of it. Migration 0006 adds
  `users.onboarded_at`; accounts an upgraded server already has count as set
  up. `GET /api/v1/session` says `onboarded`, and `POST /api/v1/me/onboarded`
  ends it.
- **Setup, sign-up, invitations and profiles in the frontend.** `/app/setup`,
  `/app/signup` (Just me or My organization), `/app/join/{token}` and
  `/app/profile`; Invite and pending invitations on Users, for an
  organization's admins; Sign-up in Settings for the owner. A refusal is shown
  next to the field it names. Sign in and the product page offer Create
  account only while sign-up is open.
- **Setup, sign-up, invitations and profiles in the web app.** A new server
  prints a one-time setup code (also `phishhawk server setup-code`); at
  `/setup` the owner makes their account and organization with it. While the
  owner allows it, anyone can create an account: **Just me** (an individual
  workspace) or **My organization** (they are its admin), with their name,
  location, organization and job title. Sign-up is off after an upgrade, and
  limited to 3 an hour from one address and 100 a day for the server. An
  organization's admin invites the team with one-use links that last 7 days
  and can be withdrawn. Everyone edits their profile at `/profile`, and
  changes their password with the current one. The owner sets sign-up and the
  server's limits in `/api/v1/server-settings`. Migration 0005 adds the
  profile fields and the invitations
  ([docs/SERVER.md](docs/SERVER.md#setup-and-sign-up)).
- **Workspaces in the web app.** Everything the web app keeps belongs to a
  workspace (an organization, or one person): messages, analyses, batches,
  campaigns, mailboxes, users, tokens, settings, provider keys and their lookup
  cache, and audit records. No workspace reads or changes another's: a row of
  another workspace answers 404, as one that does not exist, and a test walks
  every route that names a row to keep it so. The upload and batch limits
  belong to the server's owner (its first admin). An upgraded server keeps all
  its data in "Default organization" and works as before; its audit log still
  verifies. `GET /api/v1/session` also says `owner` and `workspace`. Sign-up
  and invitations follow in the next release
  ([docs/SERVER.md](docs/SERVER.md#workspaces)).
- **A product page in the web app.** Signed out, `/app/` now explains
  PhishHawk before asking anyone to sign in: an example analysis that runs as
  you watch, how it works, what it checks in each part of a message (with
  findings in the engine's own words), what every analysis gives back, the
  held-out results, the four verdicts, the ways to use it, how it handles
  sensitive mail, and common questions. Sign in is at the top; signing out
  comes back to it, and signed in it stays at `/app/about`. Help and Privacy
  share its top bar and its footer. It follows the light and dark themes and
  stands still for people who ask for less motion.
- **Mailbox import in the web app.** An admin connects a report mailbox over
  IMAP, through Microsoft Graph or through the Gmail API, read-only (EXAMINE
  and BODY.PEEK; GET requests after one token request). The worker polls it
  every few minutes; each new message is analysed as an upload is, and none is
  imported twice (by provider ID, SHA-256 and Message-ID). A failed poll shows
  a reason without the credential, is audited, and backs off up to an hour.
  Credentials are stored encrypted and never shown again. Setup for each kind:
  [docs/SERVER.md](docs/SERVER.md#mailboxes). The frontend has a Mailboxes
  screen for admins, and "Mailbox" among the queue's sources.
- **Batches in the web app.** Several files, an .mbox or a .zip are one batch:
  each message is analysed on its own, the batch page follows them, and when the
  last is done the batch gets combined reports in every format, as one run of
  the CLI over them all would write. An .mbox is split exactly as the CLI reads
  it; a .zip never inflates past the limits, and no name from it is ever used.
- **Campaigns in the web app.** After each analysis the messages of the last 90
  days are grouped as `phishhawk campaign` groups them, from the summary kept
  for each message, so a campaign outlives its messages' content. The subject
  and display name are shown while a message's content is kept, "same subject"
  after that. For 500 bundled and synthetic messages the campaigns are exactly
  the CLI's.
- **Postgres and several workers.** `PHISHHAWK_DATABASE_URL=postgresql://...`
  (the `postgres` extra, in the Docker image too) lets several
  `phishhawk server worker` processes share the queue.
- **The queue's filters**: source, who submitted it, and the days between.
- The frontend at `/app/` has all three: several files at once open the batch
  page, Campaigns is in the top bar, and the queue has the new filters.
- `campaign.correlate_records()`: `correlate()` on stored records instead of
  analyses. The CLI's output is unchanged.

- **The web app's own frontend.** The browser app built in Google AI Studio
  is in `frontend/` and the Docker image serves it at `/app/`; the server's
  address opens it, and the built-in pages stay as the backup and admin
  interface. Triage, the queue, analyses with the sandboxed report and files,
  audit, health, settings, users and tokens, light and dark themes, privacy
  and help pages, from 320 px phones to desktops. CI runs its tests, builds it
  and drives it in Chromium against a real server
  ([docs/FRONTEND.md](docs/FRONTEND.md)).
- **Web app, milestone 1 (preview).** `pip install "phishhawk[server]"` adds
  `phishhawk server`: a web app and API for a small team on one machine. Log
  in, upload or paste a reported message, see the verdict and the full HTML
  report (sandboxed), and download all six formats and the manifest. Admin
  and analyst roles, API tokens scoped to read or submit, provider settings
  with encrypted keys (all off by default), AES-256-GCM encryption of every
  stored message and report, 30-day retention with hold and deletion, a
  hash-chained audit log with `phishhawk server audit verify`, key rotation,
  `/healthz`, and a Docker image with a Compose file. A frontend of your own
(for example from Google AI Studio) can be served from the same server at
`/app/` ([docs/FRONTEND.md](docs/FRONTEND.md)). The command line is
  unchanged; the base install still needs only `requests`. See
  [docs/SERVER.md](docs/SERVER.md).
- **HTML report: decisions first.** Each message opens with section links
  (plain anchors, no script), the verdict and why, whether the analysis was
  complete, whether reputation was checked and whether custody was
  recorded, and the top three findings, each with why it matters, beside
  the recommended actions. The evidence follows in its own sections:
  Message; Authentication, with each SPF, DKIM and DMARC check, its result,
  domain and alignment, and where the results were read; Findings, with a
  "Why it matters" column; URLs; Files, shown even when there are none;
  ATT&CK; Reputation and enrichment; Evidence and provenance (the SHA-256,
  the custody record, and that this report does not verify the chain); and
  Limitations. The footer says the report is an investigation aid that may
  hold sensitive content. Still no script and no network access.
- **HTML report: the analyst's working view.** The recommended actions are a
  checklist the analyst can tick off (no script; nothing is saved or sent).
  "How this score was calculated" lists every signal with the points it
  added, shows which low signals did not count (same kind, or past the cap
  of 3) and names the verdict rule. Each finding says what to check next.
  Each URL is a card: where it was found, its domain, VirusTotal and
  urlscan.io, domain age, redirect and link wrapper. A lookalike is shown
  beside the domain it imitates, with the changed characters marked when
  one was swapped, and the reminder that a lookalike is not proof. ATT&CK
  groups the techniques under their tactic and shows all 14 tactics as
  observed, not observed or not assessed (what happens after delivery, such
  as persistence, cannot be seen in a message). Links to VirusTotal and
  MITRE say that they open in a new tab.
- **HTML report: phones, tablets and paper.** The section links keep the
  verdict and score in sight while scrolling; on screens up to 900 px wide
  they fold into a "Sections" menu (`<details>`, no script). On a tablet
  the score ring and its legend sit side by side. Every control is at
  least 24 px tall, and 40 to 44 px on touch screens. Each printed page's
  footer carries the verdict, the risk score, when the report was made and
  the page number, and cards, findings and list items no longer split
  across a page break. Checked at 320, 375, 768, 1024 and 1440 px: no
  sideways scrolling.
- **HTML report: accessibility.** A skip link leads to the verdict. The page
  has one `h1` (a batch gets its own, and each message's headings move down
  a level), headings never skip a level, every section is a named region,
  every table has a caption, and lists styled without bullets keep their
  list semantics. Focus is always visible and is kept clear of the sticky
  bar. A lookalike's changed characters are also said in words for screen
  readers. Text dimmed with opacity is gone. A test checks every text
  colour against its background in both themes for WCAG AA (4.5:1), and
  that no id repeats. Checked in Chromium: 40 presses of Tab, each with a
  visible focus ring; the accessibility tree has one level-1 heading, a
  banner, main, navigation and contentinfo, and 14 named regions; forced
  colours and greyscale keep every meaning.
- **HTML report: security tests.** A message with a markup payload in
  every field a sender controls (subject, display names, Reply-To,
  Return-Path, To, Message-ID, Received, the Authentication-Results server
  name, attachment names, a calendar invitation, link text, and
  `javascript:`, `data:` and `vbscript:` links) is rendered and checked
  against an allowlist: only the report's own tags, no event-handler or
  loading attribute, links only to the report's sections, MITRE and
  VirusTotal, and nothing loaded from the network. The Markdown note keeps
  such text inside code spans. The Content-Security-Policy adds
  `base-uri 'none'` and `form-action 'none'`. In Chromium, a script, an
  inline handler and a remote image smuggled into the page past escaping
  were all stopped by the policy. No escaping bug was found.
- **Exports: one report ID, safe file names and a manifest.** Every format
  carries the same report ID, `PH-` and the first 16 hex digits of the
  message's SHA-256 (`report_id` in JSON; in the HTML and Markdown headers).
  A folder given to a report option (an existing one, or a path ending in
  `/`, which is created) gets a file name built from hashes alone, such as
  `phishhawk-report-372d0d6e533b-20261006.html`, so nothing from the message
  reaches the disk; several messages get `phishhawk-batch-` and a hash of
  all of theirs. `--manifest PATH` writes a JSON list of the messages and of
  every report file written, with its size and SHA-256, so a copy passed
  along can be checked. Each file written is announced with its size and
  SHA-256. The HTML report lists the other files of the same run in a
  "Report files" panel, linked when they sit in the same folder, and says
  in its top bar that it is an offline report. Still no script: the files
  are written by the command, not by the page.
- **JSON:** `analysis_status` (`complete` or `incomplete` with the reasons;
  reputation `checked`, `partially checked` or `not checked`),
  `limitations[]`, and `auth_header`, `auth_receiver` and `auth_pinned`
  (where the authentication results were read, and whether
  `--trusted-authserv` named the server). No field was removed or renamed.
  The Markdown report shows the analysis and reputation status and the
  limitations too.

### Changed

- Analysis children fork from a process that already holds the engine: about
  0.07 s per message instead of 0.6, with the same limits: 500 messages,
  their combined reports and campaigns took 44 s on a four-core machine.
- **Recommended actions no longer read as automatic.** "Purge the message
  from every mailbox" is now "Search every mailbox for copies ... then
  remove confirmed copies through your approved workflow", and indicators
  are blocked "after confirming them, at your approved control points".
  This changes `recommendations[]` in every format.
- In the HTML report, a reputation lookup that was not made reads "Not
  checked" instead of "not queried" or a dash, and an RDAP or AbuseIPDB
  answer that is not a result reads as words ("Not found", "Rate limited").
  "Signals", "Attachments" and "Infrastructure" are now "Findings", "Files"
  and "Reputation and enrichment".
- The release workflow's actions are updated to their current major
  versions (`download-artifact` 8, `setup-buildx-action` 4, `login-action` 4,
  `metadata-action` 6, `build-push-action` 7), each still pinned to a commit.
  The artifact round trip and the GHCR build were run with them before the
  update.
- The README's hero image shows 2.2's held-out results, test count and
  fuzzing total, and the banner and demo images are recorded again from 2.2
  (the banner said v2.1.0; the demo now shows the message's SHA-256 and the
  authentication explanation).
- `SECURITY.md` points every unsupported version at 2.2.0.
- The HTML report screenshots are taken again (they showed v2.1.0, no
  SHA-256 and the 2.2 layout).

### Fixed

- **The disguise of a link is no longer exported as an indicator.** When a
  link's text shows one site and the link opens another, the site shown is
  what the phish pretends to be, often the reader's own company or intranet.
  It went into the STIX, MISP, CSV, JSON and Markdown indicators as
  malicious, so importing them could block the company's own site. The site
  the link opens is still exported, and so is an address written out for the
  reader to visit. Hosts on top-level names that exist only on private
  networks (`.internal`, `.local`, `.corp`, `.lan`, `.home.arpa` and the
  names reserved for tests and examples) are left out too: no block list
  outside that network could match them. Verdicts and findings are unchanged.
- **Sign out had no name for a screen reader** where the top bar shows its
  icon alone, on narrow screens. It is now "Sign out" at every width. A long
  section description in Settings no longer pushes Save below it.
- **Phones, tablets and desktops, checked screen by screen.** On screens from
  1024 to 1440 px an admin's top bar ran past the right edge, cutting off
  Mailboxes, Sign out and the theme switch. The admin pages are now in More at
  every width, and More says who is signed in and with which role, which the
  bar has no room for on phones. On tablets the Queue and Audit tables cut
  their headings; below 1024 px they show as cards. Each report mailbox is in
  its own card, and names and addresses wrap between words. Links and buttons
  on phones are at least 24 px (the logo, footer links, ATT&CK chips, the
  remove buttons in Settings). A recent analysis on a 320 px phone wraps
  instead of running out of its card, Help's verdict column fits its longest
  badge, and the reading-progress line stays inside the window.
- Help said one message at a time; it now lists batches (.mbox, .zip, several
  files) and their limits.
- On a 320 px phone the sign-in card reached past the right edge.
- An uploaded message larger than 1 MB was written to a temporary file in
  clear while the request was read; uploads now stay in memory, and a body
  larger than the limit is refused before it is read.
- A job that crashed, or whose worker died three times, left its message
  "running" for good; it now fails with the reason.
- The printed HTML report shows the score breakdown (high, medium and low,
  with their points) again. An A4 page is narrower than 900 px, so the
  tablet layout set it beside the ring, past the edge of the printed
  column, where it was cut off.
- The printed HTML report fits its summary on page one again. 2.2's
  alignment explanation had pushed sender and authentication and the
  recommended actions onto page two. Page one now holds the verdict, the
  score, the counts, the top findings and the actions for all five samples
  (the reported sample's did not fit in 2.1); authentication opens the
  evidence on page two, and the margins and spacing are tighter.
  `tools/make_report_shots.py` stops if the summary no longer fits.
- Documentation: the sandbox pack's member names (`message.msg` for an
  Outlook message; `files/<first 16 hex digits of the SHA-256>-<name>`).
- Documentation: USAGE now says next to `--sandbox` that ZipCrypto is not
  confidentiality against a determined reader, and lists what `sweep` sends
  to Microsoft or Google.

### Security

- Every GitHub Action in CI and the release workflow is pinned to a full
  commit SHA, with its version in a comment. The PyPI publishing action
  followed a branch (`release/v1`), which anyone with push access there
  could move.
- Tests for spreadsheet-formula escaping in the campaign and sweep CSVs: a
  cell opening with `=`, `+`, `-` or `@` gets a leading `'`. The escaping was
  already applied; each output path is now tested on its own.
- Security review round 5 attacked the web app; every finding is fixed, with
  a test that fails on the old code (round 5 in
  [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md)):
  - Only an upload may be larger than 1 MB, and one over 1 MB is read only
    from a caller who is logged in. Before, anyone could make the server hold
    100 MB requests without a password.
  - A new password ends every other session of that user, disabling a user
    ends theirs at once, and idle sessions are removed every hour.
  - A request another site started (`Sec-Fetch-Site: cross-site`), a login
    included, can no longer change anything.
  - An IMAP server that understates a message's size cannot make the poll, or
    `phishhawk imap`, read more than the limit.
  - A .zip with a damaged member is refused (415), not a server error.
- Security review round 6 attacked workspaces, sign-up, invitations, feedback
  and deletion (round 6 in [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md)):
  - Another admin of the owner's organization can no longer change the
    owner's password, role or disabled flag. A new password made them the
    owner.
  - A message whose workspace is deleted while it is being uploaded or
    imported leaves no encrypted copy behind.

## [2.2.0] - 2026-10-06

PhishHawk now follows a phish past the first report: `phishhawk campaign`
groups a folder of reports into campaigns by what they share, and
`phishhawk sweep` finds the other copies of a reported message in Microsoft
365 or Gmail mailboxes, with whether each was read or replied to. Every
report names the exact bytes it analysed and explains, in sentences for a
ticket, whether the sender's domain is authenticated. `--evidence` keeps
each message with a hash-chained custody log, and `--sandbox` writes a
password-protected pack for any sandbox. PhishHawk stays read-only, and
none of this sends anything anywhere except `sweep`, which only asks your
own mail host. No verdict changed on the 5,373
tuning messages; of the 14,138 held-out messages, scored once, three did (see
Fixed).

### Added

- **`phishhawk campaign PATH...`** groups reported messages into campaigns,
  offline. Messages link by one strong trait (an attachment, a phishing
  domain, link or host, a QR payload, a sender or reply-to address, a
  wallet, a phone number) or two weak ones (a subject that differs only in
  numbers, a display name, an originating IP), followed transitively. Each
  campaign lists what links it, its recipients (blast radius), senders and
  first and last sighting, in the terminal, JSON, CSV and Markdown.
  Shared infrastructure never glues campaigns together: known brands and
  your protected and allowed domains, shorteners, free-mail, bulk-mail
  services and mail-gateway link rewrites, web plumbing (fonts, schemas,
  CDNs), mailing lists' own links and embedded images; platforms whose
  customers each get a host name (Cloud Run, registry zones such as
  `sa.com`, help desks) link by that host; and web addresses link only
  messages most of which were judged suspicious. On the 2,500 real phishing
  messages of the tuning set the largest campaign is 86 messages, and mixed
  with 2,625 legitimate ones no campaign mixes the two. Run once on the
  held-out data, 4 of 742 campaigns mix the two, through links to well-known
  news and reference sites; see [eval/README.md](eval/README.md).
- **`phishhawk sweep graph|gmail`** finds the other copies of a reported
  message: `--like reported.eml` searches for its Message-ID, its sender and
  reply-to addresses, its subject and the phishing domains it links to (or
  give `--from`, `--subject`, `--domain`, `--message-id`), in the mailboxes
  named by `--mailbox` or `--mailboxes FILE`. Each copy is listed with its
  folder, whether it was read and whether the mailbox's owner replied in its
  thread; JSON and CSV too. Read-only like `graph` and `gmail`: GET requests
  only, the token from `PHISHHAWK_GRAPH_TOKEN` or `PHISHHAWK_GMAIL_TOKEN` and
  only to the API's host. Every hit is checked against what was asked before
  it counts; a platform's customer is searched by its host, never the whole
  platform; "replied" means mail sent to the copy's sender or reply-to
  address, not a forward to the SOC. One failed search marks its mailbox
  incomplete without losing the rest. Exit 1 when copies are found, 3 when a
  mailbox could not be searched fully.
- **An authentication block in every report**: pass, fail or unknown for the
  domain the reader sees in From; which domain SPF, DKIM and DMARC each
  vouched for and whether it is aligned with From; the Reply-To and
  Return-Path organisations; and plain sentences to paste into a ticket
  ("SPF passed for a bulk mailer's bounce domain: it vouches for the bounce
  address, not the sender the reader sees"). The receiver's DMARC result
  always wins. In JSON as `authentication` and, per check, `auth_checks`.
  Explanation only: no signal or verdict changes.
- **Evidence.** Every report names the SHA-256 and size of the
  bytes it analysed (for a reported message, the report as it arrived), in
  JSON as `evidence`. `--evidence DIR` keeps each message there, read-only and
  named by its SHA-256, and appends a hash-chained record to
  `DIR/custody.jsonl` (SHA-256, size, source, time, analyst, tool version, verdict);
  the report carries the record's chain value. `phishhawk evidence verify DIR`
  finds a record changed, removed or reordered and a kept message changed or
  missing; with `--head`, a log rewritten after the head you recorded.
- **`--sandbox DIR`** writes, per message, a ZIP for your sandbox: the message
  as read, every file pulled out of it (archive members included), the links
  to detonate and a manifest, every member encrypted with the password
  `infected`. Nothing is sent anywhere.
- **CI** audits every dependency PhishHawk installs with pip-audit and
  searches every commit for secrets with gitleaks.
- 641 tests (2.1: 528), including one for every finding of the reviews that
  fails on the old code.

### Fixed

- Without `--psl`, every site under a country registry's second-level name
  (`com.ar`, `gob.ar`, `co.th`, `ne.jp`, `or.at`, `gouv.fr` and the like) was
  one organisation named after the registry: lookalike checks read
  `paypal-login.com.ar` as `com`. Common registry names under a two-letter
  country code are now suffixes. Found by campaign correlation. On held-out
  data this moved three 2005 phishing emails from senders on `paypal.co.us`,
  `ebay.co.us` and `xbox.com.bo` from suspicious to not flagged (Nazario's
  corpus 56.9% → 56.7%): they now get 2.1's allowance for a brand's own
  country domain, as `paypal.us` did.
- Exchange Online's Authentication-Results header has no authserv-id; its
  first check's domain is now read too.
- `scan --json` crashed on a file whose name is not UTF-8; such bytes are now
  written as `\xNN` escapes.

### Security

Found by a fourth security review, an independent code review, mutation
testing of every new module, a regular-expression scan and fuzzing; the full list is in
[docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md) (#53 to #61).

- `graph`, `gmail` (also in 2.1) and `sweep` kept paging for ever when an API
  offered empty page after empty page: every listing stops after 100 pages.
- `sweep` refuses a mailbox that is not an address, user id or GUID (`..`,
  `a/b`) before anything is sent for it.
- The new authentication-check pattern was quadratic when searched from
  every position; clauses are now matched at their start.
- Before release, the independent review also found `sweep --like`
  searching whole platform zones (legitimate mail could have been listed as
  copies and purged), one failed request discarding a mailbox's results,
  forwards to the SOC counted as replies, campaigns merged through IPFS
  gateways and shared forms, and `evidence verify` unable to catch a
  rewritten log. All are fixed.
- Fuzzing found no crash and no hang: 362,634 runs before the independent
  review's fixes, 147,461 after them and 148,311 on the released code, with
  the new modules added to the pipeline target. Its only findings were 2 to 3
  MB garbage `--psl` files taking about 5 s to load, which is linear in size
  and only ever the analyst's own file.

## [2.1.0] - 2026-10-05

PhishHawk now weighs independent evidence instead of counting high-severity
signals: a lookalike sender that also links to a raw IP is likely phishing even
when only one of them is high. It decompresses 7z attachments, reads RAR's
stored files, opens VHD and VHDX disk images down to their FAT and NTFS
volumes, and reads report mailboxes through Microsoft Graph and the Gmail API
where IMAP is switched off. The 2.0 false positives found in its own
evaluation are fixed. On held-out real mail, scored once after all tuning:
81.3% of 5,714 phishing emails from 2022 to 2026 flagged (2.0: 79.9%), and
46.9% called likely phishing (2.0: 30.5%), while false positives fell to 0.8%
of 5,945 legitimate emails (2.0: 0.9%). No field was removed from the JSON
report; `report_version` stays `2.0`.

### Added

- **`phishhawk graph` and `phishhawk gmail`** triage a Microsoft 365 or Gmail
  mailbox through its API, read-only: only `GET` requests, so nothing is marked
  read, moved or deleted. `--mailbox`, `--folder` (Graph) or `--label` and
  `--query` (Gmail), `--since`, `--unread`, `--limit`, `--out` and `--watch`,
  like `phishhawk imap`. The access token comes from `PHISHHAWK_GRAPH_TOKEN` or
  `PHISHHAWK_GMAIL_TOKEN`, travels only in the `Authorization` header and is
  never sent off the API's own host; a refused token is reported with the
  permission it needs (`Mail.Read`, `gmail.readonly`).
- **7z members are decompressed in memory**: LZMA, LZMA2, Deflate, BZip2 and
  stored folders, behind x86, ARM, PowerPC, IA-64 and SPARC branch filters or a
  delta filter, up to 64 MB per archive within the message's budget. Every
  member is then inspected like an attachment. Encrypted folders are listed
  only.
- **RAR's stored members are read** (RAR 4 and 5). RAR's compression is
  proprietary, so compressed members are still listed from the headers.
- **VHD and VHDX disk images are opened**: fixed, dynamic and differencing VHD,
  and VHDX; MBR and GPT partitions, or a disk with no partition table; FAT12,
  FAT16 and **FAT32** volumes (FAT images mailed on their own gain FAT32 too);
  and **NTFS** volumes through the master file table. A block table pointing
  every entry at one block, sixteen partitions naming one volume or a file made
  of holes costs no more than the disk's budget.
- **`--psl FILE`**: a copy of the Public Suffix List, used instead of the
  built-in approximation, so a lookalike on shared hosting
  (`paypal-billing.github.io`) is judged as its own domain. Also
  `public_suffix_list` in the config file and `PHISHHAWK_PSL`; `phishhawk
  doctor` loads it and shows its rule count.
- **Signal families.** Every signal says what part of the message it is about
  (`auth`, `sender`, `link`, `attachment`, `content`, `evasion`, `intel`,
  `policy`), in the JSON report as `signals[].family` and in the schema.
- New signals: a From address that is a whole address in quotes with no
  domain of its own (`<"service@adac.de">`), or a quoted address in front of
  the real domain; a sender on free web hosting (`x.firebaseapp.com`).
- 53 more brands (187 in all), among them Temu, SHEIN, the US Social Security
  Administration, Banco do Brasil, Receita Federal, Mercado Pago, Lidl, IKEA,
  Deutsche Bahn, Klarna, N26, the Exodus and Electrum wallets, crypto
  exchanges (OKX, Bitget, Bitpanda, Crypto.com) and national post offices. Lure
  phrases in Dutch and Italian, and more in German, Portuguese, Spanish and
  French (268 phrases in seven languages).
- 528 tests (2.0: 403), including one for every finding of the security and
  code reviews that fails on the old code, and `phishhawk doctor` reports the
  Public Suffix List in use.

### Changed

- **Independent evidence decides `LIKELY PHISHING`.** Besides two high signals,
  or one with a score of 8: one high signal backed by a medium or high signal
  from another family, or medium signals from three families with a score of 8.
  DKIM and DMARC failing together are one finding, not two.
- **Weak findings of one kind count once.** A newsletter's links to a dozen
  sign-in pages add one point, not three; low signals still add at most three.
- A brand's own name on a country domain (`paypal.de`, `amazon.co.jp`,
  `lidl.fr`) is not an impersonation, unless the TLD is sold as a generic one
  (`.co`, `.io`) or is a high-abuse one.
- The HTML report explains which rule decided the verdict, and its score ring
  counts low signals one per kind.

### Fixed

The false positives found in 2.0's own evaluation:

- A Russian (or any non-Latin) display name typed with one Latin letter is a
  typo, not a disguise; words that pass for Latin with borrowed letters
  (`МеtaМask`, Cherokee `Ꮮеdgеr`) are still flagged.
- A subject in another charset decoded as Latin-1 (soft hyphens between
  symbols) is not filter evasion; soft hyphens and zero-width characters inside
  a word still are.
- Free-mail domains in any country (`yahoo.com.tw`, `hotmail.fr`) and the
  documentation domains `example.com`, `.net` and `.org` are never guessed as
  the recipient's own domain.
- A sign-in word in the address of an image or a style sheet is not a
  credential-harvesting link.

### Security

Found by a third security review, an independent code review and fuzzing of
the new readers; the full list is in
[docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md) (#30 to #52).

- Messages attached inside messages, which all share the name
  `attached-message.eml`, no longer loop the console and HTML reports or blow
  the HTML report up exponentially (in 2.0 they raised `RecursionError`).
- A `Received` date with a year too large for C no longer ends the analysis
  with `OverflowError` (also in 2.0).
- A MIME parameter whose name is longer than a line no longer hangs the
  analysis for ever inside Python's header folding (also in 2.0, on recent
  Python patch releases): headers are written back exactly as they came in.
- A damaged partition no longer hides the files of the others on a disk image.
- Decompression bombs and amplifiers in the new readers are defused: a 7z
  folder declaring 0 bytes, folders that break off near their end, repeated
  header sections, RAR5 headers reaching back over the archive, and many
  small containers in one message. Every archive and disk image of a message
  shares one 256 MB budget.
- One torn NTFS record no longer hides its volume; sparse files, 4K-sector
  disks and NTFS on 4096-byte sectors are read.
- `graph` and `gmail`: a download that breaks off, or a throttled message, is
  asked for again on the next `--watch` round instead of ending it or being
  dropped; a round looks at the newest `--limit` messages only; a malformed
  token is refused without being echoed; `--unread` alone works with Graph;
  `--out` report names can no longer collide.
- Three quadratic patterns, new in this release, are linear (one only with
  `--psl`).
- The fuzzer itself sent most mail to the wrong reader in 2.0; it now fuzzes
  the pipeline as intended. More than 1.5 million runs in four rounds over the
  new readers and the whole pipeline found #32 to #34 and #52; the last round,
  378,597 runs on the final code, found nothing.

## [2.0.0] - 2026-09-30

PhishHawk now reads nearly every format phish arrive in, finds the evasions
built to get past mail filters, and fits into a SOC's workflow (IMAP, MISP,
a config file, YARA). It was then attacked as a target: fuzzed for 9.7 million
runs, scanned for regular-expression denial of service, and run on 19,917 real
messages through every report format. On held-out real mail, scored once after
all tuning: 79.9% of 5,714 phishing emails from 2022 to 2026 flagged (1.2.0:
75.4%), and 0.9% of 5,945 legitimate emails (1.2.0: 1.0%). No field was removed
from the JSON report; `report_version` starts at `2.0`.

### Added

- **Outlook `.msg` files**, read directly by a pure-Python compound-file
  reader: the message is rebuilt as the email it was sent as, with its original
  transport headers when Outlook kept them, its RTF body decompressed, and its
  attachments and attached messages. Folders pick up `.msg` files too.
- **`phishhawk imap`** triages a mailbox folder, such as a shared "report
  phishing" mailbox, read-only (`EXAMINE` and `BODY.PEEK`): `--unseen`,
  `--since`, `--limit`, `--out DIR` for a report per message, and `--watch
  SECONDS` to keep going. Password from `PHISHHAWK_IMAP_PASSWORD` or a prompt,
  or an OAuth token (`XOAUTH2`) for Microsoft 365 and Gmail.
- **Every file is opened in memory, and nothing is run.** RAR (4 and 5) and 7z
  are listed, including 7z headers packed with LZMA or LZMA2, and archives that
  encrypt even their file names are flagged. ISO 9660 and FAT disk images are
  opened (their files lose the Mark of the Web). gzip, tar and `winmail.dat`
  are unpacked. A password-protected ZIP is opened when the message gives the
  password. Office files are read for VBA and Excel 4.0 macros, DDE fields,
  remote templates and frames, Follina-style protocol handlers, ActiveX and
  embedded packages; PDFs for launch actions, JavaScript, embedded files and
  forms; RTF for Equation Editor and other exploit objects, remote templates
  and packages; OneNote sections for embedded payloads; shortcuts (`.lnk`) for
  command interpreters, encoded PowerShell, downloads and padded command lines;
  SVG images for script. Files inside files are checked down to three levels.
- **QR-code phishing.** With the optional extra (`pip install
  'phishhawk[qr]'`), QR codes are decoded in image attachments, inline images,
  images embedded as `data:` URIs, images inside PDFs and codes drawn with HTML
  table cells or block characters. `--no-qr` turns decoding off.
- **Calendar invitations** (`.ics` files, `text/calendar` parts): organiser,
  links and attachments; an organiser who is not the sender is flagged.
- **Filter evasion:** text hidden with CSS to break up words or to feed filters
  filler, words split by tags one letter at a time, styled Unicode and
  invisible characters in the subject, mixed alphabets inside a word, brand
  names spelled with look-alike characters (`PayPaI`, `Amaz0n`, `Iedger`),
  IP addresses written as one number (`http://3232235777/`), IPv6 hosts,
  `javascript:` and `data:` links, MIME nested past any mail client, and floods
  of links past the 1,000 checked.
- **Sender and money:** a brand's own domain in the From line without the
  authentication to back it (a forged sender); links that download runnable
  files; business email compromise from a lookalike of your own domain
  (T1657); crypto wallets (Bitcoin, Litecoin and TRON checksum-verified,
  Ethereum and Monero by shape) and payment demands; callback numbers.
  Crypto-wallet recovery and casino lures, 68 more brands (134 in all), and
  11 more ATT&CK techniques (29 in all).
- **Exports and workflow:** `--misp` writes a MISP event per message, with
  ATT&CK galaxy tags and a TLP tag (`--tlp`). A config file
  (`~/.config/phishhawk/config.toml`, never read from the current folder) holds
  your domains, partners, block list, own brands and lure phrases. `--allow`
  and `--block` for partners and known-bad domains, `--yara` for your YARA rules
  (`pip install 'phishhawk[yara]'`), `--fail-on` for pipelines,
  `--trusted-authserv` to name your mail server, `--max-size`, and `.mbox`
  input.
- **Reports** show the mail path (every Received hop, with delays), QR codes,
  calendar invitations, payment and callback details, YARA matches and forged
  authentication results. Indicators now include IPv6 addresses, crypto wallets
  and phone numbers; MISP gets the sending IP as `ip-src`.
- [`docs/report.schema.json`](docs/report.schema.json), a JSON Schema for the
  JSON report; [`docs/SECURITY-REVIEW.md`](docs/SECURITY-REVIEW.md); a release
  workflow that builds, checks and publishes the package when a release is
  published; `eval/fetch_fresh.py` for the new held-out sets.
- 403 tests, including Hypothesis property tests, a test for every finding of
  the security review, type checking with mypy, and a coverage gate (89%).

### Changed

- **Evaluation on more and fresher real mail.** Besides the 5,714 held-out
  phishing_pot emails, four sets never looked at while developing: 2,279
  phishing emails from 2005 to 2007 (57.7% flagged; 1.2.0: 54.7%), 4,279 Enron
  emails (0.2% false positives, as before), 136 mail-library edge cases (11.0%;
  1.2.0: 9.6%, two more) and five `.msg` files. Every year from 2022 to 2026
  improved. See [eval/README.md](eval/README.md).
- Two low-severity checks were removed because they fired more often on
  legitimate mail than on phishing: a Return-Path that differs from the sender
  (59% of legitimate mail, 16% of phishing) and a message with no links.
- A message keeps at most 1,000 distinct links; a flood past that is a medium
  signal (it replaces the 1.x check that stopped at 5,000 hosts).
- A `javascript:` link is medium, a `data:text/html` link high. A TLD swap of a
  brand that is an ordinary word, and a brand word in the subdomain of an
  otherwise unremarkable site, are low.
- With `--no-unwrap`, the covering note is analysed without opening the email
  attached to it, as documented. Otherwise, emails attached below the three
  unwrapped layers, or beside the one unwrapped, are opened and checked.

### Security

The full list, with each fix and its test, is in
[docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md).

- Control characters from a message no longer reach the terminal; right-to-left
  overrides are shown as `<U+202E>`. The Markdown note escapes Markdown and HTML
  and defangs bare URLs. No report shows a live attacker link, including those
  inside QR codes, shortcuts, remote templates and calendar invitations.
- A phish that carries a harmless attached message is no longer analysed as the
  attachment alone. Only the receiving server's `Authentication-Results` are
  believed; a pass forged further down is flagged.
- Named pipes, device files and oversized messages are skipped instead of
  hanging a batch. The lookup cache is private to its owner. `--urlscan-submit`
  replaces your recipients' addresses before submitting a URL.
- A header can no longer turn a verdict into an error: charset names that make
  Python's email package raise (a NUL byte, `idna`, `undefined`), address
  headers with thousands of colons, and MIME nested a thousand levels deep are
  all handled. Headers built to stall the parser (a `To:` of 50,000 quotes took
  49 s) are kept as text.
- Memory and time bombs are defused: disk images and `.msg` files whose entries
  share the same bytes (9.6 GB and 7.2 GB before), Office files of parts that
  each inflate to 8 MB, a 7z header asking for a 4 GB dictionary, quadratic
  regular expressions, and a 1.4 MB "link" of NUL bytes.
- Four evasions by structure are closed: a message that is only
  `message/rfc822`, an email attached deeper than the unwrapping, a second
  attached email behind a harmless one, and a multipart part without a boundary.

### Fixed

- Lookalikes that spell a domain into the name (`paypal-com.top`,
  `www-paypal.com`, `paypalcom.top`) or split it with a hyphen (`micros-oft.com`)
  are found; MFA, SSO, VPN and Microsoft 365 words count in combosquats.
- A malformed header such as a broken `Message-Id` no longer erases the SPF,
  DKIM and DMARC results; `Authentication-Results` sent as base64 encoded words
  (Microsoft 365) are decoded.
- A quoted From address (`"service@brand.de"`) keeps no stray quote in its
  domain.
- The slowest real messages are faster: a 50,000-link message takes 3 s instead
  of 31 s, PDF images with PNG predictors go through Pillow (2 s to 0.45 s), and
  the address search no longer crawls through base64 bodies (1.7 s to 0.3 s).
- `scan --help` had a garbled example.

## [1.2.0] - 2026-09-29

### Added

- `eval/fetch_spamassassin.py` fetches the legitimate-mail evaluation set and
  splits it into a tuning and a held-out part.
- The JSON report has `mailing_list` and `list_domains`.

### Changed

- Empty cells in the evaluation tables (`README.md`, `eval/README.md`) read
  *n/a*, and signals with no ATT&CK technique in `docs/DETECTIONS.md` read
  *none*, each explained under its table, instead of a dash.

### Fixed

- **False positives on real legitimate mail, from about one message in four
  to 0.7%.** Tested for the first time on 4,150 real legitimate emails (the
  SpamAssassin public corpus), 1.1.0 flagged 23% of everyday mail and 55% of
  legitimate mail that looks like spam. On the held-out part, scored once
  after the fixes, it now flags 10 of 1,400 everyday messages and 29 of 125
  spam-like ones. Held-out phishing recall is 70.5% (was 71.0%).
- A mailing list that sets Reply-To to its own address is no longer scored as
  high-severity reply diversion. List mail is recognised by `List-Post`,
  `Mailing-List`, `X-Mailing-List`, `X-BeenThere` or `Precedence: list`, never
  by `List-Id` or `Precedence: bulk`, which the bulk services phishers rent
  also set.
- A link mismatch through an ordinary click tracker is medium, and counts once
  per destination; it stays high when the link text shows a brand, government,
  free-mail or your own domain, or the destination is suspect. An email address
  in link text is no longer read as a claimed website.
- A combosquat must add only lure or business words, digits or a short code to
  the name (`outlooksecure`, `paypal-billing`, `example-corp-payroll`):
  `linuxmafia.com` is no longer a lookalike of `linux.ie`, nor `yahoogroups.com`
  of Yahoo, nor `storage.googleapis.com` of Google.
- A brand's own country site (`yahoo.co.uk`, `santander.com.br`) is not a
  lookalike, and a brand word in a subdomain (`outlook.4team.biz`) is medium
  unless something else is wrong with the site.
- A missing `Authentication-Results` header is no longer scored.
- A digest with thousands of links parses about twice as fast.

## [1.1.0] - 2026-09-24

### Changed

- **The HTML report is redesigned in the IntelPulse console's design language.**
  The verdict and risk score lead the page, followed by counts of URLs, files,
  signals and ATT&CK techniques, sender authentication and the recommended
  actions. The evidence follows: a severity bar over the signals table, then
  lookalike domains, numbered URLs, attachments, infrastructure, ATT&CK and the
  copy-ready indicators. Every severity carries a glyph and a word as well as a
  colour, and every text colour clears 4.5:1 in both themes.
- **The report takes the PhishHawk logo's amber-orange.** Severity is one
  validated ramp: on paper high is deep rust, medium orange and low amber; on
  a dark screen the order runs the other way, so the most severe is brightest.
- **A score ring shows where the risk score came from.** It fills to the score
  on a 0 to 30 scale, split into high, medium and low points, with ticks at
  the verdict thresholds (4 and 8), and a legend gives the signals and points
  behind each part. A line under the verdict says which rule produced it.
- **The report opens in the reader's light or dark mode,** and an Auto / Light /
  Dark switch in the top bar changes it. The switch is plain HTML and CSS, so
  the report still runs no scripts; a printout is always light.
- **More detail in the same wording.** Count tiles say how many URLs and files
  were flagged, how many files came from archives, signals per severity and
  ATT&CK tactics covered. The sender card adds Received hops, Forwarded from
  and addresses found in the body; the report shows the reputation sources and
  who reported the message. The signals panel shows how the score adds up,
  URLs show their link text, attachments list SHA-1 and MD5 beside SHA-256,
  ATT&CK techniques are grouped by tactic, and the indicators list counts each
  type. Processing errors get their own panel.
- **The report prints properly.** A4 pages, the summary on page one and the
  evidence from page two, column headers repeated on every page, no row split
  across a page break, and page numbers in the footer. In a batch, each
  message starts on a new page.
- The report embeds Outfit and JetBrains Mono (SIL OFL 1.1) as data URIs, so it
  still loads nothing from the network; the Content-Security-Policy now allows
  `font-src data:` and nothing else. A report is about 150 KB.
- Tables turn into labelled cards on a phone, so nothing scrolls sideways at 390px.

### Added

- `tools/make_report_shots.py` renders the README's report images, including the
  printed pages.

## [1.0.1] - 2026-09-24

### Fixed

- **Lookalikes of trusted redirectors are no longer unwrapped.** A link on
  `evilbing.com/ck/a`, `notfacebook.com/l.php`, `fakeyoutube.com/redirect` or
  `mylinkedin.com/redir/redirect` matched the suffix check for the real site,
  so the report called an attacker's own domain "Bing redirect" (and so on).
  Hosts now have to be the domain itself or a subdomain of it. Resolves
  CodeQL alerts 1 to 5; alert 6 was a test assertion, now a set comparison.

## [1.0.0] - 2026-09-23

The first release under the PhishHawk name, as a standalone project.

### Added

- **Command line** with `scan` (the default), `doctor`, `cache`, `techniques` and
  `help`, full `--help` text with examples, environment variables and exit codes,
  and a start-up banner that only appears on an interactive terminal.
- **Parsing** of reported mail: phish attached to a report is unwrapped up to
  three layers deep; for inline forwards, the original sender is recovered from
  the quoted header block in six languages. ZIP archives, HTML attachments and
  PDFs (including compressed streams) are inspected in memory.
- **Detection**: lookalike-domain engine (homoglyph, typosquat, combosquat,
  TLD swap, brand-as-subdomain) against 66 brands and your own domains; link
  checks including Safe Links, Proofpoint and Barracuda unwrapping and
  open-redirect decoding; magic-byte attachment typing; HTML smuggling and
  credential-form detection; lure wording in five languages; callback-phishing,
  QR-code and free-mail BEC patterns.
- **MITRE ATT&CK** tags on every signal, covering 18 techniques.
- **Enrichment** from VirusTotal, urlscan.io, RDAP domain age and AbuseIPDB,
  with a SQLite cache, free-tier rate limiting and a per-message VirusTotal budget.
  Protected and well-known brand domains are never sent to third parties.
- **Reports**: colour terminal, self-contained HTML with a strict
  Content-Security-Policy, JSON, STIX 2.1 with deterministic IDs, Markdown ticket
  notes and CSV with formula-injection protection.
- **Evaluation** tooling: a labelled synthetic corpus, a runner that reports
  recall and false-positive rate, and a fetcher for the phishing_pot corpus.
  CI fails if synthetic recall drops below 95% or false positives rise above 2%.
- **Packaging**: `install.sh` (pipx or a private virtualenv, no root), a
  non-root Docker image that works with `--network none`, and a
  run-from-checkout launcher.
- **Documentation**: usage, detections and integrations guides, charts of the
  evaluation results, contribution and security policies.

### Changed (compared with the phishtriage prototype)

- Low-severity signals now add at most 3 points between them, and
  `SUSPICIOUS` needs a high signal or a score of 4. False positives on the CPython
  email test corpus fell from 12.5% to 2.1%.
- Held-out recall on real phishing rose from 70.0% to 71.0% and tuning-set
  recall from 75.0% to 81.0% (offline, no reputation lookups).

### Fixed

- A 100 KB base64 image in an HTML body made the address regex quadratic, so
  one message took 60 seconds to parse. Every regex that sees message bodies is
  now bounded; the worst case is under half a second.
- Letter-spaced lures (`v e r i f y`) and brand names with punctuation
  (`Trust-Wallet`) slipped past keyword and brand checks.
- Links inside compressed PDF object streams were not extracted.
- Output piped into `head` no longer prints a traceback, and Ctrl+C exits with
  code 130.

## Before PhishHawk

PhishHawk grew out of two earlier iterations kept in the author's portfolio
repository: a single-file IOC extractor (20 September 2026) and the
`phishtriage` package (versioned 2.0.0, 23 September 2026). Version numbering
restarted at 1.0.0 with the new name.

[Unreleased]: https://github.com/vinitrami-Soc/phishhawk/compare/v3.2.0...HEAD
[3.2.0]: https://github.com/vinitrami-Soc/phishhawk/releases/tag/v3.2.0
[3.1.0]: https://github.com/vinitrami-Soc/phishhawk/releases/tag/v3.1.0
[3.0.0]: https://github.com/vinitrami-Soc/phishhawk/releases/tag/v3.0.0
[2.2.0]: https://github.com/vinitrami-Soc/phishhawk/releases/tag/v2.2.0
[2.1.0]: https://github.com/vinitrami-Soc/phishhawk/releases/tag/v2.1.0
[2.0.0]: https://github.com/vinitrami-Soc/phishhawk/releases/tag/v2.0.0
[1.2.0]: https://github.com/vinitrami-Soc/phishhawk/releases/tag/v1.2.0
[1.1.0]: https://github.com/vinitrami-Soc/phishhawk/releases/tag/v1.1.0
[1.0.1]: https://github.com/vinitrami-Soc/phishhawk/releases/tag/v1.0.1
[1.0.0]: https://github.com/vinitrami-Soc/phishhawk/releases/tag/v1.0.0
