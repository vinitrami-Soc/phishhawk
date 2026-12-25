"""Attacks where the reader hands over access themselves, so every link can be
genuine and no password is typed where a filter could see it.

- Device codes: "go to microsoft.com/devicelogin and enter DXQ7-KLM2" signs
  the sender in as the reader.
- App approval: a real Microsoft, Google or GitHub page asks the reader to let
  an app read their mail and files. ConsentFix is the variant that sends the
  sign-in code to localhost for the reader to paste back.
- ClickFix: "press Windows + R, then Ctrl + V" runs what a web page or an
  attachment put on the clipboard. FileFix does it in File Explorer.

Text in, findings out: heuristics.py turns them into signals.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import parse_qs, urlsplit

from .extract import host_of, oauth_provider

# ------------------------------------------------------------- device codes --

# The pages where a person types the code a device shows them. The name has to
# start the address: evil.top/microsoft.com/devicelogin is not Microsoft's.
_DEVICE_PAGE_RE = re.compile(
    r"(?:(?<=://)|(?<![\w./@-]))(?:www\.)?("
    r"microsoft\.com/(?:devicelogin|link)(?![\w-])"
    r"|aka\.ms/devicelogin(?![\w-])"
    r"|login\.microsoft\.com/device(?![\w-])"
    r"|login\.microsoftonline\.(?:com|us)/[\w.-]{1,80}/oauth2/deviceauth"
    r"|login\.live\.com/oauth20_remoteconnect\.srf"
    r"|google\.com/device(?![\w-])"
    r"|github\.com/login/device(?![\w-])"
    r"|device\.sso\.[\w-]{1,30}\.amazonaws\.com"
    r"|[\w-]{1,63}\.awsapps\.com/start/#/device"
    r"|[\w-]{1,63}\.okta\.com/activate(?![\w-])"
    r")", re.I)
# WDJB-MJHT, F7GH2K9PQ; letters alone only right after the word "code".
_CODE_RE = re.compile(
    r"(?<![\w-])((?=[\d-]{0,8}[A-Z])[A-Z0-9]{4}-[A-Z0-9]{4}|(?=[A-Z]{0,8}\d)(?=\d{0,8}[A-Z])[A-Z0-9]{8,9})(?![\w-])"
    r"|\b[Cc]ode\b\W{0,6}(?:is\W{1,3})?([A-Z]{8,9})(?![\w-])")
_ENTER_CODE_RE = re.compile(
    r"\b(?:enter|type|input|use|submit|geben|gib|voer|saisi\w{0,6}|entre[zr]?|ingres\w{0,4}|introdu\w{0,6}|"
    r"inseri\w{0,4}|digit\w{0,4})\b[^.\n]{0,60}\b(?:code|c[oó]digo|codice)\b", re.I)


@dataclass(frozen=True)
class DeviceCode:
    page: str  # host and path, as shown to a reader
    code: str  # "" when the message shows none
    asked: bool  # the message gives a code, or asks for one to be entered


def device_code(text: str, urls: Iterable[str]) -> DeviceCode | None:
    for candidate in (text, *urls):
        page = _DEVICE_PAGE_RE.search(candidate)
        if page:
            code = _CODE_RE.search(text)
            value = (code.group(1) or code.group(2)) if code else ""
            return DeviceCode(page.group(1).lower(), value, bool(value or _ENTER_CODE_RE.search(text)))
    return None


# ------------------------------------------------------------ app approvals --

# What an app could reach, by a word in the permission it asks for.
_REACH = (("mail", "mail"), ("files", "files"), ("sites", "files"), ("drive", "files"), ("contacts", "contacts"),
          ("calendar", "calendar"), ("chat", "chats"), ("directory", "the directory"), ("repo", "code"),
          ("admin", "administration"), ("impersonation", "everything they can do"))
_SIGN_IN_ONLY = {"openid", "profile", "email", "offline_access", "user.read", "read:user", "user:email"}
_LOCAL = {"localhost", "127.0.0.1", "::1"}


@dataclass(frozen=True)
class Consent:
    provider: str
    app_id: str
    reach: tuple[str, ...]  # what it could read or do; empty for a plain sign-in
    admin: bool  # approval for the whole organisation
    pasted_back: bool  # the sign-in code goes to the reader's own machine (ConsentFix)


def consent(url: str) -> Consent | None:
    try:
        parts = urlsplit(url)
        query = parse_qs(parts.query)
    except ValueError:
        return None
    provider = oauth_provider((parts.hostname or "").lower(), parts.path)
    if not provider:
        return None

    def first(key: str) -> str:
        return (query.get(key) or [""])[0]

    asked = {scope.rsplit("/", 1)[-1] or scope for scope in re.split(r"[\s,]+", first("scope").lower())}
    asked = {scope for scope in asked if scope not in _SIGN_IN_ONLY and not scope.startswith("userinfo.")}
    # https://mail.google.com/ is a permission whose name is a host
    reach = dict.fromkeys(words for part, words in _REACH if any(part in scope for scope in asked))
    redirect = first("redirect_uri")
    return Consent(provider, re.sub(r"[^\w.:-]", "", first("client_id"))[:80], tuple(reach),
                   "adminconsent" in parts.path.lower(),
                   host_of(redirect) in _LOCAL or redirect.lower().rstrip("/").endswith("/oauth2/nativeclient"))


# ----------------------------------------------------------- pasted commands --

_RUN_BOX_RE = re.compile(
    r"\bwin(?:dows)?\b[^+\n]{0,15}\+\s{0,3}[rx]\b"
    r"|\brun (?:box|dialog|window)\b|\bfile explorer\b"
    r"|\bopen (?:the |a |up )?(?:windows )?(?:run|terminal|powershell|command prompt)\b", re.I)
_PASTE_RE = re.compile(r"\b(?:ctrl|control|strg|cmd|command)\s{0,3}\+\s{0,3}v\b|⌘\s{0,3}\+?\s{0,3}v\b"
                       r"|\bpaste\b", re.I)
_NEAR = 400  # characters between "Windows + R" and "Ctrl + V"
# Commands that fetch code and run it in one line. A run of the same program's
# name is read once, not again from each.
_FETCH_AND_RUN_RE = re.compile(
    r"\b(?:powershell|pwsh)(?:\.exe)?\b(?:(?!\b(?:powershell|pwsh)\b)[^\n]){0,300}?(?:\biex\b|\biwr\b|\birm\b|invoke-(?:expression|webrequest|"
    r"restmethod)|downloadstring|frombase64string|\s-e(?:nc|ncodedcommand)?\s)"
    r"|\bmshta(?:\.exe)?\s{1,5}[\"']?https?:"
    r"|\bmsiexec(?:\.exe)?\b[^\n]{0,60}?https?:"
    r"|\b(?:rundll32|regsvr32)(?:\.exe)?\b[^\n]{0,80}?(?:https?:|\\\\)"
    r"|\bcertutil(?:\.exe)?\b[^\n]{0,40}?-urlcache"
    r"|\b(?:curl|wget)\b(?:(?!\b(?:curl|wget)\b)[^\n|]){0,300}\|\s{0,3}(?:sudo\s)?(?:ba|z)?sh\b", re.I)
_CLIPBOARD_RE = re.compile(r"clipboard\s*\.\s*write|execcommand\(\s*['\"]copy", re.I)


@dataclass(frozen=True)
class PastedCommand:
    steps: str  # the words that open a place to paste a command, "" when there are none
    command: str  # the start of a command that downloads and runs code, "" when there is none


def pasted_command(text: str, script: str = "") -> PastedCommand | None:
    """Steps that make the reader run a command, or a command to run. In an
    HTML attachment, `script` is its JavaScript: a page that puts such a
    command on the clipboard needs no other sign."""
    pastes = [m.start() for m in _PASTE_RE.finditer(text)]
    steps = ""
    for run in _RUN_BOX_RE.finditer(text) if pastes else ():
        after = bisect_left(pastes, run.start() - _NEAR)
        if after < len(pastes) and pastes[after] <= run.end() + _NEAR:
            steps = run.group(0)
            break
    command = _FETCH_AND_RUN_RE.search(text)
    if not command and _CLIPBOARD_RE.search(script):
        command = _FETCH_AND_RUN_RE.search(script)
        steps = steps or ("the clipboard" if command else "")
    if not steps and not command:
        return None
    return PastedCommand(" ".join(steps.split()), " ".join(command.group(0).split())[:60] if command else "")
