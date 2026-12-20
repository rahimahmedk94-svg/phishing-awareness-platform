"""Educational email header analysis.

The parser is deliberately tolerant: real-world and pasted headers are often
incomplete or malformed, so every step is defensive and the analyzer reports
what it could not parse instead of raising an error.

IMPORTANT: passing SPF/DKIM/DMARC only shows that a message was sent by a
server authorised for the domain it claims – it does NOT prove the sender is
trustworthy (attackers authenticate their own look-alike domains too).
"""
import re
from email.header import decode_header, make_header
from email.utils import getaddresses, parsedate_to_datetime

from .url_analyzer import (brand_official_domains, find_embedded_brand,
                           find_lookalike_brand, split_registrable)

MAX_HEADER_LENGTH = 20000
MAX_LINES = 400

HEADER_NAME_RE = re.compile(r"^([!-9;-~]{1,76}):(.*)$")
FREEMAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
            "yahoo.com", "aol.com", "protonmail.com", "proton.me", "icloud.com",
            "gmx.com", "mail.com", "yandex.com", "zoho.com"}

AUTH_EXPLANATIONS = {
    "spf": {
        "pass": "The sending server is authorised to send mail for the envelope sender's domain.",
        "fail": "The sending server is NOT authorised to send for this domain – a strong sign of spoofing.",
        "softfail": "The domain says this server is probably not authorised ('~all'). Treat with suspicion.",
        "neutral": "The domain makes no statement about this server. This gives no assurance.",
        "none": "The domain publishes no SPF record, so the sender cannot be verified this way.",
        "temperror": "A temporary DNS error prevented the SPF check.",
        "permerror": "The domain's SPF record is broken, so the check could not be completed.",
        "missing": "No SPF result was found in these headers.",
    },
    "dkim": {
        "pass": "The message carries a valid digital signature and was not altered in transit.",
        "fail": "The digital signature is invalid – the message may have been forged or modified.",
        "none": "The message is not signed with DKIM.",
        "neutral": "A signature was present but could not be evaluated.",
        "temperror": "A temporary error prevented DKIM verification.",
        "permerror": "The DKIM signature is malformed.",
        "policy": "The signature was not accepted because of local policy.",
        "missing": "No DKIM result was found in these headers.",
    },
    "dmarc": {
        "pass": "The visible From domain is aligned with a passing SPF or DKIM check.",
        "fail": "The visible From domain failed DMARC – the sender may be impersonating that domain.",
        "none": "The From domain has no DMARC policy, so spoofing it is easier.",
        "bestguesspass": "No DMARC record exists, but the receiver guessed alignment would pass.",
        "temperror": "A temporary error prevented the DMARC check.",
        "permerror": "The domain's DMARC record is broken.",
        "missing": "No DMARC result was found in these headers.",
    },
}

SEVERITY_POINTS = {"high": 30, "medium": 15, "low": 5, "info": 0}


class HeaderValidationError(ValueError):
    """Raised for input that cannot be analysed (safe to show to the user)."""


# ------------------------------------------------------------------ parsing
def _decode(value: str) -> str:
    try:
        return str(make_header(decode_header(value)))
    except Exception:
        return value


def parse_headers(raw: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Unfold and split headers. Returns (headers, unparsed_lines)."""
    headers: list[list[str]] = []
    unparsed: list[str] = []
    for line in raw.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if not line.strip():
            continue
        if line[0] in " \t":
            if headers:
                headers[-1][1] += " " + line.strip()
            else:
                unparsed.append(line.strip())
            continue
        match = HEADER_NAME_RE.match(line)
        if match:
            headers.append([match.group(1).strip(), match.group(2).strip()])
        else:
            unparsed.append(line.strip())
    return [(n, v) for n, v in headers], unparsed


def _get_all(headers, name):
    return [v for n, v in headers if n.lower() == name.lower()]


def _address(value: str | None) -> dict | None:
    if not value:
        return None
    try:
        pairs = getaddresses([_decode(value)])
    except Exception:
        pairs = []
    name, addr = (pairs[0] if pairs else ("", ""))
    addr = (addr or "").strip().strip("<>")
    if "@" not in addr:
        bare = re.search(r"[\w.+\-]+@[\w\-]+(\.[\w\-]+)+", value)
        addr = bare.group(0) if bare else addr
    domain = addr.rsplit("@", 1)[1].lower().rstrip(">.") if "@" in addr else ""
    return {"raw": _decode(value)[:300], "display_name": (name or "").strip()[:150],
            "address": addr[:254], "domain": domain[:253]}


def _registrable(domain: str) -> str:
    if not domain:
        return ""
    _sub, label, suffix = split_registrable(domain)
    return f"{label}.{suffix}" if suffix else label


def _auth_results(headers) -> dict:
    combined = " ; ".join(_get_all(headers, "Authentication-Results") +
                          _get_all(headers, "ARC-Authentication-Results")).lower()
    results = {}
    for mech in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{mech}\s*=\s*([a-z]+)", combined)
        results[mech] = m.group(1) if m else None
    if results["spf"] is None:
        received_spf = _get_all(headers, "Received-SPF")
        if received_spf:
            m = re.match(r"\s*([a-zA-Z]+)", received_spf[0])
            results["spf"] = m.group(1).lower() if m else None
    out = {}
    for mech, result in results.items():
        key = result or "missing"
        out[mech] = {
            "result": key,
            "explanation": AUTH_EXPLANATIONS[mech].get(key, "Unrecognised result value."),
        }
    dkim_sig = _get_all(headers, "DKIM-Signature")
    d = re.search(r"\bd=([^;\s]+)", dkim_sig[0]) if dkim_sig else None
    out["dkim_signing_domain"] = d.group(1).lower()[:253] if d else None
    return out


def _received_hops(headers) -> list[dict]:
    hops = []
    for value in _get_all(headers, "Received")[:50]:
        from_m = re.search(r"\bfrom\s+([^\s;()]+)", value, re.I)
        by_m = re.search(r"\bby\s+([^\s;()]+)", value, re.I)
        ip_m = re.search(r"\[((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]+:[0-9a-fA-F:]+)\]", value)
        when = None
        if ";" in value:
            try:
                when = parsedate_to_datetime(value.rsplit(";", 1)[1].strip())
            except Exception:
                when = None
        hops.append({
            "from": from_m.group(1)[:120] if from_m else None,
            "by": by_m.group(1)[:120] if by_m else None,
            "ip": ip_m.group(1) if ip_m else None,
            "time": when.isoformat() if when else None,
            "_dt": when,
            "raw": value[:300],
        })
    return hops


# ----------------------------------------------------------------- analysis
def validate_header_input(raw) -> str:
    if not isinstance(raw, str):
        raise HeaderValidationError("Headers must be text.")
    text = raw.strip()
    if not text:
        raise HeaderValidationError("Please paste email headers to analyse.")
    if len(text) > MAX_HEADER_LENGTH:
        raise HeaderValidationError(f"Headers are too long (maximum {MAX_HEADER_LENGTH} characters).")
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", text):
        raise HeaderValidationError("Headers contain control characters that are not allowed.")
    if text.count("\n") > MAX_LINES:
        raise HeaderValidationError(f"Too many lines (maximum {MAX_LINES}).")
    return text


def analyze_headers(raw) -> dict:
    text = validate_header_input(raw)
    headers, unparsed = parse_headers(text)
    if not headers:
        raise HeaderValidationError(
            "No valid header lines were found. Headers look like 'From: name <address>' – one per line.")

    findings: list[dict] = []

    def add(code, title, severity, explanation):
        findings.append({"id": code, "title": title, "severity": severity,
                         "explanation": explanation})

    from_values = _get_all(headers, "From")
    sender = _address(from_values[0]) if from_values else None
    reply_values = _get_all(headers, "Reply-To")
    reply_to = _address(reply_values[0]) if reply_values else None
    rp_values = _get_all(headers, "Return-Path")
    return_path = _address(rp_values[0]) if rp_values else None
    subject = _decode(_get_all(headers, "Subject")[0])[:300] if _get_all(headers, "Subject") else None
    date = _get_all(headers, "Date")[0][:100] if _get_all(headers, "Date") else None
    message_id = _get_all(headers, "Message-ID")[0][:300] if _get_all(headers, "Message-ID") else None

    from_domain = sender["domain"] if sender else ""
    from_reg = _registrable(from_domain)

    # --- From header -----------------------------------------------------
    if not sender:
        add("missing-from", "No From header", "high",
            "Every email must have a From header. Its absence means the headers are incomplete or the message was crafted.")
    else:
        if len(from_values) > 1:
            add("multiple-from", "More than one From header", "high",
                "Multiple From headers are invalid and are used to confuse mail clients about who sent the message.")
        if not from_domain:
            add("invalid-from", "From address is not a valid email address", "high",
                "The sender address could not be read as name@domain.")
        display = sender["display_name"]
        embedded = re.search(r"[\w.+\-]+@([\w\-]+(?:\.[\w\-]+)+)", display)
        if embedded and embedded.group(1).lower() != from_domain:
            add("display-name-spoof", "Display name shows a different email address", "high",
                f"The name shown is '{display}', but the message really came from '{sender['address']}'. Many mail apps only show the name, so this hides the true sender.")
        brand = find_embedded_brand(display.replace(" ", "")) if display else None
        if brand and from_domain and brand not in from_domain.replace("-", "") and from_reg not in brand_official_domains(brand):
            add("display-brand-mismatch", f"Name claims to be '{brand}' but the domain doesn't match", "high",
                f"The display name mentions '{brand}', but the address uses '{from_domain}'. Real messages from a brand come from its own domain.")
        if from_reg in FREEMAIL and display and not brand:
            add("freemail-sender", "Sent from a free email service", "low",
                f"The sender uses '{from_domain}'. Fine for personal mail, but suspicious if the message claims to come from a company, bank or your employer.")
        if from_domain:
            _sub, label, _suffix = split_registrable(from_domain)
            look = find_lookalike_brand(label)
            if look:
                add("lookalike-from-domain", f"Sender domain imitates '{look}'", "high",
                    f"'{from_reg}' looks like '{look}' but is not its real domain ({', '.join(sorted(brand_official_domains(look)))}).")
            else:
                inner = find_embedded_brand(label)
                if inner and inner != label and from_reg not in brand_official_domains(inner):
                    add("brand-in-from-domain", f"Brand '{inner}' inside an unrelated sender domain", "medium",
                        f"'{from_reg}' contains '{inner}' plus other words. Attackers register domains like this to look official.")

    # --- Reply-To / Return-Path -----------------------------------------
    if sender and reply_to and reply_to["domain"] and from_domain:
        if _registrable(reply_to["domain"]) != from_reg:
            sev = "high" if _registrable(reply_to["domain"]) in FREEMAIL else "medium"
            add("reply-to-mismatch", "Reply-To differs from the sender", sev,
                f"Replies would go to '{reply_to['address']}' instead of '{sender['address']}'. Attackers use this so your answer reaches them, not the person you think you're writing to.")
    if sender and return_path and return_path["domain"] and from_domain:
        if _registrable(return_path["domain"]) != from_reg:
            add("return-path-mismatch", "Return-Path domain differs from From domain", "low",
                f"Bounce messages go to '{return_path['domain']}'. This is common with newsletters and mailing services, but combined with other red flags it can indicate spoofing.")

    # --- Authentication --------------------------------------------------
    auth = _auth_results(headers)
    auth_rules = {
        "spf": {"fail": "high", "softfail": "medium", "neutral": "low", "none": "medium",
                "permerror": "medium", "temperror": "low", "missing": "low"},
        "dkim": {"fail": "high", "none": "medium", "permerror": "medium",
                 "neutral": "low", "policy": "low", "temperror": "low", "missing": "low"},
        "dmarc": {"fail": "high", "none": "medium", "permerror": "medium",
                  "temperror": "low", "missing": "low"},
    }
    for mech in ("spf", "dkim", "dmarc"):
        result = auth[mech]["result"]
        sev = auth_rules[mech].get(result)
        if sev:
            title = (f"{mech.upper()} result not found" if result == "missing"
                     else f"{mech.upper()} {result}")
            add(f"{mech}-{result}", title, sev, auth[mech]["explanation"])
    d = auth.get("dkim_signing_domain")
    if d and from_reg and _registrable(d) != from_reg:
        add("dkim-domain-mismatch", "DKIM signed by a different domain", "low",
            f"The signature belongs to '{d}', not the From domain '{from_domain}'. Normal for some email services, but it means the signature does not vouch for the visible sender.")

    # --- Routing ---------------------------------------------------------
    hops = _received_hops(headers)
    if not hops:
        add("no-received", "No Received headers", "medium",
            "Delivered email normally has at least one 'Received' line per server it passed through. Missing routing data means the headers are incomplete or were edited.")
    else:
        if len(hops) > 10:
            add("many-hops", f"Unusually long route ({len(hops)} servers)", "low",
                "The message passed through many servers, which can indicate relaying through unusual infrastructure.")
        if any(h["from"] and h["from"].lower() in ("unknown", "localhost") for h in hops):
            add("unknown-relay", "Relay with an unknown or local hostname", "low",
                "A server in the route identified itself as 'unknown' or 'localhost', so its identity could not be confirmed.")
        chronological = [h["_dt"] for h in reversed(hops) if h["_dt"] is not None]
        try:
            out_of_order = any((b - a).total_seconds() < -300 for a, b in zip(chronological, chronological[1:]))
        except TypeError:  # mixing timezone-aware and naive datetimes
            out_of_order = False
        if out_of_order:
            add("time-travel", "Received timestamps are out of order", "medium",
                "Servers add Received lines newest-first, so times should increase from the bottom up. Out-of-order times suggest forged or edited headers.")
        origin = hops[-1]
        if origin["from"] and from_reg and from_reg not in origin["from"].lower() and auth["spf"]["result"] != "pass":
            add("origin-mismatch", "Originating server doesn't belong to the sender's domain", "medium",
                f"The first server in the route was '{origin['from']}', which is unrelated to '{from_domain}', and SPF did not pass.")

    # --- Other consistency checks ---------------------------------------
    if message_id and from_reg:
        mid = re.search(r"@([^>\s]+)", message_id)
        if mid and _registrable(mid.group(1).lower()) != from_reg:
            add("message-id-mismatch", "Message-ID domain differs from sender", "low",
                f"The Message-ID was generated by '{mid.group(1)[:80]}'. Often harmless (mail services), but worth noting alongside other flags.")
    if not date:
        add("missing-date", "No Date header", "low",
            "Legitimate mail clients always add a Date header.")
    if unparsed:
        add("unparsed-lines", f"{len(unparsed)} line(s) could not be parsed", "info",
            "Some lines were not in 'Name: value' format and were skipped. Make sure you pasted only the header section.")

    score = min(100, sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    high = sum(1 for f in findings if f["severity"] == "high")
    if score >= 50 or high >= 2:
        level = "High"
    elif score >= 20 or high:
        level = "Medium"
    else:
        level = "Low"
    summary = {
        "High": "Several serious warning signs. This message is likely spoofed or phishing – do not act on it.",
        "Medium": "Some inconsistencies were found. Verify the message through another channel before acting.",
        "Low": "No major red flags in these headers. Still judge the content: authentication passing does not make a message safe.",
    }[level]

    for h in hops:
        h.pop("_dt", None)

    return {
        "fields": {
            "from": sender, "reply_to": reply_to, "return_path": return_path,
            "subject": subject, "date": date, "message_id": message_id,
        },
        "authentication": auth,
        "received": hops,
        "findings": findings,
        "risk_score": score,
        "risk_level": level,
        "summary": summary,
        "parsed_header_count": len(headers),
        "unparsed_lines": len(unparsed),
        "disclaimer": "Educational analysis only. SPF, DKIM and DMARC passing proves a server was authorised for a domain – not that the sender is honest. Attackers can pass all three using their own look-alike domains.",
    }


SAMPLE_HEADERS = {
    "phishing": """Return-Path: <bounce-7731@mailer-qx7.ru>
Received: from mailer-qx7.ru (unknown [203.0.113.45])
\tby mx.acmecorp.com (Postfix) with ESMTP id 4F2A1C0042
\tfor <you@acmecorp.com>; Mon, 14 Dec 2026 02:47:11 +0000
Received: from localhost (unknown [198.51.100.23])
\tby mailer-qx7.ru with SMTP; Mon, 14 Dec 2026 03:20:05 +0000
Authentication-Results: mx.acmecorp.com;
\tspf=fail (sender IP is 203.0.113.45) smtp.mailfrom=mailer-qx7.ru;
\tdkim=none (message not signed);
\tdmarc=fail action=quarantine header.from=paypa1-secure.com
From: "service@paypal.com" <security@paypa1-secure.com>
Reply-To: paypal.resolution.center@gmail.com
To: you@acmecorp.com
Subject: Your account has been limited
Date: Mon, 14 Dec 2026 02:46:58 +0000
Message-ID: <a81f3@mailer-qx7.ru>""",
    "legitimate": """Return-Path: <bounces+statements@northwindbank.com>
Received: from mail-out-3.northwindbank.com (mail-out-3.northwindbank.com [192.0.2.17])
\tby mx.example.com (Postfix) with ESMTPS id 9C1D2E0101
\tfor <customer@example.com>; Tue, 01 Dec 2026 06:00:04 +0000
Received: from app-07.internal.northwindbank.com (app-07.internal.northwindbank.com [10.4.2.7])
\tby mail-out-3.northwindbank.com with ESMTP; Tue, 01 Dec 2026 06:00:02 +0000
Authentication-Results: mx.example.com;
\tspf=pass smtp.mailfrom=northwindbank.com;
\tdkim=pass header.d=northwindbank.com header.s=s2026;
\tdmarc=pass (p=reject) header.from=northwindbank.com
DKIM-Signature: v=1; a=rsa-sha256; d=northwindbank.com; s=s2026; h=from:to:subject:date; bh=abc=; b=xyz=
From: Northwind Bank <statements@northwindbank.com>
To: customer@example.com
Subject: Your December statement is ready
Date: Tue, 01 Dec 2026 06:00:00 +0000
Message-ID: <20261201060000.77812@northwindbank.com>""",
}
