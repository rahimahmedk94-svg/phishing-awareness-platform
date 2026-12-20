"""Offline, heuristic URL analysis.

SAFETY: this module only parses the text of the URL. It never resolves DNS,
opens a connection, follows redirects or downloads anything, so analysing a
malicious link cannot expose the user (or the server) to it.

LIMITATION: heuristics can produce false positives and false negatives. A low
risk score does not prove that a URL is safe.
"""
import ipaddress
import re
from urllib.parse import parse_qsl, unquote, urlsplit

MAX_URL_LENGTH = 2048

KNOWN_BRANDS = [
    "paypal", "google", "gmail", "microsoft", "outlook", "office", "office365",
    "live", "apple", "icloud", "amazon", "facebook", "instagram", "whatsapp",
    "netflix", "linkedin", "twitter", "dropbox", "adobe", "docusign", "github",
    "chase", "wellsfargo", "bankofamerica", "citibank", "hsbc", "barclays",
    "dhl", "fedex", "ups", "usps", "royalmail", "binance", "coinbase", "steam",
    "yahoo", "spotify", "ebay", "walmart", "zoom",
    # Fictional brands used in the training scenarios
    "contoso365", "northwindbank", "parcelswift", "acmecorp",
]

# The real registrable domains of the brands above (for "brand outside its
# own domain" checks). Anything not listed defaults to <brand>.com.
BRAND_DOMAINS = {
    "microsoft": {"microsoft.com", "microsoftonline.com", "live.com", "office.com", "azure.com", "windows.com"},
    "google": {"google.com", "googleusercontent.com", "googleapis.com", "gstatic.com", "youtube.com"},
    "apple": {"apple.com", "icloud.com"},
    "facebook": {"facebook.com", "fb.com", "messenger.com"},
    "paypal": {"paypal.com", "paypal.me"},
    "office365": {"office.com", "microsoft.com", "office365.com"},
    "outlook": {"outlook.com", "live.com", "microsoft.com"},
    "gmail": {"gmail.com", "google.com"},
    "royalmail": {"royalmail.com", "royalmail.co.uk"},
    "usps": {"usps.com"},
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "s.id",
    "t.ly", "bl.ink", "lnkd.in", "shorte.st", "adf.ly", "v.gd",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "zip", "mov", "click", "work",
    "support", "rest", "country", "kim", "loan", "men", "date", "review",
    "party", "fit", "cam", "icu", "buzz", "monster", "cyou", "sbs",
}

# Common multi-part public suffixes (a small offline subset of the Public
# Suffix List – good enough for education, documented as a limitation).
MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "com.pk", "net.pk", "org.pk", "edu.pk", "gov.pk", "co.in", "net.in",
    "org.in", "co.jp", "co.nz", "com.br", "com.cn", "com.sg", "com.my",
    "co.za", "com.tr", "com.mx", "com.sa", "com.eg", "co.id", "com.ng",
}

SENSITIVE_WORDS = {
    "login", "log-in", "signin", "sign-in", "verify", "verification", "update",
    "secure", "security", "account", "banking", "confirm", "password",
    "wallet", "unlock", "suspend", "suspended", "billing", "invoice", "webscr",
}

RISKY_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".msi", ".js", ".jar", ".vbs",
    ".ps1", ".apk", ".zip", ".rar", ".7z", ".iso", ".img", ".hta", ".docm",
    ".xlsm",
}

REDIRECT_PARAMS = {"url", "redirect", "redirect_uri", "redirect_url", "next",
                   "return", "returnurl", "goto", "dest", "destination", "continue", "target"}

HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"),
              ("4", "a"), ("5", "s"), ("7", "t"), ("8", "b"), ("9", "g")]

SEVERITY_POINTS = {"high": 35, "medium": 15, "low": 5}

# Any one of these is strong enough on its own to rate a link High risk.
CRITICAL_INDICATORS = {"dangerous-scheme", "userinfo-at", "lookalike-domain", "homograph",
                       "obfuscated-ip", "double-extension", "brand-in-subdomain", "brand-in-domain"}


class URLValidationError(ValueError):
    """Raised for input that cannot be analysed (safe to show to the user)."""


# ------------------------------------------------------------------ helpers
def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1,
                               previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def normalize_homoglyphs(label: str) -> str:
    out = label.lower()
    for fake, real in HOMOGLYPHS:
        out = out.replace(fake, real)
    return out


def split_registrable(host: str) -> tuple[str, str, str]:
    """Return (subdomain, registrable_label, suffix) for a hostname."""
    parts = host.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_PART_SUFFIXES:
        suffix = ".".join(parts[-2:])
        label = parts[-3]
        sub = ".".join(parts[:-3])
    elif len(parts) >= 2:
        suffix = parts[-1]
        label = parts[-2]
        sub = ".".join(parts[:-2])
    else:
        return "", host, ""
    return sub, label, suffix


def brand_official_domains(brand: str) -> set[str]:
    return BRAND_DOMAINS.get(brand, {f"{brand}.com"})


def find_lookalike_brand(label: str) -> str | None:
    """Return the brand a domain label imitates (but is not), if any."""
    label = label.lower()
    if not label or label in KNOWN_BRANDS:
        return None
    # Check the whole label and each hyphen-separated part (paypa1-secure).
    candidates = [label] + [p for p in label.split("-") if len(p) >= 5]
    for candidate in candidates:
        if candidate in KNOWN_BRANDS:
            continue  # exact brand token is handled by the brand-in-domain check
        normalized = normalize_homoglyphs(candidate)
        compact = normalized.replace("-", "")
        for brand in KNOWN_BRANDS:
            if normalized == brand or compact == brand:
                return brand
            if len(brand) >= 5 and len(candidate) >= 4 and levenshtein(compact, brand) <= (1 if len(brand) < 8 else 2):
                return brand
    return None


def find_embedded_brand(text: str) -> str | None:
    """Return a brand name that appears inside text (e.g. 'paypal-secure')."""
    tokens = re.split(r"[.\-_]", text.lower())
    for brand in KNOWN_BRANDS:
        if len(brand) < 4:
            # Short brands (dhl, ups) must match a whole token to avoid noise.
            if brand in tokens:
                return brand
        elif brand in text.lower():
            return brand
    return None


def _parse_ip(host: str):
    """Detect dotted, IPv6, and obfuscated integer/hex/octal IPv4 hosts."""
    h = host.strip("[]")
    try:
        return ipaddress.ip_address(h)
    except ValueError:
        pass
    if re.fullmatch(r"0x[0-9a-f]+|\d+", h):
        try:
            value = int(h, 16) if h.startswith("0x") else int(h)
            if 0 <= value <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(value)
        except ValueError:
            return None
    if re.fullmatch(r"(0x[0-9a-f]+|0[0-7]*|\d+)(\.(0x[0-9a-f]+|0[0-7]*|\d+)){3}", h):
        try:
            octets = [int(p, 0) if not re.fullmatch(r"0[0-7]+", p) else int(p, 8) for p in h.split(".")]
            if all(0 <= o <= 255 for o in octets):
                return ipaddress.IPv4Address(".".join(map(str, octets)))
        except ValueError:
            return None
    return None


# ------------------------------------------------------------------ analysis
def validate_url_input(raw: str) -> str:
    if not isinstance(raw, str):
        raise URLValidationError("URL must be text.")
    url = raw.strip()
    if not url:
        raise URLValidationError("Please enter a URL to analyse.")
    if len(url) > MAX_URL_LENGTH:
        raise URLValidationError(f"URL is too long (maximum {MAX_URL_LENGTH} characters).")
    if re.search(r"[\s\x00-\x1f\x7f]", url):
        raise URLValidationError("URLs cannot contain spaces, line breaks or control characters.")
    return url


def analyze_url(raw: str) -> dict:
    url = validate_url_input(raw)
    indicators: list[dict] = []

    def add(code, title, severity, explanation):
        indicators.append({"id": code, "title": title, "severity": severity,
                           "explanation": explanation})

    # Dangerous non-web schemes are reported without further parsing.
    scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):", url)
    assumed_scheme = False
    if scheme_match and scheme_match.group(1).lower() not in ("http", "https"):
        scheme = scheme_match.group(1).lower()
        if scheme in ("javascript", "data", "vbscript", "file"):
            add("dangerous-scheme", f"Dangerous '{scheme}:' link", "high",
                f"'{scheme}:' links can run code or open local/embedded content instead of a website. Legitimate emails never need them.")
            return _build_result(url, indicators, components={"scheme": scheme},
                                 assumed_scheme=False, force_level="High")
        if "." not in scheme:  # e.g. 'mailto:', 'ftp:'
            raise URLValidationError("Only web links (http:// or https://) can be analysed.")
    if not re.match(r"^https?://", url, re.IGNORECASE):
        url_for_parse = "http://" + url.lstrip("/")
        assumed_scheme = True
    else:
        url_for_parse = url

    try:
        parts = urlsplit(url_for_parse)
        port = parts.port  # raises ValueError for invalid ports
    except ValueError:
        raise URLValidationError("This URL is malformed and could not be parsed.")

    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise URLValidationError("This URL does not contain a valid host name.")
    if not re.fullmatch(r"[a-z0-9.\-_\[\]:\u00a1-\uffff]+", host):
        raise URLValidationError("The host name contains characters that are not valid.")
    if len(host) > 253:
        raise URLValidationError("The host name is too long to be valid.")

    scheme = parts.scheme.lower()
    path = parts.path or "/"
    query = parts.query

    # 1. Transport security
    if scheme == "http" and not assumed_scheme:
        add("no-https", "Not using HTTPS", "medium",
            "The connection is not encrypted. Any login or payment page on plain HTTP is a serious red flag. (Note: HTTPS alone does not mean a site is trustworthy – attackers use it too.)")
    elif assumed_scheme:
        add("no-scheme", "No http/https scheme given", "low",
            "The URL was analysed as if it started with http://. Always check the full link, including its scheme.")

    # 2. Credentials / '@' trick in the authority part
    if parts.username is not None or "@" in parts.netloc:
        add("userinfo-at", "'@' symbol hides the real destination", "high",
            f"Everything before '@' is ignored by the browser. This link actually goes to '{host}', not the name shown first.")

    # 3. Raw / obfuscated IP address
    ip = _parse_ip(host)
    if ip is not None:
        detail = "a private/internal" if ip.is_private or ip.is_loopback else "a public"
        add("ip-host", "IP address used instead of a domain name", "high",
            f"The link points to {detail} IP address ({ip}). Legitimate organisations use their domain names; raw IPs are common in phishing and malware hosting.")
        if str(ip) != host.strip("[]"):
            add("obfuscated-ip", "Obfuscated IP address", "high",
                "The IP address is written in an unusual numeric/hex form to disguise it.")

    registrable = host
    sub = label = suffix = ""
    if ip is None:
        sub, label, suffix = split_registrable(host)
        registrable = f"{label}.{suffix}" if suffix else label

        # 4. Punycode / non-ASCII (homograph attacks)
        if "xn--" in host or any(ord(c) > 127 for c in host):
            add("homograph", "International characters / punycode in domain", "high",
                "The domain uses non-Latin characters (or their 'xn--' punycode form) that can look identical to a real brand, e.g. Cyrillic 'а' instead of Latin 'a'.")

        # 5. URL shortener
        if registrable in URL_SHORTENERS or host in URL_SHORTENERS:
            add("shortener", "URL shortener hides the destination", "medium",
                f"'{host}' is a link-shortening service. You can't see where the link really goes until you click it.")

        # 6. Look-alike domain (typosquatting / homoglyphs)
        lookalike = find_lookalike_brand(label)
        if lookalike:
            add("lookalike-domain", f"Look-alike of '{lookalike}'", "high",
                f"'{registrable}' closely resembles the brand '{lookalike}' (swapped, missing or substituted characters such as 0→o or rn→m). Official domain: {', '.join(sorted(brand_official_domains(lookalike)))}.")
        else:
            # 7. Brand used in subdomain or inside an unrelated domain
            official = None
            sub_brand = find_embedded_brand(sub) if sub else None
            label_brand = find_embedded_brand(label)
            if label_brand and label_brand != label and registrable not in brand_official_domains(label_brand):
                official = label_brand
                add("brand-in-domain", f"Brand name '{label_brand}' inside an unrelated domain", "high",
                    f"'{registrable}' contains '{label_brand}' plus extra words. Attackers register domains like 'brand-secure-login.com'; the real site is {', '.join(sorted(brand_official_domains(label_brand)))}.")
            if sub_brand and registrable not in brand_official_domains(sub_brand) and official != sub_brand:
                add("brand-in-subdomain", f"Brand name '{sub_brand}' used as a subdomain", "high",
                    f"The real domain here is '{registrable}'. Putting '{sub_brand}' in front (e.g. {sub_brand}.com.{registrable}) is a trick to make the link look official.")

        # 8. Suspicious TLD
        if suffix.split(".")[-1] in SUSPICIOUS_TLDS:
            add("suspicious-tld", f"Uncommon top-level domain '.{suffix}'", "medium",
                f"'.{suffix}' domains are cheap and frequently abused for phishing. Most established organisations use well-known endings like .com, .org or a country code.")

        # 9. Excessive subdomains
        if sub and sub.count(".") + 1 >= 3:
            add("many-subdomains", "Unusually many subdomains", "medium",
                f"The host has {sub.count('.') + 1} subdomain levels. Long chains are used to push the real domain out of view on mobile screens.")

        # 10. Many hyphens
        if label.count("-") >= 2 and not label.startswith("xn--"):
            add("hyphenated-domain", "Domain with several hyphens", "low",
                f"'{label}' contains multiple hyphens, a pattern common in throwaway phishing domains.")

    # 11. Non-standard port
    if port is not None and port not in (80, 443):
        add("non-standard-port", f"Non-standard port :{port}", "medium",
            "Normal websites use the default ports. A custom port often indicates a temporary or improperly configured server.")

    # 12. Sensitive words in path/query
    path_query = unquote(f"{path}?{query}").lower()
    found_words = sorted({w for w in SENSITIVE_WORDS if w in path_query})
    if found_words:
        add("sensitive-keywords", "Login/verification keywords in the link", "low",
            f"The path or query contains words such as {', '.join(found_words[:5])}. Combined with other signs, this suggests a credential-harvesting page.")

    # 13. Hidden redirect
    for key, value in parse_qsl(query, keep_blank_values=True):
        if key.lower() in REDIRECT_PARAMS and re.match(r"^(https?:)?//", unquote(value), re.I):
            add("open-redirect", "Redirect to another site hidden in the link", "medium",
                f"The '{key}' parameter sends you on to '{unquote(value)[:80]}'. Attackers abuse redirects on trusted sites to disguise the final destination.")
            break
    if "//" in path:
        add("double-slash-path", "Double slash inside the path", "low",
            "'//' inside the path can be used to confuse readers or trigger redirects.")

    # 14. Risky file download
    lower_path = unquote(path).lower()
    ext = next((e for e in RISKY_EXTENSIONS if lower_path.endswith(e)), None)
    if ext:
        add("risky-file", f"Link downloads a '{ext}' file", "high",
            "The link points directly at a file type that can run code or hide malware.")
    if re.search(r"\.(pdf|docx?|xlsx?|jpg|png)\.(exe|scr|js|bat|cmd|vbs)$", lower_path):
        add("double-extension", "Double file extension", "high",
            "A name like 'invoice.pdf.exe' pretends to be a document but is a program.")

    # 15. Encoding / length
    encoded = len(re.findall(r"%[0-9a-fA-F]{2}", url))
    if encoded >= 6:
        add("heavy-encoding", "Heavy URL encoding", "low",
            f"The link contains {encoded} percent-encoded characters, which can be used to hide words from filters and readers.")
    if len(url) > 120:
        add("long-url", "Very long URL", "low",
            f"The URL is {len(url)} characters long. Long links make it harder to spot the real domain.")

    components = {
        "scheme": scheme, "host": host, "registered_domain": registrable,
        "port": port, "path": path, "query": query,
    }
    return _build_result(url, indicators, components, assumed_scheme)


def _build_result(url, indicators, components, assumed_scheme, force_level=None):
    score = min(100, sum(SEVERITY_POINTS[i["severity"]] for i in indicators))
    if force_level:
        level = force_level
        score = max(score, 90)
    elif score >= 50 or any(i["id"] in CRITICAL_INDICATORS for i in indicators):
        level = "High"
    elif score >= 15:
        level = "Medium"
    else:
        level = "Low"

    if level == "High":
        summary = "Multiple strong phishing indicators. Do not click, enter details, or download anything from this link."
        recommendations = [
            "Do not open this link. If it arrived by email or message, report it as phishing.",
            "If you already entered a password, change it immediately from the official site and enable multi-factor authentication.",
            "Reach the organisation by typing its official address or using its app – never via this link.",
        ]
    elif level == "Medium":
        summary = "Some warning signs were found. Treat this link with caution and verify it independently."
        recommendations = [
            "Verify the link with the sender through a separate, trusted channel.",
            "Navigate to the site by typing the official address instead of clicking.",
            "Never enter credentials or payment details on a page you reached from an unexpected link.",
        ]
    else:
        summary = "No strong warning signs were detected by these checks."
        recommendations = [
            "Low risk does not guarantee safety – still check that you expected this link.",
            "Look at the domain carefully before signing in anywhere.",
        ]

    return {
        "submitted_url": url,
        "assumed_scheme": assumed_scheme,
        "components": components,
        "risk_score": score,
        "risk_level": level,
        "summary": summary,
        "indicators": indicators,
        "recommendations": recommendations,
        "disclaimer": "This is an offline heuristic analysis for training. It does not visit the URL and cannot guarantee that a link is safe or malicious.",
    }
