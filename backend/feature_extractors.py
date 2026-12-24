"""
Dedicated live feature extractors for all three PhishGuard XAI models (Zero Skew):
1. Mendeley Phishing Detection Dataset (41 lexical URL features)
2. UCI Phishing Websites Dataset (30 hybrid URL, SSL, DNS & HTML features in {-1, 0, 1})
3. UCI PhiUSIIL Re-Aligned URL-Only Dataset (18 leakage-free pure URL features)
"""

from __future__ import annotations

import ipaddress
import math
import re
import socket
import ssl
import time
from typing import Any, Dict, Tuple
from urllib.parse import urljoin, urlparse

import numpy as np
import pandas as pd
import requests
import tldextract
from bs4 import BeautifulSoup

# Offline-capable TLD extractor (avoids network PSL lookups during live scans)
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

_SHORTENER_PATTERN = re.compile(
    r"(?:^|\.)("
    r"bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl\.com|tr\.im|is\.gd|"
    r"cli\.gs|yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|"
    r"snipurl\.com|short\.to|budurl\.com|ping\.fm|post\.ly|just\.as|bkite\.com|snipr\.com|"
    r"fic\.kr|loopt\.us|doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|"
    r"bit\.do|lnkd\.in|db\.tt|qr\.ae|adf\.ly|bitly\.com|cur\.lv|ity\.im|q\.gs|po\.st|"
    r"bc\.vc|twitthis\.com|u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|prettylinkpro\.com|"
    r"scrnch\.me|filoops\.info|vzturl\.com|qr\.net|1url\.com|tweez\.me|v\.gd|link\.zip\.net|"
    r"rb\.gy|cutt\.ly|rebrand\.ly|shorturl\.at|tiny\.one"
    r")$",
    re.IGNORECASE,
)

_HIGH_RISK_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "club", "work", "click",
    "link", "buzz", "fit", "loan", "men", "date", "stream", "download",
    "racing", "win", "bid", "trade", "pw", "cc", "ru", "cn", "icu", "vip",
}

_STANDARD_PORTS = {None, 80, 443}
_BOT_PROTECTED_STATUSES = {403, 429, 999}


_DISALLOWED_SCHEMES = re.compile(
    r"^(javascript|data|vbscript|mailto|tel|file|ftp|ftps|blob|about|chrome|edge):",
    re.IGNORECASE,
)


def _is_private_or_reserved_ip(ip_str: str) -> bool:
    """Return True if an IP string belongs to loopback, private, link-local, or reserved space."""
    try:
        ip_obj = ipaddress.ip_address(ip_str.strip("[]"))
        return (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        )
    except ValueError:
        return False


def _is_private_or_local_host(host: str) -> bool:
    h = (host or "").strip().lower().strip("[]")
    if not h:
        return True
    if h in ("localhost", "localhost.localdomain") or h.endswith(".local") or h.endswith(".internal"):
        return True
    return _is_private_or_reserved_ip(h)


def normalize_url(raw_url: str) -> Tuple[str, bool]:
    """Validate and normalize user input into a safe HTTP/HTTPS URL string."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise ValueError("URL cannot be empty.")
    if len(cleaned) > 2048:
        raise ValueError("URL exceeds maximum allowed length (2048 characters).")
    if any(ch in cleaned for ch in ("\r", "\n", "\t")):
        raise ValueError("URL contains invalid control characters.")
    if _DISALLOWED_SCHEMES.match(cleaned):
        raise ValueError("Only http:// and https:// website URLs are supported.")

    scheme_added = False
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+\-.]*://", cleaned):
        if " " in cleaned.split("/", 1)[0]:
            raise ValueError("Please enter a valid domain or URL (e.g. https://example.com).")
        cleaned = f"http://{cleaned}"
        scheme_added = True

    try:
        parsed = urlparse(cleaned)
        _ = parsed.port  # Validates port is numeric and in 0..65535
    except ValueError as exc:
        raise ValueError(f"Malformed URL: {exc}") from exc

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only http:// and https:// website URLs are supported.")

    host = (parsed.hostname or "").strip()
    if not host or any(ch.isspace() for ch in host):
        raise ValueError("Could not parse a valid hostname from the URL.")
    if not _is_ip_address(host) and "." not in host and host.lower() != "localhost":
        raise ValueError("Please enter a valid domain name including a TLD (e.g. example.com).")

    return cleaned, scheme_added


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return float(-sum((c / n) * math.log2(c / n) for c in counts.values()))


def _has_repeated_digits(text: str) -> int:
    return 1 if re.search(r"(\d)\1", text) else 0


def _is_ip_address(host: str) -> bool:
    if not host:
        return False
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        pass
    if re.fullmatch(r"0x[0-9a-fA-F]+(\.0x[0-9a-fA-F]+){3}", host):
        return True
    return False


def _same_registrable_domain(host_a: str, host_b: str) -> bool:
    if not host_a or not host_b:
        return False
    ext_a = _TLD_EXTRACTOR(host_a)
    ext_b = _TLD_EXTRACTOR(host_b)
    if ext_a.domain and ext_b.domain:
        return (ext_a.domain.lower() == ext_b.domain.lower()) and (
            ext_a.suffix.lower() == ext_b.suffix.lower()
        )
    return host_a.lower() == host_b.lower()


def _strip_root_trailing_slash(url: str) -> str:
    """
    Strip trailing slash(es) on root URLs (e.g., https://github.com/ -> https://github.com)
    so browser-normalized homepage URLs match Mendeley & PhiUSIIL training distributions.
    """
    parsed = urlparse(url)
    if parsed.path and parsed.path.strip("/") == "" and not parsed.query and not parsed.fragment:
        return url.rstrip("/")
    return url


# ---------------------------------------------------------------------------
# 1. Mendeley Extractor (41 Lexical URL Features)
# ---------------------------------------------------------------------------

def extract_mendeley_features(url: str) -> Dict[str, float]:
    """Extract the 41 lexical URL features expected by the Mendeley RandomForest model."""
    url = _strip_root_trailing_slash(url)
    parsed = urlparse(url)
    domain = (parsed.hostname or "").lower()
    path = parsed.path or ""

    # Mendeley (Tamal et al.): subdomains = all domain labels before the TLD (parts[:-1])
    domain_parts = [part for part in domain.split(".") if part]
    sub_parts = domain_parts[:-1] if len(domain_parts) > 1 else domain_parts
    sub_str = ".".join(sub_parts)

    specials_url = re.findall(r"[^a-zA-Z0-9]", url)
    specials_dom = re.findall(r"[^a-zA-Z0-9.]", domain)
    specials_sub = re.findall(r"[^a-zA-Z0-9.]", sub_str)

    digits_url = sum(c.isdigit() for c in url)
    digits_dom = sum(c.isdigit() for c in domain)
    digits_sub = sum(c.isdigit() for c in sub_str)

    n_sub_parts = len(sub_parts)
    avg_sub_len = float(np.mean([len(p) for p in sub_parts])) if sub_parts else 0.0
    avg_sub_dots = float(sub_str.count(".")) / n_sub_parts if n_sub_parts else 0.0
    avg_sub_hyphens = float(sub_str.count("-")) / n_sub_parts if n_sub_parts else 0.0
    path_depth = len([seg for seg in path.split("/") if seg])

    return {
        "url_length": float(len(url)),
        "number_of_dots_in_url": float(url.count(".")),
        "having_repeated_digits_in_url": float(_has_repeated_digits(url)),
        "number_of_digits_in_url": float(digits_url),
        "number_of_special_char_in_url": float(len(specials_url)),
        "number_of_hyphens_in_url": float(url.count("-")),
        "number_of_underline_in_url": float(url.count("_")),
        "number_of_slash_in_url": float(url.count("/")),
        "number_of_questionmark_in_url": float(url.count("?")),
        "number_of_equal_in_url": float(url.count("=")),
        "number_of_at_in_url": float(url.count("@")),
        "number_of_dollar_in_url": float(url.count("$")),
        "number_of_exclamation_in_url": float(url.count("!")),
        "number_of_hashtag_in_url": float(url.count("#")),
        "number_of_percent_in_url": float(url.count("%")),
        "domain_length": float(len(domain)),
        "number_of_dots_in_domain": float(domain.count(".")),
        "number_of_hyphens_in_domain": float(domain.count("-")),
        "having_special_characters_in_domain": 1.0 if len(specials_dom) > 0 else 0.0,
        "number_of_special_characters_in_domain": float(len(specials_dom)),
        "having_digits_in_domain": 1.0 if digits_dom > 0 else 0.0,
        "number_of_digits_in_domain": float(digits_dom),
        "having_repeated_digits_in_domain": float(_has_repeated_digits(domain)),
        "number_of_subdomains": float(n_sub_parts),
        "having_dot_in_subdomain": 1.0 if "." in sub_str else 0.0,
        "having_hyphen_in_subdomain": 1.0 if "-" in sub_str else 0.0,
        "average_subdomain_length": round(avg_sub_len, 4),
        "average_number_of_dots_in_subdomain": round(avg_sub_dots, 4),
        "average_number_of_hyphens_in_subdomain": round(avg_sub_hyphens, 4),
        "having_special_characters_in_subdomain": 1.0 if len(specials_sub) > 0 else 0.0,
        "number_of_special_characters_in_subdomain": float(len(specials_sub)),
        "having_digits_in_subdomain": 1.0 if digits_sub > 0 else 0.0,
        "number_of_digits_in_subdomain": float(digits_sub),
        "having_repeated_digits_in_subdomain": float(_has_repeated_digits(sub_str)),
        "having_path": float(int(path_depth > 0)),
        "path_length": float(path_depth),
        "having_query": 1.0 if parsed.query else 0.0,
        "having_fragment": 1.0 if parsed.fragment else 0.0,
        "having_anchor": 1.0 if "#" in url else 0.0,
        "entropy_of_url": round(_shannon_entropy(url), 4),
        "entropy_of_domain": round(_shannon_entropy(domain), 4),
    }


# ---------------------------------------------------------------------------
# 2. UCI Phishing Websites Extractor (30 Hybrid Features in {-1, 0, 1})
# ---------------------------------------------------------------------------

def _check_dns_and_ssl(
    host: str, is_https: bool, timeout: float = 2.5
) -> Tuple[bool, bool, str | None]:
    """Perform a fast DNS lookup and (if HTTPS) a TLS certificate verification."""
    dns_ok = False
    ssl_valid = False
    ssl_issuer: str | None = None

    try:
        old_timeout = socket.getdefaulttimeout()
        socket.setdefaulttimeout(timeout)
        try:
            socket.getaddrinfo(host, 443 if is_https else 80)
            dns_ok = True
        finally:
            socket.setdefaulttimeout(old_timeout)
    except Exception:
        return False, False, None

    if is_https:
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=timeout) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    if cert:
                        ssl_valid = True
                        for item in cert.get("issuer", ()):
                            for k, v in item:
                                if k == "organizationName":
                                    ssl_issuer = str(v)
                                    break
        except Exception:
            ssl_valid = False

    return dns_ok, ssl_valid, ssl_issuer


def _inspect_live_html(
    url: str, domain: str, timeout: float = 3.0
) -> Tuple[Dict[str, int], Dict[str, Any]]:
    """
    Fetch live HTML with a strict 3-second timeout and extract UCI DOM features.
    Bot-protected responses (HTTP 403 / 429 / 999, e.g., LinkedIn) are handled
    gracefully as neutral 0 without penalizing the site as phishing.
    """
    html_features: Dict[str, int] = {
        "favicon": 0,
        "request_url": 0,
        "url_of_anchor": 0,
        "links_in_tags": 0,
        "sfh": 0,
        "submitting_to_email": 0,
        "redirect": 0,
        "on_mouseover": 0,
        "rightclick": 0,
        "popupwindow": 0,
        "iframe": 0,
        "links_pointing_to_page": 0,
    }
    meta: Dict[str, Any] = {
        "http_status": None,
        "final_url": url,
        "redirect_count": 0,
        "html_fetched": False,
        "bot_protected": False,
        "fetch_error": None,
    }

    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
        ),
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    }

    try:
        with requests.get(
            url,
            headers=headers,
            timeout=(timeout, timeout),
            allow_redirects=True,
            stream=True,
        ) as resp:
            meta["http_status"] = resp.status_code
            meta["final_url"] = resp.url
            meta["redirect_count"] = len(resp.history)
            html_features["redirect"] = 1 if len(resp.history) >= 2 else 0

            # Gracefully handle bot-protected endpoints (e.g. LinkedIn 999, Cloudflare 403)
            if resp.status_code in _BOT_PROTECTED_STATUSES:
                meta["bot_protected"] = True
                meta["fetch_error"] = (
                    f"Bot-protected response (HTTP {resp.status_code}); HTML checks kept neutral (0)"
                )
                return html_features, meta

            if resp.status_code >= 400:
                meta["fetch_error"] = f"HTTP {resp.status_code}; HTML checks kept neutral (0)"
                return html_features, meta

            content_type = resp.headers.get("Content-Type", "").lower()
            # Read at most 350 KB to prevent memory or latency spikes on huge downloads
            chunks = []
            bytes_read = 0
            for chunk in resp.iter_content(chunk_size=16384):
                if not chunk:
                    break
                chunks.append(chunk)
                bytes_read += len(chunk)
                if bytes_read >= 350_000:
                    break
            raw_html = b"".join(chunks).decode(resp.encoding or "utf-8", errors="replace")

            if "html" not in content_type and not raw_html.lstrip().startswith("<"):
                meta["fetch_error"] = "Non-HTML response body"
                return html_features, meta

            soup = BeautifulSoup(raw_html, "html.parser")
            meta["html_fetched"] = True
            final_host = (urlparse(resp.url).hostname or domain).lower()
            final_url_str = resp.url

        # 1. Favicon domain check
        favicon_links = soup.find_all("link", rel=lambda r: r and "icon" in str(r).lower())
        if favicon_links:
            fav_href = favicon_links[0].get("href", "")
            fav_host = (urlparse(urljoin(final_url_str, fav_href)).hostname or "").lower()
            html_features["favicon"] = (
                1 if (not fav_host or _same_registrable_domain(fav_host, final_host)) else -1
            )
        else:
            html_features["favicon"] = 1

        # 2. External asset ratio (img, audio, embed, video)
        asset_urls = [
            urljoin(final_url_str, tag.get("src"))
            for tag in soup.find_all(["img", "audio", "embed", "video", "source"])
            if tag.get("src") and not str(tag.get("src")).startswith("data:")
        ]
        if asset_urls:
            ext_assets = sum(
                1
                for u in asset_urls
                if not _same_registrable_domain(urlparse(u).hostname or "", final_host)
            )
            ext_ratio = ext_assets / len(asset_urls)
            html_features["request_url"] = 1 if ext_ratio < 0.22 else (-1 if ext_ratio >= 0.61 else 0)
        else:
            html_features["request_url"] = 1

        # 3. Anchor link safety
        anchors = soup.find_all("a", href=True)
        if anchors:
            suspicious_a = 0
            for a in anchors:
                href = (a.get("href") or "").strip().lower()
                if href in ("", "#", "#content", "#skip") or href.startswith("javascript:") or href.startswith("mailto:"):
                    suspicious_a += 1
                else:
                    a_host = (urlparse(urljoin(final_url_str, href)).hostname or "").lower()
                    if a_host and not _same_registrable_domain(a_host, final_host):
                        suspicious_a += 1
            a_ratio = suspicious_a / len(anchors)
            html_features["url_of_anchor"] = 1 if a_ratio < 0.31 else (0 if a_ratio <= 0.67 else -1)
        else:
            html_features["url_of_anchor"] = 0

        # 4. External script / stylesheet links
        tag_urls = [
            urljoin(final_url_str, ref)
            for tag in soup.find_all(["link", "script"])
            for ref in [tag.get("href") or tag.get("src")]
            if ref
        ]
        if tag_urls:
            ext_tags = sum(
                1
                for u in tag_urls
                if not _same_registrable_domain(urlparse(u).hostname or "", final_host)
            )
            t_ratio = ext_tags / len(tag_urls)
            html_features["links_in_tags"] = 1 if t_ratio < 0.17 else (0 if t_ratio <= 0.81 else -1)
        else:
            html_features["links_in_tags"] = 1

        # 5. Server Form Handler (SFH) & mailto submission
        forms = soup.find_all("form")
        sfh_val = 1
        mailto_detected = False
        for form in forms:
            action = (form.get("action") or "").strip()
            if action.lower().startswith("mailto:"):
                mailto_detected = True
            if action in ("", "about:blank", "#"):
                sfh_val = -1
                break
            act_host = (urlparse(urljoin(final_url_str, action)).hostname or "").lower()
            if act_host and not _same_registrable_domain(act_host, final_host):
                sfh_val = 0
        html_features["sfh"] = sfh_val
        if re.search(r"mailto:|mail\s*\(", raw_html, re.IGNORECASE):
            mailto_detected = True
        html_features["submitting_to_email"] = -1 if mailto_detected else 1

        # 6. Behavioral JS / DOM checks
        html_features["on_mouseover"] = (
            -1 if re.search(r"onmouseover\s*=.*window\.status", raw_html, re.IGNORECASE) else 1
        )
        html_features["rightclick"] = (
            -1
            if re.search(r"event\.button\s*==\s*2|oncontextmenu\s*=\s*['\"]return\s+false", raw_html, re.IGNORECASE)
            else 1
        )
        html_features["popupwindow"] = (
            -1 if re.search(r"window\.open\s*\(|alert\s*\(.*password", raw_html, re.IGNORECASE) else 1
        )

        iframes = soup.find_all("iframe")
        suspicious_iframe = any(
            str(ifr.get("frameborder", "")).strip() == "0"
            or "display:none" in str(ifr.get("style", "")).replace(" ", "").lower()
            or str(ifr.get("width", "")).strip() in ("0", "1")
            for ifr in iframes
        )
        html_features["iframe"] = -1 if suspicious_iframe else 1

        internal_links = sum(
            1
            for a in anchors
            if _same_registrable_domain(
                urlparse(urljoin(final_url_str, a.get("href", ""))).hostname or final_host,
                final_host,
            )
        )
        html_features["links_pointing_to_page"] = 1 if internal_links >= 3 else (0 if internal_links >= 1 else -1)

    except requests.exceptions.Timeout:
        meta["fetch_error"] = f"Timed out after {timeout:.1f}s (neutral 0 fallback)"
    except requests.exceptions.SSLError:
        meta["fetch_error"] = "TLS verification error during HTTP fetch"
    except requests.exceptions.RequestException as exc:
        meta["fetch_error"] = f"Site unreachable ({type(exc).__name__}); neutral 0 fallback"
    except Exception as exc:
        meta["fetch_error"] = f"HTML parse error ({type(exc).__name__}); neutral 0 fallback"

    return html_features, meta


def extract_uci_features(
    url: str, live_fetch: bool = True
) -> Tuple[Dict[str, float], Dict[str, Any]]:
    """
    Extract the 30 hybrid UCI Phishing Websites features in {-1, 0, 1}.
    +1 = Legitimate indicator | 0 = Neutral/Fallback | -1 = Phishing indicator
    (redirect: 0 = <=1 redirect [legit], 1 = >=2 redirects [suspicious]).
    """
    t0 = time.perf_counter()
    parsed = urlparse(url)
    domain = (parsed.hostname or "").lower()
    is_https = parsed.scheme.lower() == "https"
    ext = _TLD_EXTRACTOR(url)
    tld = (ext.suffix or "").lower().split(".")[-1]
    subdomains = [s for s in ext.subdomain.split(".") if s and s.lower() != "www"]

    is_ip = _is_ip_address(domain)
    url_len = len(url)
    is_shortener = bool(_SHORTENER_PATTERN.search(domain))
    has_at = "@" in url
    has_double_slash_redir = url.rfind("//") > 7
    has_prefix_suffix = "-" in (ext.domain or domain)

    sub_score = 1 if len(subdomains) == 0 else (0 if len(subdomains) == 1 else -1)
    try:
        parsed_port = parsed.port
    except ValueError:
        parsed_port = -1
    port_val = 1 if parsed_port in _STANDARD_PORTS else -1
    https_in_domain = -1 if "https" in domain else 1
    abnormal_url = -1 if (is_ip or not ext.domain) else 1
    stat_report = -1 if (tld in _HIGH_RISK_TLDS or is_ip) else 1

    diagnostics: Dict[str, Any] = {
        "live_fetch_enabled": live_fetch,
        "dns_resolved": None,
        "ssl_verified": None,
        "ssl_issuer": None,
        "http_status": None,
        "final_url": url,
        "redirect_count": 0,
        "html_fetched": False,
        "bot_protected": False,
        "fetch_error": None,
        "live_fetch_ms": 0.0,
    }

    features: Dict[str, int] = {
        "having_ip_address": -1 if is_ip else 1,
        "url_length": 1 if url_len < 54 else (0 if url_len <= 75 else -1),
        "shortining_service": -1 if is_shortener else 1,
        "having_at_symbol": -1 if has_at else 1,
        "double_slash_redirecting": -1 if has_double_slash_redir else 1,
        "prefix_suffix": -1 if has_prefix_suffix else 1,
        "having_sub_domain": sub_score,
        "sslfinal_state": 1 if is_https else -1,
        "domain_registration_length": 0,
        "favicon": 0,
        "port": port_val,
        "https_token": https_in_domain,
        "request_url": 0,
        "url_of_anchor": 0,
        "links_in_tags": 0,
        "sfh": 0,
        "submitting_to_email": 0,
        "abnormal_url": abnormal_url,
        "redirect": 0,
        "on_mouseover": 0,
        "rightclick": 0,
        "popupwindow": 0,
        "iframe": 0,
        "age_of_domain": 0,
        "dnsrecord": 0,
        "web_traffic": 0,   # Deprecated Alexa rank -> neutral 0
        "page_rank": 0,     # Deprecated PageRank -> neutral 0
        "google_index": 0,  # Deprecated scraping metric -> neutral 0
        "links_pointing_to_page": 0,
        "statistical_report": stat_report,
    }

    if live_fetch:
        if _is_private_or_local_host(domain):
            diagnostics["fetch_error"] = "Private/local address skipped for live fetch (SSRF guard); neutral 0 fallback"
        else:
            dns_ok, ssl_valid, ssl_issuer = _check_dns_and_ssl(domain, is_https, timeout=2.5)
            diagnostics["dns_resolved"] = dns_ok
            diagnostics["ssl_verified"] = ssl_valid if is_https else False
            diagnostics["ssl_issuer"] = ssl_issuer
            features["dnsrecord"] = 1 if dns_ok else -1

            if is_https:
                features["sslfinal_state"] = 1 if ssl_valid else (0 if dns_ok else -1)
            else:
                features["sslfinal_state"] = -1

            if dns_ok:
                # Verify resolved IP is not private/loopback before outbound HTTP fetch
                resolved_private = False
                try:
                    for info in socket.getaddrinfo(domain, 443 if is_https else 80):
                        if _is_private_or_reserved_ip(str(info[4][0])):
                            resolved_private = True
                            break
                except Exception:
                    pass
                if resolved_private:
                    diagnostics["fetch_error"] = "Resolved to private IP (SSRF guard); HTML checks kept neutral (0)"
                else:
                    html_feats, html_meta = _inspect_live_html(url, domain, timeout=3.0)
                    features.update(html_feats)
                    diagnostics.update(html_meta)
            else:
                diagnostics["fetch_error"] = "DNS lookup failed; HTML checks kept neutral (0)"
    else:
        diagnostics["fetch_error"] = "Live fetch disabled; network/HTML checks kept neutral (0)"

    diagnostics["live_fetch_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    return {k: float(v) for k, v in features.items()}, diagnostics


# ---------------------------------------------------------------------------
# 3. PhiUSIIL Re-Aligned Extractor (18 Leakage-Free Pure URL Features)
# ---------------------------------------------------------------------------

def extract_phiusiil_features(url: str) -> Dict[str, float]:
    """
    Extract the exact 18 pure URL features directly from the raw URL string,
    matching the retrained PhiUSIIL URL-Only HGB model (zero training-serving skew).
    """
    url = _strip_root_trailing_slash(url)
    parsed = urlparse(url)
    domain = (parsed.hostname or "").lower()
    ext = _TLD_EXTRACTOR(url)
    tld = ext.suffix or ""

    url_len = max(1, len(url))
    is_https = 1 if parsed.scheme.lower() == "https" else 0
    is_ip = 1 if _is_ip_address(domain) else 0

    sub_parts = [s for s in ext.subdomain.split(".") if s] if ext.subdomain else []
    n_sub = len(sub_parts)

    obf_matches = re.findall(r"%[0-9a-fA-F]{2}", url)
    n_obf = len(obf_matches)
    has_obf = 1 if n_obf > 0 else 0

    n_letters = sum(1 for c in url if c.isalpha())
    n_digits = sum(1 for c in url if c.isdigit())
    n_equals = url.count("=")
    n_qmark = url.count("?")
    n_amp = url.count("&")
    n_other_special = sum(
        1 for c in url if (not c.isalnum()) and (c not in ("=", "?", "&"))
    )

    return {
        "URLLength": float(url_len),
        "DomainLength": float(len(domain)),
        "IsDomainIP": float(is_ip),
        "TLDLength": float(len(tld)),
        "NoOfSubDomain": float(n_sub),
        "HasObfuscation": float(has_obf),
        "NoOfObfuscatedChar": float(n_obf),
        "ObfuscationRatio": round(n_obf / url_len, 6),
        "NoOfLettersInURL": float(n_letters),
        "LetterRatioInURL": round(n_letters / url_len, 6),
        "NoOfDegitsInURL": float(n_digits),
        "DegitRatioInURL": round(n_digits / url_len, 6),
        "NoOfEqualsInURL": float(n_equals),
        "NoOfQMarkInURL": float(n_qmark),
        "NoOfAmpersandInURL": float(n_amp),
        "NoOfOtherSpecialCharsInURL": float(n_other_special),
        "SpacialCharRatioInURL": round(n_other_special / url_len, 6),
        "IsHTTPS": float(is_https),
    }


def align_features_to_model(
    feature_dict: Dict[str, float], model: Any
) -> pd.DataFrame:
    """Align extracted features dynamically to `model.feature_names_in_`."""
    expected_cols = list(model.feature_names_in_)
    ordered_row = {col: float(feature_dict.get(col, 0.0)) for col in expected_cols}
    return pd.DataFrame([ordered_row], columns=expected_cols)
