"""Single-host, fixed-port audit. No crawling, port scanning or redirect following."""
from __future__ import annotations

import http.client
import ipaddress
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlsplit

from . import __version__

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
HSTS_MAX_AGE = re.compile(r"^max-age\s*=\s*(\d+)$", re.I)


def normalize_hostname(value: str) -> str:
    """Accept a DNS hostname only, convert IDNs to ASCII, reject IP literals."""
    raw = value.strip().rstrip(".")
    try:
        host = raw.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Invalid internationalized hostname.") from exc
    if len(host) > 253 or not all(LABEL.fullmatch(x) for x in host.split(".")):
        raise ValueError("Enter a hostname only, without scheme, path, port or credentials.")
    if "." not in host or host.endswith((".localhost", ".local", ".internal", ".onion", ".test", ".invalid", ".example")):
        raise ValueError("Enter a publicly resolvable DNS hostname.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return host
    raise ValueError("IP literals are outside the audit scope.")


def public_ip(value: str) -> bool:
    ip = ipaddress.ip_address(value)
    # is_global alone does not exclude multicast in all Python versions.
    return ip.is_global and not (
        ip.is_multicast or ip.is_unspecified or ip.is_reserved
        or ip.is_loopback or ip.is_link_local
    )


def resolve(host: str) -> list[str]:
    """Collect OS resolver A/AAAA results; fail closed if any are non-public."""
    records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    addresses = {str(ipaddress.ip_address(r[4][0])) for r in records}
    if not addresses:
        raise ValueError("No IPv4 or IPv6 addresses returned.")
    if not all(public_ip(x) for x in addresses):
        raise ValueError("DNS includes a non-public address; network checks were blocked.")
    return sorted(addresses, key=lambda x: (ipaddress.ip_address(x).version, ipaddress.ip_address(x)))


class PinnedHTTP(http.client.HTTPConnection):
    """Connect to a previously validated address; preserve the hostname header."""
    def __init__(self, host: str, address: str, timeout: float):
        super().__init__(host, port=80, timeout=timeout)
        self.address = address

    def connect(self) -> None:
        self.sock = socket.create_connection((self.address, 80), timeout=self.timeout)


class PinnedHTTPS(http.client.HTTPSConnection):
    """Pin the connection address while using normal SNI and hostname verification."""
    def __init__(self, host: str, address: str, timeout: float):
        self.context = ssl.create_default_context()
        super().__init__(host, port=443, timeout=timeout, context=self.context)
        self.address = address

    def connect(self) -> None:
        raw = socket.create_connection((self.address, 443), timeout=self.timeout)
        try:
            self.sock = self.context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def redirect_summary(scheme: str, host: str, location: str | None) -> dict[str, Any]:
    """Report only the redirect scheme and host, not path/query/fragment/userinfo."""
    if not location:
        return {"present": False}
    try:
        target = urlsplit(urljoin(f"{scheme}://{host}/", location))
        port = target.port  # raises for invalid ports
        if target.scheme not in {"http", "https"} or not target.hostname or target.username or target.password:
            return {"present": True, "valid_http_destination": False}
        return {
            "present": True,
            "valid_http_destination": True,
            "scheme": target.scheme,
            "hostname": target.hostname,
            "port": port,
            "same_hostname": target.hostname.lower().rstrip(".") == host,
        }
    except (ValueError, UnicodeError):
        return {"present": True, "valid_http_destination": False}


def header_observations(headers: Any) -> dict[str, Any]:
    """Interpret selected controls without retaining raw header or cookie values."""
    hsts = headers.get("Strict-Transport-Security")
    csp = headers.get("Content-Security-Policy")
    xfo = headers.get("X-Frame-Options")
    max_age = None
    if hsts is not None:
        ages = [
            m.group(1)
            for part in hsts.split(";")
            if (m := HSTS_MAX_AGE.fullmatch(part.strip()))
        ]
        if len(ages) == 1 and len(ages[0]) <= 18:
            max_age = int(ages[0])
    # Presence of a directive is not a full policy evaluation.
    frame_ancestors = any(
        p.strip().lower().split(None, 1)[0] == "frame-ancestors"
        for p in (csp or "").split(";") if p.strip()
    )
    return {
        "hsts_present": hsts is not None,
        "hsts_max_age_seconds": max_age,
        "csp_present": bool(csp and csp.strip()),
        "csp_report_only_present": bool(headers.get("Content-Security-Policy-Report-Only")),
        "csp_frame_ancestors_present": frame_ancestors,
        "x_content_type_options_nosniff": (headers.get("X-Content-Type-Options") or "").strip().lower() == "nosniff",
        "x_frame_options_recognized": (xfo or "").strip().lower() in {"deny", "sameorigin"},
        "referrer_policy_present": bool(headers.get("Referrer-Policy")),
        "permissions_policy_present": bool(headers.get("Permissions-Policy")),
    }


def tls_observations(sock: ssl.SSLSocket, now: datetime) -> dict[str, Any]:
    cert = sock.getpeercert()
    expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), tz=timezone.utc)
    cipher = sock.cipher()
    return {
        "verified": True,
        "protocol": sock.version(),
        "cipher": cipher[0] if cipher else None,
        "not_after_utc": expires.isoformat(),
        "days_until_expiry": (expires - now).days,
    }


def probe(host: str, address: str, scheme: str, timeout: float, now: datetime) -> dict[str, Any]:
    """One direct GET per scheme, root only. Read response headers, not content."""
    conn = PinnedHTTPS(host, address, timeout) if scheme == "https" else PinnedHTTP(host, address, timeout)
    tls = None
    try:
        conn.connect()
        if scheme == "https":
            tls = tls_observations(conn.sock, now)
        conn.request("GET", "/", headers={
            "User-Agent": f"digital-exposure-audit/{__version__}",
            "Accept": "text/html, */*;q=0.1",
            "Connection": "close",
        })
        response = conn.getresponse()
        try:
            result = {
                "status": response.status,
                "redirect": redirect_summary(scheme, host, response.getheader("Location")) if 300 <= response.status < 400 else {"present": False},
                "headers": header_observations(response.headers) if scheme == "https" and 200 <= response.status < 300 else None,
            }
            if tls is not None:
                result["tls"] = tls
            return result
        finally:
            response.close()
    except ssl.SSLCertVerificationError:
        return {"error": "certificate_verification_failed", "tls": {"verified": False}}
    except (OSError, ssl.SSLError, http.client.HTTPException, ValueError, KeyError) as exc:
        # Keep machine-readable error type, not arbitrary remote text.
        result = {"error": type(exc).__name__}
        if tls is not None:
            result["tls"] = tls
        return result
    finally:
        conn.close()


def finding(control: str, status: str, explanation: str) -> dict[str, str]:
    return {"control": control, "status": status, "explanation": explanation}


def assess(dns: dict[str, Any], http: dict[str, Any], https: dict[str, Any]) -> list[dict[str, str]]:
    """Context-aware observations; missing headers are not claims of exploitability."""
    f = []
    f.append(finding("public_dns", "observed" if dns.get("addresses") else "unavailable",
        "Public addresses resolved." if dns.get("addresses") else "Resolution failed or network target was blocked."))
    redirect = http.get("redirect", {})
    if http.get("error"):
        f.append(finding("http_to_https", "unavailable", "No usable HTTP response."))
    elif http.get("status") in {301, 302, 303, 307, 308} and redirect.get("valid_http_destination") and redirect.get("scheme") == "https" and redirect.get("port") in (None, 443):
        context = "Same hostname." if redirect.get("same_hostname") else "Different hostname; confirm the destination is intended."
        f.append(finding("http_to_https", "observed", "HTTP redirects to HTTPS. " + context))
    else:
        f.append(finding("http_to_https", "review", "A standard HTTPS redirect was not observed on the sampled root request."))
    tls = https.get("tls", {})
    if tls.get("verified"):
        f.append(finding("tls_validation", "observed", "TLS and hostname verification succeeded for the sampled connection."))
        days = tls["days_until_expiry"]
        f.append(finding("certificate_expiry", "review" if days < 30 else "observed",
                         f"Certificate validity remaining: {days} whole days (review threshold: 30)."))
    elif tls.get("verified") is False:
        f.append(finding("tls_validation", "review", "Certificate verification failed; no insecure retry performed."))
    else:
        f.append(finding("tls_validation", "unavailable", "TLS verification could not be completed."))
    h = https.get("headers")
    if h is None:
        f.append(finding("response_security_headers", "not_assessed",
            "Header checks apply only to a successful HTTPS root response; redirects are not followed."))
        return f
    tests = [
        ("hsts", bool(h["hsts_max_age_seconds"] and h["hsts_max_age_seconds"] > 0),
         "Positive HSTS max-age observed.", "Consider whether HSTS is appropriate after validating HTTPS readiness."),
        ("content_security_policy", h["csp_present"], "Enforcing CSP header observed; policy strength not evaluated.",
         "No enforcing CSP observed; assess application-specific policy needs."),
        ("content_type_options", h["x_content_type_options_nosniff"], "nosniff observed.",
         "Consider nosniff where compatible with the application."),
        ("framing_policy", h["csp_frame_ancestors_present"] or h["x_frame_options_recognized"],
         "A framing control is present; strength not evaluated.", "Review whether framing restrictions are appropriate."),
        ("referrer_policy", h["referrer_policy_present"], "Referrer-Policy header observed.", "Review referrer handling in context."),
        ("permissions_policy", h["permissions_policy_present"], "Permissions-Policy header observed.", "Review feature permissions in context."),
    ]
    for control, observed, yes, no in tests:
        f.append(finding(control, "observed" if observed else "review", yes if observed else no))
    return f


def audit(hostname: str, timeout: float = 6.0) -> dict[str, Any]:
    host = normalize_hostname(hostname)
    if not 1 <= timeout <= 15:
        raise ValueError("Timeout must be between 1 and 15 seconds.")
    now = datetime.now(timezone.utc)
    dns: dict[str, Any] = {}
    http: dict[str, Any] = {"error": "dns_unavailable"}
    https: dict[str, Any] = {"error": "dns_unavailable"}
    try:
        addresses = resolve(host)
        address = addresses[0]
        dns = {"addresses": addresses, "sampled_address": address}
    except (OSError, ValueError) as exc:
        dns = {"error": type(exc).__name__, "detail": str(exc) if isinstance(exc, ValueError) else "DNS resolution failed."}
    if dns.get("sampled_address"):
        http = probe(host, dns["sampled_address"], "http", timeout, now)
        https = probe(host, dns["sampled_address"], "https", timeout, now)
    return {
        "schema_version": "1.0",
        "tool_version": __version__,
        "hostname": host,
        "observed_at_utc": now.isoformat(),
        "scope": {"path": "/", "ports": [80, 443], "redirects_followed": False, "addresses_sampled": 1 if dns.get("sampled_address") else 0},
        "dns": dns,
        "http": http,
        "https": https,
        "findings": assess(dns, http, https),
        "limitations": [
            "Single root request per scheme against one sampled resolver address; no crawling or redirect following.",
            "Resolver results are not authoritative DNS inventory; behavior may vary across edge locations and time.",
            "TLS verification covers the sampled connection, not a complete TLS configuration inspection.",
            "Header observations are contextual review prompts, not confirmed vulnerabilities or compliance certification.",
            "No vulnerability exploitation, credential checks, port scanning, or response body collection.",
        ],
    }
