import http.client
import json
import socket
import ssl
import tempfile
import unittest
from datetime import datetime, timezone
from email.message import Message
from pathlib import Path
from unittest.mock import patch, Mock

from digital_exposure_audit import audit as a
from digital_exposure_audit.report import markdown_text, write_reports
from digital_exposure_audit.cli import main

NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)


def headers(**items):
    m = Message()
    for k, v in items.items():
        m[k.replace("_", "-")] = v
    return m


def records(*addresses):
    return [(socket.AF_INET6 if ":" in addr else socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, 443)) for addr in addresses]


class InputTests(unittest.TestCase):
    def test_normalize(self):
        self.assertEqual(a.normalize_hostname(" EXAMPLE.COM. "), "example.com")
        self.assertEqual(a.normalize_hostname("bücher.de"), "xn--bcher-kva.de")

    def test_invalid_inputs(self):
        for x in ["", "http://example.com", "example.com:443", "user@example.com", "example.com/path", "example.com?x=1",
                  "example.com#fragment", "127.0.0.1", "::1", "localhost", "a.local", "exa_mple.com", "bad..com", "-bad.com"]:
            with self.subTest(x=x), self.assertRaises(ValueError):
                a.normalize_hostname(x)

    def test_public_address(self):
        for x in ["127.0.0.1", "10.0.0.1", "192.0.2.1", "169.254.169.254", "::1", "fc00::1", "ff02::1", "224.0.0.1"]:
            with self.subTest(x=x):
                self.assertFalse(a.public_ip(x))
        self.assertTrue(a.public_ip("93.184.215.14"))
        self.assertTrue(a.public_ip("2606:4700:4700::1111"))

    @patch("digital_exposure_audit.audit.socket.getaddrinfo")
    def test_resolve_dedup_and_order(self, lookup):
        lookup.return_value = records("2606:4700:4700::1111", "93.184.215.14", "93.184.215.14")
        self.assertEqual(a.resolve("example.com"), ["93.184.215.14", "2606:4700:4700::1111"])

    @patch("digital_exposure_audit.audit.probe")
    @patch("digital_exposure_audit.audit.socket.getaddrinfo")
    def test_mixed_dns_blocks_all_requests(self, lookup, probe):
        lookup.return_value = records("93.184.215.14", "10.0.0.1")
        result = a.audit("example.com")
        probe.assert_not_called()
        self.assertEqual(result["scope"]["addresses_sampled"], 0)

    @patch("digital_exposure_audit.audit.probe")
    @patch("digital_exposure_audit.audit.resolve", return_value=["93.184.215.14"])
    def test_only_two_requests_one_address(self, resolve, probe):
        probe.return_value = {"status": 200, "headers": None}
        result = a.audit("example.com")
        self.assertEqual(probe.call_count, 2)
        self.assertEqual([x.args[2] for x in probe.call_args_list], ["http", "https"])
        self.assertEqual([x.args[1] for x in probe.call_args_list], ["93.184.215.14"] * 2)
        self.assertFalse(result["scope"]["redirects_followed"])

    @patch("digital_exposure_audit.cli.audit")
    def test_cli_requires_explicit_authorization(self, audit):
        with self.assertRaises(SystemExit) as exc:
            main(["example.com"])
        self.assertEqual(exc.exception.code, 2)
        audit.assert_not_called()


class EvidenceTests(unittest.TestCase):
    def test_redirect_scope_and_redaction(self):
        dest = a.redirect_summary("http", "example.com", "https://new.example.com/path?token=secret#fragment")
        self.assertEqual(dest["hostname"], "new.example.com")
        self.assertNotIn("secret", json.dumps(dest))
        self.assertFalse(dest["same_hostname"])
        self.assertFalse(a.redirect_summary("http", "example.com", "javascript:alert(1)")["valid_http_destination"])
        self.assertFalse(a.redirect_summary("http", "example.com", "https://user:pw@example.com")["valid_http_destination"])
        self.assertFalse(a.redirect_summary("http", "example.com", "https://example.com:99999")["valid_http_destination"])

    def test_headers(self):
        h = a.header_observations(headers(Strict_Transport_Security="max-age=31536000; includeSubDomains",
            Content_Security_Policy="default-src 'self'; frame-ancestors 'none'",
            X_Content_Type_Options="nosniff", Set_Cookie="never-capture-this"))
        self.assertEqual(h["hsts_max_age_seconds"], 31536000)
        self.assertTrue(h["csp_frame_ancestors_present"])
        self.assertTrue(h["x_content_type_options_nosniff"])
        self.assertNotIn("never-capture-this", json.dumps(h))

    def test_header_checks_contextual(self):
        hdr = a.header_observations(headers(Strict_Transport_Security="max-age=0", Content_Security_Policy_Report_Only="default-src 'self'"))
        result = a.assess({"addresses": ["93.184.215.14"]}, {"status": 200}, {"status": 200, "headers": hdr})
        status = {x["control"]: x["status"] for x in result}
        self.assertEqual(status["hsts"], "review")
        self.assertEqual(status["content_security_policy"], "review")
        self.assertEqual(status["http_to_https"], "review")

    def test_redirect_no_header_assessment(self):
        result = a.assess({}, {"status": 301, "redirect": {"valid_http_destination": True, "scheme": "https", "port": None}},
                          {"status": 301, "headers": None})
        self.assertIn("observed", [x["status"] for x in result if x["control"] == "http_to_https"])
        self.assertIn("not_assessed", [x["status"] for x in result if x["control"] == "response_security_headers"])

    @patch("digital_exposure_audit.audit.PinnedHTTPS")
    def test_certificate_failure_no_insecure_retry(self, connection):
        conn = connection.return_value
        conn.connect.side_effect = ssl.SSLCertVerificationError("bad cert")
        result = a.probe("example.com", "93.184.215.14", "https", 3, NOW)
        self.assertEqual(result["error"], "certificate_verification_failed")
        self.assertFalse(result["tls"]["verified"])
        self.assertEqual(connection.call_count, 1)
        conn.request.assert_not_called()
        conn.close.assert_called_once()

    @patch("digital_exposure_audit.audit.PinnedHTTP")
    def test_probe_does_not_read_response_body(self, connection):
        c = connection.return_value
        response = Mock(status=301)
        response.getheader.return_value = "https://example.com/"
        c.getresponse.return_value = response
        r = a.probe("example.com", "93.184.215.14", "http", 3, NOW)
        self.assertEqual(r["status"], 301)
        self.assertEqual(c.request.call_args.args, ("GET", "/"))
        response.read.assert_not_called()
        response.close.assert_called_once()
        c.close.assert_called_once()

    @patch("digital_exposure_audit.audit.ssl.create_default_context")
    @patch("digital_exposure_audit.audit.socket.create_connection")
    def test_https_uses_validated_ip_and_hostname_sni(self, connect, ctx):
        # HTTPConnection construction expects SSLContext-like attributes.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        mocked_sock = Mock()
        context_mock = Mock(wraps=context)
        context_mock.wrap_socket.return_value = mocked_sock
        ctx.return_value = context_mock
        conn = a.PinnedHTTPS("example.com", "93.184.215.14", 3)
        conn.connect()
        connect.assert_called_once_with(("93.184.215.14", 443), timeout=3)
        context_mock.wrap_socket.assert_called_once_with(connect.return_value, server_hostname="example.com")
        conn.close()


class ReportTests(unittest.TestCase):
    @patch("digital_exposure_audit.audit.resolve", side_effect=socket.gaierror("offline"))
    def test_report_and_manifest(self, _resolve):
        import hashlib
        r = a.audit("example.com")
        self.assertIn("# Digital exposure audit", markdown_text(r))
        with tempfile.TemporaryDirectory() as tmp:
            d = write_reports(r, Path(tmp))
            self.assertEqual(json.loads((d / "audit.json").read_text())["hostname"], "example.com")
            for line in (d / "SHA256SUMS").read_text().splitlines():
                expected, filename = line.split("  ")
                self.assertEqual(expected, hashlib.sha256((d / filename).read_bytes()).hexdigest())
            self.assertNotEqual(d, write_reports(r, Path(tmp)))
