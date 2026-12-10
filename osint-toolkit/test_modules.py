import io
import socket
import ssl
import unittest
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import MagicMock, patch

import dns.exception
import dns.resolver
from mysql.connector import Error

import database
from main import main
from modules.dns_lookup import dns_lookup
from modules.ip_lookup import analyze_ip
from modules.tls_lookup import tls_lookup
from modules.whois_lookup import whois_lookup
from reporter import generate_report
from validator import validate_domain


class LookupTests(unittest.TestCase):
    def test_domain_normalization(self):
        self.assertEqual(validate_domain(" BÜCHER.Example. "), "xn--bcher-kva.example")

    def test_invalid_domains(self):
        for value in ("", "localhost", "127.0.0.1", "https://example.com", "a..com", "-a.com"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_domain(value)

    @patch("modules.dns_lookup.dns.resolver.resolve")
    def test_dns_no_answer_and_resolver_error(self, resolve):
        resolve.side_effect = [
            ["192.0.2.1"],
            dns.resolver.NoAnswer(),
            dns.exception.Timeout(),
            ["ns.example.com."],
            dns.resolver.NXDOMAIN(),
        ]

        result = dns_lookup("example.com")

        self.assertEqual(result["A"], ["192.0.2.1"])
        self.assertEqual(result["AAAA"], [])
        self.assertIn("erro", result["MX"])
        self.assertEqual(result["NS"], ["ns.example.com."])
        self.assertEqual(result["TXT"], [])

    @patch("modules.whois_lookup.whois.whois")
    def test_whois_handles_missing_dates_and_connection_errors(self, lookup):
        lookup.return_value = {"domain_name": "EXAMPLE.COM"}
        self.assertIsNone(whois_lookup("example.com")["creation_date"])

        lookup.side_effect = OSError("WHOIS unavailable")
        self.assertEqual(whois_lookup("example.com"), {"error": "WHOIS unavailable"})

    def test_ip_addresses(self):
        self.assertEqual(analyze_ip("192.0.2.1")["version"], 4)
        self.assertEqual(analyze_ip("2001:db8::1")["version"], 6)
        self.assertIn("error", analyze_ip("invalid"))

    @patch("modules.tls_lookup.ssl.create_default_context")
    @patch("modules.tls_lookup.socket.create_connection")
    def test_tls_certificate_and_connection_errors(self, connect, create_context):
        context = create_context.return_value
        secure_socket = context.wrap_socket.return_value.__enter__.return_value
        secure_socket.getpeercert.return_value = {"version": 3}
        secure_socket.version.return_value = "TLSv1.3"

        self.assertEqual(tls_lookup("example.com")["version"], 3)
        context.wrap_socket.assert_called_once_with(
            connect.return_value.__enter__.return_value, server_hostname="example.com"
        )

        context.wrap_socket.side_effect = ssl.SSLCertVerificationError()
        self.assertEqual(tls_lookup("example.com"), {"error": "Certificate verification failed"})

        connect.side_effect = socket.timeout()
        self.assertEqual(tls_lookup("example.com"), {"error": "Connection timed out"})


class MainTests(unittest.TestCase):
    @patch("main.input", return_value="example.com")
    @patch("main.dns_lookup", return_value={"A": {"erro": "timeout"}})
    @patch("main.whois_lookup", return_value={})
    @patch("main.tls_lookup", return_value={})
    @patch("main.analyze_ip")
    @patch("main.save_scan", return_value=7)
    def test_dns_failure_does_not_run_ip_analysis(
        self, save, analyze, tls, whois, dns_lookup_mock, user_input
    ):
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(), 0)

        analyze.assert_not_called()
        save.assert_called_once_with(
            "example.com", {"DNS": {"A": {"erro": "timeout"}}, "WHOIS": {}, "TLS": {}, "IP": []}
        )
        self.assertIn("ID: 7", output.getvalue())

    @patch("main.input", return_value="https://example.com")
    @patch("main.dns_lookup")
    def test_invalid_input_stops_before_network(self, lookup, _user_input):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            self.assertEqual(main(), 1)

        lookup.assert_not_called()


class DatabaseTests(unittest.TestCase):
    def setUp(self):
        self.connection = MagicMock()
        self.connection.__enter__.return_value = self.connection
        self.cursor = self.connection.cursor.return_value.__enter__.return_value
        self.cursor.lastrowid = 7
        self.connect = patch("database.get_connection", return_value=self.connection)
        self.connect.start()
        self.addCleanup(self.connect.stop)

    def test_save_scan_stores_module_and_flattens_fields(self):
        self.assertEqual(database.save_scan("example.com", {"DNS": {"A": ["192.0.2.1"]}}), 7)
        self.assertEqual(self.cursor.executemany.call_args.args[1], [(7, "DNS", "A", "192.0.2.1")])
        self.connection.commit.assert_called_once_with()

    def test_save_results_preserves_module_argument_and_null_values(self):
        database.save_results(7, "WHOIS", {"name": None})
        self.assertEqual(self.cursor.executemany.call_args.args[1], [(7, "WHOIS", "name", None)])

    def test_failed_save_rolls_back_scan(self):
        self.cursor.executemany.side_effect = Error("falha no INSERT")

        with self.assertRaises(Error):
            database.save_scan("example.com", {"DNS": {"A": ["192.0.2.1"]}})

        self.connection.rollback.assert_called_once_with()
        self.connection.commit.assert_not_called()

    def test_report_reads_rows_for_the_selected_scan(self):
        self.cursor.fetchall.return_value = [{"module": "DNS", "field": "A", "value": "192.0.2.1"}]

        with patch("reporter.get_connection", return_value=self.connection):
            with redirect_stdout(io.StringIO()) as output:
                generate_report(7)

        self.assertEqual(self.cursor.execute.call_args.args[1], (7,))
        self.assertIn("Value: 192.0.2.1", output.getvalue())


if __name__ == "__main__":
    unittest.main()
