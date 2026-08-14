import hashlib
import unittest
from unittest import mock

from certbundle.core import (
    REQUIRED_BINARIES,
    STATUS_FAILED,
    STATUS_SKIPPED,
    STATUS_UPDATED,
    MissingBinaryError,
    base_domain,
    build_certbot_command,
    chunk_list,
    classify_certbot_result,
    generate_domain_hash,
    group_domains,
    print_summary,
    request_cert,
)

WEBROOT_OPTIONS = {
    "certbot_acme_challenge_method": "webroot",
    "certbot_credentials_file": None,
    "certbot_dns_propagation_seconds": 60,
    "certbot_email": "admin@example.com",
    "letsencrypt_webroot_path": "/var/lib/letsencrypt/",
}


class TestChunkList(unittest.TestCase):
    def test_splits_into_equal_chunks(self):
        self.assertEqual(list(chunk_list([1, 2, 3, 4, 5], 2)), [[1, 2], [3, 4], [5]])

    def test_chunk_larger_than_list_yields_one_chunk(self):
        self.assertEqual(list(chunk_list([1, 2], 10)), [[1, 2]])


class TestBaseDomain(unittest.TestCase):
    def test_returns_sld_and_tld(self):
        self.assertEqual(base_domain("a.b.example.com"), "example.com")

    def test_single_label_has_no_base(self):
        self.assertIsNone(base_domain("localhost"))


class TestGroupDomains(unittest.TestCase):
    def test_groups_by_base_domain_without_categories(self):
        grouped = group_domains(["a.example.com", "b.example.com", "c.other.org"], [])

        self.assertEqual(
            dict(grouped),
            {
                "example.com": ["a.example.com", "b.example.com"],
                "other.org": ["c.other.org"],
            },
        )

    def test_longest_matching_category_wins(self):
        grouped = group_domains(
            ["mail.sub.example.com"], ["example.com", "sub.example.com"]
        )

        self.assertEqual(dict(grouped), {"sub.example.com": ["mail.sub.example.com"]})

    def test_unmatched_domains_fall_back_to_base_domain(self):
        grouped = group_domains(["a.other.org"], ["example.com"])

        self.assertEqual(dict(grouped), {"other.org": ["a.other.org"]})

    def test_single_label_domains_are_dropped(self):
        self.assertEqual(dict(group_domains(["localhost"], [])), {})


class TestGenerateDomainHash(unittest.TestCase):
    def test_is_stable_regardless_of_order(self):
        self.assertEqual(
            generate_domain_hash(["b.example.com", "a.example.com"]),
            generate_domain_hash(["a.example.com", "b.example.com"]),
        )

    def test_differs_for_different_domain_sets(self):
        self.assertNotEqual(
            generate_domain_hash(["a.example.com"]),
            generate_domain_hash(["b.example.com"]),
        )

    def test_is_eight_characters_long(self):
        self.assertEqual(len(generate_domain_hash(["a.example.com"])), 8)

    def test_matches_sha256_over_the_sorted_join(self):
        expected = hashlib.sha256(b"a.com,b.com").hexdigest()[:8]

        self.assertEqual(generate_domain_hash(["b.com", "a.com"]), expected)


class TestClassifyCertbotResult(unittest.TestCase):
    def test_success_is_updated(self):
        self.assertEqual(classify_certbot_result(0, "done", ""), (STATUS_UPDATED, "ok"))

    def test_success_without_renewal_is_skipped(self):
        self.assertEqual(
            classify_certbot_result(0, "Certificate not yet due for renewal", ""),
            (STATUS_SKIPPED, "no-change"),
        )

    def test_already_issued_is_skipped(self):
        self.assertEqual(
            classify_certbot_result(
                1, "", "already issued for this exact set of identifiers"
            ),
            (STATUS_SKIPPED, "already-issued"),
        )

    def test_rate_limit_is_skipped(self):
        self.assertEqual(
            classify_certbot_result(1, "", "too many certificates"),
            (STATUS_SKIPPED, "rate-limit"),
        )

    def test_service_down_is_skipped(self):
        self.assertEqual(
            classify_certbot_result(
                1, "", "The service is down for maintenance or had an internal error"
            ),
            (STATUS_SKIPPED, "service-down"),
        )

    def test_unknown_error_is_failed(self):
        self.assertEqual(
            classify_certbot_result(1, "", "boom"), (STATUS_FAILED, "other-error")
        )


class TestBuildCertbotCommand(unittest.TestCase):
    def test_webroot_challenge(self):
        command = build_certbot_command(
            ["a.example.com", "b.example.com"], "cert-1", **WEBROOT_OPTIONS
        )

        self.assertIn("--webroot", command)
        self.assertEqual(command[command.index("-w") + 1], "/var/lib/letsencrypt/")
        self.assertEqual(
            [command[i + 1] for i, arg in enumerate(command) if arg == "-d"],
            ["a.example.com", "b.example.com"],
        )
        self.assertNotIn("--test-cert", command)

    def test_dns_challenge_passes_plugin_options(self):
        options = dict(WEBROOT_OPTIONS)
        options["certbot_acme_challenge_method"] = "cloudflare"
        options["certbot_credentials_file"] = "/etc/creds.ini"

        command = build_certbot_command(["a.example.com"], "cert-1", **options)

        self.assertIn("--dns-cloudflare", command)
        self.assertEqual(
            command[command.index("--dns-cloudflare-credentials") + 1],
            "/etc/creds.ini",
        )
        self.assertEqual(
            command[command.index("--dns-cloudflare-propagation-seconds") + 1], "60"
        )
        self.assertNotIn("--webroot", command)

    def test_mode_test_targets_staging(self):
        command = build_certbot_command(
            ["a.example.com"], "cert-1", mode_test=True, **WEBROOT_OPTIONS
        )

        self.assertIn("--test-cert", command)


class TestRequestCert(unittest.TestCase):
    def test_reports_the_classified_status(self):
        with mock.patch("certbundle.core.subprocess.run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = "done"
            run.return_value.stderr = ""

            result = request_cert(["a.example.com"], "cert-1", **WEBROOT_OPTIONS)

        self.assertEqual(result["status"], STATUS_UPDATED)
        self.assertEqual(result["cert_name"], "cert-1")
        self.assertEqual(result["domains"], ["a.example.com"])

    def test_missing_certbot_is_reported(self):
        with mock.patch("certbundle.core.subprocess.run") as run:
            run.side_effect = FileNotFoundError

            with self.assertRaises(MissingBinaryError) as caught:
                request_cert(["a.example.com"], "cert-1", **WEBROOT_OPTIONS)

        self.assertEqual(caught.exception.binary, "certbot")


class TestRequiredBinaries(unittest.TestCase):
    def test_declares_every_external_command_the_package_calls(self):
        self.assertEqual(set(REQUIRED_BINARIES), {"certbot"})


class TestPrintSummary(unittest.TestCase):
    def test_reports_failure_when_a_chunk_failed(self):
        results = [
            {"cert_name": "a", "status": STATUS_UPDATED, "reason": "ok"},
            {"cert_name": "b", "status": STATUS_FAILED, "reason": "other-error"},
        ]

        self.assertTrue(print_summary(results))

    def test_skipped_only_is_not_a_failure(self):
        results = [{"cert_name": "a", "status": STATUS_SKIPPED, "reason": "rate-limit"}]

        self.assertFalse(print_summary(results))

    def test_empty_run_is_not_a_failure(self):
        self.assertFalse(print_summary([]))


if __name__ == "__main__":
    unittest.main()
