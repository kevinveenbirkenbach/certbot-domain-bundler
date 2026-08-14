import unittest
from unittest import mock

from certbundle.cli import iter_batches, main, split_csv
from certbundle.core import generate_domain_hash


class TestSplitCsv(unittest.TestCase):
    def test_trims_and_drops_empty_entries(self):
        self.assertEqual(split_csv(" a , ,b "), ["a", "b"])

    def test_empty_string_yields_empty_list(self):
        self.assertEqual(split_csv(""), [])


class TestIterBatches(unittest.TestCase):
    def test_no_chunking_keeps_groups_intact(self):
        grouped = {"example.com": ["a", "b", "c"]}

        self.assertEqual(
            list(iter_batches(grouped, 0)), [("example.com", ["a", "b", "c"])]
        )

    def test_chunking_splits_oversized_groups(self):
        grouped = {"example.com": ["a", "b", "c"]}

        self.assertEqual(
            list(iter_batches(grouped, 2)),
            [("example.com", ["a", "b"]), ("example.com", ["c"])],
        )

    def test_group_below_chunk_size_is_not_split(self):
        grouped = {"example.com": ["a"]}

        self.assertEqual(list(iter_batches(grouped, 5)), [("example.com", ["a"])])


class TestMain(unittest.TestCase):
    def _run(self, argv, statuses):
        with mock.patch("certbundle.cli.request_cert") as request:
            request.side_effect = [
                {"cert_name": f"cert-{index}", "status": status, "reason": "r"}
                for index, status in enumerate(statuses)
            ]
            exit_code = main(argv)
        return exit_code, request

    def test_one_certificate_per_base_domain(self):
        exit_code, request = self._run(
            [
                "--domains",
                "a.example.com,b.example.com,c.other.org",
                "--certbot-email",
                "admin@example.com",
            ],
            ["updated", "updated"],
        )

        self.assertEqual(request.call_count, 2)
        self.assertEqual(exit_code, 0)

    def test_cert_names_are_numbered_consecutively(self):
        _, request = self._run(
            [
                "--domains",
                "a.example.com,c.other.org",
                "--certbot-email",
                "admin@example.com",
            ],
            ["updated", "updated"],
        )

        suffixes = [call.args[1].rsplit("-", 1)[-1] for call in request.call_args_list]
        self.assertEqual(suffixes, ["00001", "00002"])

    def test_failed_chunk_exits_non_zero(self):
        exit_code, _ = self._run(
            ["--domains", "a.example.com", "--certbot-email", "admin@example.com"],
            ["failed"],
        )

        self.assertEqual(exit_code, 1)

    def test_skipped_chunk_exits_zero(self):
        exit_code, _ = self._run(
            ["--domains", "a.example.com", "--certbot-email", "admin@example.com"],
            ["skipped"],
        )

        self.assertEqual(exit_code, 0)


class TestMainChunking(unittest.TestCase):
    DOMAINS = [f"d{index}.example.com" for index in range(333)]

    def _run(self, extra_args, statuses):
        with mock.patch("certbundle.cli.request_cert") as request:
            request.side_effect = [
                {"cert_name": f"cert-{index}", "status": status, "reason": "r"}
                for index, status in enumerate(statuses)
            ]
            exit_code = main(
                [
                    "--domains",
                    ",".join(self.DOMAINS),
                    "--certbot-email",
                    "admin@example.com",
                    *extra_args,
                ]
            )
        return exit_code, request

    def test_one_chunk_without_chunk_size(self):
        exit_code, request = self._run([], ["updated"])

        self.assertEqual(request.call_count, 1)
        self.assertTrue(request.call_args.args[1].endswith("-00001"))
        self.assertEqual(exit_code, 0)

    def test_chunk_size_hundred_yields_four_consecutive_names(self):
        exit_code, request = self._run(["--chunk-size", "100"], ["updated"] * 4)

        names = [call.args[1] for call in request.call_args_list]
        domain_hash = generate_domain_hash(self.DOMAINS)
        self.assertEqual(
            names, [f"certbundle-{domain_hash}-{str(i).zfill(5)}" for i in range(1, 5)]
        )
        self.assertEqual(exit_code, 0)

    def test_mixed_results_keep_going_and_fail_at_the_end(self):
        exit_code, request = self._run(
            ["--chunk-size", "100"], ["updated", "skipped", "failed", "updated"]
        )

        self.assertEqual(request.call_count, 4)
        self.assertEqual(exit_code, 1)


if __name__ == "__main__":
    unittest.main()
