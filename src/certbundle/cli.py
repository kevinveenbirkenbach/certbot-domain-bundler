import argparse
import sys

from certbundle.core import (
    EXIT_MISSING_BINARY,
    MissingBinaryError,
    chunk_list,
    generate_domain_hash,
    group_domains,
    print_summary,
    request_cert,
)


def build_parser():
    """Return the argument parser for the certbundle command."""
    parser = argparse.ArgumentParser(
        description="Request SAN certificates using Certbot."
    )
    parser.add_argument(
        "--domains",
        type=str,
        required=True,
        help="Comma-separated list of domains.",
    )
    parser.add_argument(
        "--domain-categories",
        type=str,
        default="",
        help="Comma-separated list of domain categories for grouping.",
    )
    parser.add_argument(
        "--certbot-credentials-file",
        type=str,
        default=None,
        help="Path to Certbot DNS credentials file (for DNS methods).",
    )
    parser.add_argument(
        "--certbot-acme-challenge-method",
        type=str,
        default="webroot",
        help="ACME challenge method (default: webroot).",
    )
    parser.add_argument(
        "--certbot-dns-propagation-seconds",
        type=int,
        default=60,
        help="Seconds to wait for DNS propagation (default: 60).",
    )
    parser.add_argument(
        "--certbot-email",
        type=str,
        required=True,
        help="Email address for Certbot registration and recovery.",
    )
    parser.add_argument(
        "--letsencrypt-webroot-path",
        type=str,
        default="/var/lib/letsencrypt/",
        help="Webroot path for webroot challenge (default: /var/lib/letsencrypt/).",
    )
    parser.add_argument(
        "--mode-test",
        action="store_true",
        help="Use the Certbot staging environment for testing.",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=0,
        help="Maximum number of domains per certificate (0 = no chunking).",
    )
    return parser


def split_csv(value):
    """Split a comma-separated option value into a list of trimmed entries."""
    return [item.strip() for item in value.split(",") if item.strip()]


def iter_batches(grouped, chunk_size):
    """Yield (group_key, batch) pairs, splitting groups larger than chunk_size.

    Args:
        grouped: Mapping of group key to domain list.
        chunk_size: Maximum domains per batch, 0 disables chunking.
    """
    for group_key, domain_list in grouped.items():
        if chunk_size and len(domain_list) > chunk_size:
            batches = chunk_list(domain_list, chunk_size)
        else:
            batches = [domain_list]

        for batch in batches:
            yield group_key, batch


def main(argv=None):
    """Request one SAN certificate per domain group.

    Args:
        argv: Argument list, defaults to sys.argv[1:].

    Returns:
        Process exit code, 1 when any chunk failed.
    """
    args = build_parser().parse_args(argv)

    all_domains = split_csv(args.domains)
    domain_hash = generate_domain_hash(all_domains)
    grouped = group_domains(all_domains, split_csv(args.domain_categories))

    results = []
    for chunk_counter, (group_key, batch) in enumerate(
        iter_batches(grouped, args.chunk_size), start=1
    ):
        cert_name = f"certbundle-{domain_hash}-{str(chunk_counter).zfill(5)}"
        print(
            f"[INFO] Requesting certificate for group '{group_key}' "
            f"batch {chunk_counter}: {batch}"
        )

        try:
            results.append(
                request_cert(
                    batch,
                    cert_name,
                    certbot_acme_challenge_method=args.certbot_acme_challenge_method,
                    certbot_credentials_file=args.certbot_credentials_file,
                    certbot_dns_propagation_seconds=args.certbot_dns_propagation_seconds,
                    certbot_email=args.certbot_email,
                    letsencrypt_webroot_path=args.letsencrypt_webroot_path,
                    mode_test=args.mode_test,
                )
            )
        except MissingBinaryError as error:
            print(f"Error: {error}", file=sys.stderr)
            return EXIT_MISSING_BINARY

    return 1 if print_summary(results) else 0
