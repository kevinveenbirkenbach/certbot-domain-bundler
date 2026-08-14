import hashlib
import subprocess
import sys
from collections import defaultdict

STATUS_UPDATED = "updated"
STATUS_SKIPPED = "skipped"
STATUS_FAILED = "failed"

REQUIRED_BINARIES = ("certbot",)
EXIT_MISSING_BINARY = 127


class MissingBinaryError(RuntimeError):
    """A required external command is not installed.

    Args:
        binary: Name of the missing executable.
    """

    def __init__(self, binary):
        super().__init__(f"required command '{binary}' is not installed")
        self.binary = binary


def chunk_list(items, size):
    """Yield successive chunks of the given list.

    Args:
        items: List to split.
        size: Maximum number of entries per chunk.
    """
    for start in range(0, len(items), size):
        yield items[start : start + size]


def base_domain(domain):
    """Return the SLD.TLD part of a domain, or None when it has no dot."""
    parts = domain.split(".")
    if len(parts) < 2:
        return None
    return ".".join(parts[-2:])


def group_domains(domains, domain_categories):
    """Group domains by explicit category, falling back to their base domain.

    Args:
        domains: Domains to group.
        domain_categories: Category suffixes; the longest match wins.
    """
    grouped = defaultdict(list)
    sorted_categories = sorted(domain_categories or [], key=len, reverse=True)

    for domain in domains:
        category = next(
            (item for item in sorted_categories if domain.endswith(item)), None
        )
        if category:
            grouped[category].append(domain)
            continue

        key = base_domain(domain)
        if key:
            grouped[key].append(domain)

    return grouped


def generate_domain_hash(all_domains):
    """Return a short stable hash over the sorted domain list.

    Args:
        all_domains: Domains covered by this run.
    """
    joined = ",".join(sorted(all_domains))
    return hashlib.sha256(joined.encode()).hexdigest()[:8]


def classify_certbot_result(returncode, stdout, stderr):
    """Classify a certbot run as updated, skipped or failed.

    Args:
        returncode: Exit code of the certbot process.
        stdout: Captured standard output.
        stderr: Captured standard error.
    """
    output = (stdout or "").lower() + "\n" + (stderr or "").lower()

    if returncode == 0:
        if "certificate not yet due for renewal" in output:
            return STATUS_SKIPPED, "no-change"
        return STATUS_UPDATED, "ok"

    if "already issued for this exact set of identifiers" in output:
        return STATUS_SKIPPED, "already-issued"
    if "too many certificates" in output:
        return STATUS_SKIPPED, "rate-limit"
    if "the service is down for maintenance or had an internal error" in output:
        return STATUS_SKIPPED, "service-down"
    return STATUS_FAILED, "other-error"


def build_certbot_command(
    domains,
    cert_name,
    certbot_acme_challenge_method,
    certbot_credentials_file,
    certbot_dns_propagation_seconds,
    certbot_email,
    letsencrypt_webroot_path,
    mode_test=False,
):
    """Return the certbot command for one certificate request.

    Args:
        domains: Domains covered by the certificate.
        cert_name: Certificate name handed to certbot.
        certbot_acme_challenge_method: 'webroot' or a dns-* plugin suffix.
        certbot_credentials_file: Credentials file for DNS challenges.
        certbot_dns_propagation_seconds: Wait time for DNS propagation.
        certbot_email: Registration address.
        letsencrypt_webroot_path: Webroot used for the webroot challenge.
        mode_test: Target the staging environment.
    """
    command = [
        "certbot",
        "certonly",
        "--agree-tos",
        "--non-interactive",
        "--expand",
        "--email",
        certbot_email,
        "--cert-name",
        cert_name,
    ]

    if certbot_acme_challenge_method != "webroot":
        method = certbot_acme_challenge_method
        command += [
            f"--dns-{method}",
            f"--dns-{method}-credentials",
            certbot_credentials_file,
            f"--dns-{method}-propagation-seconds",
            str(certbot_dns_propagation_seconds),
        ]
    else:
        command += ["--webroot", "-w", letsencrypt_webroot_path]

    if mode_test:
        command.append("--test-cert")

    for domain in domains:
        command += ["-d", domain]

    return command


def request_cert(domains, cert_name, **options):
    """Run certbot for one batch of domains and classify the outcome.

    Args:
        domains: Domains covered by the certificate.
        cert_name: Certificate name handed to certbot.
        options: Keyword arguments forwarded to build_certbot_command.
    """
    command = build_certbot_command(domains, cert_name, **options)

    print(f"[INFO] Running command for cert-name '{cert_name}': {' '.join(command)}")

    try:
        result = subprocess.run(command, capture_output=True, text=True, check=False)
    except FileNotFoundError as error:
        raise MissingBinaryError(command[0]) from error

    status, reason = classify_certbot_result(
        result.returncode, result.stdout, result.stderr
    )

    if result.stdout:
        print(result.stdout.strip())
    if result.stderr:
        print(result.stderr.strip(), file=sys.stderr)

    return {
        "cert_name": cert_name,
        "domains": domains,
        "returncode": result.returncode,
        "status": status,
        "reason": reason,
    }


def print_summary(results):
    """Print the run summary and return True when a chunk failed.

    Args:
        results: Result dictionaries produced by request_cert.
    """
    updated = [item for item in results if item["status"] == STATUS_UPDATED]
    skipped = [item for item in results if item["status"] == STATUS_SKIPPED]
    failed = [item for item in results if item["status"] == STATUS_FAILED]

    print("\n===== CERTBUNDLE SUMMARY =====")

    if updated:
        names = ", ".join(item["cert_name"] for item in updated)
        print(f"[UPDATED] {len(updated)} chunk(s): {names}")
    else:
        print("[UPDATED] 0 chunk(s)")

    if skipped:
        by_reason = defaultdict(list)
        for item in skipped:
            by_reason[item["reason"]].append(item["cert_name"])
        for reason, names in by_reason.items():
            print(f"[SKIPPED:{reason}] {len(names)} chunk(s): " + ", ".join(names))
    else:
        print("[SKIPPED] 0 chunk(s)")

    if failed:
        names = ", ".join(item["cert_name"] for item in failed)
        print(f"[FAILED] {len(failed)} chunk(s): {names}")
    else:
        print("[FAILED] 0 chunk(s)")

    return bool(failed)
