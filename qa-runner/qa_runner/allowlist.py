"""Target host allowlist enforcement for defensive local/owned API testing."""

from collections.abc import Iterable
import ipaddress
import json
from pathlib import Path
import re
from urllib.parse import urlparse

import yaml

DEFAULT_ALLOWED_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
_DOCKER_SERVICE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")


class HostNotAllowedError(ValueError):
    """Raised when a target URL host is outside the local/authorized allowlist."""


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def is_internal_docker_hostname(host: str) -> bool:
    """Return True for single-label internal Docker service names (e.g. 'sample-api')."""
    normalized = host.strip().lower()
    if not normalized or "." in normalized or ":" in normalized:
        return False
    if _is_ip_address(normalized):
        return False
    return bool(_DOCKER_SERVICE_RE.match(normalized))


def load_allowed_hosts_from_config(config_path: str | Path) -> set[str]:
    """Load explicitly authorized target hosts from a YAML or JSON config file."""
    path = Path(config_path)
    if not path.is_file():
        raise FileNotFoundError(f"Config file not found: {path}")

    raw_text = path.read_text(encoding="utf-8")
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        data = yaml.safe_load(raw_text)

    if not isinstance(data, dict):
        raise ValueError("Config file must contain a JSON/YAML object")

    entries = data.get("allowed_hosts", [])
    if not isinstance(entries, list) or not all(isinstance(item, str) for item in entries):
        raise ValueError("'allowed_hosts' in config must be a list of hostnames")

    return {item.strip().lower().rstrip(".") for item in entries if item.strip()}


def validate_target_url(
    url: str,
    extra_allowed_hosts: Iterable[str] | None = None,
) -> str:
    """Validate that a target HTTP(S) URL points to an allowlisted host."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise HostNotAllowedError(f"Invalid target URL (must be http/https with host): {url!r}")

    hostname = parsed.hostname.strip().lower().rstrip(".")
    normalized_extra = {
        h.strip().lower().rstrip(".") for h in (extra_allowed_hosts or ()) if h.strip()
    }

    if (
        hostname in DEFAULT_ALLOWED_HOSTS
        or hostname in normalized_extra
        or is_internal_docker_hostname(hostname)
    ):
        return url

    raise HostNotAllowedError(
        f"Target host '{hostname}' is not in the local/authorized allowlist "
        f"(default: localhost, 127.0.0.1, ::1, or internal Docker service names). "
        f"Pass --config with an explicit 'allowed_hosts' entry to authorize it."
    )
