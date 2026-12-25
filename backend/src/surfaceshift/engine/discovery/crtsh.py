"""Certificate Transparency passive discovery client (default: crt.sh).

NOTE ON AVAILABILITY:
Public Certificate Transparency aggregators such as crt.sh have no uptime SLA.
They may return HTTP 429/502/503, time out, or return incomplete sets of subdomains.
This collector never fabricates results and always reports explicit source errors.
"""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import quote, urlsplit

import httpx

from surfaceshift.security.scope import InvalidDomainError, is_in_scope, normalize_hostname, normalize_root_domain

logger = logging.getLogger("surfaceshift.discovery.crtsh")

_RETRYABLE_STATUS_CODES = frozenset({404, 429, 502, 503, 504})


@dataclass(frozen=True)
class DiscoveredCandidate:
    hostname: str
    raw_value: str
    source: str
    in_scope: bool
    classification: str  # discovered_candidate | out_of_scope
    discovered_at: datetime


@dataclass
class CtDiscoveryResult:
    source: str
    root_domain: str
    succeeded: bool
    candidates: list[DiscoveredCandidate] = field(default_factory=list)
    out_of_scope_candidates: list[DiscoveredCandidate] = field(default_factory=list)
    invalid_entries_count: int = 0
    raw_record_count: int = 0
    error_message: str | None = None
    queried_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class CrtShCollector:
    """Queries a configurable crt.sh-compatible JSON CT endpoint."""

    def __init__(
        self,
        *,
        url_template: str = "https://crt.sh/?q=%25.{domain}&output=json",
        timeout_seconds: float = 20.0,
        max_response_bytes: int = 5 * 1024 * 1024,
        max_retries: int = 2,
        retry_backoff_seconds: float = 1.0,
        source_name: str = "ct_crtsh",
        http_client: httpx.Client | None = None,
    ) -> None:
        self.url_template = url_template
        self.timeout_seconds = timeout_seconds
        self.max_response_bytes = max_response_bytes
        self.max_retries = max(0, max_retries)
        self.retry_backoff_seconds = max(0.0, retry_backoff_seconds)
        self.source_name = source_name
        self._http_client = http_client

    def discover(self, root_domain: str) -> CtDiscoveryResult:
        norm_root = normalize_root_domain(root_domain)
        queried_at = datetime.now(timezone.utc)
        url = self.url_template.format(domain=quote(norm_root, safe=""))
        parsed_url = urlsplit(url)
        if parsed_url.scheme not in ("http", "https") or not parsed_url.netloc:
            msg = f"Invalid CT source URL configuration: '{url}'."
            logger.warning(msg, extra={"source": self.source_name, "domain": norm_root})
            return CtDiscoveryResult(
                source=self.source_name,
                root_domain=norm_root,
                succeeded=False,
                error_message=msg,
                queried_at=queried_at,
            )

        attempts = self.max_retries + 1
        last_error: str | None = None
        body_bytes: bytes | None = None

        for attempt in range(1, attempts + 1):
            try:
                body_bytes = self._fetch_bounded(url)
                last_error = None
                break
            except httpx.TimeoutException as exc:
                last_error = f"CT source request timed out after {self.timeout_seconds}s: {exc}"
                logger.warning(
                    last_error,
                    extra={"source": self.source_name, "domain": norm_root, "attempt": attempt, "url": url},
                )
            except httpx.HTTPStatusError as exc:
                status_code = exc.response.status_code
                if status_code == 404:
                    last_error = (
                        f"CT source returned HTTP 404 (on crt.sh this commonly indicates temporary "
                        f"server overload or query failure, not proof that no certificates exist)."
                    )
                else:
                    last_error = f"CT source returned HTTP {status_code}."
                logger.warning(
                    last_error,
                    extra={"source": self.source_name, "domain": norm_root, "attempt": attempt, "status_code": status_code, "url": url},
                )
                if status_code not in _RETRYABLE_STATUS_CODES:
                    break
            except (httpx.HTTPError, ValueError) as exc:
                last_error = f"CT source request failed: {exc}"
                logger.warning(
                    last_error,
                    extra={"source": self.source_name, "domain": norm_root, "attempt": attempt, "url": url},
                )
                break

            if attempt < attempts and self.retry_backoff_seconds > 0.0:
                time.sleep(self.retry_backoff_seconds * (2 ** (attempt - 1)))

        if last_error is not None or body_bytes is None:
            final_msg = last_error or "CT source request failed."
            if attempts > 1:
                final_msg = f"{final_msg} (attempts: {attempts})"
            return CtDiscoveryResult(
                source=self.source_name,
                root_domain=norm_root,
                succeeded=False,
                error_message=final_msg,
                queried_at=queried_at,
            )

        try:
            payload = json.loads(body_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            msg = f"CT source returned malformed JSON: {exc}"
            logger.warning(msg, extra={"source": self.source_name, "domain": norm_root})
            return CtDiscoveryResult(
                source=self.source_name,
                root_domain=norm_root,
                succeeded=False,
                error_message=msg,
                queried_at=queried_at,
            )

        if not isinstance(payload, list):
            msg = "CT source JSON payload was not a list."
            logger.warning(msg, extra={"source": self.source_name, "domain": norm_root})
            return CtDiscoveryResult(
                source=self.source_name,
                root_domain=norm_root,
                succeeded=False,
                error_message=msg,
                queried_at=queried_at,
            )

        seen_in_scope: set[str] = set()
        seen_out_of_scope: set[str] = set()
        in_scope: list[DiscoveredCandidate] = []
        out_of_scope: list[DiscoveredCandidate] = []
        invalid_count = 0

        for entry in payload:
            if not isinstance(entry, dict):
                invalid_count += 1
                continue

            raw_names: list[str] = []
            cn = entry.get("common_name")
            if isinstance(cn, str) and cn.strip():
                raw_names.append(cn)
            nv = entry.get("name_value")
            if isinstance(nv, str) and nv.strip():
                raw_names.extend(line for line in nv.splitlines() if line.strip())

            for raw_name in raw_names:
                try:
                    norm_host = normalize_hostname(raw_name, allow_wildcard=True)
                except InvalidDomainError:
                    invalid_count += 1
                    continue

                if is_in_scope(norm_host, norm_root):
                    if norm_host not in seen_in_scope:
                        seen_in_scope.add(norm_host)
                        in_scope.append(
                            DiscoveredCandidate(
                                hostname=norm_host,
                                raw_value=raw_name.strip(),
                                source=self.source_name,
                                in_scope=True,
                                classification="discovered_candidate",
                                discovered_at=queried_at,
                            )
                        )
                else:
                    if norm_host not in seen_out_of_scope:
                        seen_out_of_scope.add(norm_host)
                        out_of_scope.append(
                            DiscoveredCandidate(
                                hostname=norm_host,
                                raw_value=raw_name.strip(),
                                source=self.source_name,
                                in_scope=False,
                                classification="out_of_scope",
                                discovered_at=queried_at,
                            )
                        )

        in_scope.sort(key=lambda item: item.hostname)
        out_of_scope.sort(key=lambda item: item.hostname)

        return CtDiscoveryResult(
            source=self.source_name,
            root_domain=norm_root,
            succeeded=True,
            candidates=in_scope,
            out_of_scope_candidates=out_of_scope,
            invalid_entries_count=invalid_count,
            raw_record_count=len(payload),
            queried_at=queried_at,
        )

    def _fetch_bounded(self, url: str) -> bytes:
        headers = {
            "User-Agent": "SurfaceShift/0.1.0 (passive-ct-discovery)",
            "Accept": "application/json",
        }
        client = self._http_client
        owns_client = client is None
        if owns_client:
            client = httpx.Client(timeout=self.timeout_seconds, follow_redirects=False)

        assert client is not None
        try:
            with client.stream("GET", url, headers=headers) as response:
                response.raise_for_status()
                chunks: list[bytes] = []
                total = 0
                for chunk in response.iter_bytes():
                    total += len(chunk)
                    if total > self.max_response_bytes:
                        raise ValueError(
                            f"CT source response exceeded maximum allowed size ({self.max_response_bytes} bytes)."
                        )
                    chunks.append(chunk)
                return b"".join(chunks)
        finally:
            if owns_client:
                client.close()
