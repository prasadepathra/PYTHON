"""Forward Control-M/EM alerts and xAlerts to a Droma webhook.

Control-M/EM passes alert fields to the configured alarm script as
``name: "value"`` arguments. This script also accepts one JSON object as input
for local testing. It uses only the Python standard library.

Required environment variable:
    DROMA_WEBHOOK_URL

Optional environment variables:
    DROMA_WEBHOOK_AUTH_HEADER   Header name for webhook authentication
    DROMA_WEBHOOK_AUTH_VALUE    Header value (for example, ``Bearer ...``)
    DROMA_FIELD_MAP             JSON object mapping Droma keys to Control-M keys
    DROMA_TIMEOUT_SECONDS       HTTP timeout (default: 10)
    DROMA_MAX_RETRIES           Retries after the first attempt (default: 2)
    DROMA_ALLOW_HTTP            Set to 1 only for a trusted internal HTTP endpoint
    CONTROL_M_ALERT_KIND        alert or xalert; can also be passed as --kind
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sys
import time
from datetime import datetime, timezone
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


LOG = logging.getLogger("controlm_droma_webhook")
CONTROL_M_FIELD_PATTERN = re.compile(
    r'(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*:\s*'
    r'"(?P<value>(?:\\.|[^"\\])*)"'
)
RETRYABLE_HTTP_STATUSES = {408, 425, 429, 500, 502, 503, 504}


class DeliveryError(RuntimeError):
    """Raised when Droma does not accept an alert."""


def parse_control_m_input(arguments: list[str]) -> dict[str, str]:
    """Parse Control-M's key/quoted-value arguments or a JSON test payload."""
    args = list(arguments)
    event_kind = os.environ.get("CONTROL_M_ALERT_KIND", "alert").strip().lower()
    if args and args[0] == "--kind":
        if len(args) < 2:
            raise ValueError("--kind requires either 'alert' or 'xalert'")
        event_kind = args[1].strip().lower()
        args = args[2:]
    if event_kind not in {"alert", "xalert"}:
        raise ValueError("Control-M alert kind must be 'alert' or 'xalert'")

    raw = " ".join(args).strip()
    if not raw and not sys.stdin.isatty():
        raw = sys.stdin.read().strip()
    if not raw:
        raise ValueError("No Control-M alert fields were received")

    if raw.startswith("{"):
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError("JSON alert input must be an object")
        fields = {str(key).lower(): str(value) for key, value in parsed.items()}
        fields["_event_kind"] = event_kind
        return fields

    fields: dict[str, str] = {}
    for match in CONTROL_M_FIELD_PATTERN.finditer(raw):
        # Unescape embedded quotes while preserving backslashes in Windows paths.
        value = match.group("value").replace(r'\"', '"')
        fields[match.group("key").lower()] = value

    if not fields:
        raise ValueError("Could not parse Control-M alert fields from input")
    fields["_event_kind"] = event_kind
    return fields


def build_payload(fields: dict[str, str]) -> dict[str, Any]:
    """Build a generic event payload, or use a Droma-specific field map."""
    event_kind = fields.get("_event_kind", "alert")
    if event_kind not in {"alert", "xalert"}:
        raise ValueError("Control-M alert kind must be 'alert' or 'xalert'")
    mapping_fields = {**fields, "_event_kind": event_kind}
    excluded_fields = {"run_as", "notes", "ticket_number", "_event_kind"}
    fields = {key: value for key, value in fields.items() if key not in excluded_fields}
    field_map_text = os.environ.get("DROMA_FIELD_MAP", "").strip()
    if field_map_text:
        try:
            field_map = json.loads(field_map_text)
        except json.JSONDecodeError as exc:
            raise ValueError("DROMA_FIELD_MAP must be valid JSON") from exc
        if not isinstance(field_map, dict):
            raise ValueError("DROMA_FIELD_MAP must be a JSON object")
        return {
            str(droma_key): mapping_fields.get(str(control_m_key).lower(), "")
            for droma_key, control_m_key in field_map.items()
        }

    alert_identity = json.dumps(
        {"kind": event_kind, "fields": fields}, sort_keys=True, ensure_ascii=False
    )
    event_key = hashlib.sha256(alert_identity.encode("utf-8")).hexdigest()
    return {
        "source": "Control-M/EM",
        "event_type": f"controlm.{event_kind}",
        "event_id": event_key,
        "received_at": datetime.now(timezone.utc).isoformat(),
        "alert": {
            "id": fields.get("alert_id", ""),
            "severity": fields.get("severity", ""),
            "status": fields.get("status", ""),
            "message": fields.get("message", ""),
            "send_time": fields.get("send_time", ""),
            "last_time": fields.get("last_time", ""),
        },
        "job": {
            "name": fields.get("job_name", ""),
            "application": fields.get("application", ""),
            "sub_application": fields.get("sub_application", ""),
            "data_center": fields.get("data_center", ""),
            "host_id": fields.get("host_id", ""),
            "order_id": fields.get("order_id", ""),
            "run_counter": fields.get("run_counter", ""),
        },
        # Preserve all fields so Droma-specific fields are not discarded.
        "control_m": fields,
    }


def get_webhook_url() -> str:
    webhook_url = os.environ.get("DROMA_WEBHOOK_URL", "").strip()
    parts = urlsplit(webhook_url)
    if not parts.netloc or parts.scheme not in {"https", "http"}:
        raise ValueError("DROMA_WEBHOOK_URL must be an absolute HTTP(S) URL")
    if parts.scheme != "https" and os.environ.get("DROMA_ALLOW_HTTP") != "1":
        raise ValueError("Webhook URL must use HTTPS (or explicitly set DROMA_ALLOW_HTTP=1)")
    return webhook_url


def send_to_droma(payload: dict[str, Any]) -> int:
    webhook_url = get_webhook_url()
    timeout = float(os.environ.get("DROMA_TIMEOUT_SECONDS", "10"))
    retries = int(os.environ.get("DROMA_MAX_RETRIES", "2"))
    if timeout <= 0 or retries < 0:
        raise ValueError("DROMA_TIMEOUT_SECONDS must be positive and DROMA_MAX_RETRIES nonnegative")

    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    auth_header = os.environ.get("DROMA_WEBHOOK_AUTH_HEADER", "Authorization").strip()
    auth_value = os.environ.get("DROMA_WEBHOOK_AUTH_VALUE", "")
    if auth_value:
        if not auth_header:
            raise ValueError("DROMA_WEBHOOK_AUTH_HEADER cannot be empty when auth is configured")
        headers[auth_header] = auth_value

    alert_id = str(payload.get("alert", {}).get("id", ""))
    event_id = str(payload.get("event_id", alert_id))
    if event_id:
        headers["Idempotency-Key"] = event_id

    request = Request(webhook_url, data=body, headers=headers, method="POST")
    for attempt in range(retries + 1):
        try:
            with urlopen(request, timeout=timeout) as response:
                status = response.status
                if not 200 <= status < 300:
                    raise DeliveryError(f"Droma webhook returned HTTP {status}")
                return status
        except HTTPError as exc:
            if exc.code not in RETRYABLE_HTTP_STATUSES or attempt >= retries:
                raise DeliveryError(f"Droma webhook returned HTTP {exc.code}") from None
        except (URLError, TimeoutError, OSError) as exc:
            if attempt >= retries:
                reason = getattr(exc, "reason", exc)
                raise DeliveryError(f"Could not deliver alert to Droma: {reason}") from None

        delay = min(2**attempt, 8)
        LOG.warning("Webhook delivery attempt %d failed; retrying in %d seconds", attempt + 1, delay)
        time.sleep(delay)

    raise DeliveryError("Webhook delivery failed")


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s - %(message)s",
        stream=sys.stdout,
    )
    try:
        fields = parse_control_m_input(sys.argv[1:])
        payload = build_payload(fields)
        status = send_to_droma(payload)
        LOG.info(
            "Forwarded Control-M alert id=%s to Droma (HTTP %d)",
            fields.get("alert_id", "unknown"),
            status,
        )
        return 0
    except (ValueError, DeliveryError, json.JSONDecodeError) as exc:
        LOG.error("Control-M to Droma alert delivery failed: %s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
