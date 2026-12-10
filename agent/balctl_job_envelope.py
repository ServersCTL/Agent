"""Verify signed job claim envelopes from the control plane."""
from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path

from balctl_signing import _trusted_job_public_key_path

DESTRUCTIVE_JOB_KINDS = frozenset(
    {
        "host_shutdown",
        "host_reboot",
        "firewall_cloudflare_lockdown",
        "host_routes_apply",
        "host_routes_curated_apply",
        "cpanel_whm_token_api",
        "cpanel_whm_create_account",
        "cpanel_whm_account_action",
        "cpanel_dns_cluster_sync",
        "restore_backup",
        "ols_cross_member_restore",
        "cpanel_replicate_restore",
        "replication_https_restore",
        "storage_deploy_config_file",
        "firewall_disable",
        "firewall_rule_add",
        "curated_list_sync",
        "firewall_rule_delete",
        "firewall_cloudflare_lockdown_restore",
        "host_routes_restore",
        "host_security_upgrade",
        "ssh_disable_access",
        "openlitespeed_install",
        "openlitespeed_upgrade",
        "openlitespeed_lsphp_install",
        "database_install",
        "database_set_root_password_env",
        "galera_bootstrap",
        "galera_stop",
        "cpanel_install",
        "ols_standby_teardown",
    }
)

_CONSUMED_JOBS_PATH = Path("/var/lib/balctl/consumed-job-ids.json")
_CONSUMED_LOCK_PATH = Path("/var/lib/balctl/consumed-job-ids.lock")
_MAX_ENVELOPE_TTL_MS = 20 * 60 * 1000
_MAX_ACTIVE_CONSUMED_JOBS = 50_000


def _canonical_json(obj: dict[str, object]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _stable_json(value: object) -> str:
    if value is None or isinstance(value, (str, int, float, bool)):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(_stable_json(item) for item in value) + "]"
    if isinstance(value, dict):
        items = []
        for key in sorted(value.keys(), key=lambda x: str(x)):
            items.append(json.dumps(str(key), ensure_ascii=False) + ":" + _stable_json(value[key]))
        return "{" + ",".join(items) + "}"
    return json.dumps(str(value), ensure_ascii=False)


def payload_sha256(payload: object) -> str:
    body = _stable_json(payload)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def _verify_openssl(public_pem: Path, message: bytes, signature: bytes) -> bool:
    with tempfile.TemporaryDirectory(prefix="balctl-job-verify-") as td:
        msg_path = Path(td) / "envelope.json"
        sig_path = Path(td) / "envelope.sig"
        msg_path.write_bytes(message)
        sig_path.write_bytes(signature)
        proc = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-rawin",
                "-pubin",
                "-inkey",
                str(public_pem),
                "-sigfile",
                str(sig_path),
                "-in",
                str(msg_path),
            ],
            capture_output=True,
            text=True,
            timeout=30,
        )
        return proc.returncode == 0


def _with_consumed_lock(fn):
    _CONSUMED_LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    with _CONSUMED_LOCK_PATH.open("a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            return fn()
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def _load_consumed_unlocked(now_ms: int | None = None) -> dict[str, int]:
    now = int(time.time() * 1000) if now_ms is None else now_ms
    if not _CONSUMED_JOBS_PATH.is_file():
        return {}
    try:
        doc = json.loads(_CONSUMED_JOBS_PATH.read_text(encoding="utf-8"))
        if isinstance(doc, dict):
            consumed: dict[str, int] = {}
            for raw_job_id, raw_expires_at in doc.items():
                job_id = str(raw_job_id).strip()
                try:
                    expires_at = int(raw_expires_at)
                except (TypeError, ValueError):
                    continue
                if job_id and expires_at > now:
                    consumed[job_id] = expires_at
            return consumed
        # Migrate the old list format conservatively: retain every legacy ID for
        # one maximum envelope lifetime so an unexpired claim cannot be replayed.
        if isinstance(doc, list):
            legacy_expires_at = now + _MAX_ENVELOPE_TTL_MS
            return {
                str(item).strip(): legacy_expires_at
                for item in doc
                if str(item).strip()
            }
    except (OSError, json.JSONDecodeError):
        pass
    return {}


def _persist_consumed_unlocked(job_id: str, expires_at: int, *, now_ms: int) -> None:
    consumed = _load_consumed_unlocked(now_ms)
    if job_id not in consumed and len(consumed) >= _MAX_ACTIVE_CONSUMED_JOBS:
        raise RuntimeError("job replay store capacity exceeded; refusing claim")
    consumed[job_id] = expires_at
    tmp = _CONSUMED_JOBS_PATH.with_suffix(".tmp")
    tmp.write_text(json.dumps(consumed, sort_keys=True), encoding="utf-8")
    os.replace(tmp, _CONSUMED_JOBS_PATH)
    _CONSUMED_JOBS_PATH.chmod(0o600)


def require_signed_jobs() -> bool:
    val = os.environ.get("BALCTL_REQUIRE_SIGNED_JOBS", "").strip().lower()
    if val in ("1", "true", "yes"):
        return True
    val2 = os.environ.get("BALCTL_ALLOW_UNSIGNED_JOBS", "").strip().lower()
    if val2 in ("1", "true", "yes"):
        return False
    return True


def verify_job_envelope(
    envelope: object,
    *,
    job_id: str,
    node_id: str,
    kind: str,
    payload: object,
    effective_kind: str | None = None,
) -> None:
    if not require_signed_jobs():
        return
    if not isinstance(envelope, dict):
        raise RuntimeError("job claim missing signed envelope")

    sig_b64 = str(envelope.get("signature") or "").strip()
    if not sig_b64:
        raise RuntimeError("job envelope missing signature")

    env_job = str(envelope.get("jobId") or "").strip()
    env_node = str(envelope.get("nodeId") or "").strip()
    env_kind = str(envelope.get("kind") or "").strip()
    payload_hash = str(envelope.get("payloadSha256") or "").strip().lower()
    issued_at = int(envelope.get("issuedAt") or 0)
    expires_at = int(envelope.get("expiresAt") or 0)
    confirmation = envelope.get("confirmationToken")

    if env_job != job_id or env_node != node_id or env_kind != kind:
        raise RuntimeError("job envelope identity mismatch")
    if not re_fullmatch_hex64(payload_hash):
        raise RuntimeError("job envelope payloadSha256 invalid")
    if payload_sha256(payload) != payload_hash:
        raise RuntimeError("job envelope payload hash mismatch")
    now_ms = int(time.time() * 1000)
    if issued_at <= 0 or expires_at <= issued_at:
        raise RuntimeError("job envelope validity window is invalid")
    if expires_at - issued_at > _MAX_ENVELOPE_TTL_MS:
        raise RuntimeError("job envelope validity window is too long")
    if now_ms > expires_at:
        raise RuntimeError("job envelope expired")
    if now_ms + 60_000 < issued_at:
        raise RuntimeError("job envelope issuedAt is in the future")

    policy_kind = effective_kind or kind
    if policy_kind in DESTRUCTIVE_JOB_KINDS:
        token = str(confirmation or "").strip()
        if len(token) < 16:
            raise RuntimeError(
                f"destructive job {policy_kind!r} requires confirmationToken in signed envelope"
            )

    unsigned = {
        "jobId": env_job,
        "nodeId": env_node,
        "kind": env_kind,
        "payloadSha256": payload_hash,
        "issuedAt": issued_at,
        "expiresAt": expires_at,
    }
    if confirmation is not None:
        unsigned["confirmationToken"] = confirmation

    public = _trusted_job_public_key_path()

    signed_payload_b64 = str(envelope.get("signedPayload") or "").strip()
    if signed_payload_b64:
        try:
            message = base64.b64decode(signed_payload_b64, validate=True)
            signed_claims = json.loads(message.decode("utf-8"))
        except Exception as exc:
            raise RuntimeError("job envelope signedPayload is invalid") from exc
        if signed_claims != unsigned:
            raise RuntimeError("job envelope signedPayload claims mismatch")
    else:
        # Transitional compatibility for v325-v328 Workers. New Workers always
        # send the exact signed claim bytes to avoid cross-runtime JSON drift.
        message = _canonical_json(unsigned).encode("utf-8")

    try:
        signature = base64.b64decode(sig_b64, validate=True)
    except Exception as exc:
        raise RuntimeError("job envelope signature is not valid base64") from exc

    if not _verify_openssl(public, message, signature):
        raise RuntimeError("job envelope signature verification failed")

    def _check_replay_and_mark_consumed() -> None:
        if job_id in _load_consumed_unlocked(now_ms):
            raise RuntimeError("job envelope replay detected")
        _persist_consumed_unlocked(job_id, expires_at, now_ms=now_ms)

    _with_consumed_lock(_check_replay_and_mark_consumed)


def re_fullmatch_hex64(value: str) -> bool:
    return bool(re.fullmatch(r"[a-f0-9]{64}", value))


def verify_console_grant(grant: object, *, session_id: str, node_id: str,
                         agent_token: str, launch_command: list[str] | None) -> int:
    if not isinstance(grant, dict):
        raise RuntimeError("Signed console grant is required")
    try:
        message = base64.b64decode(grant["signedPayload"], validate=True)
        signature = base64.b64decode(grant["signature"], validate=True)
        claims = json.loads(message)
        command = json.loads(claims["launchCommand"]) if claims["launchCommand"] is not None else None
        issued = int(claims["issuedAt"])
        expires = int(claims["expiresAt"])
    except (KeyError, TypeError, ValueError, UnicodeError) as error:
        raise RuntimeError("Invalid signed console grant") from error

    now = int(time.time())
    if (claims.get("purpose") != "serversctl-console/v1" or claims.get("sessionId") != session_id or
            not node_id or claims.get("nodeId") != node_id or command != launch_command or
            claims.get("agentTokenHash") != hashlib.sha256(agent_token.encode("ascii")).hexdigest()):
        raise RuntimeError("Signed console grant does not match the session")
    if (issued > now + 60 or expires <= now or expires <= issued or
            expires - issued > 7200 or now - issued >= 900):
        raise RuntimeError("Console grant expired")
    if not _verify_openssl(_trusted_job_public_key_path(), message, signature):
        raise RuntimeError("Console grant signature verification failed")
    return expires


def consume_console_grant(session_id: str, expires_at: int) -> None:
    now = int(time.time() * 1000)
    if expires_at * 1000 <= now:
        raise RuntimeError("Console grant expired before attaching")
    claim_id = f"console:{session_id}"

    def consume() -> None:
        if claim_id in _load_consumed_unlocked(now):
            raise RuntimeError("Console grant already used")
        _persist_consumed_unlocked(claim_id, expires_at * 1000, now_ms=now)

    _with_consumed_lock(consume)
