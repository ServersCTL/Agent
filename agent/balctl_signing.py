"""Verify signed agent release manifests (Ed25519 via OpenSSL on Linux)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import tempfile
import time
from pathlib import Path

ZIP_MANIFEST = "agent-manifest.json"
ZIP_MANIFEST_SIG = "agent-manifest.sig"
PUBLIC_KEY_PEM = "agent-release-public.pem"
JOB_PUBLIC_KEY_PEM = "agent-job-public.pem"

# SHA-256 (hex) of agents/agent-release-public.pem - synced by scripts/pack-agent.ps1 on each pack.
TRUSTED_RELEASE_PUBLIC_KEY_SHA256 = "d4a1bed79baa6f45c54288b77148efcf59afc3482a668893ff695a27052a5cc4"
# SHA-256 (hex) of agents/agent-job-public.pem - synced into the packed staging copy.
TRUSTED_JOB_PUBLIC_KEY_SHA256 = "a4e356348b534f9a27e215c96eec036d5ee39c7a593036727a739bccd3653709"
# Exact public-key bytes are embedded into the signed module by pack-agent.ps1.
# This lets a newly installed agent repair PEM files that a legacy updater
# normalized while unpacking the first security-hardened release.
EMBEDDED_RELEASE_PUBLIC_KEY_B64 = "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0NCk1Db3dCUVlESzJWd0F5RUFnOFlZL3ZTRyswQ1JpMklqdUFmUnU0K3hPRzJMb3AxM0VIRU9hWUhRcWJBPQ0KLS0tLS1FTkQgUFVCTElDIEtFWS0tLS0tDQo="
EMBEDDED_JOB_PUBLIC_KEY_B64 = "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0NCk1Db3dCUVlESzJWd0F5RUFwMEVMOHE5VjFvL0FQMk83UVFEdVRkVzYwZjdaMmxqeks1bEdGc0ZMVGNjPQ0KLS0tLS1FTkQgUFVCTElDIEtFWS0tLS0tDQo="

_INSTALLED_PUBLIC_KEY_DIRS = (
    Path("/usr/local/bin"),
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _expected_public_key_fingerprint() -> str:
    pinned = _clean_env(TRUSTED_RELEASE_PUBLIC_KEY_SHA256).lower()
    if len(pinned) == 64 and pinned != "0" * 64:
        return pinned
    env = _clean_env(os.environ.get("BALCTL_RELEASE_PUBLIC_KEY_SHA256"))
    if len(env) == 64:
        return env.lower()
    return pinned


def _clean_env(val: str | None) -> str:
    if not val:
        return ""
    return val.strip().replace("\r", "").replace("\n", "").lstrip("\ufeff")


def _repair_embedded_public_key(filename: str, expected: str, encoded: str) -> Path | None:
    """Atomically restore an exact pinned public key from this signed module."""
    try:
        raw = base64.b64decode(encoded, validate=True)
    except Exception:
        return None
    if not expected or _sha256_bytes(raw) != expected:
        return None
    destination = _INSTALLED_PUBLIC_KEY_DIRS[0] / filename
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        tmp = destination.with_suffix(destination.suffix + ".repair")
        tmp.write_bytes(raw)
        tmp.chmod(0o644)
        os.replace(tmp, destination)
        return destination
    except OSError:
        return None


def _trusted_public_key_candidates() -> list[Path]:
    here = Path(__file__).resolve().parent
    out: list[Path] = [here / PUBLIC_KEY_PEM]
    for base in _INSTALLED_PUBLIC_KEY_DIRS:
        candidate = base / PUBLIC_KEY_PEM
        if candidate not in out:
            out.append(candidate)
    return out


def _trusted_public_key_path() -> Path:
    """Return installed release public key, never a key extracted from the update bundle."""
    expect = _expected_public_key_fingerprint()
    for candidate in _trusted_public_key_candidates():
        if not candidate.is_file():
            continue
        if expect and expect != "0" * 64:
            if _sha256_file(candidate) != expect:
                continue
        return candidate
    repaired = _repair_embedded_public_key(
        PUBLIC_KEY_PEM, expect, EMBEDDED_RELEASE_PUBLIC_KEY_B64
    )
    if repaired is not None:
        return repaired
    raise RuntimeError(
        "trusted agent-release-public.pem missing on disk "
        f"(expected sha256 {expect or 'unknown'})"
    )


def _trusted_job_public_key_path() -> Path:
    """Return the pinned job-envelope verification key installed with the agent."""
    expect = _clean_env(TRUSTED_JOB_PUBLIC_KEY_SHA256).lower()
    here = Path(__file__).resolve().parent
    candidates = [here / JOB_PUBLIC_KEY_PEM]
    candidates.extend(
        base / JOB_PUBLIC_KEY_PEM
        for base in _INSTALLED_PUBLIC_KEY_DIRS
        if base / JOB_PUBLIC_KEY_PEM not in candidates
    )
    for candidate in candidates:
        if candidate.is_file() and expect and _sha256_file(candidate) == expect:
            return candidate
    repaired = _repair_embedded_public_key(
        JOB_PUBLIC_KEY_PEM, expect, EMBEDDED_JOB_PUBLIC_KEY_B64
    )
    if repaired is not None:
        return repaired
    raise RuntimeError(
        "trusted agent-job-public.pem missing on disk "
        f"(expected sha256 {expect or 'unknown'})"
    )


def _assert_bundled_public_key_matches_trusted(bundle_root: Path, trusted: Path) -> None:
    bundled = bundle_root / PUBLIC_KEY_PEM
    if not bundled.is_file():
        return
    if _sha256_file(bundled) != _sha256_file(trusted):
        raise RuntimeError("update bundle public key does not match trusted release key")


def _verify_openssl(public_pem: Path, message: bytes, signature: bytes) -> bool:
    with tempfile.TemporaryDirectory(prefix="balctl-verify-") as td:
        msg_path = Path(td) / "manifest.json"
        sig_path = Path(td) / "manifest.sig"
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


def verify_release_manifest(bundle_root: Path, *, require_signature: bool) -> dict[str, object]:
    manifest_path = bundle_root / ZIP_MANIFEST
    sig_path = bundle_root / ZIP_MANIFEST_SIG
    if not manifest_path.is_file():
        if require_signature:
            raise RuntimeError("update bundle missing signed agent-manifest.json")
        return {"signed": False}
    manifest_bytes = manifest_path.read_bytes()
    doc = json.loads(manifest_bytes.decode("utf-8"))
    if not isinstance(doc, dict):
        raise RuntimeError("agent-manifest.json is not an object")
    files = doc.get("files")
    if not isinstance(files, list) or not files:
        raise RuntimeError("agent-manifest.json missing files[]")

    trusted_public = _trusted_public_key_path()
    signed = sig_path.is_file()
    if signed:
        signature = sig_path.read_bytes()
        try:
            signature = base64.b64decode(signature, validate=True)
        except Exception as exc:
            raise RuntimeError("agent-manifest.sig is not valid base64") from exc
        if not _verify_openssl(trusted_public, manifest_bytes, signature):
            raise RuntimeError("agent-manifest signature verification failed")
        _assert_bundled_public_key_matches_trusted(bundle_root, trusted_public)
    elif require_signature:
        raise RuntimeError("signed update required but agent-manifest.sig is missing")

    verified: set[str] = set()
    bundle_root_resolved = bundle_root.resolve()
    for entry in files:
        if not isinstance(entry, dict):
            raise RuntimeError("invalid manifest file entry")
        rel = str(entry.get("path") or "").strip()
        expect = str(entry.get("sha256") or "").strip().lower()
        if (not rel or rel in verified or rel in (ZIP_MANIFEST, ZIP_MANIFEST_SIG)
                or "/" in rel or "\\" in rel or len(expect) != 64):
            raise RuntimeError(f"invalid manifest entry for {rel!r}")
        target = (bundle_root / rel).resolve()
        try:
            target.relative_to(bundle_root_resolved)
        except ValueError as exc:
            raise RuntimeError(f"manifest member escapes bundle root: {rel!r}") from exc
        if not target.is_file() or (bundle_root / rel).is_symlink():
            raise RuntimeError(f"manifest member missing on disk: {rel}")
        got = _sha256_file(target)
        if got != expect:
            raise RuntimeError(f"manifest hash mismatch for {rel}")
        verified.add(rel)
    if signed:
        expected = verified | {ZIP_MANIFEST, ZIP_MANIFEST_SIG}
        delivered = {entry.name for entry in bundle_root.iterdir()}
        if delivered != expected:
            raise RuntimeError("update bundle contains members outside the signed manifest")
    return {
        "signed": signed,
        "version": str(doc.get("version") or ""),
        "verifiedFiles": sorted(verified),
        "trustedPublicKeySha256": _sha256_file(trusted_public),
    }


def require_signed_update(*, bundle_has_manifest: bool = False) -> bool:
    val = os.environ.get("BALCTL_REQUIRE_SIGNED_UPDATE", "").strip().lower()
    if val in ("1", "true", "yes"):
        return True
    val2 = os.environ.get("BALCTL_ALLOW_UNSIGNED_UPDATE", "").strip().lower()
    if val2 in ("1", "true", "yes"):
        return False
    if bundle_has_manifest:
        return True
    return True


def verify_agent_channel_release(raw: bytes, *, channel: str, version: str, archive_sha256: str) -> None:
    try:
        record = json.loads(raw)
        message = base64.b64decode(record["signedPayload"], validate=True)
        signature = base64.b64decode(record["signature"], validate=True)
        claims = json.loads(message)
        issued = int(claims["issuedAt"])
        expires = int(claims["expiresAt"])
    except (KeyError, TypeError, ValueError, UnicodeError) as error:
        raise RuntimeError("Invalid signed release channel metadata") from error
    if not _verify_openssl(_trusted_public_key_path(), message, signature):
        raise RuntimeError("Release channel signature verification failed")
    now = int(time.time())
    hashes = claims.get("archiveSha256")
    if (claims.get("purpose") != "serversctl-agent-release/v1" or claims.get("channel") != channel or
            claims.get("version") != version or not isinstance(hashes, list) or archive_sha256 not in hashes or
            issued > now + 60 or expires <= now or expires <= issued or expires - issued > 365 * 86400):
        raise RuntimeError("Signed release channel metadata does not match this archive or has expired")
