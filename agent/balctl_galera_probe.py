#!/usr/bin/env python3
"""Galera cluster probe — wsrep STATUS, grastate when SQL down, config topology, gcomm mesh."""

from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path
from typing import Callable

_GALERA_CNF_PATHS = (
    Path("/etc/mysql/mariadb.conf.d/60-galera.cnf"),
    Path("/etc/mysql/conf.d/galera.cnf"),
    Path("/etc/my.cnf.d/galera.cnf"),
    Path("/etc/my.cnf.d/server.cnf"),
    Path("/etc/mysql/mysql.conf.d/mysqld.cnf"),
)
_NIL_UUID = "00000000-0000-0000-0000-000000000000"
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
_CNF_ASSIGN = re.compile(r"^\s*(?:[#;]\s*)?([A-Za-z0-9_-]+)\s*=\s*(.*)$")
_RUNTIME_VARS = (
    "wsrep_provider",
    "wsrep_sst_method",
    "binlog_format",
    "default_storage_engine",
    "bind_address",
    "wsrep_on",
)
_DISPLAY_CNF_KEYS = (
    "wsrep_on",
    "wsrep_provider",
    "wsrep_cluster_name",
    "wsrep_cluster_address",
    "wsrep_sst_method",
    "binlog_format",
    "default_storage_engine",
    "bind_address",
)
_GRASTATE = Path("/var/lib/mysql/grastate.dat")
_GVWSTATE = Path("/var/lib/mysql/gvwstate.dat")
_REP_STAMP = Path("/var/lib/balctl/galera_replication_stamp.json")
_GCOMM_PORT = 4567

_WSREP_STATUS_VARS = (
    "wsrep_ready",
    "wsrep_cluster_status",
    "wsrep_local_state_comment",
    "wsrep_cluster_size",
    "wsrep_cluster_name",
    "wsrep_cluster_state_uuid",
    "wsrep_cert_deps_distance",
    "wsrep_local_send_queue_avg",
    "wsrep_local_recv_queue_avg",
    "wsrep_flow_control_paused",
    "wsrep_flow_control_status",
    "wsrep_received_bytes",
    "wsrep_replicated_bytes",
    "wsrep_incoming_addresses",
)


def _parse_host_port(token: str) -> tuple[str, int | None]:
    """Parse gcomm/address tokens with bracketed IPv6 support."""
    raw = token.strip()
    if "://" in raw:
        raw = raw.split("://", 1)[1]
    if raw.startswith("[") and "]" in raw:
        host_part, _, rest = raw[1:].partition("]")
        host = host_part.strip()
        port: int | None = None
        if rest.startswith(":"):
            try:
                port = int(rest[1:])
            except ValueError:
                port = None
        return host[:128], port
    if ":" in raw:
        host, _, port_s = raw.rpartition(":")
        try:
            return host.strip()[:128], int(port_s)
        except ValueError:
            return raw[:128], None
    return raw[:128], None


def _gcomm_members_from_cluster_address(cluster_address: str) -> list[str]:
    members: list[str] = []
    for part in cluster_address.split(","):
        host, _port = _parse_host_port(part.strip())
        if host:
            members.append(host)
    return members


def _unquote_cnf_value(value: str) -> str:
    raw = re.split(r"\s*[#;]", value, maxsplit=1)[0].strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":
        return raw[1:-1]
    return raw


def _cnf_assignments(text: str) -> dict[str, str]:
    commented: dict[str, str] = {}
    live: dict[str, str] = {}
    for line in text.splitlines():
        match = _CNF_ASSIGN.match(line)
        if not match:
            continue
        key = match.group(1).replace("-", "_").lower()
        value = _unquote_cnf_value(match.group(2))
        stripped = line.lstrip()
        if stripped.startswith("#") or stripped.startswith(";"):
            if value and key not in commented:
                commented[key] = value[:512]
            continue
        if value or key not in live:
            live[key] = value[:512]
    out = dict(commented)
    out.update({key: value for key, value in live.items() if value or key not in out})
    return out


def _usable_cluster_uuid(value: str | None) -> str | None:
    if not value:
        return None
    trimmed = value.strip()
    if not trimmed or trimmed.replace("-", "") == "0" * 32 or trimmed.lower() == _NIL_UUID:
        return None
    if not _UUID_RE.fullmatch(trimmed):
        return None
    return trimmed[:128]


def _parse_grastate_text(text: str) -> dict[str, object] | None:
    out: dict[str, object] = {}
    uuid_match = re.search(r"^(?:#\s*)?uuid:\s*(\S+)", text, re.MULTILINE | re.I)
    if uuid_match:
        out["uuid"] = uuid_match.group(1)[:128]
    seq_match = re.search(r"^seqno:\s*(-?\d+)", text, re.MULTILINE | re.I)
    if seq_match:
        try:
            out["seqno"] = int(seq_match.group(1))
        except ValueError:
            out["seqno"] = seq_match.group(1)
    safe_match = re.search(r"^safe_to_bootstrap:\s*(\d+)", text, re.MULTILINE | re.I)
    if safe_match:
        out["safeToBootstrap"] = safe_match.group(1) == "1"
    return out if out else None


def _read_grastate() -> dict[str, object] | None:
    if not _GRASTATE.is_file():
        return None
    try:
        text = _GRASTATE.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    return _parse_grastate_text(text)


def _parse_galera_cnf() -> dict[str, object] | None:
    best: dict[str, object] | None = None
    best_score = -1
    for path in _GALERA_CNF_PATHS:
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        settings = _cnf_assignments(text)
        cluster_name = (settings.get("wsrep_cluster_name") or "").strip()[:128] or None
        cluster_address = (settings.get("wsrep_cluster_address") or "").strip()[:512] or None
        members: list[str] = []
        if cluster_address:
            members.extend(_gcomm_members_from_cluster_address(cluster_address))
        score = sum(1 for key in _DISPLAY_CNF_KEYS if (settings.get(key) or "").strip())
        if not cluster_name and not members and score == 0:
            continue
        topo: dict[str, object] = {"configPath": str(path)}
        if cluster_name:
            topo["clusterName"] = cluster_name
        if members:
            topo["members"] = members
            topo["memberCount"] = len(members)
        extracted = {
            key: settings[key][:256]
            for key in _DISPLAY_CNF_KEYS
            if (settings.get(key) or "").strip()
        }
        if extracted:
            topo["settings"] = extracted
        if score > best_score:
            best = topo
            best_score = score
    return best


def _gcomm_mesh() -> list[dict[str, str]] | None:
    try:
        r = subprocess.run(
            ["ss", "-Htn", "sport", "=", str(_GCOMM_PORT)],
            capture_output=True,
            text=True,
            timeout=8,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if r.returncode != 0:
        return None
    links: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for line in (r.stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        local = parts[3]
        peer = parts[4]
        if not peer or peer == "*:*":
            continue
        local_ip, _ = _parse_host_port(local)
        peer_ip, _ = _parse_host_port(peer)
        if not local_ip or not peer_ip:
            continue
        key = tuple(sorted((local_ip, peer_ip)))
        if key in seen:
            continue
        seen.add(key)
        links.append({"local": local_ip[:64], "peer": peer_ip[:64]})
    return links or None


def _replication_activity(status: dict[str, str]) -> dict[str, object] | None:
    recv = status.get("wsrep_received_bytes")
    repl = status.get("wsrep_replicated_bytes")
    if recv is None and repl is None:
        return None
    now = time.time()
    out: dict[str, object] = {}
    try:
        recv_n = float(recv) if recv is not None else None
        repl_n = float(repl) if repl is not None else None
    except ValueError:
        return None
    prev: dict[str, object] = {}
    if _REP_STAMP.is_file():
        try:
            prev = json.loads(_REP_STAMP.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            prev = {}
    prev_t = prev.get("ts")
    if isinstance(prev_t, (int, float)):
        dt = now - float(prev_t)
        if dt > 0.5:
            if recv_n is not None and isinstance(prev.get("recv"), (int, float)):
                out["bytesInPerSec"] = round(max(0.0, (recv_n - float(prev["recv"])) / dt), 1)
            if repl_n is not None and isinstance(prev.get("repl"), (int, float)):
                out["bytesOutPerSec"] = round(max(0.0, (repl_n - float(prev["repl"])) / dt), 1)
    try:
        _REP_STAMP.parent.mkdir(parents=True, exist_ok=True)
        stamp: dict[str, object] = {"ts": now}
        if recv_n is not None:
            stamp["recv"] = recv_n
        if repl_n is not None:
            stamp["repl"] = repl_n
        _REP_STAMP.write_text(json.dumps(stamp), encoding="utf-8")
    except OSError:
        pass
    sq = status.get("wsrep_local_send_queue_avg")
    rq = status.get("wsrep_local_recv_queue_avg")
    fc = status.get("wsrep_flow_control_paused")
    if sq is not None:
        try:
            out["sendQueueAvg"] = float(sq)
        except ValueError:
            pass
    if rq is not None:
        try:
            out["recvQueueAvg"] = float(rq)
        except ValueError:
            pass
    if fc is not None:
        out["flowControlPaused"] = fc.upper() in ("ON", "1", "YES")
    return out if out else None


def _status_batch(run_sql: Callable[[str], tuple[bool, str | None]]) -> dict[str, str]:
    names = ", ".join(f"'{v}'" for v in _WSREP_STATUS_VARS)
    ok, text = run_sql(f"SHOW GLOBAL STATUS WHERE Variable_name IN ({names})")
    out: dict[str, str] = {}
    if not ok or not text:
        return out
    for line in text.splitlines():
        parts = line.split("\t", 1)
        if len(parts) != 2:
            continue
        out[parts[0].strip()] = parts[1].strip()
    return out


def _derive_cluster_health(
    block: dict[str, object],
    *,
    service_active: bool,
    sql_probe_ok: bool,
) -> dict[str, object]:
    reasons: list[str] = []
    ready = block.get("ready") is True
    status = str(block.get("clusterStatus") or "")
    local = str(block.get("localState") or "")
    if not service_active:
        reasons.append("Database service is not active")
    if not sql_probe_ok and not block.get("grastate"):
        reasons.append("SQL probe failed — check database access")
    if not ready and service_active:
        reasons.append("wsrep is not ready")
    if status and status.upper() != "PRIMARY":
        reasons.append(f"Cluster status is {status}, not Primary")
    if local and local.lower() not in ("synced", "donor", "joined"):
        if local.lower() in ("joining", "joiner"):
            reasons.append(f"Node is {local}")
        elif local.lower() not in ("", "initialized"):
            reasons.append(f"Local state is {local}")
    cert = block.get("certDepsDistance")
    if isinstance(cert, int) and cert > 100:
        reasons.append(f"Replication backlog (cert deps distance {cert})")
    rep = block.get("replicationActivity")
    if isinstance(rep, dict):
        if rep.get("flowControlPaused") is True:
            reasons.append("Flow control is active")
        sq = rep.get("sendQueueAvg")
        if isinstance(sq, (int, float)) and sq > 1.0:
            reasons.append(f"Send queue average {sq:.1f}")
        rq = rep.get("recvQueueAvg")
        if isinstance(rq, (int, float)) and rq > 1.0:
            reasons.append(f"Receive queue average {rq:.1f}")
    if not reasons:
        verdict = "healthy"
    elif not service_active or not ready or (status and status.upper() != "PRIMARY"):
        verdict = "critical"
    else:
        verdict = "degraded"
    return {"status": verdict, "reasons": reasons[:12]}


def probe_galera_cluster(
    *,
    get_variable: Callable[[str], str | None],
    run_sql: Callable[[str], tuple[bool, str | None]],
    service_active: bool,
    sql_probe_ok: bool,
    force_offline: bool = False,
) -> dict[str, object] | None:
    """Build enriched database.galera payload."""
    wsrep_on = get_variable("wsrep_on")
    galera_configured = bool(wsrep_on and wsrep_on.upper() in ("ON", "1", "YES"))
    galera_explicitly_disabled = bool(wsrep_on and wsrep_on.upper() in ("OFF", "0", "NO"))
    grastate = _read_grastate()
    config_topo = _parse_galera_cnf()
    if (
        not galera_configured
        and not galera_explicitly_disabled
        and not grastate
        and not config_topo
        and not _GVWSTATE.is_file()
    ):
        return None

    # Config files and grastate/gvwstate are recovery evidence, not proof that
    # this running database is a Galera member. OpenLiteSpeed/MariaDB hosts can
    # retain those files while wsrep is explicitly disabled.
    block: dict[str, object] = {"enabled": galera_configured}
    block["probedAt"] = int(time.time())

    status: dict[str, str] = {}
    if galera_configured and sql_probe_ok and not force_offline:
        status = _status_batch(run_sql)

    if status:
        name = status.get("wsrep_cluster_name")
        if name:
            block["clusterName"] = name[:128]
        for src, dst in (
            ("wsrep_cluster_status", "clusterStatus"),
            ("wsrep_local_state_comment", "localState"),
        ):
            v = status.get(src)
            if v:
                block[dst] = v[:128]
        size_raw = status.get("wsrep_cluster_size")
        if size_raw:
            try:
                block["clusterSize"] = int(size_raw)
            except ValueError:
                pass
        ready = status.get("wsrep_ready")
        if ready:
            block["ready"] = ready.upper() in ("ON", "1", "YES")
        cert = status.get("wsrep_cert_deps_distance")
        if cert:
            try:
                block["certDepsDistance"] = int(cert)
            except ValueError:
                pass
        rep_act = _replication_activity(status)
        if rep_act:
            block["replicationActivity"] = rep_act
        incoming = status.get("wsrep_incoming_addresses")
        if incoming:
            block["incomingAddresses"] = incoming[:512]
        cluster_uuid = _usable_cluster_uuid(status.get("wsrep_cluster_state_uuid"))
        if cluster_uuid:
            block["clusterStateUuid"] = cluster_uuid

    runtime: dict[str, str] = {}
    for var_name in _RUNTIME_VARS:
        value = get_variable(var_name)
        if value and value.strip():
            runtime[var_name] = value.strip()[:256]
    if not runtime.get("bind_address"):
        bind_hyphen = get_variable("bind-address")
        if bind_hyphen and bind_hyphen.strip():
            runtime["bind_address"] = bind_hyphen.strip()[:256]
    if runtime:
        block["runtimeSettings"] = runtime

    if not block.get("clusterName") and config_topo and config_topo.get("clusterName"):
        block["clusterName"] = config_topo["clusterName"]

    if grastate:
        if block.get("clusterStateUuid") and not _usable_cluster_uuid(str(grastate.get("uuid") or "")):
            grastate = {**grastate, "uuid": block["clusterStateUuid"]}
        block["grastate"] = grastate
    elif block.get("clusterStateUuid"):
        block["grastate"] = {"uuid": block["clusterStateUuid"]}
    if config_topo:
        block["configTopology"] = config_topo

    block["serviceActive"] = service_active

    mesh = _gcomm_mesh()
    if mesh:
        block["gcommMesh"] = mesh

    if galera_configured:
        block["clusterHealth"] = _derive_cluster_health(
            block,
            service_active=service_active,
            sql_probe_ok=sql_probe_ok,
        )
    return block
