"""Parse and validate versioned rule packs before allowing them into the draft catalog."""

from datetime import date
import hashlib
from io import BytesIO
import json
from pathlib import Path
import re
import socket
import stat
import struct
from zipfile import BadZipFile, ZipFile

import yaml

from .db import encode, now


RULE_ID = re.compile(r"[0-9]+(?:\.[0-9]+)+")
LABEL = re.compile(r"[a-z][a-z0-9-]{0,95}")
PACK_ID = re.compile(r"[a-z][a-z0-9.-]{0,95}")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
SEVERITIES = {"critical", "high", "medium", "low", "info", "unrated"}
OPERATIONS = {
    "linux.stat_metadata", "linux.audit_path_watch", "linux.mountinfo",
    "debian.installed_packages", "linux.component_flag", "linux.sshd_effective_setting",
    "linux.systemd_unit_state", "linux.sysctl_read", "docker.cis_check",
}
OPERATOR_TYPES = {
    "equals", "in", "mode_subset", "contains", "flag_absent", "csv_contains",
    "present_and_csv_excludes", "absent_or_csv_excludes", "absent_or_equals",
    "number_in_range", "number_at_most",
}


class UniqueLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        pairs = self.construct_pairs(node, deep=deep)
        result = {}
        for key, value in pairs:
            if not isinstance(key, str) or key in result:
                raise ValueError("YAML_MAPPING_KEY_INVALID")
            result[key] = value
        return result


def load_yaml(blob):
    # Bound YAML size and nesting, then reject aliases and explicit tags before constructing
    # the rule data.
    if len(blob) > 512_000:
        raise ValueError("YAML_TOO_LARGE")
    text = blob.decode("utf-8")
    depth = 0
    for event in yaml.parse(text, Loader=UniqueLoader):
        if getattr(event, "anchor", None) or getattr(event, "tag", None):
            raise ValueError("YAML_ANCHOR_OR_TAG_FORBIDDEN")
        if isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
            depth += 1
            if depth > 16:
                raise ValueError("YAML_DEPTH_EXCEEDED")
        if isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
            depth -= 1
    value = yaml.load(text, Loader=UniqueLoader)
    if not isinstance(value, dict):
        raise ValueError("YAML_MAPPING_REQUIRED")
    encode(value)
    return value


def validate_zip(blob, max_size, max_total, max_members):
    # Check archive member names, metadata, and expanded size before reading any member
    # contents.
    if not blob or len(blob) > max_size:
        raise ValueError("FILE_TOO_LARGE_OR_EMPTY")
    try:
        with ZipFile(BytesIO(blob)) as archive:
            seen = set()
            total = 0
            entries = archive.infolist()
            if len(entries) > max_members:
                raise ValueError("ARCHIVE_ITEM_LIMIT")
            for item in entries:
                name = item.filename
                parts = name.rstrip("/").split("/")
                if (name in seen or name.startswith("/") or "\\" in name or ":" in name
                        or any(part in {"", ".", ".."} for part in parts)
                        or stat.S_ISLNK(item.external_attr >> 16) or item.flag_bits & 1):
                    raise ValueError("ARCHIVE_ENTRY_INVALID")
                seen.add(name)
                total += item.file_size
                if total > max_total:
                    raise ValueError("ARCHIVE_EXPANSION_LIMIT")
            return seen
    except (BadZipFile, NotImplementedError, RuntimeError) as exc:
        raise ValueError("ARCHIVE_INVALID") from exc


def check_malware(blob, config):
    # Use ClamAV's streaming protocol when configured and enforce the installation's upload
    # policy.
    endpoint = config.get("clamav")
    if not endpoint:
        if config.get("require_av"):
            raise ValueError("MALWARE_GATE_UNAVAILABLE")
        return
    try:
        host, port = endpoint.rsplit(":", 1)
        with socket.create_connection((host, int(port)), timeout=8) as connection:
            connection.sendall(b"zINSTREAM\0")
            for start in range(0, len(blob), 65536):
                chunk = blob[start:start + 65536]
                connection.sendall(struct.pack("!I", len(chunk)) + chunk)
            connection.sendall(b"\0\0\0\0")
            reply = bytearray()
            while b"\0" not in reply and len(reply) < 1024:
                chunk = connection.recv(128)
                if not chunk:
                    break
                reply.extend(chunk)
    except (OSError, ValueError) as exc:
        raise ValueError("MALWARE_GATE_UNAVAILABLE") from exc
    if bytes(reply).strip(b"\x00\r\n") != b"stream: OK":
        raise ValueError("UPLOAD_REJECTED_BY_MALWARE_GATE")


def document_pack(blob):
    entries = validate_zip(blob, 25_000_000, 100_000_000, 3000)
    if "manifest.yaml" not in entries:
        raise ValueError("PACK_MANIFEST_REQUIRED")
    try:
        with ZipFile(BytesIO(blob)) as archive:
            for entry in entries:
                if entry in {"manifest.yaml", "README.md", "rule.schema.json", "rules/", "profiles/", "fixtures/"}:
                    continue
                if not re.fullmatch(r"(rules/[0-9.]+|profiles/[a-z0-9-]+|fixtures/[a-z0-9_-]+)\.yaml", entry):
                    raise ValueError("PACK_UNEXPECTED_ENTRY")
            manifest = load_yaml(archive.read("manifest.yaml"))
            rules = {Path(n).stem: load_yaml(archive.read(n)) for n in sorted(entries)
                     if n.startswith("rules/") and n.endswith(".yaml")}
            profiles = {Path(n).stem: load_yaml(archive.read(n)) for n in sorted(entries)
                        if n.startswith("profiles/") and n.endswith(".yaml")}
        validate_pack(manifest, rules, profiles)
    except (KeyError, TypeError, AttributeError, OverflowError, BadZipFile, yaml.YAMLError) as exc:
        raise ValueError("PACK_FORMAT_INVALID") from exc
    body = {"manifest": manifest, "rules": rules, "profiles": profiles}
    checksum = hashlib.sha256(encode(body).encode()).hexdigest()
    return checksum, body


def validate_pack(manifest, rules, profiles):
    if (manifest["schema_version"] != "1.0.0" or not PACK_ID.fullmatch(manifest["id"])
            or not VERSION.fullmatch(manifest["benchmark_version"])
            or manifest["product"] not in {"docker", "kubernetes", "ubuntu"}
            or not re.fullmatch(r"[0-9a-f]{64}", manifest["source"]["sha256"])):
        raise ValueError("PACK_MANIFEST_INVALID")
    order = manifest["rules_order"]
    pids = manifest["profiles"]
    if not rules or not profiles or len(order) != len(rules) or set(order) != set(rules):
        raise ValueError("PACK_RULES_INVALID")
    if len(pids) != len(profiles) or set(pids) != set(profiles):
        raise ValueError("PACK_PROFILES_INVALID")
    for cid, rule in rules.items():
        source = rule["source"]
        if (not RULE_ID.fullmatch(cid) or source["clause"] != cid or rule["id"] != f'{manifest["id"]}.{cid}'
                or source["benchmark_version"] != manifest["benchmark_version"]
                or not isinstance(rule["title"], str) or not rule["title"] or len(rule["title"]) > 1000
                or rule["severity"] not in (SEVERITIES | {None})
                or rule["remediation"]["mode"] != "guidance_only"):
            raise ValueError("PACK_RULE_INVALID")
        if not rule["profiles"] or len(set(rule["profiles"])) != len(rule["profiles"]):
            raise ValueError("PACK_RULE_PROFILES_INVALID")
        for profile in rule["profiles"]:
            if profile not in profiles or cid not in profiles[profile]["rules"]:
                raise ValueError("PACK_RULE_PROFILES_INVALID")
        impl = rule["implementation"]
        state = impl["state"]
        allowed_keys = {
            "probe_defined": {"state", "probe"}, "pending_adapter": {"state", "reason", "evidence_probe"},
            "manual": {"state"},
        }
        if (state not in allowed_keys or set(impl) - allowed_keys[state]
                or rule["cis_type"] != ("manual" if state == "manual" else "automated")):
            raise ValueError("PACK_RULE_STATE_INVALID")
        if state == "probe_defined":
            validate_probe(impl["probe"], False)
        if "evidence_probe" in impl:
            validate_probe(impl["evidence_probe"], True)
    for pid, profile in profiles.items():
        if profile["id"] != pid or not LABEL.fullmatch(pid) or len(set(profile["rules"])) != len(profile["rules"]):
            raise ValueError("PACK_PROFILE_INVALID")
        if any(cid not in rules or pid not in rules[cid]["profiles"] for cid in profile["rules"]):
            raise ValueError("PACK_PROFILE_UNKNOWN_RULE")
        expanded = expand(profiles, [pid])
        if len(expanded) != profile["expanded_count"] or len(profile["rules"]) != profile["direct_count"]:
            raise ValueError("PACK_PROFILE_COUNT_MISMATCH")
    counts = manifest["rule_counts"]
    if counts["total"] != len(rules):
        raise ValueError("PACK_RULE_COUNT_MISMATCH")
    for name in ("probe_defined", "pending_adapter", "manual"):
        if counts[name] != sum(r["implementation"]["state"] == name for r in rules.values()):
            raise ValueError("PACK_RULE_COUNT_MISMATCH")


def validate_probe(probe, evidence_only):
    # Validate the declarative probe contract. The target collector independently controls
    # executable operations.
    command = probe["argv"]
    timeout = probe["timeout_seconds"]
    if (probe["operation"] not in OPERATIONS or probe["executor"] != "target_allowlisted_argv"
            or not isinstance(command, list) or not 1 <= len(command) <= 40
            or any(not isinstance(arg, str) or len(arg) > 1000 for arg in command)
            or type(timeout) is not int or not 1 <= timeout <= 60):
        raise ValueError("PACK_PROBE_INVALID")
    if evidence_only:
        if probe["operation"] != "linux.sysctl_read" or probe["produces_verdict"] is not False:
            raise ValueError("PACK_EVIDENCE_PROBE_INVALID")
        return
    checks = probe["assert"]["all"]
    if (not isinstance(probe["parameters"], dict) or not 1 <= len(checks) <= 20
            or probe["if_proven_absent"] not in {"fail", "not_applicable", "collection_error"}
            or probe["on_collection_error"] != "collection_error"
            or probe["operation"] == "linux.sysctl_read"):
        raise ValueError("PACK_PROBE_ASSERT_INVALID")
    for assertion in checks:
        if (not isinstance(assertion["field"], str) or assertion["op"] not in OPERATOR_TYPES
                or "value" not in assertion):
            raise ValueError("PACK_PROBE_ASSERT_INVALID")


def expand(profiles, selected):
    # Visit each inherited profile once and detect inheritance cycles along the current
    # traversal path.
    rules = set()
    visited = set()
    for active in selected:
        path = set()
        pending = [(active, False)]
        while pending:
            pid, returning = pending.pop()
            if returning:
                path.remove(pid)
                visited.add(pid)
                continue
            if pid not in profiles or pid in path:
                raise ValueError("PACK_PROFILE_INHERITANCE_INVALID")
            if pid in visited:
                continue
            path.add(pid)
            rules.update(profiles[pid]["rules"])
            pending.append((pid, True))
            pending.extend((base, False) for base in profiles[pid]["extends"])
    return rules


def import_pack(db, actor, blob, config, trusted=False):
    # Deduplicate normalized pack content and register each new digest as a draft awaiting
    # approval.
    if not trusted:
        check_malware(blob, config)
    checksum, body = document_pack(blob)
    manifest = body["manifest"]
    with db.connect(write=True) as conn:
        inserted = conn.execute(
            "INSERT INTO packs VALUES(?,?,?,?,?,?,?) ON CONFLICT(digest) DO NOTHING",
            (checksum, manifest["id"], manifest["benchmark_version"], encode(body), "draft", now(), actor),
        ).rowcount
        if inserted:
            db.audit(conn, actor, "pack.import", {"digest": checksum, "pack": manifest["id"]})
        row = conn.one("SELECT state FROM packs WHERE digest=?", (checksum,))
    return {"digest": checksum, "manifest": manifest, "state": row["state"], "created": bool(inserted)}
