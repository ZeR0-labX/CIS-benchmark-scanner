"""Asset compatibility checks and authenticated transport to registered Linux targets."""

import base64
from contextlib import ExitStack
import json
from pathlib import Path
import re
import socket
import time

from .collector import MAX_MESSAGE, outcome
from .db import encode


IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")


def inventory(config):
    # Load operator-managed enrollment records and add synthetic assets only when demo mode is
    # enabled.
    file = config["inventory"]
    rows = json.loads(file.read_text(encoding="utf-8-sig")) if file.is_file() else []
    if not isinstance(rows, list) or len(rows) > 2000:
        raise ValueError("INVENTORY_INVALID")
    records = {}
    for asset in rows:
        ident = asset["id"]
        if not IDENT.fullmatch(ident) or ident in records or asset["mode"] != "ssh":
            raise ValueError("INVENTORY_INVALID")
        if not isinstance(asset["products"], dict):
            raise ValueError("INVENTORY_INVALID")
        records[ident] = asset
    if config["demo"]:
        for product, version, roles in [
            ("docker", "28.0", ["linux", "swarm_enabled"]),
            ("kubernetes", "1.33", ["control_plane", "worker"]),
            ("ubuntu", "22.04", ["server", "workstation"]),
        ]:
            ident = "demo-" + product
            if ident in records:
                raise ValueError("DEMO_ID_RESERVED")
            records[ident] = {"id": ident, "label": f"演示 {product}", "mode": "demo",
                              "products": {product: {"version": version, "roles": roles}},
                              "cluster_id": ident, "swarm_id": ident, "architecture": "x86_64"}
    return records


def asset_view(asset):
    return {k: asset[k] for k in ("id", "label", "mode", "products") if k in asset}


def compatible(asset, manifest, profiles):
    # Check the enrolled platform version and roles against the selected benchmark and
    # profiles.
    product = manifest["product"]
    info = asset["products"].get(product)
    if not info:
        return "PRODUCT_MISMATCH"
    criteria = manifest.get("compatibility", {})
    if not {p["context"] for p in profiles} <= set(info["roles"]):
        return "PROFILE_ROLE_MISMATCH"
    if any(p["context"] == "swarm_enabled" for p in profiles) and not asset.get("swarm_id"):
        return "SWARM_ID_REQUIRED"
    version = re.fullmatch(r"v?(\d+)\.(\d+)(?:\.\d+.*)?", info["version"])
    minor = ".".join(version.groups()) if version else None
    if product == "kubernetes":
        if minor not in criteria.get("minor_versions", []):
            return "KUBERNETES_VERSION_MISMATCH"
        if any(p["context"] == "control_plane" for p in profiles) and not asset.get("cluster_id"):
            return "CLUSTER_ID_REQUIRED"
    if product == "docker" and (not version or tuple(map(int, version.groups())) < (26, 1)):
        return "DOCKER_VERSION_MISMATCH"
    if product == "ubuntu" and (minor != "22.04" or asset.get("architecture") != "x86_64"):
        return "UBUNTU_VERSION_OR_ARCH_MISMATCH"
    return None


class TransportFailure(Exception):
    def __init__(self, code, retry=False):
        super().__init__(code)
        self.retry = retry


class SSHCollector:
    def __init__(self, asset, directory):
        self.asset = asset
        self.directory = directory
        self.resources = ExitStack()
        self.session = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.resources.close()

    def disconnect(self):
        self.resources.close()
        self.session = None

    def credential_file(self, name):
        if not IDENT.fullmatch(name):
            raise TransportFailure("CREDENTIAL_REFERENCE_INVALID")
        root = self.directory.resolve()
        path = (root / name).resolve()
        if path.parent != root or not path.is_file():
            raise TransportFailure("CREDENTIAL_UNAVAILABLE")
        return path

    def connect(self, endpoint, sock=None):
        # Pin the registered host key and use only the credentials explicitly assigned to the
        # endpoint.
        import paramiko
        client = paramiko.SSHClient()
        self.resources.callback(client.close)
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        host, port = endpoint["host"], int(endpoint.get("port", 22))
        label = host if port == 22 else f"[{host}]:{port}"
        try:
            kind, content = endpoint["host_key"].split()[:2]
            key_classes = {"ssh-ed25519": paramiko.Ed25519Key, "ssh-rsa": paramiko.RSAKey,
                           "ecdsa-sha2-nistp256": paramiko.ECDSAKey}
            key = key_classes[kind](data=base64.b64decode(content, validate=True))
            client.get_host_keys().add(label, kind, key)
        except (KeyError, ValueError, TypeError, paramiko.SSHException) as exc:
            raise TransportFailure("HOST_KEY_UNKNOWN") from exc
        keyfile = self.credential_file(endpoint["key_ref"])
        passphrase = endpoint.get("passphrase_ref")
        try:
            secret = self.credential_file(passphrase).read_text(encoding="utf-8").rstrip("\r\n") if passphrase else None
            client.connect(
                host, port=port, username=endpoint["username"], key_filename=str(keyfile),
                passphrase=secret, allow_agent=False, look_for_keys=False,
                timeout=5, banner_timeout=10, auth_timeout=10, sock=sock,
            )
        except paramiko.BadHostKeyException as exc:
            raise TransportFailure("HOST_KEY_CHANGED") from exc
        except (paramiko.AuthenticationException, paramiko.PasswordRequiredException) as exc:
            raise TransportFailure("SSH_AUTH_FAILED") from exc
        except (OSError, EOFError) as exc:
            raise TransportFailure("SSH_UNREACHABLE", retry=True) from exc
        except paramiko.SSHException as exc:
            raise TransportFailure("SSH_HANDSHAKE_FAILED") from exc
        return client

    def request(self, probe, canceled):
        # Send one probe over a fixed SSH command, optionally through a separately verified
        # bastion.
        import paramiko
        if self.session is None:
            bastion = self.asset.get("bastion")
            route = None
            if bastion:
                jump = self.connect(bastion)
                try:
                    route = jump.get_transport().open_channel(
                        "direct-tcpip", (self.asset["host"], int(self.asset.get("port", 22))),
                        ("127.0.0.1", 0), timeout=5,
                    )
                except paramiko.SSHException as exc:
                    raise TransportFailure("BASTION_FORWARD_DENIED") from exc
            self.session = self.connect(self.asset, sock=route)
        if canceled():
            raise TransportFailure("RUN_CANCELED")
        ttl = probe["timeout_seconds"]
        try:
            transport = self.session.get_transport()
            with transport.open_session(timeout=5) as channel:
                channel.settimeout(5)
                channel.exec_command("cis-read-only-collector")
                request = {"asset_id": self.asset.get("collector_id", self.asset["id"]),
                           "operation": probe["operation"], "parameters": probe["parameters"],
                           "timeout_seconds": ttl, "expires": int(time.time()) + ttl + 4,
                           "optional_paths": probe["if_proven_absent"] == "not_applicable"}
                channel.sendall((encode(request) + "\n").encode())
                channel.shutdown_write()
                deadline = time.monotonic() + ttl + 4
                output = bytearray()
                while True:
                    if canceled():
                        raise TransportFailure("RUN_CANCELED")
                    if channel.recv_ready():
                        output.extend(channel.recv(32768))
                        if len(output) > MAX_MESSAGE:
                            raise TransportFailure("COLLECTOR_RESPONSE_LIMIT")
                    elif channel.exit_status_ready() or channel.closed:
                        break
                    elif time.monotonic() >= deadline:
                        raise TransportFailure("PROBE_TIMEOUT")
                    else:
                        time.sleep(0.08)
        except (EOFError, OSError, paramiko.SSHException) as exc:
            raise TransportFailure("SSH_CHANNEL_INTERRUPTED", retry=True) from exc
        if not output:
            raise TransportFailure("COLLECTOR_NO_RESPONSE")
        try:
            obj = json.loads(output)
            if obj["status"] not in {"ok", "proven_absent", "error", "not_applicable"}:
                raise ValueError
            if not isinstance(obj["observed"], list) or len(obj["observed"]) > 150:
                raise ValueError
            return obj
        except (ValueError, KeyError, TypeError) as exc:
            raise TransportFailure("COLLECTOR_PROTOCOL_INVALID") from exc


def demo_observation(probe):
    # Build synthetic observations for the demo workflow, including a predictable failing
    # permission check.
    fields = {}
    for condition in probe["assert"]["all"]:
        field, op, value = condition["field"], condition["op"], condition["value"]
        if op == "contains":
            value = [value]
        elif op in {"in", "number_in_range"}:
            value = value[0]
        elif op == "present_and_csv_excludes":
            value = "Node,RBAC"
        elif op == "absent_or_csv_excludes":
            value = None
        fields[field] = value
    if "mode" in fields and probe.get("parameters", {}).get("paths", {}).get("key") == "docker.service_fragment":
        fields["mode"] = "0666"
    return outcome("ok", [fields])
