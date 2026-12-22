"""Asset compatibility checks and authenticated transport to registered Linux targets."""

import base64
from contextlib import ExitStack
import hashlib
from io import StringIO
import json
from pathlib import Path
import re
import select
import socket
import time

from .collector import MAX_MESSAGE, outcome
from .db import decrypt_secret, encode, encrypt_secret, now


IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,95}")
HOST_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}")
USER_RE = re.compile(r"[A-Za-z0-9_.-]{1,64}")
ALLOWED_PRODUCTS = {
    "docker": {"linux", "swarm_enabled"},
    "kubernetes": {"control_plane", "worker"},
    "ubuntu": {"server", "workstation"},
}


def _row_to_asset(row):
    asset = {
        "id": row["id"],
        "label": row["label"],
        "host_id": row["host_id"],
        "mode": "ssh",
        "source": "web",
        "host": row["host"],
        "port": int(row["port"]),
        "username": row["username"],
        "host_key": row["host_key"],
        "auth_type": row["auth_type"],
        "secret_enc": row["secret_enc"],
        "architecture": row["architecture"],
        "products": json.loads(row["products"]),
    }
    if row.get("passphrase_enc"):
        asset["passphrase_enc"] = row["passphrase_enc"]
    if row.get("cluster_id"):
        asset["cluster_id"] = row["cluster_id"]
    if row.get("swarm_id"):
        asset["swarm_id"] = row["swarm_id"]
    if row.get("collector_id"):
        asset["collector_id"] = row["collector_id"]
    return asset


def inventory(config, db=None):
    # Load operator-managed enrollment records from file and database, plus synthetic assets
    # only when demo mode is enabled.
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
        records[ident] = dict(asset, source="file", auth_type=asset.get("auth_type", "key"))
    if db is not None:
        with db.connect() as conn:
            db_rows = conn.all("SELECT * FROM assets ORDER BY created DESC, id")
        for row in db_rows:
            ident = row["id"]
            if ident in records:
                continue
            records[ident] = _row_to_asset(row)
    if config["demo"]:
        for product, version, roles in [
            ("docker", "28.0", ["linux", "swarm_enabled"]),
            ("kubernetes", "1.33", ["control_plane", "worker"]),
            ("ubuntu", "22.04", ["server", "workstation"]),
        ]:
            ident = "demo-" + product
            if ident in records:
                raise ValueError("DEMO_ID_RESERVED")
            records[ident] = {"id": ident, "label": f"演示 {product}", "mode": "demo", "source": "demo",
                              "products": {product: {"version": version, "roles": roles}},
                              "cluster_id": ident, "swarm_id": ident, "architecture": "x86_64"}
    return records


def asset_view(asset):
    # Expose only non-secret asset metadata to HTTP callers.
    fields = (
        "id", "label", "mode", "source", "host", "port", "username", "host_key",
        "auth_type", "architecture", "host_id", "cluster_id", "swarm_id", "collector_id", "products",
    )
    return {k: asset[k] for k in fields if k in asset}


def parse_host_key(text):
    import paramiko
    if not isinstance(text, str) or len(text) > 4096:
        raise ValueError("HOST_KEY_INVALID")
    parts = text.strip().split()
    if len(parts) < 2:
        raise ValueError("HOST_KEY_INVALID")
    kind, content = parts[0], parts[1]
    key_classes = {
        "ssh-ed25519": paramiko.Ed25519Key,
        "ssh-rsa": paramiko.RSAKey,
        "ecdsa-sha2-nistp256": paramiko.ECDSAKey,
    }
    if kind not in key_classes:
        raise ValueError("HOST_KEY_INVALID")
    try:
        key = key_classes[kind](data=base64.b64decode(content, validate=True))
    except (ValueError, TypeError, paramiko.SSHException) as exc:
        raise ValueError("HOST_KEY_INVALID") from exc
    return kind, content, key


def load_private_key(pem_text, passphrase=None):
    import paramiko
    last_exc = None
    for key_cls in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
        try:
            return key_cls.from_private_key(StringIO(pem_text), password=passphrase or None)
        except paramiko.PasswordRequiredException as exc:
            raise ValueError("SSH_KEY_PASSPHRASE_REQUIRED") from exc
        except (paramiko.SSHException, ValueError) as exc:
            last_exc = exc
    raise ValueError("SSH_PRIVATE_KEY_INVALID") from last_exc


def probe_host_key(host, port=22, timeout=5):
    import paramiko
    if not isinstance(host, str) or not HOST_RE.fullmatch(host.strip()):
        raise ValueError("ASSET_HOST_INVALID")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("ASSET_PORT_INVALID")
    host = host.strip()
    sock = None
    transport = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        transport = paramiko.Transport(sock)
        transport.start_client(timeout=timeout)
        key = transport.get_remote_server_key()
        kind = key.get_name()
        if kind not in {"ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256"}:
            raise ValueError("HOST_KEY_UNSUPPORTED")
        content = key.get_base64()
        fingerprint = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode("ascii").rstrip("=")
        return {"host_key": f"{kind} {content}", "key_type": kind, "fingerprint": fingerprint}
    except (OSError, EOFError, paramiko.SSHException) as exc:
        raise ValueError("SSH_UNREACHABLE") from exc
    finally:
        if transport is not None:
            transport.close()
        elif sock is not None:
            sock.close()


def validate_asset_payload(payload, secret_key, existing=None):
    ident = payload.get("id")
    if not isinstance(ident, str) or not IDENT.fullmatch(ident) or ident.startswith("demo-"):
        raise ValueError("ASSET_ID_INVALID")
    label = payload.get("label")
    if not isinstance(label, str) or not 1 <= len(label.strip()) <= 120:
        raise ValueError("ASSET_LABEL_INVALID")
    host = payload.get("host")
    if not isinstance(host, str) or not HOST_RE.fullmatch(host.strip()):
        raise ValueError("ASSET_HOST_INVALID")
    port = payload.get("port", 22)
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("ASSET_PORT_INVALID")
    username = payload.get("username")
    if not isinstance(username, str) or not USER_RE.fullmatch(username.strip()):
        raise ValueError("ASSET_USERNAME_INVALID")
    kind, content, _ = parse_host_key(payload.get("host_key"))
    host_key = f"{kind} {content}"
    auth_type = payload.get("auth_type")
    if auth_type not in {"password", "key"}:
        raise ValueError("ASSET_AUTH_TYPE_INVALID")
    raw_secret = payload.get("secret")
    raw_passphrase = payload.get("passphrase")
    if raw_secret is None or raw_secret == "":
        if existing is None or existing["auth_type"] != auth_type:
            raise ValueError("ASSET_SECRET_REQUIRED")
        secret_enc = existing["secret_enc"]
        if raw_passphrase:
            if not isinstance(raw_passphrase, str) or len(raw_passphrase) > 512:
                raise ValueError("ASSET_SECRET_INVALID")
            passphrase_enc = encrypt_secret(secret_key, raw_passphrase)
        else:
            passphrase_enc = existing.get("passphrase_enc")
    else:
        if not isinstance(raw_secret, str) or len(raw_secret) > 32768:
            raise ValueError("ASSET_SECRET_INVALID")
        if auth_type == "password":
            if len(raw_secret) > 512:
                raise ValueError("ASSET_SECRET_INVALID")
            passphrase_enc = None
        else:
            if raw_passphrase is not None and (not isinstance(raw_passphrase, str) or len(raw_passphrase) > 512):
                raise ValueError("ASSET_SECRET_INVALID")
            load_private_key(raw_secret, raw_passphrase or None)
            passphrase_enc = encrypt_secret(secret_key, raw_passphrase) if raw_passphrase else None
        secret_enc = encrypt_secret(secret_key, raw_secret)
    architecture = payload.get("architecture") or "x86_64"
    if architecture not in {"x86_64", "aarch64"}:
        raise ValueError("ASSET_ARCH_INVALID")
    products = payload.get("products")
    if not isinstance(products, dict) or not products:
        raise ValueError("ASSET_PRODUCTS_INVALID")
    clean_products = {}
    for product, info in products.items():
        if product not in ALLOWED_PRODUCTS or not isinstance(info, dict):
            raise ValueError("ASSET_PRODUCTS_INVALID")
        version = info.get("version")
        roles = info.get("roles")
        if (not isinstance(version, str) or not re.fullmatch(r"v?\d+\.\d+(?:\.\d+[\w.-]*)?", version.strip())
                or not isinstance(roles, list) or not roles
                or not set(roles) <= ALLOWED_PRODUCTS[product]):
            raise ValueError("ASSET_PRODUCTS_INVALID")
        clean_products[product] = {"version": version.strip(), "roles": sorted(set(roles))}
    optional = {}
    for field in ("host_id", "cluster_id", "swarm_id", "collector_id"):
        val = payload.get(field)
        if val in {None, ""}:
            optional[field] = None
        elif isinstance(val, str) and IDENT.fullmatch(val.strip()):
            optional[field] = val.strip()
        else:
            raise ValueError("ASSET_FIELD_INVALID")
    return {
        "id": ident,
        "label": label.strip(),
        "host_id": optional["host_id"] or ident,
        "host": host.strip(),
        "port": port,
        "username": username.strip(),
        "host_key": host_key,
        "auth_type": auth_type,
        "secret_enc": secret_enc,
        "passphrase_enc": passphrase_enc,
        "architecture": architecture,
        "cluster_id": optional["cluster_id"],
        "swarm_id": optional["swarm_id"],
        "collector_id": optional["collector_id"],
        "products": clean_products,
    }


def upsert_asset(db, config, payload, actor, existing_id=None):
    # Prevent colliding with file-enrolled assets.
    file_assets = inventory(config, db=None)
    target_id = existing_id or payload.get("id")
    if target_id in file_assets:
        raise ValueError("ASSET_MANAGED_BY_FILE")
    with db.connect(write=True) as conn:
        existing = conn.one("SELECT * FROM assets WHERE id=?", (target_id,)) if target_id else None
        if existing_id is not None and not existing:
            raise ValueError("ASSET_NOT_FOUND")
        if existing_id is None and existing:
            raise ValueError("ASSET_ALREADY_EXISTS")
        if existing_id is not None:
            payload = dict(payload, id=existing_id)
        record = validate_asset_payload(payload, db.secret, existing=existing)
        timestamp = now()
        if existing:
            conn.execute(
                """UPDATE assets SET label=?,host_id=?,host=?,port=?,username=?,host_key=?,auth_type=?,
                   secret_enc=?,passphrase_enc=?,architecture=?,cluster_id=?,swarm_id=?,collector_id=?,
                   products=?,updated=?,author=? WHERE id=?""",
                (record["label"], record["host_id"], record["host"], record["port"], record["username"],
                 record["host_key"], record["auth_type"], record["secret_enc"], record["passphrase_enc"],
                 record["architecture"], record["cluster_id"], record["swarm_id"], record["collector_id"],
                 encode(record["products"]), timestamp, actor, record["id"]),
            )
            db.audit(conn, actor, "asset.update", {"asset": record["id"], "host": record["host"], "auth_type": record["auth_type"]})
        else:
            conn.execute(
                """INSERT INTO assets(id,label,host_id,host,port,username,host_key,auth_type,secret_enc,
                   passphrase_enc,architecture,cluster_id,swarm_id,collector_id,products,created,updated,author)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (record["id"], record["label"], record["host_id"], record["host"], record["port"],
                 record["username"], record["host_key"], record["auth_type"], record["secret_enc"],
                 record["passphrase_enc"], record["architecture"], record["cluster_id"], record["swarm_id"],
                 record["collector_id"], encode(record["products"]), timestamp, timestamp, actor),
            )
            db.audit(conn, actor, "asset.create", {"asset": record["id"], "host": record["host"], "auth_type": record["auth_type"]})
        saved = conn.one("SELECT * FROM assets WHERE id=?", (record["id"],))
    return asset_view(_row_to_asset(saved))


def delete_asset(db, asset_id, actor):
    with db.connect(write=True) as conn:
        deleted = conn.execute("DELETE FROM assets WHERE id=?", (asset_id,)).rowcount
        if not deleted:
            return False
        db.audit(conn, actor, "asset.delete", {"asset": asset_id})
    return True


def test_ssh_connection(asset, directory, secret_key=None):
    with SSHCollector(asset, directory, secret_key=secret_key) as collector:
        collector.connect(asset)
    return {"ok": True}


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
    def __init__(self, asset, directory, secret_key=None):
        self.asset = asset
        self.directory = directory
        self.secret_key = secret_key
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
        # endpoint (either file-backed key_ref or DB-encrypted password/private key).
        import paramiko
        client = paramiko.SSHClient()
        self.resources.callback(client.close)
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        host, port = endpoint["host"], int(endpoint.get("port", 22))
        label = host if port == 22 else f"[{host}]:{port}"
        try:
            kind, _, key = parse_host_key(endpoint["host_key"])
            client.get_host_keys().add(label, kind, key)
        except (KeyError, ValueError, TypeError, paramiko.SSHException) as exc:
            raise TransportFailure("HOST_KEY_UNKNOWN") from exc
        connect_kwargs = {
            "port": port, "username": endpoint["username"],
            "allow_agent": False, "look_for_keys": False,
            "timeout": 5, "banner_timeout": 10, "auth_timeout": 10, "sock": sock,
        }
        auth_type = endpoint.get("auth_type", "key")
        if "secret_enc" in endpoint:
            if not self.secret_key:
                raise TransportFailure("CREDENTIAL_UNAVAILABLE")
            try:
                decrypted = decrypt_secret(self.secret_key, endpoint["secret_enc"])
                if auth_type == "password":
                    connect_kwargs["password"] = decrypted
                else:
                    passphrase = (decrypt_secret(self.secret_key, endpoint["passphrase_enc"])
                                  if endpoint.get("passphrase_enc") else None)
                    connect_kwargs["pkey"] = load_private_key(decrypted, passphrase)
            except ValueError as exc:
                raise TransportFailure("CREDENTIAL_UNAVAILABLE") from exc
        else:
            keyfile = self.credential_file(endpoint["key_ref"])
            passphrase = endpoint.get("passphrase_ref")
            secret = self.credential_file(passphrase).read_text(encoding="utf-8").rstrip("\r\n") if passphrase else None
            connect_kwargs["key_filename"] = str(keyfile)
            connect_kwargs["passphrase"] = secret
        try:
            client.connect(host, **connect_kwargs)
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
                    self.resources.callback(route.close)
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
                        wait = min(0.08, max(0.0, deadline - time.monotonic()))
                        try:
                            select.select([channel], [], [], wait)
                        except (OSError, ValueError):
                            time.sleep(wait)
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
