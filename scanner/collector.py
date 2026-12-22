"""Linux target entry point. It depends only on the standard library."""

import errno
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import time


MAX_MESSAGE = 256_000
MAX_COMMAND_OUTPUT = 4_000_000
LITERAL_PATHS = {
    "/etc/motd", "/etc/issue", "/etc/issue.net", "/etc/crontab",
    "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
    "/etc/cron.yearly", "/etc/cron.d", "/etc/passwd", "/etc/passwd-", "/etc/group",
    "/etc/group-", "/etc/shadow", "/etc/shadow-", "/etc/gshadow", "/etc/gshadow-",
    "/etc/shells", "/etc/security/opasswd", "/etc/security/opasswd.old",
}
MOUNT_TARGETS = {"/tmp", "/dev/shm", "/home", "/var", "/var/tmp", "/var/log", "/var/log/audit"}
COMPONENTS = {"kube-apiserver", "kube-controller-manager", "kube-scheduler", "etcd"}
FLAGS = {
    "token-auth-file", "authorization-mode", "enable-admission-plugins",
    "disable-admission-plugins", "profiling", "service-account-lookup",
    "service-account-extend-token-expiration", "use-service-account-credentials",
    "bind-address", "client-cert-auth", "auto-tls", "peer-client-cert-auth", "peer-auto-tls",
}
SSH_SETTINGS = {
    "disableforwarding", "gssapiauthentication", "hostbasedauthentication",
    "ignorerhosts", "logingracetime", "loglevel", "maxauthtries",
    "permitemptypasswords", "permitrootlogin", "permituserenvironment", "usepam",
}
PACKAGES = {
    "apparmor", "apparmor-utils", "prelink", "nis", "rsh-client", "talk", "telnet",
    "ldap-utils", "ufw", "sudo", "sudo-ldap", "systemd-journal-remote", "rsyslog",
    "auditd", "audispd-plugins", "aide", "aide-common", "cron",
}
TRUSTED_BIN = ("/usr/bin", "/usr/sbin", "/bin", "/sbin", "/usr/local/bin", "/usr/local/sbin")


class CollectionError(Exception):
    def __init__(self, code, command="", output=""):
        super().__init__(code)
        self.code = code
        self.command = command
        self.output = output


def read_command(binary, args, timeout, extra_env=None):
    # Run a fixed binary with a bounded output buffer and deadline. Terminate its process
    # group on failure.
    executable = next((Path(directory, binary) for directory in TRUSTED_BIN
                       if Path(directory, binary).is_file()), None)
    cmd_str = " ".join([binary, *args])
    if executable is None:
        raise CollectionError("CAPABILITY_MISSING", cmd_str, f"Binary '{binary}' not found in {':'.join(TRUSTED_BIN)}")
    expires = time.monotonic() + timeout
    env = {"LANG": "C", "LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root"}
    if os.environ.get("DOCKER_HOST"):
        env["DOCKER_HOST"] = os.environ["DOCKER_HOST"]
    if extra_env:
        env.update(extra_env)
    process = subprocess.Popen(
        [str(executable), *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, env=env,
        start_new_session=True,
    )
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            output = bytearray()
            while True:
                remaining = expires - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise CollectionError("PROBE_TIMEOUT", cmd_str, f"Command timed out after {timeout}s")
                data = os.read(process.stdout.fileno(), 65536)
                if not data:
                    break
                output.extend(data)
                if len(output) > MAX_COMMAND_OUTPUT:
                    raise CollectionError("PROBE_OUTPUT_LIMIT", cmd_str, "Command output exceeded limit")
        rc = process.wait(timeout=max(0.01, expires - time.monotonic()))
        if rc != 0:
            err_bytes = process.stderr.read(4096) if process.stderr else b""
            err_text = err_bytes.decode("utf-8", errors="ignore").strip() or f"exit code {rc}"
            raise CollectionError("PROBE_READ_FAILED", cmd_str, err_text)
        return bytes(output).decode("utf-8")
    except BaseException:
        if process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                pass
        raise
    finally:
        process.stdout.close()
        if process.stderr:
            process.stderr.close()


def policy_path(config, locator):
    if locator["kind"] == "literal_paths":
        paths = locator["paths"]
        if not paths or any(p not in LITERAL_PATHS for p in paths):
            raise CollectionError("PATH_NOT_ALLOWED")
        return paths
    if locator["kind"] == "registered_paths":
        value = config.get("paths", {}).get(locator["key"])
        if value == {"absent": True}:
            return []
        if isinstance(value, list) and value and all(isinstance(p, str) and p.startswith("/") for p in value):
            return value
    raise CollectionError("PATH_NOT_REGISTERED")


def secure_stat(config, requested):
    # Canonical aliases are set in the administrator-owned target configuration.
    # Walk from a trusted directory descriptor without following symlinks. Resolve approved
    # aliases before the walk.
    path = config.get("path_aliases", {}).get(requested, requested)
    parts = path.split("/")[1:]
    if not path.startswith("/") or any(x in {"", ".", ".."} for x in parts):
        raise CollectionError("PATH_NOT_ALLOWED")
    descriptor = os.open("/", os.O_PATH | os.O_DIRECTORY)
    try:
        for index, part in enumerate(parts):
            flags = os.O_PATH | os.O_NOFOLLOW
            if index < len(parts) - 1:
                flags |= os.O_DIRECTORY
            child = os.open(part, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        info = os.fstat(descriptor)
        if stat.S_ISLNK(info.st_mode):
            raise CollectionError("PATH_ALIAS_REQUIRED")
        return info
    finally:
        os.close(descriptor)


def installed_state(timeout):
    output = read_command("dpkg-query", ["-W", "-f=${binary:Package}\t${db:Status-Status}\n"], timeout)
    states = {}
    for line in output.splitlines():
        package, separator, state = line.partition("\t")
        if not separator or not package:
            raise CollectionError("PACKAGE_OUTPUT_INVALID")
        name = package.split(":")[0]
        states[name] = states.get(name, False) or state == "installed"
    if not states:
        raise CollectionError("PACKAGE_OUTPUT_INVALID")
    return states


def outcome(status, rows=(), reason=None):
    return {"status": status, "observed": list(rows), "reason": reason or status}


def stat_rows(params, config, optional):
    import grp
    import pwd
    rows = []
    absent = 0
    target_paths = policy_path(config, params["paths"])
    for path in target_paths:
        try:
            metadata = secure_stat(config, path)
        except FileNotFoundError:
            absent += 1
            continue
        kind = ("file" if stat.S_ISREG(metadata.st_mode) else
                "directory" if stat.S_ISDIR(metadata.st_mode) else
                "socket" if stat.S_ISSOCK(metadata.st_mode) else "other")
        try:
            owner_raw = pwd.getpwuid(metadata.st_uid).pw_name
        except KeyError:
            owner_raw = str(metadata.st_uid)
        try:
            group_raw = grp.getgrgid(metadata.st_gid).gr_name
        except KeyError:
            group_raw = str(metadata.st_gid)
        mode_str = f"{stat.S_IMODE(metadata.st_mode):04o}"
        rows.append({
            "object_key": len(rows) + absent, "type": kind,
            "mode": mode_str,
            "uid": metadata.st_uid, "gid": metadata.st_gid,
            "owner": owner_raw if owner_raw in {"root", "etcd"} else "other",
            "group": group_raw if group_raw in {"root", "etcd", "docker", "shadow"} else "other",
            "command": f"stat -c '%a|%u|%g|%U|%G|%F' -- {path}",
            "output": f"{mode_str}|{metadata.st_uid}|{metadata.st_gid}|{owner_raw}|{group_raw}|{kind} ({path})",
        })
    if not rows:
        examples = params.get("paths", {}).get("examples") or target_paths or [params.get("paths", {}).get("key", "unknown")]
        label = ", ".join(examples)
        return outcome("proven_absent", [{
            "command": f"stat -c '%a|%u|%g|%U|%G|%F' -- {examples[0]}",
            "output": f"No such file or directory: {label}",
        }])
    if absent and not optional:
        raise CollectionError("REQUIRED_OBJECT_MISSING")
    return outcome("ok", rows)


def _parse_audit_lines(raw_lines):
    import shlex
    watched = set()
    for line in raw_lines:
        try:
            tokens = shlex.split(line)
        except ValueError:
            continue
        if tokens[:1] == ["-w"] and len(tokens) >= 2:
            watched.add(tokens[1])
        elif tokens[:1] == ["-a"] and len(tokens) >= 2 and "always" in tokens[1].split(","):
            watched.update(token.split("=", 1)[1] for token in tokens[2:]
                           if token.startswith(("path=", "dir=")))
    return watched


def _read_audit_rule_files():
    lines = []
    sources = []
    files = [Path("/etc/audit/audit.rules")]
    rules_dir = Path("/etc/audit/rules.d")
    if rules_dir.is_dir():
        files.extend(sorted(rules_dir.glob("*.rules")))
    for fp in files:
        if not fp.is_file():
            continue
        try:
            content = fp.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        sources.append(str(fp))
        for ln in content.splitlines():
            s = ln.strip()
            if s and not s.startswith("#"):
                lines.append(s)
    return lines, sources


def audit_rows(params, config, timeout):
    # Read live auditctl rules first; if auditctl is missing or unavailable, fall back to
    # persistent /etc/audit/audit.rules and /etc/audit/rules.d/*.rules so missing auditd
    # evaluates as non-compliant instead of collection_error.
    paths = policy_path(config, params["path_source"])
    if not paths:
        examples = params.get("path_source", {}).get("examples") or [params.get("path_source", {}).get("key", "unknown")]
        return outcome("proven_absent", [{
            "command": f"auditctl -l | grep -F {examples[0]}",
            "output": f"Target path does not exist on host: {', '.join(examples)}",
        }])
    actual_paths = []
    for path in paths:
        try:
            secure_stat(config, path)
        except FileNotFoundError:
            return outcome("proven_absent", [{
                "command": f"auditctl -l | grep -F {path}",
                "output": f"Target path does not exist on host: {path}",
            }])
        actual_paths.append(config.get("path_aliases", {}).get(path, path))

    fallback_note = ""
    cmd_prefix = "auditctl -l"
    try:
        output = read_command("auditctl", ["-l"], timeout)
        raw_lines = [line.strip() for line in output.splitlines() if line.strip() and line.strip() != "No rules"]
    except CollectionError as exc:
        raw_lines, sources = _read_audit_rule_files()
        cmd_prefix = "auditctl -l || cat /etc/audit/audit.rules /etc/audit/rules.d/*.rules"
        if sources:
            fallback_note = f"[fallback: {exc.output}; checked {', '.join(sources)}]\n"
        else:
            fallback_note = f"[fallback: {exc.output}; /etc/audit/audit.rules and /etc/audit/rules.d/*.rules not found — auditd not installed]\n"

    watched = _parse_audit_lines(raw_lines)
    rows = []
    for i, path in enumerate(actual_paths):
        matched = path in watched or paths[i] in watched
        hits = [ln for ln in raw_lines if path in ln or paths[i] in ln]
        body = "\n".join(hits[:10]) if hits else f"(No matching audit rule for {path}; total rules checked: {len(raw_lines)})"
        rows.append({
            "object_key": i,
            "matching_loaded_rule": matched,
            "command": f"{cmd_prefix} | grep -F {path}",
            "output": fallback_note + body,
        })
    return outcome("ok", rows)


def component(params, config):
    # Check the registered executable identity and return only the specific flag needed for
    # the rule.
    name, flag = params["component"], params["only_flag"]
    if name not in COMPONENTS or flag not in FLAGS:
        raise CollectionError("COMPONENT_NOT_ALLOWED")
    deployments = config.get("components", {})
    trusted = deployments.get(name, {})
    if trusted.get("argv_is_effective") is not True:
        raise CollectionError("COMPONENT_PRECEDENCE_UNVERIFIED")
    if params.get("applicability"):
        count = trusted.get("etcd_members")
        if not isinstance(count, int) or count < 1:
            raise CollectionError("ETCD_MEMBERS_UNKNOWN")
        if count == 1:
            return outcome("not_applicable")
    rows = []
    known = trusted.get("executables", [])
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            comm = (entry / "comm").read_text(encoding="utf-8").strip()
            if comm != name[:15]:
                continue
            actual = os.readlink(entry / "exe")
            if actual not in known:
                raise CollectionError("COMPONENT_IDENTITY_UNVERIFIED")
            with (entry / "cmdline").open("rb") as stream:
                raw = stream.read(65537)
        except FileNotFoundError:
            continue
        if len(raw) > 65536:
            raise CollectionError("PROBE_OUTPUT_LIMIT")
        argv = raw.decode().rstrip("\0").split("\0")[1:]
        blocked = {"config-file"} if name == "etcd" else {"config", "authorization-config"}
        values = []
        prefix = "--" + flag
        for i, arg in enumerate(argv):
            raw_key = arg.split("=", 1)[0]
            key = raw_key[2:] if raw_key.startswith("--") else raw_key
            if key in blocked and arg.startswith("--"):
                raise CollectionError("COMPONENT_PRECEDENCE_UNVERIFIED")
            if arg.startswith(prefix + "="):
                values.append(arg.partition("=")[2])
            elif arg == prefix:
                values.append(argv[i+1] if i+1 < len(argv) and not argv[i+1].startswith("-") else "true")
        if len(values) > 1:
            raise CollectionError("COMPONENT_PRECEDENCE_UNVERIFIED")
        value = values[0] if values else None
        if flag == "token-auth-file":
            value = "[set]" if value is not None else None
        if value is not None and not re.fullmatch(r"[A-Za-z0-9.:,-]{0,160}|\[set\]", value):
            raise CollectionError("COMPONENT_OUTPUT_NOT_ALLOWED")
        rows.append({"component": name, "flag_present": bool(values), "flag_value": value,
                     "config_source": "registered_process_argv"})
    if not rows:
        raise CollectionError("COMPONENT_NOT_OBSERVED")
    return outcome("ok", rows)


def ssh_rows(params, config, timeout):
    # Evaluate the selected SSH setting in the default context and each approved Match
    # context.
    key = params["key"]
    if key not in SSH_SETTINGS or config.get("sshd_contexts_complete") is not True:
        raise CollectionError("SSHD_CONTEXTS_UNVERIFIED")
    contexts = config.get("sshd_contexts", [])
    if len(contexts) > 20:
        raise CollectionError("SSHD_CONTEXT_LIMIT")
    rows = []
    deadline = time.monotonic() + timeout
    for i, context in enumerate([None, *contexts]):
        if context is not None and not re.fullmatch(r"[A-Za-z0-9_.:=-]+(?:,[A-Za-z0-9_.:=-]+)*", context):
            raise CollectionError("SSHD_CONTEXT_INVALID")
        args = ["-T"] if context is None else ["-T", "-C", context]
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise CollectionError("PROBE_TIMEOUT")
        output = read_command("sshd", args, remaining)
        matches = [line.split(maxsplit=1)[1] for line in output.splitlines()
                   if line.startswith(key + " ")]
        if len(matches) != 1 or not re.fullmatch(r"[A-Za-z0-9]+", matches[0]):
            raise CollectionError("SSHD_OUTPUT_INVALID")
        value = matches[0]
        if key in {"logingracetime", "maxauthtries"}:
            value = int(value)
        else:
            value = value.upper() if key == "loglevel" else value.lower()
        rows.append({"context_id": i, "key": key, "effective_value": value})
    return outcome("ok", rows)


def dispatch(request, config):
    # Route a structured request to a locally permitted operation. The caller does not supply
    # the command line.
    params = request.get("parameters", {})
    name = request["operation"]
    timeout = request["timeout_seconds"]
    remaining = request["expires"] - time.time()
    if type(timeout) is not int or not 1 <= timeout <= 60 or not 0 < remaining <= 120:
        raise CollectionError("REQUEST_DEADLINE_INVALID")
    timeout = min(timeout, remaining)
    if name not in config.get("operations", []):
        raise CollectionError("OPERATION_DISABLED")
    deadline = time.monotonic() + timeout
    gate = params.get("applicability", {})
    if gate.get("predicate") == "package_installed":
        if gate.get("package") != "cron":
            raise CollectionError("PACKAGE_NOT_ALLOWED")
        if not installed_state(timeout).get("cron", False):
            return outcome("not_applicable")
        timeout = deadline - time.monotonic()
        if timeout <= 0:
            raise CollectionError("PROBE_TIMEOUT")
    if name == "linux.stat_metadata":
        return stat_rows(params, config, request.get("optional_paths") is True)
    if name == "linux.audit_path_watch":
        return audit_rows(params, config, timeout)
    if name == "debian.installed_packages":
        names = params["package_names"]
        policy = params["policy"]
        if not names or set(names) - PACKAGES or policy not in {"all_installed", "any_installed", "none_installed"}:
            raise CollectionError("PACKAGE_NOT_ALLOWED")
        os_states = installed_state(timeout)
        states = {package: os_states.get(package, False) for package in names}
        values = tuple(states.values())
        good = {"all_installed": all(values), "any_installed": any(values), "none_installed": not any(values)}
        return outcome("ok", [{"package_states": states, "package_policy_satisfied": good[policy]}])
    if name == "linux.mountinfo":
        path = params["mountpoint"]
        if path not in MOUNT_TARGETS:
            raise CollectionError("MOUNT_TARGET_NOT_ALLOWED")
        raw = read_command(
            "findmnt", ["--json", "--kernel", "--list", "--output", "TARGET,OPTIONS,FSTYPE,SOURCE"], timeout,
        )
        mounts = json.loads(raw)["filesystems"]
        if not mounts:
            raise CollectionError("MOUNT_OUTPUT_INVALID")
        hits = [m for m in mounts if m["target"] == path]
        if len(hits) > 1:
            raise CollectionError("MOUNT_STACK_UNVERIFIED")
        if not hits:
            return outcome("proven_absent")
        options = {"nodev", "nosuid", "noexec", "ro", "rw", "dev", "suid", "exec"}
        return outcome("ok", [{"mount_exists": True, "options": sorted(options & set(hits[0]["options"].split(","))),
                               "fstype": hits[0]["fstype"]}])
    if name == "linux.component_flag":
        return component(params, config)
    if name == "linux.sshd_effective_setting":
        return ssh_rows(params, config, timeout)
    if name == "linux.systemd_unit_state":
        output = read_command("systemctl", ["show", "--property=UnitFileState", "--property=ActiveState",
                                            "--", "cron.service"], timeout)
        fields = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
        if set(fields) != {"UnitFileState", "ActiveState"}:
            raise CollectionError("SYSTEMD_OUTPUT_INVALID")
        return outcome("ok", [fields])
    if name == "docker.cis_check":
        return docker_cis_check(params, timeout)
    raise CollectionError("OPERATION_UNSUPPORTED")


def _safe_detail(text):
    clean = re.sub(r"[^A-Za-z0-9_.:,\[\]-]", "_", str(text or "ok"))
    return clean[:120] or "ok"


def _docker_result(check, compliant, detail="ok", non_compliant=0, total=1, command="", output=""):
    row = {
        "check": check,
        "compliant": bool(compliant),
        "non_compliant_count": int(non_compliant),
        "total_checked": int(total),
        "detail": _safe_detail(detail),
    }
    if command:
        row["command"] = str(command)[:300]
    if output:
        row["output"] = str(output)[:1200]
    return outcome("ok", [row])


def _docker_na(check, command, output):
    return outcome("not_applicable", [{
        "check": check,
        "command": str(command)[:300],
        "output": str(output)[:1200],
    }])


def _read_daemon_json():
    path = Path("/etc/docker/daemon.json")
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _dockerd_cmdline():
    for entry in Path("/proc").iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            if (entry / "comm").read_text(encoding="utf-8", errors="ignore").strip() != "dockerd":
                continue
            raw = (entry / "cmdline").read_bytes()
            return [a for a in raw.decode("utf-8", errors="ignore").split("\0") if a]
        except OSError:
            continue
    return []


def _docker_unix_socket():
    for candidate in ("/run/docker.sock", "/var/run/docker.sock"):
        if os.path.exists(candidate):
            return candidate
    for arg in _dockerd_cmdline():
        if arg.startswith("unix://"):
            path = arg[len("unix://"):]
            if os.path.exists(path):
                return path
    return None


def _docker_api_get(path, timeout):
    import http.client
    import socket
    sock_path = _docker_unix_socket()
    if not sock_path:
        raise CollectionError("PROBE_READ_FAILED", f"curl --unix-socket /var/run/docker.sock http://localhost{path}",
                              "Docker unix socket not found")

    class _UnixHTTP(http.client.HTTPConnection):
        def connect(self):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(max(1.0, min(timeout, 15.0)))
            s.connect(sock_path)
            self.sock = s

    conn = _UnixHTTP("localhost", timeout=max(1.0, min(timeout, 15.0)))
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        body = resp.read(MAX_COMMAND_OUTPUT)
        if resp.status != 200:
            raise CollectionError("PROBE_READ_FAILED", f"curl --unix-socket {sock_path} http://localhost{path}",
                                  f"HTTP {resp.status}: {body.decode('utf-8', 'ignore')[:400]}")
        return json.loads(body.decode("utf-8"))
    except (OSError, ValueError, http.client.HTTPException) as exc:
        if isinstance(exc, CollectionError):
            raise
        raise CollectionError("PROBE_READ_FAILED", f"curl --unix-socket {sock_path} http://localhost{path}", str(exc))
    finally:
        conn.close()


def _docker_info(timeout):
    try:
        raw = read_command("docker", ["info", "--format", "{{json .}}"], timeout)
        data = json.loads(raw)
        if isinstance(data, dict):
            return data
    except (CollectionError, ValueError):
        pass
    data = _docker_api_get("/info", timeout)
    if not isinstance(data, dict):
        raise CollectionError("DOCKER_INFO_INVALID")
    return data


def _list_containers(timeout, include_all=False):
    ps_args = ["ps", "--quiet", "--all"] if include_all else ["ps", "-q"]
    api_path = "/containers/json?all=1" if include_all else "/containers/json"
    try:
        ids = [line.strip() for line in read_command("docker", ps_args, timeout).splitlines() if line.strip()]
        if not ids:
            return []
        raw = read_command("docker", ["inspect", *ids[:100]], timeout)
        data = json.loads(raw)
        if isinstance(data, list):
            return data
    except (CollectionError, ValueError):
        pass
    listed = _docker_api_get(api_path, timeout)
    if not isinstance(listed, list) or not listed:
        return []
    result = []
    for item in listed[:50]:
        cid = item.get("Id")
        if not cid:
            continue
        detail = _docker_api_get(f"/containers/{cid}/json", timeout)
        if isinstance(detail, dict):
            result.append(detail)
    return result


def _running_containers(timeout):
    return _list_containers(timeout, include_all=False)


def _all_containers(timeout):
    return _list_containers(timeout, include_all=True)


CIS_CONTAINER_COMMANDS = {
    "image.container_non_root": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: User={{ .Config.User }}'",
    "image.healthcheck": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: Healthcheck={{ .Config.Healthcheck }}'",
    "container.apparmor": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: AppArmorProfile={{ .AppArmorProfile }}'",
    "container.selinux": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: SecurityOpt={{ .HostConfig.SecurityOpt }}'",
    "container.capabilities": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: CapAdd={{ .HostConfig.CapAdd }} CapDrop={{ .HostConfig.CapDrop }}'",
    "container.not_privileged": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: Privileged={{ .HostConfig.Privileged }}'",
    "container.no_sensitive_mounts": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: Volumes={{ .Mounts }}'",
    "container.no_privileged_ports": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: Ports={{ .NetworkSettings.Ports }}'",
    "container.no_host_network": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: NetworkMode={{ .HostConfig.NetworkMode }}'",
    "container.memory_limit": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: Memory={{ .HostConfig.Memory }}'",
    "container.cpu_priority": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: CpuShares={{ .HostConfig.CpuShares }}'",
    "container.readonly_rootfs": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: ReadonlyRootfs={{ .HostConfig.ReadonlyRootfs }}'",
    "container.bind_specific_ip": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: Ports={{ .NetworkSettings.Ports }}'",
    "container.restart_policy": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: RestartPolicyName={{ .HostConfig.RestartPolicy.Name }} MaximumRetryCount={{ .HostConfig.RestartPolicy.MaximumRetryCount }}'",
    "container.no_host_pid": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: PidMode={{ .HostConfig.PidMode }}'",
    "container.no_host_ipc": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: IpcMode={{ .HostConfig.IpcMode }}'",
    "container.no_host_devices": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: Devices={{ .HostConfig.Devices }}'",
    "container.no_shared_mount_prop": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: Propagation={{ range $mnt := .Mounts }}{{ $mnt.Propagation }} {{ end }}'",
    "container.no_host_uts": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: UTSMode={{ .HostConfig.UTSMode }}'",
    "container.seccomp_enabled": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: SecurityOpt={{ .HostConfig.SecurityOpt }}'",
    "container.cgroup_default": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: CgroupParent={{ .HostConfig.CgroupParent }}'",
    "container.no_new_privileges": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: SecurityOpt={{ .HostConfig.SecurityOpt }}'",
    "container.health_status": "docker ps --quiet | xargs docker inspect --format '{{ .Id }}: Health={{ .State.Health.Status }}'",
    "container.pids_limit": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: PidsLimit={{ .HostConfig.PidsLimit }}'",
    "container.no_default_bridge": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: NetworkMode={{ .HostConfig.NetworkMode }} Networks={{ .NetworkSettings.Networks }}'",
    "container.no_host_userns": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: UsernsMode={{ .HostConfig.UsernsMode }}'",
    "container.no_docker_sock_mount": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: Volumes={{ .Mounts }}'",
    "container.default_ulimit": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: Ulimits={{ .HostConfig.Ulimits }}'",
    "escape.dangerous_capabilities": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: Privileged={{ .HostConfig.Privileged }} CapAdd={{ .HostConfig.CapAdd }}'",
    "escape.socket_or_runtime_mount": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: Mounts={{ .Mounts }}'",
    "escape.writable_proc_sys_or_cgroup": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: Mounts={{ .Mounts }}'",
    "escape.host_pid_or_ns_combo": "docker ps --quiet --all | xargs docker inspect --format '{{ .Id }}: Pid={{ .HostConfig.PidMode }} Ipc={{ .HostConfig.IpcMode }} Net={{ .HostConfig.NetworkMode }} Userns={{ .HostConfig.UsernsMode }}'",
}


def _flag_value(argv, name):
    prefix = "--" + name
    for i, arg in enumerate(argv):
        if arg.startswith(prefix + "="):
            return arg.partition("=")[2]
        if arg == prefix:
            return argv[i + 1] if i + 1 < len(argv) and not argv[i + 1].startswith("-") else "true"
    return None


def docker_cis_check(params, timeout):
    check = params.get("check", "")
    if not isinstance(check, str) or not re.fullmatch(r"[a-z0-9._-]{3,64}", check):
        raise CollectionError("CHECK_NOT_ALLOWED")

    if check == "host.separate_docker_partition":
        mounts = Path("/proc/mounts").read_text(encoding="utf-8", errors="ignore").splitlines()
        hits = [line for line in mounts if len(line.split()) >= 2 and line.split()[1] == "/var/lib/docker"]
        ok = bool(hits)
        out = "\n".join(hits[:5]) if ok else "/var/lib/docker is not a dedicated mountpoint in /proc/mounts"
        return _docker_result(check, ok, "dedicated_mount" if ok else "root_or_shared_partition", 0 if ok else 1, 1,
                              "grep '/var/lib/docker' /proc/mounts", out)

    if check == "host.docker_group_members":
        import grp
        try:
            g = grp.getgrnam("docker")
            members = [m for m in g.gr_mem if m != "root"]
            out = f"docker:x:{g.gr_gid}:{','.join(g.gr_mem)}"
        except KeyError:
            members = []
            out = "(group 'docker' not found)"
        ok = not members
        return _docker_result(check, ok, "empty" if ok else "members:" + ",".join(members[:8]), len(members), 1,
                              "getent group docker", out)

    if check == "image.content_trust":
        val = os.environ.get("DOCKER_CONTENT_TRUST", "")
        src_note = f"env DOCKER_CONTENT_TRUST={val or '(unset)'}"
        if val != "1":
            for env_file in (Path("/etc/environment"), Path("/etc/profile")):
                if env_file.is_file() and re.search(r"DOCKER_CONTENT_TRUST\s*=\s*1\b", env_file.read_text(encoding="utf-8", errors="ignore")):
                    val = "1"
                    src_note = f"found DOCKER_CONTENT_TRUST=1 in {env_file}"
                    break
        ok = val == "1"
        return _docker_result(check, ok, "enabled" if ok else "disabled", 0 if ok else 1, 1,
                              "echo $DOCKER_CONTENT_TRUST && grep DOCKER_CONTENT_TRUST /etc/environment /etc/profile", src_note)

    if check.startswith("daemon."):
        cfg = _read_daemon_json()
        argv = _dockerd_cmdline()
        cmd_ps = "ps -ef | grep dockerd && cat /etc/docker/daemon.json"
        cmdline_str = " ".join(argv) if argv else "(dockerd cmdline unavailable)"
        cfg_str = json.dumps(cfg, ensure_ascii=False) if cfg else "(file not found or empty)"
        daemon_ctx = f"dockerd: {cmdline_str}\n/etc/docker/daemon.json: {cfg_str}"
        if check == "daemon.icc_disabled":
            ok = cfg.get("icc") is False or _flag_value(argv, "icc") == "false"
            return _docker_result(check, ok, "icc_false" if ok else "icc_default_or_true", 0 if ok else 1, 1, cmd_ps, daemon_ctx)
        if check == "daemon.logging_level":
            lvl = _flag_value(argv, "log-level") or cfg.get("log-level") or "info"
            ok = str(lvl).lower() == "info"
            return _docker_result(check, ok, f"log_level:{lvl}", 0 if ok else 1, 1, cmd_ps, f"effective log-level: {lvl}\n{daemon_ctx}")
        if check == "daemon.iptables_enabled":
            ok = cfg.get("iptables") is not False and _flag_value(argv, "iptables") != "false"
            return _docker_result(check, ok, "iptables_enabled" if ok else "iptables_disabled", 0 if ok else 1, 1, cmd_ps, daemon_ctx)
        if check == "daemon.tls_configured":
            hosts = cfg.get("hosts") if isinstance(cfg.get("hosts"), list) else []
            tcp = any("tcp://" in str(h) for h in hosts) or any("tcp://" in a for a in argv)
            if not tcp:
                return _docker_na(check, cmd_ps, f"No tcp:// listener configured (unix socket only)\n{daemon_ctx}")
            ok = ((cfg.get("tlsverify") is True or _flag_value(argv, "tlsverify") is not None)
                  and bool(cfg.get("tlscacert") or _flag_value(argv, "tlscacert"))
                  and bool(cfg.get("tlscert") or _flag_value(argv, "tlscert"))
                  and bool(cfg.get("tlskey") or _flag_value(argv, "tlskey")))
            return _docker_result(check, ok, "tls_verified" if ok else "tcp_without_tlsverify", 0 if ok else 1, 1, cmd_ps, daemon_ctx)
        if check == "daemon.default_ulimit":
            ok = bool(cfg.get("default-ulimits")) or _flag_value(argv, "default-ulimit") is not None
            return _docker_result(check, ok, "configured" if ok else "not_configured", 0 if ok else 1, 1, cmd_ps, daemon_ctx)
        if check == "daemon.default_cgroup":
            parent = _flag_value(argv, "cgroup-parent") or cfg.get("cgroup-parent")
            ok = not parent
            return _docker_result(check, ok, "default_cgroup" if ok else f"custom:{parent}", 0 if ok else 1, 1, cmd_ps, daemon_ctx)
        if check == "daemon.base_device_size":
            opts = cfg.get("storage-opts") if isinstance(cfg.get("storage-opts"), list) else []
            changed = any("dm.basesize" in str(o) for o in opts) or any("dm.basesize" in a for a in argv)
            ok = not changed
            return _docker_result(check, ok, "default_size" if ok else "basesize_modified", 0 if ok else 1, 1, cmd_ps, daemon_ctx)
        if check == "daemon.userland_proxy_disabled":
            ok = cfg.get("userland-proxy") is False or _flag_value(argv, "userland-proxy") == "false"
            return _docker_result(check, ok, "disabled" if ok else "enabled", 0 if ok else 1, 1, cmd_ps, daemon_ctx)
        if check == "daemon.no_new_privileges":
            ok = cfg.get("no-new-privileges") is True or _flag_value(argv, "no-new-privileges") in {"true", "1"}
            return _docker_result(check, ok, "enabled" if ok else "disabled", 0 if ok else 1, 1, cmd_ps, daemon_ctx)

        info = _docker_info(timeout)
        sec_opts = " ".join(str(x) for x in (info.get("SecurityOptions") or []))
        cmd_info = "docker info --format '{{json .}}'"
        if check == "daemon.no_insecure_registries":
            cidrs = (info.get("RegistryConfig") or {}).get("InsecureRegistryCIDRs") or []
            bad = [c for c in cidrs if c not in {"127.0.0.0/8", "::1/128"}]
            bad.extend(cfg.get("insecure-registries") or [])
            ok = not bad
            return _docker_result(check, ok, "none" if ok else f"insecure:{len(bad)}", len(bad), 1,
                                  cmd_info, f"InsecureRegistryCIDRs: {cidrs}\ndaemon.json insecure-registries: {cfg.get('insecure-registries', [])}")
        if check == "daemon.not_aufs":
            drv = str(info.get("Driver") or "unknown")
            ok = drv.lower() != "aufs"
            return _docker_result(check, ok, f"driver:{drv}", 0 if ok else 1, 1, "docker info --format '{{.Driver}}'", f"Storage Driver: {drv}")
        if check == "daemon.not_devicemapper":
            drv = str(info.get("Driver") or "unknown")
            ok = drv.lower() != "devicemapper"
            return _docker_result(check, ok, f"driver:{drv}", 0 if ok else 1, 1, "docker info --format '{{.Driver}}'", f"Storage Driver: {drv}")
        if check == "daemon.userns_remap":
            ok = "userns" in sec_opts.lower() or bool(cfg.get("userns-remap"))
            return _docker_result(check, ok, "userns_enabled" if ok else "userns_disabled", 0 if ok else 1, 1,
                                  "docker info --format '{{.SecurityOptions}}'", f"SecurityOptions: {info.get('SecurityOptions') or []}\nuserns-remap: {cfg.get('userns-remap')}")
        if check == "daemon.rootless_or_userns":
            ok = "rootless" in sec_opts.lower() or "userns" in sec_opts.lower() or bool(cfg.get("userns-remap"))
            return _docker_result(check, ok, "rootless_or_userns" if ok else "root_daemon", 0 if ok else 1, 1,
                                  "docker info --format '{{.SecurityOptions}}'", f"SecurityOptions: {info.get('SecurityOptions') or []}")
        if check == "daemon.authz_plugins":
            plugins = (info.get("Plugins") or {}).get("Authorization") or cfg.get("authorization-plugins") or []
            ok = bool(plugins)
            return _docker_result(check, ok, f"plugins:{len(plugins)}", 0 if ok else 1, 1,
                                  "docker info --format '{{.Plugins.Authorization}}'", f"Authorization Plugins: {plugins}")
        if check == "daemon.centralized_logging":
            drv = str(info.get("LoggingDriver") or cfg.get("log-driver") or "json-file")
            ok = drv not in {"", "none", "json-file"}
            return _docker_result(check, ok, f"log_driver:{drv}", 0 if ok else 1, 1,
                                  "docker info --format '{{.LoggingDriver}}'", f"Logging Driver: {drv}")
        if check == "daemon.live_restore":
            ok = bool(info.get("LiveRestoreEnabled")) or cfg.get("live-restore") is True
            return _docker_result(check, ok, "enabled" if ok else "disabled", 0 if ok else 1, 1,
                                  "docker info --format '{{.LiveRestoreEnabled}}'", f"LiveRestoreEnabled: {info.get('LiveRestoreEnabled')}")
        if check == "daemon.seccomp_profile":
            ok = "seccomp" in sec_opts.lower() and str(cfg.get("seccomp-profile") or "") != "unconfined"
            return _docker_result(check, ok, "seccomp_active" if ok else "seccomp_disabled", 0 if ok else 1, 1,
                                  "docker info --format '{{.SecurityOptions}}'", f"SecurityOptions: {info.get('SecurityOptions') or []}\nseccomp-profile: {cfg.get('seccomp-profile')}")
        if check == "daemon.experimental_disabled":
            ok = not bool(info.get("ExperimentalBuild")) and cfg.get("experimental") is not True
            return _docker_result(check, ok, "disabled" if ok else "experimental_enabled", 0 if ok else 1, 1,
                                  "docker info --format '{{.ExperimentalBuild}}'", f"ExperimentalBuild: {info.get('ExperimentalBuild')}")
        raise CollectionError("CHECK_NOT_ALLOWED")

    if check.startswith("files."):
        cfg = _read_daemon_json()
        argv = _dockerd_cmdline()
        if check in {"files.certs_d_owner", "files.certs_d_mode"}:
            base = Path("/etc/docker/certs.d")
            if not base.is_dir():
                return _docker_na(check, "find /etc/docker/certs.d -type f -exec stat -c '%a|%u|%g|%n' {} +",
                                  "/etc/docker/certs.d directory does not exist")
            targets = [p for p in base.rglob("*") if p.is_file()]
            if not targets:
                return _docker_na(check, "find /etc/docker/certs.d -type f -exec stat -c '%a|%u|%g|%n' {} +",
                                  "/etc/docker/certs.d contains no certificate files")
            want_mode = 0o444 if check == "files.certs_d_mode" else None
            bad, lines = [], []
            for fp in targets[:100]:
                st = fp.stat()
                m = stat.S_IMODE(st.st_mode)
                ok_one = (m & ~want_mode == 0) if want_mode is not None else (st.st_uid == 0 and st.st_gid == 0)
                if not ok_one:
                    bad.append(str(fp))
                lines.append(f"[{'PASS' if ok_one else 'FAIL'}] {fp}: mode={m:04o} uid={st.st_uid} gid={st.st_gid}")
            ok = not bad
            return _docker_result(check, ok, "all_compliant" if ok else f"failed:{len(bad)}", len(bad), len(targets),
                                  "find /etc/docker/certs.d -type f -exec stat -c '%a|%u|%g|%n' {} +", "\n".join(lines[:20]))
        tls_map = {
            "files.tlscacert_owner": ("tlscacert", None),
            "files.tlscacert_mode": ("tlscacert", 0o444),
            "files.tlscert_owner": ("tlscert", None),
            "files.tlscert_mode": ("tlscert", 0o444),
            "files.tlskey_owner": ("tlskey", None),
            "files.tlskey_mode": ("tlskey", 0o400),
        }
        if check in tls_map:
            flag_name, want_mode = tls_map[check]
            fpath = _flag_value(argv, flag_name) or cfg.get(flag_name)
            if not fpath:
                return _docker_na(check, f"ps -ef | grep dockerd && cat /etc/docker/daemon.json (check --{flag_name})",
                                  f"--{flag_name} is not configured on dockerd")
            fp = Path(str(fpath))
            if not fp.is_file():
                return _docker_na(check, f"stat -c '%a|%u|%g|%n' -- {fp}", f"Configured {flag_name} file not found: {fp}")
            st = fp.stat()
            m = stat.S_IMODE(st.st_mode)
            ok = (m & ~want_mode == 0) if want_mode is not None else (st.st_uid == 0 and st.st_gid == 0)
            return _docker_result(check, ok, f"mode:{m:04o}" if want_mode is not None else f"uid:{st.st_uid},gid:{st.st_gid}",
                                  0 if ok else 1, 1, f"stat -c '%a|%u|%g|%n' -- {fp}",
                                  f"{fp}: mode={m:04o} uid={st.st_uid} gid={st.st_gid}")
        raise CollectionError("CHECK_NOT_ALLOWED")

    if check in {"image.no_standalone_update", "image.copy_not_add"}:
        cmd_img = "docker images -q | xargs -r -n1 docker history --no-trunc"
        try:
            img_ids = list(dict.fromkeys(x.strip() for x in read_command("docker", ["images", "-q"], timeout).splitlines() if x.strip()))
        except CollectionError:
            img_ids = [str(x.get("Id", "")) for x in _docker_api_get("/images/json", timeout) if isinstance(x, dict) and x.get("Id")]
        if not img_ids:
            return _docker_na(check, cmd_img, "(No local Docker images found)")
        bad, lines = [], []
        for iid in img_ids[:30]:
            try:
                hist_raw = read_command("docker", ["history", "--no-trunc", "--format", "{{.CreatedBy}}", iid], min(timeout, 8))
                created_by = [ln.strip() for ln in hist_raw.splitlines() if ln.strip()]
            except CollectionError:
                h_api = _docker_api_get(f"/images/{iid}/history", min(timeout, 8))
                created_by = [str(x.get("CreatedBy") or "") for x in h_api if isinstance(x, dict)]
            hit = None
            for step in created_by:
                if check == "image.copy_not_add" and re.search(r"\bADD\s+(?!file:)", step):
                    hit = step[:100]
                    break
                if check == "image.no_standalone_update" and re.search(r"\b(apt-get|apt|yum|dnf|apk)\s+update\b", step) and not re.search(r"\b(install|add|upgrade)\b", step):
                    hit = step[:100]
                    break
            short_id = iid.replace("sha256:", "")[:12]
            if hit:
                bad.append(short_id)
                lines.append(f"[FAIL] {short_id}: {hit}")
            else:
                lines.append(f"[PASS] {short_id}: ok")
        ok = not bad
        return _docker_result(check, ok, "all_compliant" if ok else "failed:" + ",".join(bad[:6]), len(bad), len(img_ids[:30]),
                              cmd_img, "\n".join(lines[:15]))

    if check == "container.no_sshd":
        cmd_top = "docker ps -q | xargs -r -n1 docker top"
        containers = _running_containers(timeout)
        if not containers:
            return _docker_na(check, cmd_top, "(No running containers found)")
        bad, lines = [], []
        for c in containers[:30]:
            cid = str(c.get("Id") or "")
            name = str(c.get("Name") or cid[:12]).lstrip("/")
            try:
                top_out = read_command("docker", ["top", cid], min(timeout, 6))
                has_sshd = bool(re.search(r"\bsshd\b", top_out))
            except CollectionError:
                top_api = _docker_api_get(f"/containers/{cid}/top", min(timeout, 6))
                procs = " ".join(" ".join(p) for p in (top_api.get("Processes") or []) if isinstance(p, list))
                has_sshd = bool(re.search(r"\bsshd\b", procs))
            if has_sshd:
                bad.append(name)
            lines.append(f"[{'FAIL' if has_sshd else 'PASS'}] {name}: {'sshd running' if has_sshd else 'no sshd'}")
        ok = not bad
        return _docker_result(check, ok, "no_sshd" if ok else "sshd_in:" + ",".join(bad[:6]), len(bad), len(containers[:30]),
                              cmd_top, "\n".join(lines[:20]))

    if check.startswith("container.") or check in {"image.container_non_root", "image.healthcheck"}:
        runtime_only = check == "container.health_status"
        cmd_ct = CIS_CONTAINER_COMMANDS.get(check, "docker ps --quiet --all | xargs docker inspect")
        containers = _running_containers(timeout) if runtime_only else _all_containers(timeout)
        if not containers:
            return _docker_na(check, cmd_ct, "(No running containers found)" if runtime_only else "(No containers found on host)")
        sensitive = {"/", "/boot", "/dev", "/etc", "/lib", "/proc", "/sys", "/usr"}
        bad = []
        observed_lines = []
        for c in containers:
            name = str(c.get("Name") or c.get("Id", "")[:12]).lstrip("/")
            hc = c.get("HostConfig") or {}
            cfg = c.get("Config") or {}
            ns = c.get("NetworkSettings") or {}
            mounts = c.get("Mounts") or []
            sec = [str(s) for s in (hc.get("SecurityOpt") or [])]
            compliant = True
            val_desc = ""
            if check == "image.container_non_root":
                user = str(cfg.get("User") or "").strip()
                compliant = bool(user) and user not in {"0", "root"} and not user.startswith(("0:", "root:"))
                val_desc = f"User={user or '(root/empty)'}"
            elif check == "image.healthcheck":
                compliant = bool(cfg.get("Healthcheck"))
                val_desc = f"Healthcheck={'configured' if compliant else 'none'}"
            elif check == "container.apparmor":
                prof = str(c.get("AppArmorProfile") or "")
                compliant = bool(prof) and prof != "unconfined"
                val_desc = f"AppArmorProfile={prof or '(empty)'}"
            elif check == "container.selinux":
                compliant = any("label=" in s for s in sec)
                val_desc = f"SecurityOpt={sec}"
            elif check == "container.capabilities":
                compliant = not bool(hc.get("CapAdd"))
                val_desc = f"CapAdd={hc.get('CapAdd') or []}"
            elif check == "container.not_privileged":
                compliant = hc.get("Privileged") is not True
                val_desc = f"Privileged={hc.get('Privileged')}"
            elif check == "container.no_sensitive_mounts":
                srcs = [str(m.get("Source") or "") for m in mounts]
                compliant = not any(s.rstrip("/") in sensitive or s == "/" for s in srcs)
                val_desc = f"Mounts={srcs[:6]}"
            elif check == "container.no_privileged_ports":
                ports = ns.get("Ports") or {}
                mapped = []
                for binds in ports.values():
                    for b in (binds or []):
                        hp = str(b.get("HostPort") or "")
                        if hp:
                            mapped.append(hp)
                        if hp.isdigit() and int(hp) < 1024:
                            compliant = False
                val_desc = f"HostPorts={mapped[:8]}"
            elif check == "container.no_host_network":
                nm = str(hc.get("NetworkMode") or "")
                compliant = nm != "host"
                val_desc = f"NetworkMode={nm}"
            elif check == "container.memory_limit":
                mem = int(hc.get("Memory") or 0)
                compliant = mem > 0
                val_desc = f"Memory={mem}"
            elif check == "container.cpu_priority":
                cs, nc, cq = int(hc.get("CpuShares") or 0), int(hc.get("NanoCpus") or 0), int(hc.get("CpuQuota") or 0)
                compliant = cs not in {0, 1024} or nc > 0 or cq > 0
                val_desc = f"CpuShares={cs}, NanoCpus={nc}, CpuQuota={cq}"
            elif check == "container.readonly_rootfs":
                compliant = hc.get("ReadonlyRootfs") is True
                val_desc = f"ReadonlyRootfs={hc.get('ReadonlyRootfs')}"
            elif check == "container.bind_specific_ip":
                ports = ns.get("Ports") or {}
                ips = []
                for binds in ports.values():
                    for b in (binds or []):
                        hip = str(b.get("HostIp") or "")
                        ips.append(hip or "0.0.0.0")
                        if hip in {"", "0.0.0.0", "::"}:
                            compliant = False
                val_desc = f"HostIp={ips[:8]}"
            elif check == "container.restart_policy":
                rp = hc.get("RestartPolicy") or {}
                rname = str(rp.get("Name") or "")
                rcnt = int(rp.get("MaximumRetryCount") or 0)
                compliant = rname != "always" and (rname != "on-failure" or rcnt <= 5)
                val_desc = f"RestartPolicy={rname or 'no'}:{rcnt}"
            elif check == "container.no_host_pid":
                pm = str(hc.get("PidMode") or "")
                compliant = pm != "host"
                val_desc = f"PidMode={pm or '(isolated)'}"
            elif check == "container.no_host_ipc":
                im = str(hc.get("IpcMode") or "")
                compliant = im != "host"
                val_desc = f"IpcMode={im or '(isolated)'}"
            elif check == "container.no_host_devices":
                devs = hc.get("Devices") or []
                compliant = not bool(devs)
                val_desc = f"Devices={len(devs)}"
            elif check == "container.no_shared_mount_prop":
                props = [str(m.get("Propagation") or "") for m in mounts]
                compliant = not any(p == "shared" for p in props)
                val_desc = f"Propagation={props[:6]}"
            elif check == "container.no_host_uts":
                um = str(hc.get("UTSMode") or "")
                compliant = um != "host"
                val_desc = f"UTSMode={um or '(isolated)'}"
            elif check == "container.seccomp_enabled":
                compliant = not any("seccomp:unconfined" in s or "seccomp=unconfined" in s for s in sec)
                val_desc = f"SecurityOpt={sec}"
            elif check == "container.cgroup_default":
                cp = str(hc.get("CgroupParent") or "")
                compliant = not bool(cp)
                val_desc = f"CgroupParent={cp or '(default)'}"
            elif check == "container.no_new_privileges":
                compliant = any("no-new-privileges" in s and not s.endswith("false") for s in sec)
                val_desc = f"SecurityOpt={sec}"
            elif check == "container.health_status":
                health = (c.get("State") or {}).get("Health") or {}
                st = str(health.get("Status") or "none")
                compliant = st == "healthy"
                val_desc = f"Health.Status={st}"
            elif check == "container.pids_limit":
                pl = hc.get("PidsLimit")
                compliant = isinstance(pl, int) and pl > 0
                val_desc = f"PidsLimit={pl}"
            elif check == "container.no_default_bridge":
                nets = list((ns.get("Networks") or {}).keys())
                compliant = str(hc.get("NetworkMode") or "") != "default" and "bridge" not in nets
                val_desc = f"NetworkMode={hc.get('NetworkMode')}, Networks={nets}"
            elif check == "container.no_host_userns":
                unm = str(hc.get("UsernsMode") or "")
                compliant = unm != "host"
                val_desc = f"UsernsMode={unm or '(default)'}"
            elif check == "container.no_docker_sock_mount":
                srcs = [str(m.get("Source") or "") for m in mounts]
                compliant = not any(s.endswith("docker.sock") for s in srcs)
                val_desc = f"Mounts={srcs[:6]}"
            elif check == "container.default_ulimit":
                ul = hc.get("Ulimits")
                compliant = not bool(ul)
                val_desc = f"Ulimits={ul or '(default)'}"
            else:
                raise CollectionError("CHECK_NOT_ALLOWED")
            if not compliant:
                bad.append(name)
            cstate = str((c.get("State") or {}).get("Status") or "unknown")
            observed_lines.append(f"[{'PASS' if compliant else 'FAIL'}] {name} ({cstate}): {val_desc}")
        ok = not bad
        detail = "all_compliant" if ok else "failed:" + ",".join(bad[:6])
        return _docker_result(check, ok, detail, len(bad), len(containers), cmd_ct, "\n".join(observed_lines[:20]))

    if check == "ops.image_sprawl":
        try:
            all_imgs = {x.strip() for x in read_command("docker", ["images", "-q"], timeout).splitlines() if x.strip()}
            used_imgs = {x.strip() for x in read_command("docker", ["ps", "-a", "--format", "{{.Image}}"], timeout).splitlines() if x.strip()}
        except CollectionError:
            all_imgs = {str(x.get("Id", "")) for x in _docker_api_get("/images/json", timeout) if isinstance(x, dict)}
            used_imgs = {str(x.get("ImageID", "")) for x in _docker_api_get("/containers/json?all=1", timeout) if isinstance(x, dict)}
        unused = max(0, len(all_imgs) - len(used_imgs))
        ok = unused <= 10
        return _docker_result(check, ok, f"total:{len(all_imgs)},unused:{unused}", unused, len(all_imgs) or 1,
                              "docker images -q && docker ps -a --format '{{.Image}}'",
                              f"Total images: {len(all_imgs)}, In-use images: {len(used_imgs)}, Unused: {unused} (threshold <= 10)")

    if check == "ops.container_sprawl":
        try:
            exited = [x.strip() for x in read_command("docker", ["ps", "-a", "--filter", "status=exited", "-q"], timeout).splitlines() if x.strip()]
        except CollectionError:
            exited = [x for x in _docker_api_get("/containers/json?all=1", timeout)
                      if isinstance(x, dict) and str(x.get("State", "")).lower() == "exited"]
        ok = len(exited) <= 25
        return _docker_result(check, ok, f"stopped:{len(exited)}", len(exited), len(exited) or 1,
                              "docker ps -a --filter status=exited -q",
                              f"Stopped/exited containers: {len(exited)} (threshold <= 25)")

    if check.startswith("escape."):
        if check == "escape.unauth_tcp_api":
            cfg = _read_daemon_json()
            argv = _dockerd_cmdline()
            cmd_esc = "ps -ef | grep dockerd && cat /etc/docker/daemon.json && grep ':0947 ' /proc/net/tcp /proc/net/tcp6"
            hosts = cfg.get("hosts") if isinstance(cfg.get("hosts"), list) else []
            tcp_hosts = [str(h) for h in hosts if "tcp://" in str(h)] + [a for a in argv if "tcp://" in a]
            # 0x0947 == 2375
            listening_2375 = False
            for tf in (Path("/proc/net/tcp"), Path("/proc/net/tcp6")):
                if tf.is_file():
                    for ln in tf.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
                        cols = ln.split()
                        if len(cols) >= 4 and cols[3] == "0A" and cols[1].upper().endswith(":0947"):
                            listening_2375 = True
            has_tls = ((cfg.get("tlsverify") is True or _flag_value(argv, "tlsverify") is not None)
                       and bool(cfg.get("tlscacert") or _flag_value(argv, "tlscacert")))
            exposed = (bool(tcp_hosts) or listening_2375) and not has_tls
            ok = not exposed
            out = f"tcp_hosts={tcp_hosts or 'none'}, listening_2375={listening_2375}, tlsverify={has_tls}"
            return _docker_result(check, ok, "safe" if ok else "unauth_tcp_2375_exposed", 0 if ok else 1, 1, cmd_esc, out)

        if check == "escape.vulnerable_runc_or_docker":
            cmd_ver = "docker version --format '{{.Server.Version}}' && (runc --version || docker-runc --version)"
            info = _docker_info(timeout)
            docker_ver = str(info.get("ServerVersion") or "")
            runc_out = ""
            for rb in ("runc", "docker-runc"):
                try:
                    runc_out = read_command(rb, ["--version"], min(timeout, 5))
                    break
                except CollectionError:
                    continue
            runc_m = re.search(r"runc version\s+v?(\d+)\.(\d+)\.(\d+)(?:-rc(\d+))?", runc_out)
            dock_m = re.match(r"v?(\d+)\.(\d+)(?:\.(\d+))?", docker_ver)
            cves = []
            if dock_m:
                d_tup = (int(dock_m.group(1)), int(dock_m.group(2)), int(dock_m.group(3) or 0))
                if d_tup < (18, 9, 2):
                    cves.append("CVE-2019-5736")
            if runc_m:
                r_maj, r_min, r_pat = int(runc_m.group(1)), int(runc_m.group(2)), int(runc_m.group(3))
                r_rc = int(runc_m.group(4)) if runc_m.group(4) else 999
                if (r_maj, r_min, r_pat, r_rc) < (1, 0, 0, 7) and "CVE-2019-5736" not in cves:
                    cves.append("CVE-2019-5736")
                if (r_maj, r_min, r_pat) < (1, 1, 12):
                    cves.append("CVE-2024-21626")
            elif dock_m:
                d_tup = (int(dock_m.group(1)), int(dock_m.group(2)), int(dock_m.group(3) or 0))
                if d_tup < (25, 0, 2):
                    cves.append("CVE-2024-21626")
            ok = not cves
            runc_line = runc_out.splitlines()[0].strip() if runc_out.strip() else "(runc binary not found)"
            out = f"Docker ServerVersion: {docker_ver or 'unknown'}\n{runc_line}\nMatched escape CVEs: {', '.join(cves) if cves else 'none'}"
            return _docker_result(check, ok, "no_known_escape_cve" if ok else "cve:" + ",".join(cves), len(cves), 1, cmd_ver, out)

        cmd_ct = CIS_CONTAINER_COMMANDS.get(check, "docker ps --quiet --all | xargs docker inspect")
        containers = _all_containers(timeout)
        if not containers:
            return _docker_na(check, cmd_ct, "(No containers found on host)")
        danger_caps = {"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_PTRACE", "DAC_READ_SEARCH", "DAC_OVERRIDE", "SYS_RAWIO", "BPF", "PERFMON"}
        sock_markers = ("docker.sock", "containerd.sock", "dockershim.sock", "crio.sock")
        rw_sensitive = {"/", "/etc", "/proc", "/sys", "/dev", "/boot", "/root", "/var/spool/cron", "/sys/fs/cgroup", "/var/lib/docker", "/var/lib/containerd"}
        bad, lines = [], []
        for c in containers:
            name = str(c.get("Name") or c.get("Id", "")[:12]).lstrip("/")
            hc = c.get("HostConfig") or {}
            cfg = c.get("Config") or {}
            mounts = c.get("Mounts") or []
            sec = [str(s) for s in (hc.get("SecurityOpt") or [])]
            compliant = True
            note = "ok"
            if check == "escape.dangerous_capabilities":
                priv = hc.get("Privileged") is True
                caps = [str(x).upper().replace("CAP_", "") for x in (hc.get("CapAdd") or [])]
                hits = [x for x in caps if x in danger_caps]
                compliant = not priv and not hits
                note = f"Privileged={priv}, DangerousCapAdd={hits or []}"
            elif check == "escape.socket_or_runtime_mount":
                srcs = [str(m.get("Source") or "") for m in mounts]
                hits = [s for s in srcs if any(mk in s for mk in sock_markers) or s.rstrip("/") in {"/var/lib/docker", "/var/lib/containerd"}]
                compliant = not hits
                note = f"RuntimeMounts={hits or []}"
            elif check == "escape.writable_proc_sys_or_cgroup":
                hits = []
                for m in mounts:
                    src = str(m.get("Source") or "").rstrip("/") or "/"
                    rw = m.get("RW", True) is True
                    if rw and (src in rw_sensitive or src.startswith(("/etc/cron", "/root/.ssh", "/sys/fs/cgroup"))):
                        hits.append(f"{src}(rw)")
                compliant = not hits
                note = f"WritableSensitiveMounts={hits or []}"
            elif check == "escape.host_pid_or_ns_combo":
                issues = []
                if str(hc.get("PidMode") or "") == "host":
                    issues.append("pid=host")
                if str(hc.get("IpcMode") or "") == "host":
                    issues.append("ipc=host")
                if str(hc.get("UsernsMode") or "") == "host":
                    issues.append("userns=host")
                if str(hc.get("NetworkMode") or "") == "host":
                    issues.append("net=host")
                if any("seccomp:unconfined" in s or "seccomp=unconfined" in s for s in sec):
                    issues.append("seccomp=unconfined")
                user = str(cfg.get("User") or "").strip()
                is_root = not user or user in {"0", "root"} or user.startswith(("0:", "root:"))
                # Host PID/IPC/UserNS alone, or net=host combined with root/unconfined seccomp
                compliant = not ({"pid=host", "ipc=host", "userns=host"} & set(issues) or ("net=host" in issues and (is_root or "seccomp=unconfined" in issues)))
                note = f"HostNS={issues or 'isolated'}, User={user or 'root'}"
            else:
                raise CollectionError("CHECK_NOT_ALLOWED")
            if not compliant:
                bad.append(name)
            cstate = str((c.get("State") or {}).get("Status") or "unknown")
            lines.append(f"[{'PASS' if compliant else 'FAIL'}] {name} ({cstate}): {note}")
        ok = not bad
        return _docker_result(check, ok, "no_escape_risk" if ok else "risk:" + ",".join(bad[:6]), len(bad), len(containers),
                              cmd_ct, "\n".join(lines[:20]))

    if check.startswith("swarm."):
        info = _docker_info(timeout)
        swarm = info.get("Swarm") or {}
        state = str(swarm.get("LocalNodeState") or "inactive").lower()
        cmd_sw = "docker info --format '{{json .Swarm}}'"
        if check == "swarm.not_enabled":
            ok = state == "inactive"
            return _docker_result(check, ok, f"swarm_state:{state}", 0 if ok else 1, 1, cmd_sw, f"Swarm.LocalNodeState: {state}")
        if state != "active":
            return _docker_na(check, cmd_sw, f"Swarm.LocalNodeState: {state} (Swarm not active)")
        if check == "swarm.manager_count":
            managers = int(swarm.get("Managers") or 0)
            ok = managers >= 1 and managers <= 7 and managers % 2 == 1
            return _docker_result(check, ok, f"managers:{managers}", 0 if ok else 1, 1, cmd_sw, f"Swarm.Managers: {managers}")
        if check == "swarm.bind_specific_addr":
            addr = str(swarm.get("NodeAddr") or "")
            ok = bool(addr) and addr not in {"0.0.0.0", "::"}
            return _docker_result(check, ok, f"node_addr:{addr or 'empty'}", 0 if ok else 1, 1, cmd_sw, f"Swarm.NodeAddr: {addr or '(empty)'}")
        if check == "swarm.overlay_encrypted":
            cmd_net = "docker network ls --filter driver=overlay -q | xargs -r docker network inspect"
            net_ids = [x.strip() for x in read_command("docker", ["network", "ls", "--filter", "driver=overlay", "-q"], timeout).splitlines() if x.strip()]
            if not net_ids:
                return _docker_na(check, cmd_net, "(No overlay networks found)")
            nets = json.loads(read_command("docker", ["network", "inspect", *net_ids[:50]], timeout))
            bad = [n.get("Name", "") for n in nets if str((n.get("Options") or {}).get("encrypted", "")).lower() != "true"]
            ok = not bad
            lines = [f"{n.get('Name','')}: encrypted={(n.get('Options') or {}).get('encrypted', 'false')}" for n in nets[:15]]
            return _docker_result(check, ok, "all_encrypted" if ok else "unencrypted:" + ",".join(bad[:6]), len(bad), len(nets),
                                  cmd_net, "\n".join(lines))
        if check == "swarm.autolock_enabled":
            spec = ((swarm.get("Cluster") or {}).get("Spec") or {}).get("EncryptionConfig") or {}
            ok = spec.get("AutoLockManagers") is True
            return _docker_result(check, ok, "autolock_on" if ok else "autolock_off", 0 if ok else 1, 1,
                                  cmd_sw, f"AutoLockManagers: {spec.get('AutoLockManagers')}")
        raise CollectionError("CHECK_NOT_ALLOWED")

    raise CollectionError("CHECK_NOT_ALLOWED")


def main():
    # Read one bounded request, verify the enrolled asset, and emit a structured response
    # without raw diagnostics.
    config_path = Path(sys.argv[1]) if len(sys.argv) == 2 else Path("/etc/cis-scanner/collector.json")
    try:
        config = json.loads(config_path.read_text(encoding="utf-8"))
        data = sys.stdin.buffer.readline(MAX_MESSAGE + 1)
        if not 0 < len(data) <= MAX_MESSAGE:
            raise CollectionError("REQUEST_SIZE_INVALID")
        request = json.loads(data)
        if request["asset_id"] != config["asset_id"]:
            raise CollectionError("ASSET_ID_MISMATCH")
        response = dispatch(request, config)
    except CollectionError as exc:
        rows = [{"command": exc.command[:300], "output": exc.output[:1200]}] if (exc.command or exc.output) else ()
        response = outcome("error", rows=rows, reason=exc.code)
    except (ValueError, KeyError, TypeError, OSError, subprocess.TimeoutExpired) as exc:
        reason = "PERMISSION_DENIED" if isinstance(exc, OSError) and exc.errno in {errno.EACCES, errno.EPERM} else "COLLECTION_ERROR"
        response = outcome("error", reason=reason)
    data = json.dumps(response, separators=(",", ":"), ensure_ascii=True)
    if len(data) > MAX_MESSAGE:
        data = json.dumps(outcome("error", reason="PROBE_OUTPUT_LIMIT"))
    print(data, flush=True)


if __name__ == "__main__":
    main()
