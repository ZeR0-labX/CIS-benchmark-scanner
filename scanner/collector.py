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
TRUSTED_BIN = ("/usr/bin", "/usr/sbin", "/bin", "/sbin")


class CollectionError(Exception):
    pass


def read_command(binary, args, timeout):
    # Run a fixed binary with a bounded output buffer and deadline. Terminate its process
    # group on failure.
    executable = next((Path(directory, binary) for directory in TRUSTED_BIN
                       if Path(directory, binary).is_file()), None)
    if executable is None:
        raise CollectionError("CAPABILITY_MISSING")
    expires = time.monotonic() + timeout
    process = subprocess.Popen(
        [str(executable), *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, env={"LANG": "C", "LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin"},
        start_new_session=True,
    )
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            output = bytearray()
            while True:
                remaining = expires - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise CollectionError("PROBE_TIMEOUT")
                data = os.read(process.stdout.fileno(), 65536)
                if not data:
                    break
                output.extend(data)
                if len(output) > MAX_COMMAND_OUTPUT:
                    raise CollectionError("PROBE_OUTPUT_LIMIT")
        if process.wait(timeout=max(0.01, expires - time.monotonic())) != 0:
            raise CollectionError("PROBE_READ_FAILED")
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
    for path in policy_path(config, params["paths"]):
        try:
            metadata = secure_stat(config, path)
        except FileNotFoundError:
            absent += 1
            continue
        kind = ("file" if stat.S_ISREG(metadata.st_mode) else
                "directory" if stat.S_ISDIR(metadata.st_mode) else
                "socket" if stat.S_ISSOCK(metadata.st_mode) else "other")
        try:
            owner = pwd.getpwuid(metadata.st_uid).pw_name
        except KeyError:
            owner = None
        try:
            group = grp.getgrgid(metadata.st_gid).gr_name
        except KeyError:
            group = None
        rows.append({
            "object_key": len(rows) + absent, "type": kind,
            "mode": f"{stat.S_IMODE(metadata.st_mode):04o}",
            "uid": metadata.st_uid, "gid": metadata.st_gid,
            "owner": owner if owner in {"root", "etcd"} else "other",
            "group": group if group in {"root", "etcd", "docker", "shadow"} else "other",
        })
    if not rows:
        return outcome("proven_absent")
    if absent and not optional:
        raise CollectionError("REQUIRED_OBJECT_MISSING")
    return outcome("ok", rows)


def audit_rows(params, config, timeout):
    # Read the loaded audit rules and match exact registered paths rather than path prefixes.
    import shlex
    paths = policy_path(config, params["path_source"])
    if not paths:
        return outcome("proven_absent")
    actual_paths = []
    for path in paths:
        try:
            secure_stat(config, path)
        except FileNotFoundError:
            return outcome("proven_absent")
        actual_paths.append(config.get("path_aliases", {}).get(path, path))
    output = read_command("auditctl", ["-l"], timeout)
    watched = set()
    for line in output.splitlines():
        if not line.strip() or line.strip() == "No rules":
            continue
        tokens = shlex.split(line)
        if tokens[:1] == ["-w"] and len(tokens) >= 2:
            watched.add(tokens[1])
        elif tokens[:1] == ["-a"] and len(tokens) >= 2 and "always" in tokens[1].split(","):
            watched.update(token.split("=", 1)[1] for token in tokens[2:]
                           if token.startswith(("path=", "dir=")))
        elif not tokens or tokens[0] not in {"-a", "-A", "-w", "-D", "-b", "-e", "-f"}:
            raise CollectionError("AUDIT_OUTPUT_UNRECOGNIZED")
    return outcome("ok", ({"object_key": i, "matching_loaded_rule": path in watched or paths[i] in watched}
                          for i, path in enumerate(actual_paths)))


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


def _docker_result(check, compliant, detail="ok", non_compliant=0, total=1):
    return outcome("ok", [{
        "check": check,
        "compliant": bool(compliant),
        "non_compliant_count": int(non_compliant),
        "total_checked": int(total),
        "detail": _safe_detail(detail),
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


def _docker_info(timeout):
    raw = read_command("docker", ["info", "--format", "{{json .}}"], timeout)
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise CollectionError("DOCKER_INFO_INVALID")
    return data


def _running_containers(timeout):
    ids = [line.strip() for line in read_command("docker", ["ps", "-q"], timeout).splitlines() if line.strip()]
    if not ids:
        return []
    raw = read_command("docker", ["inspect", *ids[:100]], timeout)
    data = json.loads(raw)
    return data if isinstance(data, list) else []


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
        targets = {line.split()[1] for line in mounts if len(line.split()) >= 2}
        ok = "/var/lib/docker" in targets
        return _docker_result(check, ok, "dedicated_mount" if ok else "root_or_shared_partition", 0 if ok else 1, 1)

    if check == "host.docker_group_members":
        import grp
        try:
            members = [m for m in grp.getgrnam("docker").gr_mem if m != "root"]
        except KeyError:
            members = []
        ok = not members
        return _docker_result(check, ok, "empty" if ok else "members:" + ",".join(members[:8]), len(members), 1)

    if check == "image.content_trust":
        val = os.environ.get("DOCKER_CONTENT_TRUST", "")
        if val != "1":
            for env_file in (Path("/etc/environment"), Path("/etc/profile")):
                if env_file.is_file() and re.search(r"DOCKER_CONTENT_TRUST\s*=\s*1\b", env_file.read_text(encoding="utf-8", errors="ignore")):
                    val = "1"
                    break
        ok = val == "1"
        return _docker_result(check, ok, "enabled" if ok else "disabled", 0 if ok else 1, 1)

    if check.startswith("daemon."):
        cfg = _read_daemon_json()
        argv = _dockerd_cmdline()
        if check == "daemon.icc_disabled":
            ok = cfg.get("icc") is False or _flag_value(argv, "icc") == "false"
            return _docker_result(check, ok, "icc_false" if ok else "icc_default_or_true", 0 if ok else 1, 1)
        if check == "daemon.logging_level":
            lvl = _flag_value(argv, "log-level") or cfg.get("log-level") or "info"
            ok = str(lvl).lower() == "info"
            return _docker_result(check, ok, f"log_level:{lvl}", 0 if ok else 1, 1)
        if check == "daemon.iptables_enabled":
            ok = cfg.get("iptables") is not False and _flag_value(argv, "iptables") != "false"
            return _docker_result(check, ok, "iptables_enabled" if ok else "iptables_disabled", 0 if ok else 1, 1)
        if check == "daemon.tls_configured":
            hosts = cfg.get("hosts") if isinstance(cfg.get("hosts"), list) else []
            tcp = any("tcp://" in str(h) for h in hosts) or any("tcp://" in a for a in argv)
            if not tcp:
                return outcome("not_applicable")
            ok = ((cfg.get("tlsverify") is True or _flag_value(argv, "tlsverify") is not None)
                  and bool(cfg.get("tlscacert") or _flag_value(argv, "tlscacert"))
                  and bool(cfg.get("tlscert") or _flag_value(argv, "tlscert"))
                  and bool(cfg.get("tlskey") or _flag_value(argv, "tlskey")))
            return _docker_result(check, ok, "tls_verified" if ok else "tcp_without_tlsverify", 0 if ok else 1, 1)
        if check == "daemon.default_ulimit":
            ok = bool(cfg.get("default-ulimits")) or _flag_value(argv, "default-ulimit") is not None
            return _docker_result(check, ok, "configured" if ok else "not_configured", 0 if ok else 1, 1)
        if check == "daemon.default_cgroup":
            parent = _flag_value(argv, "cgroup-parent") or cfg.get("cgroup-parent")
            ok = not parent
            return _docker_result(check, ok, "default_cgroup" if ok else f"custom:{parent}", 0 if ok else 1, 1)
        if check == "daemon.base_device_size":
            opts = cfg.get("storage-opts") if isinstance(cfg.get("storage-opts"), list) else []
            changed = any("dm.basesize" in str(o) for o in opts) or any("dm.basesize" in a for a in argv)
            ok = not changed
            return _docker_result(check, ok, "default_size" if ok else "basesize_modified", 0 if ok else 1, 1)
        if check == "daemon.userland_proxy_disabled":
            ok = cfg.get("userland-proxy") is False or _flag_value(argv, "userland-proxy") == "false"
            return _docker_result(check, ok, "disabled" if ok else "enabled", 0 if ok else 1, 1)
        if check == "daemon.no_new_privileges":
            ok = cfg.get("no-new-privileges") is True or _flag_value(argv, "no-new-privileges") in {"true", "1"}
            return _docker_result(check, ok, "enabled" if ok else "disabled", 0 if ok else 1, 1)

        info = _docker_info(timeout)
        sec_opts = " ".join(str(x) for x in (info.get("SecurityOptions") or []))
        if check == "daemon.no_insecure_registries":
            cidrs = (info.get("RegistryConfig") or {}).get("InsecureRegistryCIDRs") or []
            bad = [c for c in cidrs if c not in {"127.0.0.0/8", "::1/128"}]
            bad.extend(cfg.get("insecure-registries") or [])
            ok = not bad
            return _docker_result(check, ok, "none" if ok else f"insecure:{len(bad)}", len(bad), 1)
        if check == "daemon.not_aufs":
            drv = str(info.get("Driver") or "unknown")
            ok = drv.lower() != "aufs"
            return _docker_result(check, ok, f"driver:{drv}", 0 if ok else 1, 1)
        if check == "daemon.userns_remap":
            ok = "userns" in sec_opts.lower() or bool(cfg.get("userns-remap"))
            return _docker_result(check, ok, "userns_enabled" if ok else "userns_disabled", 0 if ok else 1, 1)
        if check == "daemon.rootless_or_userns":
            ok = "rootless" in sec_opts.lower() or "userns" in sec_opts.lower() or bool(cfg.get("userns-remap"))
            return _docker_result(check, ok, "rootless_or_userns" if ok else "root_daemon", 0 if ok else 1, 1)
        if check == "daemon.authz_plugins":
            plugins = (info.get("Plugins") or {}).get("Authorization") or cfg.get("authorization-plugins") or []
            ok = bool(plugins)
            return _docker_result(check, ok, f"plugins:{len(plugins)}", 0 if ok else 1, 1)
        if check == "daemon.centralized_logging":
            drv = str(info.get("LoggingDriver") or cfg.get("log-driver") or "json-file")
            ok = drv not in {"", "none", "json-file"}
            return _docker_result(check, ok, f"log_driver:{drv}", 0 if ok else 1, 1)
        if check == "daemon.live_restore":
            ok = bool(info.get("LiveRestoreEnabled")) or cfg.get("live-restore") is True
            return _docker_result(check, ok, "enabled" if ok else "disabled", 0 if ok else 1, 1)
        if check == "daemon.seccomp_profile":
            ok = "seccomp" in sec_opts.lower() and str(cfg.get("seccomp-profile") or "") != "unconfined"
            return _docker_result(check, ok, "seccomp_active" if ok else "seccomp_disabled", 0 if ok else 1, 1)
        if check == "daemon.experimental_disabled":
            ok = not bool(info.get("ExperimentalBuild")) and cfg.get("experimental") is not True
            return _docker_result(check, ok, "disabled" if ok else "experimental_enabled", 0 if ok else 1, 1)
        raise CollectionError("CHECK_NOT_ALLOWED")

    if check.startswith("container.") or check in {"image.container_non_root", "image.healthcheck"}:
        containers = _running_containers(timeout)
        if not containers:
            return outcome("not_applicable")
        sensitive = {"/", "/boot", "/dev", "/etc", "/lib", "/proc", "/sys", "/usr"}
        bad = []
        for c in containers:
            name = str(c.get("Name") or c.get("Id", "")[:12]).lstrip("/")
            hc = c.get("HostConfig") or {}
            cfg = c.get("Config") or {}
            ns = c.get("NetworkSettings") or {}
            mounts = c.get("Mounts") or []
            sec = [str(s) for s in (hc.get("SecurityOpt") or [])]
            compliant = True
            if check == "image.container_non_root":
                user = str(cfg.get("User") or "").strip()
                compliant = bool(user) and user not in {"0", "root"} and not user.startswith(("0:", "root:"))
            elif check == "image.healthcheck":
                compliant = bool(cfg.get("Healthcheck"))
            elif check == "container.apparmor":
                prof = str(c.get("AppArmorProfile") or "")
                compliant = bool(prof) and prof != "unconfined"
            elif check == "container.selinux":
                compliant = any("label=" in s for s in sec)
            elif check == "container.capabilities":
                compliant = not bool(hc.get("CapAdd"))
            elif check == "container.not_privileged":
                compliant = hc.get("Privileged") is not True
            elif check == "container.no_sensitive_mounts":
                compliant = not any(str(m.get("Source") or "").rstrip("/") in sensitive or str(m.get("Source") or "") == "/" for m in mounts)
            elif check == "container.no_privileged_ports":
                ports = ns.get("Ports") or {}
                compliant = True
                for binds in ports.values():
                    for b in (binds or []):
                        hp = str(b.get("HostPort") or "")
                        if hp.isdigit() and int(hp) < 1024:
                            compliant = False
            elif check == "container.no_host_network":
                compliant = str(hc.get("NetworkMode") or "") != "host"
            elif check == "container.memory_limit":
                compliant = int(hc.get("Memory") or 0) > 0
            elif check == "container.cpu_priority":
                compliant = (int(hc.get("CpuShares") or 0) not in {0, 1024}
                             or int(hc.get("NanoCpus") or 0) > 0 or int(hc.get("CpuQuota") or 0) > 0)
            elif check == "container.readonly_rootfs":
                compliant = hc.get("ReadonlyRootfs") is True
            elif check == "container.bind_specific_ip":
                ports = ns.get("Ports") or {}
                compliant = True
                for binds in ports.values():
                    for b in (binds or []):
                        if str(b.get("HostIp") or "") in {"", "0.0.0.0", "::"}:
                            compliant = False
            elif check == "container.restart_policy":
                rp = hc.get("RestartPolicy") or {}
                rname = str(rp.get("Name") or "")
                compliant = rname != "always" and (rname != "on-failure" or int(rp.get("MaximumRetryCount") or 0) <= 5)
            elif check == "container.no_host_pid":
                compliant = str(hc.get("PidMode") or "") != "host"
            elif check == "container.no_host_ipc":
                compliant = str(hc.get("IpcMode") or "") != "host"
            elif check == "container.no_host_devices":
                compliant = not bool(hc.get("Devices"))
            elif check == "container.no_shared_mount_prop":
                compliant = not any(str(m.get("Propagation") or "") == "shared" for m in mounts)
            elif check == "container.no_host_uts":
                compliant = str(hc.get("UTSMode") or "") != "host"
            elif check == "container.seccomp_enabled":
                compliant = not any("seccomp:unconfined" in s or "seccomp=unconfined" in s for s in sec)
            elif check == "container.cgroup_default":
                compliant = not bool(hc.get("CgroupParent"))
            elif check == "container.no_new_privileges":
                compliant = any("no-new-privileges" in s and not s.endswith("false") for s in sec)
            elif check == "container.health_status":
                health = (c.get("State") or {}).get("Health") or {}
                compliant = str(health.get("Status") or "") == "healthy"
            elif check == "container.pids_limit":
                pl = hc.get("PidsLimit")
                compliant = isinstance(pl, int) and pl > 0
            elif check == "container.no_default_bridge":
                nets = ns.get("Networks") or {}
                compliant = str(hc.get("NetworkMode") or "") != "default" and "bridge" not in nets
            elif check == "container.no_host_userns":
                compliant = str(hc.get("UsernsMode") or "") != "host"
            elif check == "container.no_docker_sock_mount":
                compliant = not any(str(m.get("Source") or "").endswith("docker.sock") for m in mounts)
            else:
                raise CollectionError("CHECK_NOT_ALLOWED")
            if not compliant:
                bad.append(name)
        ok = not bad
        detail = "all_compliant" if ok else "failed:" + ",".join(bad[:6])
        return _docker_result(check, ok, detail, len(bad), len(containers))

    if check == "ops.image_sprawl":
        all_imgs = {x.strip() for x in read_command("docker", ["images", "-q"], timeout).splitlines() if x.strip()}
        used_imgs = {x.strip() for x in read_command("docker", ["ps", "-a", "--format", "{{.Image}}"], timeout).splitlines() if x.strip()}
        unused = max(0, len(all_imgs) - len(used_imgs))
        ok = unused <= 10
        return _docker_result(check, ok, f"total:{len(all_imgs)},unused:{unused}", unused, len(all_imgs) or 1)

    if check == "ops.container_sprawl":
        exited = [x.strip() for x in read_command("docker", ["ps", "-a", "--filter", "status=exited", "-q"], timeout).splitlines() if x.strip()]
        ok = len(exited) <= 25
        return _docker_result(check, ok, f"stopped:{len(exited)}", len(exited), len(exited) or 1)

    if check.startswith("swarm."):
        info = _docker_info(timeout)
        swarm = info.get("Swarm") or {}
        state = str(swarm.get("LocalNodeState") or "inactive").lower()
        if check == "swarm.not_enabled":
            ok = state == "inactive"
            return _docker_result(check, ok, f"swarm_state:{state}", 0 if ok else 1, 1)
        if state != "active":
            return outcome("not_applicable")
        if check == "swarm.manager_count":
            managers = int(swarm.get("Managers") or 0)
            ok = managers >= 1 and managers <= 7 and managers % 2 == 1
            return _docker_result(check, ok, f"managers:{managers}", 0 if ok else 1, 1)
        if check == "swarm.bind_specific_addr":
            addr = str(swarm.get("NodeAddr") or "")
            ok = bool(addr) and addr not in {"0.0.0.0", "::"}
            return _docker_result(check, ok, f"node_addr:{addr or 'empty'}", 0 if ok else 1, 1)
        if check == "swarm.overlay_encrypted":
            net_ids = [x.strip() for x in read_command("docker", ["network", "ls", "--filter", "driver=overlay", "-q"], timeout).splitlines() if x.strip()]
            if not net_ids:
                return outcome("not_applicable")
            nets = json.loads(read_command("docker", ["network", "inspect", *net_ids[:50]], timeout))
            bad = [n.get("Name", "") for n in nets if str((n.get("Options") or {}).get("encrypted", "")).lower() != "true"]
            ok = not bad
            return _docker_result(check, ok, "all_encrypted" if ok else "unencrypted:" + ",".join(bad[:6]), len(bad), len(nets))
        if check == "swarm.autolock_enabled":
            spec = ((swarm.get("Cluster") or {}).get("Spec") or {}).get("EncryptionConfig") or {}
            ok = spec.get("AutoLockManagers") is True
            return _docker_result(check, ok, "autolock_on" if ok else "autolock_off", 0 if ok else 1, 1)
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
        response = outcome("error", reason=str(exc))
    except (ValueError, KeyError, TypeError, OSError, subprocess.TimeoutExpired) as exc:
        reason = "PERMISSION_DENIED" if isinstance(exc, OSError) and exc.errno in {errno.EACCES, errno.EPERM} else "COLLECTION_ERROR"
        response = outcome("error", reason=reason)
    data = json.dumps(response, separators=(",", ":"), ensure_ascii=True)
    if len(data) > MAX_MESSAGE:
        data = json.dumps(outcome("error", reason="PROBE_OUTPUT_LIMIT"))
    print(data, flush=True)


if __name__ == "__main__":
    main()
