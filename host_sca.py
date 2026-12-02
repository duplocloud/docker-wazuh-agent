#!/usr/bin/env python3
"""Point the Wazuh SCA policies at the Kubernetes node instead of the container.

The agent runs in a container whose own filesystem is Ubuntu, while the node's
root filesystem is mounted at HOST_ROOT (default /root). Unmodified, SCA reads
the container's /etc and runs commands inside the container, so on an Amazon
Linux 2023 node it evaluated the Debian policies (matching the container's
/etc/debian_version) and skipped cis_amazon_linux_2023.

At start-up this module rewrites every Linux policy shipped with the agent
package (kept in PACKAGE_SCA_DIR at build time) into /var/ossec/ruleset/sca:
  * file and directory rules (f:/d:) and path variables get the HOST_ROOT prefix
  * command rules (c:) run in the node's namespaces via SCA_COMMAND_PREFIX
    (nsenter into PID 1, which needs hostPID and a privileged container)
Policy requirements are rewritten the same way, so the agent picks the policy
that matches the node's OS by itself.

If HOST_ROOT does not hold a root filesystem (the agent is not running as a
node DaemonSet), the policies are installed unchanged.
"""

import glob
import os
import re
import shutil

PACKAGE_SCA_DIR = "/var/ossec/sca-policies"  # extracted from the agent .deb at build time
RULESET_SCA_DIR = "/var/ossec/ruleset/sca"
DEFAULT_COMMAND_PREFIX = "nsenter -t 1 -m -u -i -n --"

# Policies for platforms a Linux node can never be.
EXCLUDED_DIRS = {"windows", "darwin", "sunos", "hpux"}
EXCLUDED_FILES = re.compile(r"^cis_(sqlserver_|iis_|win)")

# Policies without a requirements block run on every machine; upstream never
# installs them by default (e.g. cis_oracle_database_19c). Keep only the
# distro-independent Linux baseline from that group.
ALWAYS_ON = {"sca_distro_independent_linux.yml"}

# Upstream requirement bugs: "release 2" also matches "release 2023", so the
# Amazon Linux 2 benchmark ran on Amazon Linux 2023 nodes.
UPSTREAM_FIXES = {
    "cis_amazon_linux_2.yml": [("r:^Amazon && r:release 2\"", "r:^Amazon && r:release 2\\\\s\"")],
}

# - 'f:/etc/x -> r:y'   - "not c:cmd -> r:y"   - d:/etc/x
RULE_RE = re.compile(
    r"^(?P<lead>\s*-\s*)(?P<q>['\"]?)(?P<neg>not\s+)?(?P<type>[fdc]):(?P<body>.*?)(?P=q)(?P<trail>\s*)$"
)
# $sshd_file: /etc/ssh/sshd_config
VAR_RE = re.compile(r"^(?P<lead>\s*\$[A-Za-z0-9_]+:\s*)(?P<val>/.*?)(?P<trail>\s*)$")


def _log(msg):
    print(f'{{"message": "host_sca: {msg}"}}', flush=True)


def host_root():
    """Return the node root mount point, or None when it is not mounted."""
    root = os.environ.get("HOST_ROOT", "/root").rstrip("/")
    if root and os.path.isfile(os.path.join(root, "etc/os-release")) and os.path.isdir(
        os.path.join(root, "usr/bin")
    ):
        return root
    return None


# Kernel filesystems are already the node's inside the pod (hostPID,
# hostNetwork and the /proc, /sys and /dev mounts), so they keep their path.
KERNEL_FS = ("/proc", "/sys", "/dev")


def _prefix_paths(paths, root):
    out = []
    for p in paths.split(","):
        stripped = p.strip()
        is_kernel_fs = any(stripped == k or stripped.startswith(k + "/") for k in KERNEL_FS)
        if stripped.startswith("/") and not is_kernel_fs:
            p = p.replace(stripped, root + stripped, 1)
        out.append(p)
    return ",".join(out)


def rewrite_line(line, root, command_prefix):
    """Rewrite one policy line; returns it unchanged when it is not a rule/path variable."""
    m = RULE_RE.match(line.rstrip("\n"))
    if m:
        body = m.group("body")
        if m.group("type") in "fd":
            target, sep, rest = body.partition(" -> ")
            body = _prefix_paths(target, root) + sep + rest
        else:  # c:
            body = f"{command_prefix} {body}"
        nl = "\n" if line.endswith("\n") else ""
        return (
            f"{m.group('lead')}{m.group('q')}{m.group('neg') or ''}{m.group('type')}:"
            f"{body}{m.group('q')}{m.group('trail')}{nl}"
        )
    m = VAR_RE.match(line.rstrip("\n"))
    if m:
        nl = "\n" if line.endswith("\n") else ""
        return f"{m.group('lead')}{_prefix_paths(m.group('val'), root)}{m.group('trail')}{nl}"
    return line


def _has_requirements(path):
    with open(path, encoding="utf-8") as f:
        return any(line.startswith("requirements:") for line in f)


def source_policies(src=PACKAGE_SCA_DIR):
    found = {}
    for path in sorted(glob.glob(os.path.join(src, "**", "*.yml"), recursive=True)):
        rel = os.path.relpath(path, src).split(os.sep)
        name = os.path.basename(path)
        if EXCLUDED_DIRS.intersection(rel[:-1]) or EXCLUDED_FILES.match(name):
            continue
        if name not in ALWAYS_ON and not _has_requirements(path):
            continue
        found.setdefault(name, path)
    return found


def prepare(src=PACKAGE_SCA_DIR, dst=RULESET_SCA_DIR):
    policies = source_policies(src)
    if not policies:
        _log(f"no policies found under {src}; leaving {dst} unchanged")
        return 0
    root = host_root()
    prefix = os.environ.get("SCA_COMMAND_PREFIX", DEFAULT_COMMAND_PREFIX).strip()
    os.makedirs(dst, exist_ok=True)
    for old in glob.glob(os.path.join(dst, "*.yml")):
        os.remove(old)
    for name, path in policies.items():
        out = os.path.join(dst, name)
        with open(path, encoding="utf-8") as f:
            text = f.read()
        for bad, good in UPSTREAM_FIXES.get(name, []):
            text = text.replace(bad, good)
        if root:
            text = "".join(rewrite_line(l, root, prefix) for l in text.splitlines(keepends=True))
        with open(out, "w", encoding="utf-8") as f:
            f.write(text)
        try:
            shutil.chown(out, "root", "wazuh")
        except (LookupError, PermissionError):
            pass
        os.chmod(out, 0o640)
    mode = f"rooted at {root}, commands via '{prefix}'" if root else "unchanged (no host root mounted)"
    _log(f"installed {len(policies)} SCA policies {mode}")
    return len(policies)


if __name__ == "__main__":
    prepare()
