"""Check stable test entry points, source/install parity and an opt-in example.

Usage: python3 -B tests/layout_contract.py NATIVE_AGENT openssl
       [--installed STAGING_PREFIX/share/EmbeddedRemoteStudio]
Only the supplied native agent's config-check is run. No listeners or deployment.
"""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path

import config_policy
from support.config import config_fixture

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = Path("examples/loopback")

# The companion documentation contract checks the complete guide manifest and links.
PUBLIC = ("README.md", "CHANGELOG.md", "docs/README.md", "docs/design.md", "docs/build.md",
          "docs/protocol.md", "docs/network-transactions.md", "docs/phase-0.md", "docs/verification.md",
          "docs/review/README.md", EXAMPLE / "README.md", EXAMPLE / "agent.json.in")


def require(condition, reason):
    if not condition:
        raise AssertionError(reason)


def regular(root, relative):
    path = root / relative
    require(path.resolve(strict=True) == path and path.is_file() and path.stat().st_size > 0,
            f"Expected a regular nonempty file without symlinks: {relative}")
    return path


def check_tree(installed):
    for name in ("CMakeLists.txt", "CMakePresets.json", "agent/main.cpp", "host/main.cpp",
                 "common/transport.hpp", "deploy/agent.json", "scripts/test-win.sh",
                 "scripts/package-agent.sh", "tests/config_policy.py", "tests/support/__init__.py",
                 "tests/support/config.py",
                 "tests/integration.py", "tests/wire.py", "tests/transfer_contract.py",
                 "tests/monitor_reference.py"):
        regular(ROOT, name)
    require(config_policy.config_fixture is config_fixture, "Legacy config fixture import changed")
    for header in ("memory_transport.hpp", "host_owner_fixture.hpp"):
        shim = regular(ROOT, "tests/" + header)
        regular(ROOT, "tests/support/" + header)
        require(f'#include "support/{header}"' in shim.read_text(encoding="utf-8"),
                f"Legacy fixture header no longer forwards: {header}")

    for name in PUBLIC:
        regular(ROOT, name)
    tree = ROOT
    if installed:
        tree = installed.resolve(strict=True)
        require(tree != ROOT, "Expected a separate staged install")
        for name in PUBLIC:
            require(regular(ROOT, name).read_bytes() == regular(tree, name).read_bytes(),
                    f"Installed file differs: {name}")
    for root in {ROOT, tree}:
        require({item.name for item in (root / EXAMPLE).iterdir()} == {"README.md", "agent.json.in"},
                "Keep credentials, rendered settings and state out of examples/loopback")
    return tree / EXAMPLE / "agent.json.in"


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(pairs) == len(obj), "Duplicate JSON field in template")
    return obj


def check_example(template, agent, openssl):
    text = template.read_text(encoding="utf-8")
    config = json.loads(text, object_pairs_hook=unique_fields)
    # Intentional allowlist. Never place generated credentials in the template.
    safe = {
        "network": {"mode": "dual", "bind_address": "127.0.0.1", "control_port": 19000, "data_port": 19001},
        "tls": {"enabled": True, "certificate": "device.crt", "private_key": "device.key"},
        "authentication": {"enabled": True, "mode": "token", "credential_file": "credential"},
        "file_service": {"root_whitelist": ["@SHARE_ROOT@"], "symlink_policy": "reject"},
        "network_manager": {"enable_transactions": False},
        "discovery": {"enabled": False}, "pty": {"enabled": False}, "debug": {"enabled": False},
    }
    require(json.dumps(config, sort_keys=True) == json.dumps(safe, sort_keys=True),
            "Unexpected loopback config fields, values or types")

    with tempfile.TemporaryDirectory(prefix="ers-layout-") as tmp:
        private = Path(tmp) / "agent"
        share = Path(tmp) / "share space"
        private.mkdir(mode=0o700)
        share.mkdir(mode=0o700)
        config_fixture(private, openssl)
        target = private / "agent.json"

        def check(expected, marker):
            result = subprocess.run([agent, "config-check", target.name], cwd=private,
                                    capture_output=True, timeout=5)
            output = result.stdout + result.stderr
            require(result.returncode == expected and marker in output,
                    f"Unexpected config-check result: {result.returncode}, expected {expected}")
            require((private / "credential").read_bytes() not in output, "Credential in config-check output")

        target.write_text(text, encoding="utf-8")
        check(2, b"file_service.root_whitelist")
        config["file_service"]["root_whitelist"] = [str(share.resolve(strict=True))]
        target.write_text(json.dumps(config), encoding="utf-8")
        check(0, b"Agent configuration valid")
        require(not any(share.iterdir()), "Configuration check changed the share")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("agent", type=Path)
    parser.add_argument("openssl")
    parser.add_argument("--installed", type=Path)
    args = parser.parse_args()
    check_example(check_tree(args.installed), args.agent.resolve(strict=True), args.openssl)
    print("Layout, compatibility shims and loopback config checks passed" +
          ("; installed copies match source" if args.installed else ""))
