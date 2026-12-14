"""Config-only tests: no listeners, network changes or live credentials."""
import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

# Keep existing imports and the config-policy CLI stable.
if __package__:
    from .support.config import config_fixture
else:
    from support.config import config_fixture


def run(agent, openssl):
    with tempfile.TemporaryDirectory(prefix="ers-config-") as tmp:
        root = Path(tmp)
        default = config_fixture(root, openssl)

        rejected = 0

        def check(cfg, expected, reason=None):
            nonlocal rejected
            (root / "agent.json").write_text(json.dumps(cfg))
            result = subprocess.run([agent, "config-check", "agent.json"], cwd=root,
                                    capture_output=True, timeout=4)
            assert result.returncode == expected, (result.returncode, result.stderr)
            if expected:
                rejected += 1
                assert result.stderr
                if reason is not None:
                    assert reason in result.stderr, result.stderr
            assert (root / "credential").read_bytes() not in result.stdout + result.stderr

        check(default, 0)
        check(dict(default,command=None), 2)
        # C-17: neither a missing binding nor a wildcard opens listeners by
        # default. A valid TLS 1.3-only configuration still passes the loader.
        no_binding = copy.deepcopy(default)
        del no_binding["network"]["bind_address"]
        check(no_binding, 2, b"bind_interface")
        strict_tls = copy.deepcopy(default)
        strict_tls["tls"]["min_version"] = "1.3"
        strict_tls["network"]["mode"] = "single"
        check(strict_tls, 0)
        for section, changes in (
            ("file_service", {"enabled": None}),
            ("file_service", {"enabled": "false"}),
            ("file_service", {"stream_window_bytes": 65535}),
            ("file_service", {"stream_window_bytes": 1048577}),
            ("command", {"allow_shell": None}),
            ("command", {"allow_shell": "false"}),
            ("command", {"default_timeout_ms": 999}),
            ("command", {"default_timeout_ms": 3600001}),
            ("command", {"max_output_size": 4095}),
            ("command", {"max_output_size": 67108865}),
            ("command", {"shell_path": "sh"}),
            ("command", {"shell_path": "/"}),
            ("command", {"shell_path": "/no/such/shell"}),
            ("network", {"bind_address": None}),
            ("network", {"bind_address": "::"}),
            ("network", {"mode": "unknown"}),
            ("network", {"data_port": 19000}),
            ("tls", {"enabled": False}),
            ("tls", {"min_version": "1.1"}),
            ("authentication", {"enabled": False}),
            ("authentication", {"mode": "none"}),
            ("file_service", {"root_whitelist": ["relative"]}),
            ("file_service", {"symlink_policy": "unknown"}),
            ("network_manager", {"enable_transactions": True, "enable_auto_rollback": False}),
            ("network_manager", {"enable_transactions": True, "rollback_on_agent_death": False}),
            ("monitor", {"enabled": 1}),
            ("monitor", {"enable_temperature": "invalid"}),
            ("monitor", {"min_interval_ms": 999}),
            ("monitor", {"max_processes": 501}),
            ("network", {"bind_address": "255.255.255.255"}),
            ("network", {"bind_address": "0.0.0.0"}),
            ("network", {"mode": "single", "control_port": 19001}),
            ("network_manager", {"rollback_timeout_ms": 45001}),
            ("network_manager", {"rollback_timeout_ms": 39000}),
            ("file_service", {"backup_max_total_bytes": 0}),
            ("file_service", {"backup_max_total_bytes": 4294967297}),
            ("file_service", {"backup_keep_per_file": 51}),
            ("file_service", {"backup_before_save": "false"}),
            ("file_service", {"root_whitelist": []}),
            ("file_service", {"root_whitelist": None}),
            ("file_service", {"deny_paths": ["relative"]}),
        ):
            altered = copy.deepcopy(default)
            altered.setdefault(section, {}).update(changes)
            check(altered, 2)
        print(f"Config-only validation: 2 positive configurations, {rejected} rejected")


if __name__ == "__main__":
    run(*sys.argv[1:])
