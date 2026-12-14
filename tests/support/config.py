"""Ephemeral credentials for tests in a caller-owned private directory."""
import secrets
import subprocess


def config_fixture(root, openssl):
    subprocess.run([openssl, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-x509",
                    "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                    "-keyout", "device.key", "-out", "device.crt"], cwd=root, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    (root / "credential").write_text(secrets.token_hex(32))
    (root / "credential").chmod(0o600)
    return {"network": {"bind_address": "127.0.0.1", "control_port": 19000, "data_port": 19001},
            "tls": {"certificate": "device.crt", "private_key": "device.key"},
            "authentication": {"credential_file": "credential"},
            "file_service": {"root_whitelist": [str(root)], "deny_paths": [str(root / "private")]},
            "network_manager": {"rollback_timeout_ms": 45000, "rollback_timeout_min_ms": 40000,
                                "rollback_timeout_max_ms": 50000}}
