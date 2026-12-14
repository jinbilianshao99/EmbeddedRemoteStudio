"""Offline synthetic GNU readelf output; no target binaries or toolchains required."""
import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

script = Path(__file__).resolve().parents[1] / "scripts" / "check-agent-abi.py"
spec = importlib.util.spec_from_file_location("abi", script)
abi = importlib.util.module_from_spec(spec)
spec.loader.exec_module(abi)


ARM = """ELF Header:
  Class:                             ELF32
  Data:                              2's complement, little endian
  Type:                              DYN (Position-Independent Executable file)
  Machine:                           ARM
  Flags:                             0x5000400, Version5 EABI, hard-float ABI
    [Requesting program interpreter: /lib/ld-linux-armhf.so.3]
  0x00000001 (NEEDED)                 Shared library: [libc.so.6]
Version definition section '.gnu.version_d' contains 1 entry:
  0x0010: Name: GLIBC_9.99
Version needs section '.gnu.version_r' contains 6 entries:
  0x0010: Name: GLIBC_2.17  Flags: none  Version: 3
  0x0020: Name: GLIBC_2.9  Flags: none  Version: 5
  0x0030: Name: GLIBCXX_3.4.32  Flags: none  Version: 6
  0x0040: Name: CXXABI_1.3.15  Flags: none  Version: 7
  0x0050: Name: CXXABI_ARM_1.3.3  Flags: none  Version: 8
  0x0060: Name: GCC_3.5  Flags: none  Version: 9
Attribute Section: aeabi
  Tag_CPU_arch: v7
  Tag_ABI_VFP_args: VFP registers
  Tag_Advanced_SIMD_arch: NEONv1
"""


class AbiTests(unittest.TestCase):
    def test_numeric_versions_and_separate_arm_namespace(self):
        result = abi.evidence(ARM, "armv7hf", "glibc", {"GLIBC": "2.17.0"})
        self.assertEqual(result["result"], "STATIC_CHECKS_ONLY")
        self.assertFalse(result["target_executed"])
        self.assertEqual(result["required_versions"], {"GLIBC": "2.17", "GLIBCXX": "3.4.32",
                                                      "CXXABI": "1.3.15", "CXXABI_ARM": "1.3.3",
                                                      "GCC": "3.5"})

    def test_symbol_floor_and_missing_evidence(self):
        for tag, cap in [("GLIBC", "2.9"), ("GLIBCXX", "3.4.31"), ("CXXABI", "1.3.9"),
                         ("CXXABI_ARM", "1.3.2"), ("LIBATOMIC", "1.0")]:
            with self.subTest(family=tag):
                self.assertEqual(abi.evidence(ARM, "armv7hf", "glibc", {tag: cap})["result"], "REJECTED")
        for text in ("GLIBC_PRIVATE", "GLIBC_ABI_UNCLASSIFIED"):
            self.assertTrue(abi.evidence(ARM.replace("GLIBC_2.9", text), "armv7hf", "glibc", {})["errors"])

    def test_bad_header_attributes_loader_and_paths(self):
        for field in ("ELF32", "little endian", "DYN", "Machine: ", "Version5 EABI", "hard-float ABI",
                      "Tag_CPU_arch: v7", "VFP registers", "/lib/ld-linux-armhf.so.3", "(NEEDED)"):
            with self.subTest(field=field):
                self.assertTrue(abi.evidence(ARM.replace(field, "?"), "armv7hf", "glibc", {})["errors"])
        for field in ("RPATH", "RUNPATH"):
            self.assertTrue(abi.evidence(ARM+" 0x0 ("+field+")", "armv7hf", "glibc", {})["errors"])
        self.assertTrue(abi.evidence(ARM, "armv7hf", "glibc", {}, forbid_neon=True)["errors"])
        self.assertTrue(abi.evidence(ARM, "aarch64", "glibc", {})["errors"])

    def test_other_abis_do_not_inherit_arm32_rules(self):
        for target in ("x86_64", "aarch64"):
            clazz, machine, glibc, musl = abi.TARGETS[target]
            sample = (ARM.split("Attribute Section")[0].replace("ELF32", clazz)
                      .replace(" ARM\n", " " + machine + "\n").replace("/lib/ld-linux-armhf.so.3", glibc))
            self.assertFalse(abi.evidence(sample, target, "glibc", {})["errors"])
            sample = sample.replace(glibc, musl)
            self.assertTrue(abi.evidence(sample, target, "musl", {})["errors"])
            sample = sample.split("Version definition")[0]
            self.assertFalse(abi.evidence(sample, target, "musl", {})["errors"])
            self.assertTrue(abi.evidence(sample, target, "musl", {"GLIBC": "2.17"})["errors"])

    def test_preflight_never_executes_a_candidate(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(abi.subprocess, "run") as tool:
            candidate = Path(tmp) / "not-an-elf"
            candidate.write_bytes(b"ordinary test input")
            with self.assertRaises(ValueError):
                abi.inspect(candidate)
            tool.assert_not_called()
            candidate.write_bytes(b"\x7fELF" + bytes(128))
            tool.return_value.returncode = 0
            tool.return_value.stderr = ""
            tool.return_value.stdout = ARM
            output, sha = abi.inspect(candidate)
            self.assertEqual((output, len(sha)), (ARM, 64))
            self.assertEqual(tool.call_args[0][0][0], "readelf")
            self.assertNotIn("shell", tool.call_args[1])
            # A build in progress must not pair one ELF's hash with another report.
            def changed(*args, **kwargs):
                candidate.write_bytes(b"\x7fELF" + bytes(256))
                return tool.return_value
            tool.side_effect = changed
            with self.assertRaisesRegex(ValueError, "changed"):
                abi.inspect(candidate)


if __name__ == "__main__":
    unittest.main()
