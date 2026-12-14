"""Inspect direct ELF requirements without executing the candidate or invoking ldd."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


TARGETS = {
    "armv7hf": ("ELF32", "ARM", "/lib/ld-linux-armhf.so.3", "/lib/ld-musl-armhf.so.1"),
    "aarch64": ("ELF64", "AArch64", "/lib/ld-linux-aarch64.so.1", "/lib/ld-musl-aarch64.so.1"),
    "x86_64": ("ELF64", "Advanced Micro Devices X86-64", "/lib64/ld-linux-x86-64.so.2",
               "/lib/ld-musl-x86_64.so.1"),
}
FAMILIES = ("GLIBC", "GLIBCXX", "CXXABI", "CXXABI_ARM", "GCC", "LIBATOMIC")


def version(text):
    if not re.fullmatch(r"[0-9]{1,6}(?:\.[0-9]{1,6}){1,3}", text):
        raise ValueError("Expected a numeric ABI version, for example 2.17 or 3.4.32")
    parts = tuple(map(int, text.split(".")))
    return parts + (0,) * (4-len(parts))


def evidence(report, target, libc, ceilings, forbid_neon=False):
    """Parse English GNU readelf output; a missing requested version never passes."""
    errors = []
    elf_class, machine, glibc_loader, musl_loader = TARGETS[target]

    def field(name):
        found = re.findall(r"^[ \t]*" + re.escape(name) + r":[ \t]*(.+?)\s*$", report, re.M)
        return found[0].strip() if len(found) == 1 else ""

    if field("Class") != elf_class or field("Machine") != machine or "little endian" not in field("Data"):
        errors.append("wrong or missing ELF class, machine or endianness for " + target)
    if not re.match(r"^(EXEC|DYN)\b", field("Type")):
        errors.append("not an executable ELF type")
    loader = re.findall(r"\[Requesting program interpreter: ([^\]]+)\]", report)
    if loader != [glibc_loader if libc == "glibc" else musl_loader]:
        errors.append("missing or mismatched dynamic loader; fully static binaries need separate review")
    if re.search(r"\((?:RPATH|RUNPATH)\)", report):
        errors.append("embedded library search path")
    needed = re.findall(r"\(NEEDED\)\s+Shared library: \[([^\]]+)\]", report)
    if not needed:
        errors.append("missing shared library requirements")
    simd = field("Tag_Advanced_SIMD_arch")
    if target == "armv7hf":
        if (field("Tag_CPU_arch") != "v7" or field("Tag_ABI_VFP_args") != "VFP registers"
                or "Version5 EABI" not in field("Flags") or "hard-float ABI" not in field("Flags")):
            errors.append("missing ARMv7 EABI5 hard-float evidence")
        if forbid_neon and simd:
            errors.append("SIMD attribute not accepted on this ARMv7 target: " + simd)

    # Only required versions are relevant, never the versions an ELF defines.
    versions = {}
    in_needs = False
    for line in report.splitlines():
        if line.startswith("Version "):
            in_needs = line.startswith("Version needs section ")
        if not in_needs:
            continue
        match = re.search(r"\bName:\s+(\S+)", line)
        if not match:
            continue
        family, _, number = match.group(1).rpartition("_")
        if family not in FAMILIES:
            if match.group(1).startswith(tuple(tag + "_" for tag in FAMILIES)):
                errors.append("unclassified symbol version: " + match.group(1))
            continue
        try:
            parsed = version(number)
            if family not in versions or parsed > version(versions[family]):
                versions[family] = number
        except ValueError:
            errors.append("unclassified symbol version: " + match.group(1))
    if libc == "glibc" and "GLIBC" not in versions:
        errors.append("missing GLIBC version requirements")
    if libc == "musl" and "GLIBC" in versions:
        errors.append("musl loader conflicts with GLIBC requirements")
    for family, maximum in ceilings.items():
        if family not in versions:
            errors.append(f"{family} ceiling cannot be verified: no version evidence")
        elif version(versions[family]) > version(maximum):
            errors.append(f"{family} {versions[family]} exceeds {maximum}")

    return {"target": target, "libc": libc, "elf_class": field("Class"), "machine": field("Machine"),
            "interpreter": loader[0] if len(loader) == 1 else None,
            "arm_simd": simd or None, "needed": needed, "required_versions": versions,
            "checked_ceilings": ceilings, "errors": errors,
            "result": "REJECTED" if errors else "STATIC_CHECKS_ONLY", "target_executed": False}


def inspect(path):
    # Bounded memory for artifact hashing. Require a regular, local build output.
    def identity():
        meta = path.lstat()
        if not stat.S_ISREG(meta.st_mode):
            raise ValueError("Expected a regular ELF file, not a link or device")
        return meta.st_dev, meta.st_ino, meta.st_size, meta.st_ctime_ns, meta.st_mtime_ns
    initial = identity()
    sha = hashlib.sha256()
    with path.open("rb") as binary:
        if binary.read(4) != b"\x7fELF":
            raise ValueError("Expected an ELF binary")
        binary.seek(0)
        for block in iter(lambda: binary.read(1024*1024), b""):
            sha.update(block)
    output = subprocess.run(["readelf", "-W", "-h", "-l", "-A", "-d", "-V", str(path.absolute())],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=15,
                            env=dict(os.environ, LC_ALL="C"))
    if output.returncode or output.stderr.strip():
        raise ValueError("readelf returned errors or warnings; verify the file and binutils version")
    if initial != identity():
        raise ValueError("File changed during inspection")
    return output.stdout, sha.hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=TARGETS)
    parser.add_argument("binary", type=Path)
    parser.add_argument("--libc", choices=("glibc", "musl"), default="glibc")
    parser.add_argument("--forbid-neon", action="store_true", help="Reject ARMv7 Advanced SIMD attributes")
    for family in FAMILIES:
        parser.add_argument("--max-" + family.lower().replace("_", "-"), metavar="VERSION")
    args = parser.parse_args()
    ceilings = {k: getattr(args, "max_"+k.lower()) for k in FAMILIES if getattr(args, "max_"+k.lower()) is not None}
    if args.forbid_neon and args.target != "armv7hf":
        parser.error("--forbid-neon is only applicable to armv7hf")
    try:
        for maximum in ceilings.values():
            version(maximum)
        dump, sha = inspect(args.binary)
        result = evidence(dump, args.target, args.libc, ceilings, args.forbid_neon)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        print("Cannot inspect ELF: " + str(exc), file=sys.stderr)
        return 2
    result["sha256"] = sha
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
