"""Offline contract for the documentation shipped with Host and Agent builds.

Check the project's inline Markdown links and ATX heading fragments, not a
general Markdown renderer. Never request a URL or execute a documentation block.
With --installed, require identical bytes beneath the staged documentation root.
"""
import argparse
import posixpath
import re
from pathlib import Path
from urllib.parse import unquote, urlsplit

SOURCE = Path(__file__).resolve().parents[1]
GUIDES = ("quickstart", "user-guide", "build-and-install", "upgrade",
          "troubleshooting", "acceptance", "module-layout")
SHIP = {"README.md", "CHANGELOG.md", "docs/README.md", "docs/design.md",
        "examples/loopback/README.md", "examples/loopback/agent.json.in"}
SHIP.update("docs/guides/" + guide + ".md" for guide in GUIDES)
manifest = (SOURCE / "cmake/StudioDocumentation.cmake").read_text(encoding="utf-8")
block = manifest.split("set(_studio_docs\n", 1)[1].split("\n)", 1)[0]
entries = [line.strip() for line in block.splitlines()]
if not SHIP.issubset(entries) or len(set(entries)) != len(entries):
    raise ValueError("Missing required guides or duplicate entry in the public file list")
for item in entries:
    if not re.fullmatch(r"(?:README|CHANGELOG)\.md|docs/(?:review/|guides/)?[\w-]+\.(?:md|sha256)"
                        r"|examples/loopback/(?:README\.md|agent\.json\.in)", item):
        raise ValueError("Unexpected public documentation path: " + item)
SHIP.update(entries)


def collect(page, content):
    anchors = set()
    links = []
    fence = ""
    for number, line in enumerate(content.splitlines(), 1):
        text = line.strip()
        if fence:
            if text.startswith(fence) and not text.strip(fence[0]):
                fence = ""
            continue
        marker = re.match(r"^(~{3,}|`{3,})", text)
        if marker:
            fence = marker[0]
            continue
        heading = re.match(r"^#{1,6}\s+(.+)", text)
        if heading:
            slug = re.sub(r"[^\w -]", "", heading[1].lower().strip()).replace(" ", "-")
            candidate, suffix = slug, 0
            while candidate in anchors:
                suffix += 1
                candidate = slug + "-" + str(suffix)
            anchors.add(candidate)
        # Inline code often shows an example rather than a real hyperlink.
        visible = re.sub(r"(`+).*?\1", "", line)
        for item in re.finditer(r"\]\(\s*(?:<([^>]+)>|([^\s)]+))", visible):
            target = item[1] or item[2]
            location = f"{page}:{number}: {target}"
            uri = urlsplit(target)
            if uri.scheme in ("https", "http", "mailto"):
                continue
            path = unquote(uri.path)
            if uri.scheme or uri.netloc or path.startswith("/") or "\\" in path:
                raise ValueError("Non-portable documentation link: " + location)
            name = posixpath.normpath(posixpath.join(posixpath.dirname(page), path)) if path else page
            links.append((location, name, unquote(uri.fragment)))
    if fence:
        raise ValueError(f"{page}: unclosed fenced code block")
    return anchors, links


def verify(root):
    pages = {}
    links = []
    for name in sorted(SHIP):
        path = root / name
        if path.resolve() != path or not path.is_file():
            raise ValueError("Missing or linked documentation file: " + name)
        data = path.read_bytes()
        if not data or (root != SOURCE and data != (SOURCE / name).read_bytes()):
            raise ValueError("Empty or stale documentation file: " + name)
        if name.endswith(".md"):
            pages[name], references = collect(name, data.decode("utf-8"))
            links.extend(references)
    for location, name, fragment in links:
        if name not in SHIP or (fragment and fragment not in pages.get(name, set())):
            raise ValueError("Unresolved documentation link: " + location)
    print(f"{len(SHIP)} files, {len(pages)} Markdown pages, {len(links)} relative links checked")


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--installed", type=Path, help="The staged share/EmbeddedRemoteStudio directory")
    options = cli.parse_args()
    verify(SOURCE)
    if options.installed:
        verify(options.installed.resolve())
