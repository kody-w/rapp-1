#!/usr/bin/env python3
"""Rewrite vectors.json from the committed pages with the reference reader. `--check` refuses a hand edit."""
import hashlib
import html
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[3]))
import rapp_html  # noqa: E402

# A third page was carried by hand and by the tool: a regular Agent Skill of ten files that is not ours to
# republish. Its record is kept here as fingerprints only (SPEC §5 Hb, tag rapp/1:egg).
RECORD_ONLY = json.loads((HERE / "record-only.json").read_text(encoding="utf-8"))


def big_page():
    """One page that carries a 5 MiB binary file. Built on demand from fixed bytes; never committed.

    A view once failed its own check on a file this size while the reference reader passed it."""
    noise = b"".join(hashlib.sha256(b"rapp-html/1 big vector %d" % i).digest() for i in range(5 * 32768))
    skill = b"---\nname: big\ndescription: One large file, to test a page with megabytes inside.\n---\n\n# big\n"
    return rapp_html.pack("Big", [("skill", "Big", {"SKILL.md": skill, "assets/noise.bin": noise})])


# SPEC section 13: five made-up pages, each before and after `embed`. (label fields, network, peers, unused)
IN_PLACE = {
    "plain.html": ({"category": "productivity"}, [], False, []),
    "outside.html": ({"category": "productivity"},
                     ["api.example.org", "cdn.example.org", "fonts.example.net", "live.example.org:8443"], False,
                     ["docs.example.com"]),
    "no-body-end.html": ({}, [], False, []),
    "body-in-script.html": ({"name": "Page maker", "summary": "Writes a small page."}, [], True, []),
    "named-only.html": ({}, ["tiles.example.org"], False, ["your-api.example.com"]),
}


def in_place_label(name, octets, extra):
    """The store label `embed` writes for a vector page: derived from the page, as the command line does."""
    text = octets.decode("utf-8")
    title = re.search(r"<title>(.*?)</title>", text, re.S).group(1)
    words = re.search(r'<meta name="description" content="([^"]*)"', text)
    label = {"schema": rapp_html.APPLICATION_SCHEMA, "id": re.sub(r"[^a-z0-9]+", "_", name[:-5]).strip("_"),
             "name": html.unescape(title), "version": "1.0.0", "publisher": "@reader",
             "summary": html.unescape(words.group(1)) if words else html.unescape(title),
             "tags": ["rapplication"], "ui": "ui/index.html"}
    label.update(extra)
    return label


def in_place_page(name):
    before = (HERE / "in-place" / "before" / name).read_bytes()
    extra, network, peers, unused = IN_PLACE[name]
    return rapp_html.embed(before, in_place_label(name, before, extra), network, peers, unused)


def packed_application():
    """`outside.html` in the packed form: the same application page, carried like any file."""
    name = "outside.html"
    before = (HERE / "in-place" / "before" / name).read_bytes()
    extra, network, peers, unused = IN_PLACE[name]
    label = in_place_label(name, before, extra)
    files = {label["id"] + "/manifest.json": rapp_html.R.canonical(label).encode("utf-8"),
             label["id"] + "/" + label["ui"]: before,
             "page.json": rapp_html.page_octets(rapp_html.R.Hb("rapp/1:egg", before), network, peers, unused)}
    return rapp_html.pack(label["name"], [("application", label["name"], files)])


def build_in_place():
    for name in IN_PLACE:
        (HERE / "in-place" / name).write_bytes(in_place_page(name))
    (HERE / "app-packed.html").write_bytes(packed_application())


def build():
    pages = {}
    for page in sorted(HERE.glob("*.html")):
        octets = page.read_bytes()
        pages[page.name] = {"sha256": hashlib.sha256(octets).hexdigest(), "octets": len(octets),
                            "expect": rapp_html.report(octets)}
    big = big_page()
    generated = {"big.html": {"sha256": hashlib.sha256(big).hexdigest(), "octets": len(big),
                              "expect": rapp_html.report(big)}}
    in_place = {}
    for page in sorted((HERE / "in-place").glob("*.html")):
        octets, before = page.read_bytes(), (HERE / "in-place" / "before" / page.name).read_bytes()
        in_place[page.name] = {"sha256": hashlib.sha256(octets).hexdigest(), "octets": len(octets),
                               "before_sha256": hashlib.sha256(before).hexdigest(), "before_octets": len(before),
                               "expect": rapp_html.report(octets)}
    return {"schema": "rapp-html/1-vectors", "status": "staging", "pages": pages, "generated": generated,
            "in_place": in_place, "record_only": RECORD_ONLY}


def refresh_views():
    """Replace only the non-normative view; preserve manifest and carried blocks verbatim."""
    for page in sorted(HERE.glob("*.html")):
        original = page.read_bytes()
        manifest, _ = rapp_html.read(original)
        text = original.decode("utf-8")
        blocks = re.findall(r'<script type="application/octet-stream" id="rapp-html-file-\d+-\d+">[^<]*</script>', text)
        count = sum(1 for part in manifest["parts"] if part["kind"] not in rapp_html._QUIET)
        rendered = (rapp_html.VIEW.read_text(encoding="utf-8")
                    .replace("{{TITLE}}", html.escape(manifest["title"], quote=False))
                    .replace("{{LEAD}}", f"This file carries {count} thing{'s' if count != 1 else ''}.")
                    .replace("{{ORIENTATION}}", rapp_html._element(text, rapp_html.ORIENTATION_OPEN))
                    .replace("{{MANIFEST}}", rapp_html._element(text, rapp_html.MANIFEST_OPEN))
                    .replace("{{FILES}}", "\n".join(blocks))).encode("utf-8")
        if rapp_html.report(rendered) != rapp_html.report(original):
            raise ValueError("refresh changed carried data")
        page.write_bytes(rendered)


if __name__ == "__main__":
    if "--build-in-place" in sys.argv:
        build_in_place()
    if "--refresh-view" in sys.argv:
        if "--check" in sys.argv:
            sys.exit("--refresh-view cannot be combined with --check")
        refresh_views()
    text = json.dumps(build(), indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    target = HERE / "vectors.json"
    if "--check" in sys.argv:
        sys.exit(0 if target.read_text(encoding="utf-8") == text else "vectors.json is not what the reference derives")
    target.write_text(text, encoding="utf-8")
