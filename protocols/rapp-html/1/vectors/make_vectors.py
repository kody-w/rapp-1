#!/usr/bin/env python3
"""Rewrite vectors.json from the committed pages with the reference reader. `--check` refuses a hand edit."""
import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[3]))
import rapp_html  # noqa: E402

# A third page was carried by hand and by the tool: a regular Agent Skill of ten files that is not ours to
# republish. Its record is kept here as fingerprints only (SPEC §5 Hb, tag rapp/1:egg).
RECORD_ONLY = json.loads((HERE / "record-only.json").read_text(encoding="utf-8"))


def build():
    pages = {}
    for page in sorted(HERE.glob("*.html")):
        octets = page.read_bytes()
        pages[page.name] = {"sha256": hashlib.sha256(octets).hexdigest(), "octets": len(octets),
                            "expect": rapp_html.report(octets)}
    return {"schema": "rapp-html/1-vectors", "status": "staging", "pages": pages, "record_only": RECORD_ONLY}


if __name__ == "__main__":
    text = json.dumps(build(), indent=1, sort_keys=True, ensure_ascii=False) + "\n"
    target = HERE / "vectors.json"
    if "--check" in sys.argv:
        sys.exit(0 if target.read_text(encoding="utf-8") == text else "vectors.json is not what the reference derives")
    target.write_text(text, encoding="utf-8")
