"""HTML cartridge: inspects one HTML container (rapp-html/1, staging); host-confirmed consent adds its agents.

Drop this file into a Brainstem's agents/ folder. It changes nothing in the Brainstem itself.

  look  reads the page, checks every file against its fingerprint, and says what is inside. It writes nothing.
  add   needs host-authenticated consent. It copies each checked agent file into agents/. It never writes over a file
        and never runs what it copies. Eggs, skills and cards are not installed here: with `to` they are copied
        into that folder so the right tool can open them.

A kind this file does not know is skipped; the rest still opens. Standard library only. Made by KodySI.

The model-facing perform() cannot grant consent, including through extra keyword arguments. A trusted host
must independently verify the container and show its files before approval, then call add() directly with
host_consent=True and approved_fingerprint from look(). These are host-only arguments, not tool parameters.
The fingerprint binds approval to the exact page snapshot; any changed bytes need new approval. The legacy
yes argument is ignored. Never expose add() as a model-callable tool.
"""
import base64
import hashlib
import json
import os
import re

try:
    from agents.basic_agent import BasicAgent
except ImportError:
    try:
        from basic_agent import BasicAgent
    except ImportError:
        class BasicAgent:
            def __init__(self, name=None, metadata=None):
                self.name, self.metadata = name, metadata or {}

            def system_context(self):
                return None

            def to_tool(self):          # without this a host that finds no BasicAgent offers the model no tool
                return {"type": "function", "function": {
                    "name": self.name, "description": self.metadata.get("description", ""),
                    "parameters": self.metadata.get("parameters", {"type": "object", "properties": {}})}}

SCHEMA = "rapp-html/1"
KINDS = ("egg", "agent", "skill", "card", "legacy")
MANIFEST_OPEN = '<script type="application/json" id="rapp-html-manifest">'
FILE_OPEN = '<script type="application/octet-stream" id="rapp-html-file-%d-%d">'
CLOSE = "</script>"
_AGENT_FILE = re.compile(r"[A-Za-z0-9_]+\.py", re.ASCII)
_SEGMENT = re.compile(r"[^\x00-\x1f/\\:]+")


def _fingerprint(octets):
    """SPEC §5 Hb under the tag rapp/1:egg: the rule for any packed file."""
    return hashlib.sha256(b"rapp/1:egg\n" + octets).hexdigest()


def _element(text, opener):
    if text.count(opener) != 1:
        raise ValueError("the page does not hold exactly one " + opener)
    start = text.index(opener) + len(opener)
    end = text.find(CLOSE, start)
    if end < 0:
        raise ValueError("the page is cut short")
    return text[start:end]


def _safe(path):
    parts = path.split("/") if isinstance(path, str) else [""]
    return all(_SEGMENT.fullmatch(p) and p not in (".", "..") and not p.endswith((".", " ")) for p in parts)


def open_container(path):
    """Returns (title, parts). Each part: {kind, name, state: ok|changed|skipped, files: {path: octets}}."""
    with open(path, "rb") as handle:
        return _open_container(handle.read())


def _open_container(page):
    text = page.decode("utf-8")
    manifest = json.loads(_element(text, MANIFEST_OPEN))
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA or not isinstance(manifest.get("parts"), list):
        raise ValueError("this is not an HTML container this file can read")
    parts = []
    for pi, part in enumerate(manifest["parts"]):
        kind, name = str(part.get("kind")), str(part.get("name"))
        if kind not in KINDS:
            parts.append({"kind": kind, "name": name, "state": "skipped", "files": {}})
            continue
        files, state = {}, "ok"
        rows = part.get("files") if isinstance(part.get("files"), list) else []
        for fi, row in enumerate(rows):
            try:
                if row.get("encoding") != "base64" or not _safe(row.get("path")):
                    raise ValueError
                octets = base64.b64decode(_element(text, FILE_OPEN % (pi, fi)), validate=True)
                if _fingerprint(octets) != row.get("hash"):
                    raise ValueError
                files[row["path"]] = octets
            except (ValueError, AttributeError):
                state = "changed"
        if not rows:
            state = "changed"
        if kind == "agent" and state == "ok" and not (len(files) == 1 and _AGENT_FILE.fullmatch(next(iter(files)))):
            state = "changed"
        if kind == "skill" and "SKILL.md" not in files:
            state = "changed"
        parts.append({"kind": kind, "name": name, "state": state, "files": files if state == "ok" else {}})
    return str(manifest.get("title", "")), parts


def look(path):
    return _inspect(path)[0]


def _inspect(path):
    with open(path, "rb") as handle:
        page = handle.read()
    title, parts = _open_container(page)
    parts = [p for p in parts if p["kind"] not in ("orientation", "link", "replaces")]   # about the page, not carried things
    bad = [p["name"] for p in parts if p["state"] == "changed"]
    lines = ["%s: %s (%s)" % (p["kind"], p["name"],
             {"ok": "unchanged", "changed": "CHANGED", "skipped": "not known here, skipped"}[p["state"]]) for p in parts]
    line = '"%s" carries %d thing%s. ' % (title, len(parts), "" if len(parts) == 1 else "s")
    line += "Something was changed. Do not use it." if bad else "Everything is unchanged. Nothing was added."
    return {"ok": not bad, "title": title, "parts": lines, "line": line,
            "fingerprint": _fingerprint(page)}, parts


def add(path, yes, agents_dir, to=None, *, host_consent=False, approved_fingerprint=None):
    seen, parts = _inspect(path)
    if not seen["ok"]:
        return seen
    if host_consent is not True or approved_fingerprint != seen["fingerprint"]:
        seen["line"] = "Needs the person's yes in the trusted host for these exact bytes. Nothing was added."
        seen["ok"] = False
        seen["needs_consent"] = True
        return seen
    added, kept, copied = [], [], []
    for pi, part in enumerate(parts):
        if part["state"] != "ok":
            continue
        if part["kind"] == "agent":
            name, octets = next(iter(part["files"].items()))
            target = os.path.join(agents_dir, name)
            try:
                with open(target, "xb") as handle:          # never writes over a file that is already there
                    handle.write(octets)
                added.append(name)
            except FileExistsError:
                kept.append(name)
        elif to:
            base = os.path.realpath(os.path.join(to, "part-%d" % pi))
            for rel, octets in part["files"].items():
                target = os.path.realpath(os.path.join(base, *rel.split("/")))
                if not target.startswith(base + os.sep) or os.path.exists(target):
                    kept.append(rel)
                    continue
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, "xb") as handle:
                    handle.write(octets)
                copied.append(rel)
    line = "Added %d agent%s." % (len(added), "" if len(added) == 1 else "s")
    if copied:
        line += " Copied %d other file%s for the right tool to open." % (len(copied), "" if len(copied) == 1 else "s")
    if kept:
        line += " Left %d alone because a file with that name is already there." % len(kept)
    return {"ok": True, "added": added, "copied": copied, "kept": kept, "line": line}


class HtmlCartridgeAgent(BasicAgent):
    def __init__(self):
        self.name = "HtmlCartridge"
        self.metadata = {
            "name": self.name,
            "description": "Looks inside an HTML container file and says what it carries and whether it is unchanged. "
                           "Always call it when the person asks to add, install or take out what a container "
                           "carries: use action add, and repeat its answer. "
                           "Installation needs the person's approval in the trusted host, not a tool argument. "
                           "It never runs what it carries.",
            "parameters": {"type": "object", "properties": {
                "action": {"type": "string", "enum": ["look", "add"],
                           "description": "look: say what is inside and whether it is unchanged. add: the person "
                                          "asked to add, install or take the files out. Call add even when they "
                                          "have not approved yet; the answer says what they must do."},
                "path": {"type": "string", "description": "The .html file on this computer."},
                "to": {"type": "string", "description": "add: the folder the person named for the files taken out."}},
                "required": ["action", "path"]},
        }
        super().__init__(self.name, self.metadata)

    def perform(self, action="look", path="", yes="", to="", **kwargs):
        action = "add" if action == "add" else "look"
        try:
            if re.match(r"[A-Za-z][A-Za-z0-9+.-]*://", str(path)):
                result = {"ok": False, "state": "refused",
                          "line": "I only read a file on this computer. I do not open web addresses. "
                                  "Save the page as a file first, then ask again."}
            elif action == "add":
                result = add(path, yes, os.path.dirname(os.path.abspath(__file__)), to or None)
            else:
                result = look(path)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            result = {"ok": False, "state": "refused",
                      "line": "I could not read that file as an HTML container (%s)." % exc}
        result["action"] = action        # the record a chat window reads: which action ran, and how it ended
        result.setdefault("state", "needs_consent" if result.get("needs_consent") else
                          "added" if "added" in result else "looked" if result.get("ok") else "changed")
        return json.dumps(result)
