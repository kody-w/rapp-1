"""rapp-html/1 (staging): the carrier never changes what it carries, and a changed octet is always caught."""
import base64
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import rapp as R
import rapp_html as C

ROOT = Path(__file__).resolve().parent
PROFILE = ROOT / "protocols" / "rapp-html" / "1"
VECTORS = PROFILE / "vectors"
RID = "rappid:@reader/portable-agent:" + "a" * 64
AGENT = b"class A:\n    pass\n"


def _egg():
    return R.pack_egg("rapplication", RID, "2026-12-10T00:00:00.000Z",
                      files={"agent.py": AGENT, "rappid.json": ('{"rappid":"' + RID + '"}').encode()})


def _blocks(page):
    return list(re.finditer(rb'(<script type="application/octet-stream" id="rapp-html-file-\d+-\d+">)([^<]*)(</script>)', page))


def _flip(page, match, index):
    octets = bytearray(base64.b64decode(match.group(2)))
    octets[index % len(octets)] ^= 0x01
    return page[:match.start(2)] + base64.b64encode(bytes(octets)) + page[match.end(2):]


def _with_manifest(page, change):
    text = page.decode("utf-8")
    m = re.search(r'(id="rapp-html-manifest">)(.*?)(</script>)', text, re.S)
    manifest = json.loads(m.group(2))
    out = change(manifest)
    body = out if isinstance(out, str) else R.canonical(manifest)
    return (text[:m.start(2)] + body + text[m.end(2):]).encode("utf-8")


class Vectors(unittest.TestCase):
    def test_vectors_are_derived_not_hand_edited(self):
        done = subprocess.run([sys.executable, str(VECTORS / "make_vectors.py"), "--check"])
        self.assertEqual(done.returncode, 0)

    def test_every_page_reads_as_recorded(self):
        want = json.loads((VECTORS / "vectors.json").read_text(encoding="utf-8"))["pages"]
        self.assertEqual(sorted(want), sorted(p.name for p in VECTORS.glob("*.html")))
        for name, row in want.items():
            self.assertEqual(C.report((VECTORS / name).read_bytes()), row["expect"], name)

    def test_repacking_what_was_carried_gives_the_same_page(self):
        for name in ("tidy.html", "rar-easy-mode.html"):
            page = (VECTORS / name).read_bytes()
            manifest, parts = C.read(page)
            again = C.pack(manifest["title"], [(p["kind"], p["name"], f) for p, f in zip(manifest["parts"], parts)])
            self.assertEqual(again, page, name)

    def test_an_egg_comes_out_the_same_egg(self):
        manifest, parts = C.read((VECTORS / "tidy.html").read_bytes())
        egg = parts[0]["tidy.egg"]
        ok, step, why = R.verify_egg(egg)
        self.assertTrue(ok, (step, why))
        self.assertEqual(R.egg_address(R.read_egg(egg)[0]),
                         "7deefc3fcf726d19d6efa75683f4658cc7c4223251d5a6398e065a5d332eb6d3")
        _, files = R.read_egg(egg)
        self.assertEqual(files["agent.py"], parts[1]["tidy_agent.py"])

    def test_one_changed_octet_in_any_file_is_refused(self):
        caught = total = 0
        for name in ("tidy.html", "rar-easy-mode.html"):
            page = (VECTORS / name).read_bytes()
            for match in _blocks(page):
                for index in (0, 7, -1):
                    total += 1
                    with self.assertRaises(C.Refused):
                        C.read(_flip(page, match, index))
                    caught += 1
        self.assertEqual((caught, total), (15, 15))

    def test_unknown_kind_is_skipped_and_the_rest_opens(self):
        manifest, parts = C.read((VECTORS / "unknown-kind.html").read_bytes())
        self.assertEqual([p["kind"] for p in manifest["parts"]], ["skill", "hologram"])
        self.assertIsNotNone(parts[0])
        self.assertIsNone(parts[1])


class Rules(unittest.TestCase):
    def setUp(self):
        self.page = C.pack("Three", [("egg", "An egg", {"a.egg": _egg()}), ("agent", "An agent", {"a_agent.py": AGENT}),
                                     ("legacy", "An older egg", {"old.egg": b"\x00opaque, never opened"})])

    def test_the_carrier_is_transparent(self):
        _, parts = C.read(self.page)
        self.assertEqual(parts[0]["a.egg"], _egg())
        self.assertEqual(parts[1]["a_agent.py"], AGENT)
        self.assertEqual(parts[2]["old.egg"], b"\x00opaque, never opened")
        self.assertEqual(C.pack("Three", [("egg", "An egg", {"a.egg": _egg()}), ("agent", "An agent", {"a_agent.py": AGENT}),
                                          ("legacy", "An older egg", {"old.egg": b"\x00opaque, never opened"})]), self.page)

    def test_the_fingerprint_is_the_spec_rule(self):
        manifest, _ = C.read(self.page)
        self.assertEqual(manifest["parts"][1]["files"][0]["hash"], R.Hb("rapp/1:egg", AGENT))

    def test_producer_refuses(self):
        for title, parts in (
            ("T", [("hologram", "x", {"a": b"1"})]),
            ("T", [("agent", "x", {"../a_agent.py": AGENT})]),
            ("T", [("agent", "x", {"a_agent.py": AGENT, "b_agent.py": AGENT})]),
            ("T", [("egg", "x", {"a.egg": b"not an egg"})]),
            ("T", [("skill", "x", {"README.md": b"no SKILL.md"})]),
            ("T", [("card", "x", {"a.agentcard": b'{"schema":"other/1"}'})]),
            ("<b>T", [("agent", "x", {"a_agent.py": AGENT})]),
            ("T", [("agent", "x</script>", {"a_agent.py": AGENT})]),
            ("T", []),
        ):
            with self.assertRaises(C.Refused, msg=repr((title, parts))[:80]):
                C.pack(title, parts)

    def test_reader_refuses_a_bad_manifest(self):
        def extra(m): m["note"] = "x"
        def schema(m): m["schema"] = "rapp-html/2"
        def spaced(m): return json.dumps(m, indent=1)
        def unsorted_files(m): m["parts"].append(dict(m["parts"][1], files=m["parts"][1]["files"] * 2))
        def encoding(m): m["parts"][1]["files"][0]["encoding"] = "hex"
        def path(m): m["parts"][1]["files"][0]["path"] = "../a_agent.py"
        def part_extra(m): m["parts"][1]["egg_hash"] = "0" * 64
        for change in (extra, schema, spaced, unsorted_files, encoding, path, part_extra):
            with self.assertRaises(C.Refused, msg=change.__name__):
                C.read(_with_manifest(self.page, change))
        with self.assertRaises(C.Refused):
            C.read(self.page.replace(b"</body>", C.MANIFEST_OPEN.encode() + b"{}</script></body>"))

    def test_a_known_kind_with_a_wrong_shape_is_refused_whole(self):
        def retag(m): m["parts"][1]["kind"] = "egg"
        with self.assertRaises(C.Refused):
            C.read(_with_manifest(self.page, retag))

    def test_unpack_writes_the_same_octets_and_never_overwrites(self):
        with tempfile.TemporaryDirectory() as tmp:
            written = C.unpack(self.page, tmp)
            self.assertEqual(len(written), 3)
            self.assertEqual((Path(tmp) / "part-0" / "a.egg").read_bytes(), _egg())
            with self.assertRaises(C.Refused):
                C.unpack(self.page, tmp)

    def test_the_view_makes_no_request_and_runs_nothing_it_carries(self):
        view = (PROFILE / "view.html").read_text(encoding="utf-8")
        self.assertIn("default-src 'none'", view)
        for banned in ("http://", "https://", "fetch(", "XMLHttpRequest", "import(", "eval(", "new Function", "src="):
            self.assertNotIn(banned, view, banned)

    def test_reference_verification_is_independent_of_the_view(self):
        changed = self.page.replace(b"Checked fingerprints match", b"Untrusted page claim")
        self.assertNotEqual(changed, self.page)
        self.assertEqual(C.report(changed), C.report(self.page))


@unittest.skipUnless(shutil.which("node"), "Node.js is needed to exercise the reference view")
class BrowserBridge(unittest.TestCase):
    def run_view(self, actions, page=None, referrer="https://host.example/frame", framed=True):
        page = page or C.pack("Untrusted title", [("agent", "Untrusted name", {"a_agent.py": AGENT})])
        text = page.decode()
        blocks = dict(re.findall(r'<script [^>]*id="([^"]+)">(.*?)</script>', text, re.S))
        script = re.findall(r"<script>(.*?)</script>", text, re.S)[-1]
        runner = r"""
const vm = require("node:vm"), assert = require("node:assert/strict");
const input = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
class Element {
  constructor(text="") { this.textContent=text; this.children=[]; this.attrs={}; this.events={}; this.disabled=false; }
  appendChild(e) { this.children.push(e); return e; }
  setAttribute(k,v) { this.attrs[k]=v; }
  getAttribute(k) { return this.attrs[k]; }
  addEventListener(k,f) { this.events[k]=f; }
  click() { if (!this.disabled && this.events.click) this.events.click(); }
}
const elements = {};
for (const [id,text] of Object.entries(input.blocks)) elements[id] = new Element(text);
for (const id of ["verdict","parts","host"]) elements[id] = new Element();
const sent=[], listeners={};
const parent={postMessage:(data,origin)=>sent.push({data:JSON.parse(JSON.stringify(data)),origin})};
const window={parent, addEventListener:(type,fn)=>listeners[type]=fn};
if (!input.framed) window.parent=window;
const document={referrer:input.referrer, documentElement:new Element(),
  getElementById:id=>elements[id], createElement:()=>new Element()};
vm.runInNewContext(input.script, {window,document,URL,TextEncoder,TextDecoder,Uint8Array,
  DataView,Int32Array,atob,Blob,setTimeout});
const host=elements.host;
const capability={type:"rapp:cartridge",schema:"rapp-cartridge/1.0",capabilities:{can_install_html:true}};
function message(data,source=parent,origin="https://host.example") {
  if(listeners.message) listeners.message({data,source,origin});
}
eval(input.actions);
"""
        done = subprocess.run(["node", "-e", runner], input=json.dumps({
            "blocks": blocks, "script": script, "actions": actions,
            "referrer": referrer, "framed": framed,
        }), text=True, capture_output=True)
        self.assertEqual(done.returncode, 0, done.stderr)

    def test_bridge_waits_for_click_and_sends_only_hashes_to_parent(self):
        self.run_view(r"""
assert.equal(sent.length,0);
const button=host.children[0];
message(capability);
assert.equal(button.textContent,"Connect to host");
button.click();
assert.deepEqual(sent,[{data:{type:"rapp:get_cartridge"},origin:"https://host.example"}]);
message(capability,{});
message(capability,parent,"https://other.example");
assert.equal(button.disabled,true);
message({...capability,capabilities:{can_post_chat:true}});
assert.equal(button.disabled,true);
message(capability);
assert.equal(button.disabled,false);
assert.equal(sent.length,1);
button.click();
assert.equal(sent.length,2);
const request=sent[1];
assert.equal(request.origin,"https://host.example");
const manifest=JSON.parse(input.blocks["rapp-html-manifest"]);
assert.deepEqual(request.data,{type:"rapp:invoke",id:"rapp-html-add",args:{action:"add",schema:"rapp-html/1",
  parts:manifest.parts.map(p=>p.files.map(f=>f.hash))}});
assert.ok(!JSON.stringify(request).includes("Untrusted"));
const result={type:"rapp:invoke:result",id:"rapp-html-add",ok:true};
message(result,{});
message(result,parent,"https://other.example");
assert.equal(button.textContent,"Requested. Approval is in the host.");
message(result);
assert.equal(button.textContent,"Host reports it was added.");
button.click();
assert.equal(sent.length,2);
""")

    def test_bridge_is_disabled_without_a_known_parent_origin(self):
        for referrer in ("", "file:///container.html"):
            self.run_view("assert.equal(sent.length,0); assert.equal(host.children.length,0);",
                          referrer=referrer)
        self.run_view("assert.equal(sent.length,0); assert.equal(host.children.length,0);", framed=False)

    def test_unknown_parts_are_never_requested_and_bad_hashes_disable_bridge(self):
        page = (VECTORS / "unknown-kind.html").read_bytes()
        self.run_view("""
const button=host.children[0]; button.click(); message(capability); button.click();
assert.equal(sent[1].data.args.parts.length,1);
""", page=page)
        page = C.pack("A", [("agent", "A", {"a_agent.py": AGENT})])
        self.run_view("assert.equal(host.children.length,0); assert.equal(sent.length,0);",
                      page=_flip(page, _blocks(page)[0], 0))

    def test_basic_view_does_not_claim_full_reader_validation(self):
        page = _with_manifest(C.pack("A", [("agent", "A", {"a_agent.py": AGENT})]),
                              lambda m: m["parts"][0]["files"][0].update(path="../a_agent.py"))
        with self.assertRaises(C.Refused):
            C.read(page)
        self.run_view("""
assert.ok(elements.verdict.textContent.includes("basic check only"));
assert.ok(elements.verdict.textContent.includes("Host verification required"));
""", page=page)


class ConvertDown(unittest.TestCase):
    def test_every_established_format_comes_out_of_the_vector(self):
        page = (VECTORS / "tidy.html").read_bytes()
        _, parts = C.read(page)
        with tempfile.TemporaryDirectory() as tmp:
            done = C.export(page, tmp)
            self.assertEqual(done["written"], ["agents/tidy_agent.py", "cards/tidy.agentcard", "eggs/tidy.egg",
                                               "skills/tidy/SKILL.md", "skills/tidy/tidy_agent.py"])
            root = Path(tmp)
            self.assertEqual((root / "agents/tidy_agent.py").read_bytes(), parts[1]["tidy_agent.py"])
            self.assertEqual((root / "skills/tidy/tidy_agent.py").read_bytes(), parts[1]["tidy_agent.py"])
            self.assertEqual((root / "eggs/tidy.egg").read_bytes(), parts[0]["tidy.egg"])
            self.assertEqual((root / "cards/tidy.agentcard").read_bytes(), parts[2]["tidy.agentcard"])
            head = (root / "skills/tidy/SKILL.md").read_text(encoding="utf-8").split("\n")
            self.assertEqual(head[0], "---")
            self.assertEqual(head[1], "name: tidy")
            self.assertTrue(head[2].startswith("description: "))
            self.assertIn("written by the export", (root / "LEFT-OUT.txt").read_text(encoding="utf-8"))
            with self.assertRaises(C.Refused):
                C.export(page, tmp)

    def test_a_skill_comes_out_as_a_plain_folder_and_says_what_was_left_out(self):
        page = (VECTORS / "rar-easy-mode.html").read_bytes()
        _, parts = C.read(page)
        with tempfile.TemporaryDirectory() as tmp:
            done = C.export(page, tmp)
            for path, octets in parts[0].items():
                self.assertEqual((Path(tmp) / "skills/rar-easy-mode" / path).read_bytes(), octets)
            self.assertIn("agents/rar_easy_mode_agent.py", done["written"])
            self.assertEqual([line.split(":")[0] for line in done["left_out"]], ["card", "egg"])

    def test_an_agent_is_cut_from_an_egg_or_a_card_when_it_rides_alone(self):
        card = json.dumps({"schema": "rapp-agent-card/1", "name": "A", "file": "a_agent.py", "source": AGENT.decode()})
        for parts in ([("egg", "E", {"a.egg": _egg()})], [("card", "C", {"a.agentcard": card.encode()})]):
            with tempfile.TemporaryDirectory() as tmp:
                done = C.export(C.pack("One", parts), tmp)
                agent = [p for p in done["written"] if p.startswith("agents/")]
                self.assertEqual(len(agent), 1)
                self.assertEqual((Path(tmp) / agent[0]).read_bytes(), AGENT)
                self.assertTrue(any(p.endswith("/SKILL.md") for p in done["written"]))


class DropInAgent(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("html_cartridge_agent", PROFILE / "html_cartridge_agent.py")
        self.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.mod)

    def test_look_writes_nothing_and_add_needs_host_consent(self):
        page = VECTORS / "tidy.html"
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / "agents"
            agents.mkdir()
            self.assertTrue(self.mod.look(str(page))["ok"])
            self.assertFalse(self.mod.add(str(page), "", str(agents))["ok"])
            self.assertFalse(self.mod.add(str(page), "yes", str(agents))["ok"])
            self.assertEqual(list(agents.iterdir()), [])
            approval = self.mod.look(str(page))["fingerprint"]
            done = self.mod.add(str(page), "", str(agents), str(Path(tmp) / "held"),
                                host_consent=True, approved_fingerprint=approval)
            self.assertEqual(done["added"], ["tidy_agent.py"])
            _, parts = C.read(page.read_bytes())
            self.assertEqual((agents / "tidy_agent.py").read_bytes(), parts[1]["tidy_agent.py"])
            self.assertEqual((Path(tmp) / "held" / "part-0" / "tidy.egg").read_bytes(), parts[0]["tidy.egg"])
            self.assertEqual(self.mod.add(str(page), "", str(agents),
                                         host_consent=True, approved_fingerprint=approval)["kept"], ["tidy_agent.py"])

    def test_model_arguments_cannot_grant_host_consent(self):
        agent = self.mod.HtmlCartridgeAgent()
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(self.mod, "__file__", str(Path(tmp) / "html_cartridge_agent.py")):
                result = json.loads(agent.perform(
                    action="add", path=str(VECTORS / "tidy.html"), yes="yes", host_consent=True,
                    approved_fingerprint=self.mod.look(str(VECTORS / "tidy.html"))["fingerprint"]))
            self.assertFalse(result["ok"])
            self.assertTrue(result["needs_consent"])
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_install_uses_the_approved_in_memory_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "page.html"
            page.write_bytes(C.pack("First", [("agent", "A", {"a_agent.py": AGENT})]))
            inspected = self.mod._inspect(str(page))
            replacement = C.pack("Second", [("agent", "B", {"b_agent.py": b"# Different bytes\n"})])

            def replace_after_inspection(path):
                page.write_bytes(replacement)
                return inspected

            with mock.patch.object(self.mod, "_inspect", side_effect=replace_after_inspection):
                result = self.mod.add(str(page), "", tmp, host_consent=True,
                                      approved_fingerprint=inspected[0]["fingerprint"])
            self.assertTrue(result["ok"])
            self.assertEqual((Path(tmp) / "a_agent.py").read_bytes(), AGENT)
            self.assertFalse((Path(tmp) / "b_agent.py").exists())

    def test_changed_approval_snapshot_needs_fresh_consent(self):
        with tempfile.TemporaryDirectory() as tmp:
            page = Path(tmp) / "page.html"
            page.write_bytes(C.pack("First", [("agent", "A", {"a_agent.py": AGENT})]))
            approval = self.mod.look(str(page))["fingerprint"]
            page.write_bytes(C.pack("Second", [("agent", "A", {"a_agent.py": AGENT})]))
            result = self.mod.add(str(page), "yes", tmp, host_consent=True, approved_fingerprint=approval)
            self.assertTrue(result["needs_consent"])
            self.assertFalse((Path(tmp) / "a_agent.py").exists())

    def test_skill_without_root_skill_md_is_rejected(self):
        page = C.pack("Skill", [("skill", "S", {"SKILL.md": b"# Instructions"})])
        page = _with_manifest(page, lambda m: m["parts"][0]["files"][0].update(path="README.md"))
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "page.html"
            path.write_bytes(page)
            with self.assertRaises(C.Refused):
                C.read(page)
            self.assertFalse(self.mod.look(str(path))["ok"])
            result = self.mod.add(str(path), "yes", tmp, str(Path(tmp) / "held"),
                                  host_consent=True, approved_fingerprint=self.mod.look(str(path))["fingerprint"])
            self.assertFalse(result["ok"])
            self.assertFalse((Path(tmp) / "held").exists())

    def test_a_changed_page_adds_nothing(self):
        page = (VECTORS / "tidy.html").read_bytes()
        with tempfile.TemporaryDirectory() as tmp:
            agents = Path(tmp) / "agents"
            agents.mkdir()
            bad = Path(tmp) / "bad.html"
            bad.write_bytes(_flip(page, _blocks(page)[1], 5))
            self.assertFalse(self.mod.add(str(bad), "yes", str(agents))["ok"])
            self.assertEqual(list(agents.iterdir()), [])

    def test_unknown_kind_is_skipped(self):
        seen = self.mod.look(str(VECTORS / "unknown-kind.html"))
        self.assertTrue(seen["ok"])
        self.assertIn("skipped", seen["parts"][1])


if __name__ == "__main__":
    unittest.main()
