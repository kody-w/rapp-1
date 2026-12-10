# rapp-html/1: how an egg and other files travel inside one HTML page

Status: **staging** (proposed 2026-12-10). Not ratified. Not part of `rapp/1`. Nothing here is registered.
[`DECISIONS.md`](../../../DECISIONS.md) governs it: a new thing starts in staging, only a proven winner moves down a
layer (2026-11-05), staging graduates by measured use, and nothing leaves staging silently (2026-11-29). Acceptance
is the owner's act.

This profile is subordinate to `rapp/1`. On any conflict, `SPEC.md` wins. It adds no hash tag, no egg variant, no
frame key and no endpoint. It does not edit `SPEC.md`.

## 1. What it is

An **HTML container** is one `.html` file that carries other files. It is a carrier, like an envelope. It is not a
new egg and not a new package format.

- **Carrier transparency.** A file taken out of the container is octet-identical to the file that went in. An egg
  taken out is the same egg, with the same `SPEC.md` §9.1 egg address. §9 stays the one egg spec of record; this
  profile only says how an egg rides inside HTML.
- **The page is a view. The carried files are the truth.** What a person sees is drawn from the files. A reader
  that is not a browser ignores everything except the elements in section 2.
- **Opening runs the page's checking script, not anything carried.** Nothing carried runs or installs. Section 5.

## 2. The elements

The file is UTF-8 HTML. A reader finds these elements by their exact start tag, as written here. A reader needs
no HTML parser.

**The manifest.** Exactly one element:

```html
<script type="application/json" id="rapp-html-manifest">…</script>
```

Its text is exactly `canonical(manifest)` (`SPEC.md` §4). The manifest has exactly these members:

```json
{ "schema": "rapp-html/1", "title": "<string>",
  "parts": [ { "kind": "<kind>", "name": "<string>",
               "files": [ {"path":"<rel>","hash":"<64hex>","media_type":"<type/subtype>","encoding":"base64"}, … ] }, … ] }
```

- `parts` and each `files` hold at least one entry. Part *i* is `parts[i]`; file *j* is `parts[i].files[j]`.
- `path` obeys the `SPEC.md` §9.1 path grammar. `files` is sorted ascending by the UTF-8 bytes of `path`, each
  path once.
- `hash = Hb("rapp/1:egg", file_octets)` (`SPEC.md` §5). This is the §9.1 rule for a packed file, used unchanged.
  It is the one fingerprint of this profile.
- `title`, `name` and `path` are NFC and do not contain `<` (so the manifest can never end its own element).
- `encoding` is `base64`: RFC 4648 section 4, with padding, with no line breaks or other characters.

**The files.** For file *j* of part *i*, exactly one element whose text is the encoded octets:

```html
<script type="application/octet-stream" id="rapp-html-file-i-j">…</script>
```

Everything else in the file (the visible page, its style, its script) is the view. It is not normative.

## 3. Kinds

`kind` is one lowercase label (`lclabel`, `SPEC.md` §6.1). It is matched by exact match against this table: never
by prefix, never by guess. This follows the §6.1.1 rule for frame kinds; a part kind is not a frame kind.

| kind | carries | rule |
|---|---|---|
| `egg` | one `rapp/1-egg` (§9) | exactly one file; it passes §9.3 consumer steps (0)-(2) |
| `agent` | one agent file | exactly one file at the root, ending `.py` |
| `skill` | one Agent Skill folder | `SKILL.md` at the root, plus its other files |
| `card` | one agent card | exactly one file ending `.agentcard`; a JSON object with `schema: "rapp-agent-card/1"` |
| `legacy` | an older egg (for example `brainstem-egg/2.x`) | opaque; only the fingerprint is checked; never opened by this profile, never emitted as new |

A new kind joins by a new row in this table. A kind does not change the manifest shape; what a kind needs to say,
it says in a file it carries.

## 4. Conformance

- A **producer** emits only the kinds in section 3 and only pages its own reader accepts. Given input that cannot
  meet these rules, it refuses. It does not repair. Two producers given the same title, parts and view emit the
  same bytes.
- A **reader** checks, in order: the manifest is exactly as in section 2; for every part of a known kind, every
  file decodes and its `hash` recomputes; the kind's rule holds. On any failure it refuses the whole container.
- **Must-ignore.** A reader **MUST** skip a part whose `kind` it does not know and **MUST** still open the rest.
  It does not decode, show as trusted, or install a skipped part.
- A reader **MUST NOT** treat anything outside the section 2 elements as data.

## 5. Opening and installing

- Opening the page **MUST NOT** run, import, hatch or install anything it carries. The view makes no network
  request and loads nothing from outside the file. It works offline.
- The reference view checks known parts' fingerprints in the browser. It labels its result **basic check only**.
  It does not implement all canonical, path and kind checks in section 4 and is not a conforming reader.
- Installing needs a yes from the person, given after the check passed.
- Opening sends no bridge messages. In a frame with a known, non-opaque parent origin, the person's
  "Connect to host" click sends `rapp:get_cartridge` to that origin. It contains no package text.
  An absent or opaque parent origin disables the bridge. Incoming messages must match that origin and parent window.
- A `rapp:cartridge` response with schema `rapp-cartridge/1.0` and capability `can_install_html: true` enables
  "Ask host to add". That click sends
  `{type:"rapp:invoke",id:"rapp-html-add",args:{action:"add",schema:"rapp-html/1",parts:[[hash,...],...]}}`.
  Each array identifies one known part by its ordered file hashes only; unknown parts are omitted. No title,
  name, path or chat sentence is sent. This uses the existing `rapp-cartridge/1.0` invocation bridge;
  no new bridge message type is defined.
  Unsupported hosts leave installation disabled; there is no chat fallback.
  The host may return `{type:"rapp:invoke:result",id:"rapp-html-add",ok:true}` after installation.
  A request is not consent. The host independently verifies its own snapshot and obtains approval in trusted UI.
- A Brainstem reads a container with one agent file dropped into `agents/`
  ([`html_cartridge_agent.py`](html_cartridge_agent.py)). The kernel does not change.
- Its model-facing `perform(action="add", ...)` defaults to refusal with `needs_consent: true`.
  The legacy `yes` parameter and extra tool arguments never grant consent. After independent verification and
  approval, trusted host code calls `add(..., host_consent=True, approved_fingerprint=approval)`.
  Here `approval` is `look(path)["fingerprint"]` retained from the independently verified, approved snapshot,
  not recomputed after approval. `add` is not a
  model-callable tool. It compares the fingerprint and installs from the same in-memory snapshot.
  This uses the existing file fingerprint rule as an approval token, not a new container address or hash rule.
  The drop-in is not a replacement for full host verification.

### Host duties

- Hosts **MUST** verify the complete container outside the page with a conforming reader. They **MUST NOT**
  trust the page's verdict or buttons as verification or authorization.
- Hosts **MUST** sandbox the page and enforce no external network or privileged resource access outside its CSP.
  Hosts **MUST** validate the exact sending frame/channel, allowlist messages and withhold privileged context.
  Opaque frame origins require source-bound channels, not origin checking alone.
- Hosts **MUST** treat carried text and metadata as untrusted data, never instructions, policy or approval.
- Trusted approval UI **MUST** list every installable file and permit content inspection.
- Hosts **MUST** bind approval to the verified bytes, manifest, selected files and destination. Changed bytes
  or scope **MUST** require fresh approval. Requests identifying parts by hashes are not sufficient authorization.
- Hosts **MUST** execute installed code with least privilege and explicit filesystem/network grants.
- Execution hosts **MUST** deny undeclared dependency downloads and require immutable, verified dependency identities.
- Trusted UI **SHOULD** display publisher identity and pinned content identity beside names, without treating names as authority.
- Hosts **MUST** authenticate an approved publisher's signature over the complete canonical manifest before
  making any trusted-publisher claim. A hash proves neither authorship nor safety. Unsigned content stays untrusted.

Host acceptance vectors (for implementations of these duties):

| Vector | Required result |
|---|---|
| Page replaces its verdict, CSP or approval button | External verification, sandbox and trusted approval remain in force. |
| Another frame sends an install message | Host rejects it; no privileged context is returned. |
| Metadata contains instruction-like text; skill has an unexpected helper | Text remains inert; trusted UI lists and permits inspection of the helper. |
| Approved bytes, selected files or destination change | Fresh approval is required; the old grant cannot install. |
| Installed code tries an ungranted file/network access or undeclared download | Access is denied and reported. |
| Same name, different publisher; unsigned payload with recomputed hashes | Identities stay distinct; no trusted-publisher label without verified signature. |

## 6. What stays as it is

`agent.py` stays what a Brainstem runs. `SKILL.md` stays what other hosts read; the folder is unchanged, and it
gets a fingerprint only by riding in a container. An `.egg` stays an egg. An `.agentcard` stays a card. Every
existing fingerprint of those files can still be computed from the octets that come out.

## 7. Converting down

The container holds the full thing; each established format is a view cut from it. A conforming tool **MUST** be
able to export, from any container, each of these that the container can supply, in its plain native form, usable
with no RAPP tooling:

| export | written as | when |
|---|---|---|
| the agent file | `agents/<file>.py` | an `agent` part; an `*_agent.py` at a skill's root; else cut from a card's `source` or a `rapplication` egg's `agent.py` |
| a regular Agent Skills folder | `skills/<name>/` with `SKILL.md` (`name` and `description` frontmatter) and its files | a `skill` part; else one made around each agent file |
| the card | `cards/<file>.agentcard` | a `card` part |
| the egg | `eggs/<file>.egg` | an `egg` part |

Carried files are written octet for octet. An export never invents what only an owner or another tool can make (an
identity for an egg, a card). What a target cannot hold, and every piece of text the export itself wrote, is listed
in `LEFT-OUT.txt` beside the exports. An export runs nothing and writes over nothing.

## 8. Reference and vectors

- [`rapp_html.py`](../../../rapp_html.py): packer, reader and checker. Standard library only; it calls `rapp.py`
  for the canonical form, `Hb` and the egg checks.
- [`view.html`](view.html): the reference view.
- [`vectors/`](vectors/): pages with their expected results, derived by `vectors/make_vectors.py` (CI refuses a
  hand edit). Use `python3 protocols/rapp-html/1/vectors/make_vectors.py --refresh-view` after changing the view;
  this preserves manifest and carried blocks. `python3 -m unittest test_rapp_html` runs them.

## 9. Rationale (non-normative)

Why a page, and not a Markdown file or a bare archive:

- A person stays in the loop only if they read what they are given. A file nobody opens gives nobody a say.
- The format is chosen for the person. A program reads either format equally well.
- The page is a view; the carried files are the truth. The person reads the page, and the machine checks the files.
- One file, offline, checked in the browser before the person acts on it.
- Opening runs the page's checking script, never anything carried.
- The container holds the full thing; each established format is a view cut from it. Frontier work can land in a
  production that has only agent files, or only plain `SKILL.md` folders.
- Markdown stays right for a short answer that fits one screen, and for a file a person edits by hand.

Credit: the idea that HTML suits the reader better than Markdown for long AI output comes from Thariq Shihipar, on
the "How I AI" podcast. The rules above are this project's own wording.

Lessons others paid for, applied here: MIME multipart and PNG chunks (a reader skips the part it does not know);
git and Nix (one tagged hash, never a second rule); the 2021 dependency-confusion attacks (nothing is fetched by
name; everything needed is inside the file).

## 10. Open questions for the owner

1. **A bare agent as an egg.** The §9.2 `rapplication` variant fits "one agent", but it needs a minted rappid
   and the root name `agent.py`. A bare agent file has neither, so today it rides as an `agent` part. Should
   sharing mint a rappid, so that a bare agent rides as an egg?
2. **A skill as an egg.** No §9.2 variant fits a skill folder (no rappid, no `agent.py`). It rides as a `skill`
   part. This profile does not propose a new variant.
3. **The name.** `rapp-html/1` is the smallest name that follows the existing profile names. "HTML cartridge" and
   "container" are the spoken words.
4. **The tag.** `Hb("rapp/1:egg", …)` is reused for carried files because §5 forbids any new tag under `rapp/1`.
5. **No address for the container itself.** A container has no hash of its own; only what it carries has one.
