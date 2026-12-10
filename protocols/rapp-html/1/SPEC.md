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
- **Opening runs nothing.** Section 5.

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
- The view checks every file's `hash` in the browser and shows the result for each part and for the whole page.
- Installing needs a yes from the person, given after the check passed.
- When a host frames the page, the page speaks the store's existing `rapp-cartridge/1.0` messages
  (`rapp:get_cartridge`, `rapp:chat`) and no others. It sends nothing before the yes.
- A Brainstem reads a container with one agent file dropped into `agents/`
  ([`html_cartridge_agent.py`](html_cartridge_agent.py)). The kernel does not change.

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
  hand edit). `python3 -m unittest test_rapp_html` runs them.

## 9. Rationale (non-normative)

Why a page, and not a Markdown file or a bare archive:

- A person stays in the loop only if they read what they are given. A file nobody opens gives nobody a say.
- The format is chosen for the person. A program reads either format equally well.
- The page is a view; the carried files are the truth. The person reads the page, and the machine checks the files.
- One file, offline, checked in the browser before the person acts on it.
- Opening never runs anything.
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
