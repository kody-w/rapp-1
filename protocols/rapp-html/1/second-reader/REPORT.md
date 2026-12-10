# Independent second reader: rapp-html/1

The clean-room reader matches every available HTML vector: **3 of 3 reports,
7 of 7 known-file fingerprints, and 1 of 1 expected egg addresses**.
The supplied text is not sufficient to establish complete profile conformance:
missing parent sections and one contradictory vector are detailed below.

Created only `reader2.py`, `test_reader2.py`, and this report as persistent
deliverables. No network, reference implementation, external repository,
dependency installation, or carried-code execution was used. HTML inspection
was restricted to the specified manifest/file elements; the view's source logic
was not inspected.

## Implementation and scope

`reader2.py` uses only Python's standard library. `verify` emits JSON on success
and a single `REFUSED: ...` line with exit status 1 on refusal. It checks canonical
JSON and its input domain, UTF-16 member ordering, binary64 number serialization,
manifest shape, path grammar, strict padded base64, tagged file fingerprints,
and known-kind rules. Egg checks include both ZIP header sets, deterministic
layout, entry order, CRCs, file hashes, structural requirements, packed identity,
and the separate egg-manifest address.

`unpack FILE DIRECTORY` verifies the complete in-memory snapshot before writing.
It requires a new destination directory with an existing parent and writes
`DIRECTORY/part-0000/<carried-path>`, `part-0001/...`, etc. Unknown parts produce
no files. The extra part directory is an extraction convention, not a change to
carried paths or bytes. Directory-descriptor-relative operations, no-follow
opens, exclusive creation, and non-executable output modes prevent traversal,
symlink following, and overwrites. Valid but filesystem-colliding paths refuse
extraction; an I/O failure can leave partial output, never a successful verdict.
Eggs remain carried egg files; unpack does not hatch them.

This is the ORDER's reader/unpacker, not an installer, browser/host implementation,
or the native-format conversion tool required by profile section 7. It makes no
publisher-authentication or code-safety claim.

## Acceptance checks: verbatim output

All commands below exited 0. For the unittest command, the process environment
set `PYTHONDONTWRITEBYTECODE=1` solely to avoid persistent `__pycache__` files.
The test runner's output below is its combined captured output.

### `python3 reader2.py verify vectors/tidy.html`

```text
{"schema":"rapp-html/1","title":"Tidy","parts":[{"kind":"egg","name":"Tidy (egg)","files":[{"path":"tidy.egg","hash":"98eb47e74a391fa292fa9a8ba1bb63fdb4c29e6f1a51598d5fd8a54af9afbdc0"}],"skipped":false,"egg_address":"7deefc3fcf726d19d6efa75683f4658cc7c4223251d5a6398e065a5d332eb6d3"},{"kind":"agent","name":"Tidy","files":[{"path":"tidy_agent.py","hash":"ee1d29b913164b275ac1fd4c1411b5dc1fbfea3ac73d78b75a2ae7d679c8bc16"}],"skipped":false},{"kind":"card","name":"Tidy (card)","files":[{"path":"tidy.agentcard","hash":"5ccde564e72858f0160489359d25a359036656df05e83944a9f0ef5aece066d4"}],"skipped":false}]}
```

### `python3 reader2.py verify vectors/rar-easy-mode.html`

```text
{"schema":"rapp-html/1","title":"RAR Easy Mode","parts":[{"kind":"skill","name":"RAR Easy Mode","files":[{"path":"SKILL.md","hash":"91273f763accca3e61c99799ac43fc26dbe3c086b23730669e42355a6c52d0a1"},{"path":"rar_easy_mode_agent.py","hash":"44a2acb1fa199ebe8f20ab54f8a17df95d1d542371691894b91c42e8e9a292b3"}],"skipped":false}]}
```

### `python3 reader2.py verify vectors/unknown-kind.html`

```text
{"schema":"rapp-html/1","title":"RAR Easy Mode","parts":[{"kind":"skill","name":"RAR Easy Mode","files":[{"path":"SKILL.md","hash":"91273f763accca3e61c99799ac43fc26dbe3c086b23730669e42355a6c52d0a1"},{"path":"rar_easy_mode_agent.py","hash":"44a2acb1fa199ebe8f20ab54f8a17df95d1d542371691894b91c42e8e9a292b3"}],"skipped":false},{"kind":"hologram","name":"From the future","files":[],"skipped":true}]}
```

### `python3 -m unittest -q test_reader2`

```text
----------------------------------------------------------------------
Ran 22 tests in 0.402s

OK
```

The tests cover all supplied HTML vectors and complete expected reports;
one flipped decoded payload byte per vector with unchanged manifest hashes;
path escapes; malformed manifests and base64; canonical JSON input-domain and
number cases; unknown-part skipping; known-kind rules; ZIP layout violations and
explicitly permitted header variation; signed-egg refusal; CLI output/status;
and byte-identical extraction, destination symlinks, collisions, and overwrites.
Carried agent text is treated as inert bytes throughout.

### Fingerprint comparison

The independent comparison command produced:

```text
rar-easy-mode.html: 2 of 2 fingerprints match; complete report matches: True
tidy.html: 3 of 3 fingerprints match; complete report matches: True
unknown-kind.html: 2 of 2 fingerprints match; complete report matches: True
TOTAL: 7 of 7 available known-file fingerprints match
graphify.html: MISSING; cannot compute recorded fingerprints
```

The tests also independently compare the three HTML fixtures' byte lengths and
ordinary SHA-256 checksums against `vectors.json`. Those are fixture checksums,
not new profile identities. Tidy's egg address matches
`7deefc3fcf726d19d6efa75683f4658cc7c4223251d5a6398e065a5d332eb6d3`.

## 1. Vectors and fingerprints matching

**3 of 3 supplied HTML vectors and 7 of 7 available known-file fingerprints
match**, plus **1 of 1 egg addresses**. Counting the record-only page as well,
**3 of 4 recorded pages** could be checked. `graphify.html` is absent:
its 10 recorded file fingerprints cannot be computed or counted as matches.
`record-only.json` supplies expectations, not payload bytes. The unknown
`hologram` file is intentionally not decoded or fingerprinted.

## 2. Spec gaps

**Profile sections 2 and 4: unknown-part element presence.** Section 2 requires
exactly one element per declared file. `unknown-kind.html` declares `x.holo`
but has no exact `rapp-html-file-1-0` start tag. A literal all-files presence
check refused that vector during the first test run. The final implementation
gives section 4's MUST-ignore precedence: unknown parts' manifest records are
validated, but their elements are neither required nor decoded. Clarify this
exception in section 2, or supply an element in the vector.

**Profile section 3; parent section 6.1, not supplied: `lclabel`.** The precise
label grammar and bounds cannot be recovered from the provided excerpts.
The implementation provisionally uses `[a-z][a-z0-9-]*`, without inventing a
length bound. This is disclosed policy, not a proven implementation of the
missing grammar.

**Parent sections 9.1-9.3 refer to missing section 6.1: rappids.** Only examples,
not the complete identity grammar, were provided. Egg identities provisionally
match `rappid:@<label>/<label>:<64 lowercase hex>`, using the label grammar above.
All available egg identities fit. Complete identity grammar conformance,
including any alternate forms or additional bounds, remains unestablished.

**Parent section 9.1 refers to missing section 7.4: UTC.** `created_utc` receives
a provisional lexical `YYYY-MM-DDTHH:MM:SS.mmmZ` check based on the examples in
section 9.2.1. Calendar validity and any additional section 7.4 constraints are
not established by this check.

**Parent sections 9.1-9.3 refer to missing sections 10 and 13: signatures and
key resolution.** No JWS verification rules, authorized key material, registry
resolution rules, or succession context were supplied. Every non-null egg
signature is explicitly refused, not accepted as verified. Consequently signed
eggs, including the mandatory-signed `invite` and `sealed` variants, cannot be
accepted. The requirement to consume every variant cannot be fully satisfied
from these offline inputs; the unsigned Tidy egg does not exercise this gap.

**Profile section 2: media-type lexical domain.** `<type/subtype>` is given
without a complete grammar or parameter policy. The implementation uses
nonempty ASCII MIME-style tokens separated by one slash, without parameters.
All supplied records fit. Broader media-type interoperability is not proven.

**Profile section 2: literal-tag recognition context.** Exact start tags are
specified and no HTML parser is required, but comment/quoted-source contexts
and alternate closing-tag spellings are not discussed. This reader searches
literal exact start tags and literal `</script>` endings; duplicate exact
start tags for a required element refuse. It does not interpret HTML execution
contexts. Clarification would help prevent browser/reader disagreements.

**ORDER unpack command; profile sections 2 and 7: extraction layout.** The
ORDER does not choose an on-disk layout. Different parts may legitimately carry
identical relative paths, and names are not safe destination identifiers.
The reader therefore uses numeric per-part directories and refuses an existing
destination. This is an explicit local convention, not section 7's distinct
native-format export layout.

## 3. Flags / surprises

**"Refuse a changed byte" cannot mean any byte in the HTML.** Profile sections
1, 2, 4, and 10 make the view non-normative, omit a container address, and require
unknown payloads to be ignored. The tests flip one decoded byte in a known
carried file in each vector; all refuse specifically on fingerprint mismatch.
Changing only the view, or changing ignored unknown-kind payload text, still
verifies by design. Replacing both payload bytes and their declared hashes also
does not prove an original publisher: unsigned hashes establish consistency,
not authenticity.

The unknown-kind vector's absent block is a real written-rule/vector tension,
not evidence that its all-zero declared fingerprint verified. Its output
correctly contains `files: []` and `skipped: true`.

The parent explicitly requires consumers to tolerate arbitrary ZIP version and
attribute fields when shared fields agree. The reader accepts such variation
without interpreting attributes; tests exercise this exception rather than
mistakenly enforcing every producer-only constant.

No hidden reference behavior was used to fill the missing sections. The result
demonstrates independent interoperability with all supplied executable vectors,
not complete profile conformance, installation authorization, publisher trust,
or safety of carried code.
