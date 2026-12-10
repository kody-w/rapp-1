# Second reader for sections 6 and 13: report (third pass, `unused`, `found`, `undeclared`)

Written from `SPEC.md`, `reader2.py`, `orientation.txt` and the sample pages only. The writer did not see the
reference implementation, its tests or `vectors.json`. Credit: RapterBox LLC agents (KodySI).

## What `reader2_section13.py` does

- It imports the primitives of `reader2.py` (fingerprint, canonical JSON, path grammar, egg checks). It has its own `verify`.
- Section 2: one manifest element, exactly canonical. For an unknown kind it checks only `kind` and `name`. It looks
  for a repeated tag only for the manifest tag, the orientation tag and the file tags of known parts.
- Section 6: kind `orientation` (1 to 2,500 ASCII octets, no `<`, no carriage return, the exact sentence, element
  equals file, element and part together).
- Section 13: kind `application`, packed and in place: paths, the one `<id>`, the label, `page.json` with four
  members, both site lists, the page fingerprint, the marks, the start tags outside the region, the exact region.
- It reports `page`, `network`, `peers`, `unused`, `in_place`, `found` and `undeclared` for the `application` part.
- `strip(data)` is the removal rule; the CLI `strip` checks first. `application_page(data)` verifies, then returns the page.
- `link` and `replaces` stay unknown (skipped). `KNOWN` = egg, agent, skill, card, legacy, orientation, application.

## Sample pages (observed, this run)

| page | result | kinds | skipped | found | undeclared |
|---|---|---|---|---|---|
| vectors/app-packed.html | pass | application, orientation | 0 | api.example.org, cdn.example.org, docs.example.com, fonts.example.net, live.example.org:8443 | none |
| vectors/hello-v1.html | pass | agent, orientation | 0 | | |
| vectors/hello-v2.html | pass | agent, replaces, orientation | 1 | | |
| vectors/rar-easy-mode.html | pass | skill, orientation | 0 | | |
| vectors/shelf-links-hello.html | pass | agent, link, orientation | 1 | | |
| vectors/tidy.html | pass | egg, agent, card, orientation | 0 | | |
| vectors/unknown-kind.html | pass | skill, orientation, hologram | 1 | | |
| vectors/in-place/body-in-script.html | pass | application, orientation | 0 | none | none |
| vectors/in-place/named-only.html | pass | application, orientation | 0 | tiles.example.org, your-api.example.com | none |
| vectors/in-place/no-body-end.html | pass | application, orientation | 0 | none | none |
| vectors/in-place/outside.html | pass | application, orientation | 0 | same five as app-packed | none |
| vectors/in-place/plain.html | pass | application, orientation | 0 | none | none |

- 12 of 12 pages verify. No page needed a bent rule.
- 5 of 5 in-place pages: `strip` gives exactly the octets of `before/NAME.html`.
- `app-packed.html` and `in-place/outside.html` report the same `page` (`54fa632f3fc9...092358c7`), `network` (four
  sites) and `unused` (`docs.example.com`). `named-only.html`: `network` = `tiles.example.org`, `unused` =
  `your-api.example.com`. The other three in-place pages carry two empty lists; `body-in-script.html` has `peers` true.
- 6 of 6 `application` parts: my `found` list equals `network` plus `unused`. So the rule as I read it gives the
  same list the producer had, on these pages. 12 of 12 carried orientation files equal `orientation.txt`.
- The found rule called directly on 41 short texts: 41 of 41 as I expected from the text.
- Changed copies (temp folder, removed): 133 of 133 behaved as expected: 101 refused, 32 pass on purpose.

## What changed in this pass

1. `page.json` has exactly four members. A file with the old three members is now refused.
2. `unused` has the same checks as `network` (site grammar, 255, port rule, sorted, each once).
3. A site in both lists is refused.
4. New function `found_sites`: the pattern of 13.3 at every start position, `\/` for each slash, the six namespace
   names skipped, host in lowercase, port joined, kept when it is a site and the host holds `.` or is `localhost`.
5. `undeclared` = found sites in neither list. A gap is never a refusal. Checked: a named site in neither list
   verifies and is reported; both forms.
6. No other check changed. Earlier item B4 (the sentence) and B8 (stray file tags, "the difference is meant") are
   closed by the text with no change in the reader.

New copies and their results: namespace name exact = skipped; with more path, with `https`, with a letter, digit
or `-` after it = `www.w3.org` found; with escaped slashes = found (third pass; skipped since the fourth pass, below); `http://localhost:7071` = `localhost:7071`;
`ws://Live.Example.org:8443` = `live.example.org:8443`; port `0` = not found; found `localhost:7071` against a
declared `localhost` = undeclared.

## Fourth pass: section 13.3 changed again (only the found rule)

Changed in the reader (function `found_sites` and its pattern only):
- A place counts only when the character before it is not an ASCII letter or digit.
- The port is all the digits after the colon. A run of more than five digits makes the result not a site; it is dropped.
- A namespace name with every `/` written `\/` is skipped like the plain name.

Re-run in this pass: 12 of 12 sample pages verify with the same `found` lists and empty `undeclared` lists; 5 of 5
strips match; the found rule on 43 short texts gives 43 of 43 as the text says; 21 of 21 changed copies behave as
expected (the seven named refusals, the old three-member `page.json`, a site in both lists, gaps that verify in
both forms, the namespace forms, `return:`, a long port, port against no port). The other 112 copies of the third
pass were not run again; no check they use changed.

Closed by the new text (numbers are the ten findings of the third pass):
1. Before the match: closed in part. `return:` and `xhttp://` are no longer places. Reader changed. See item A below.
2. Escaped namespace name: skipped. Reader changed. See item B below.
3. A port the site rule refuses: "the whole rule"; dropped whole. No change.
4. More than five digits: the port is all the digits, so no site. Reader changed (it reported the first five).
5. A host that ends in `-`: "does not try a shorter host". No change.
6. Every start position; places may overlap. No change.
7. ASCII letter and digit; the end of the text counts as "not". No change.
8. Not UTF-8: becomes U+FFFD, not refused. No change.
9. Exact strings: `a.example:443` and `a.example` are two sites. No change.
10. "The rule cannot see everything": an empty undeclared list is not a pass. No change in the reader.

## Still not enough (the new 13.3 text)

A. **`turn:` and `stun:` as a name in code.** The new rule looks only at letters and digits before the place. So
   `{turn:state.value}`, `,turn:a.b` and `my_turn:a.b` still give a site (`state.value`). I follow the text. Say
   that these finds are meant and go in `unused`, or ask for `//`-free schemes only after a quote or white space.
B. **An escaped namespace name with more escaped path.** After `http:\/\/www.w3.org\/2000\/svg` the next character
   of `\/more` is `\`, which is not in the list (letter, digit, `/`, `_`, `.`, `-`). So the place is skipped. But the
   text also says "the name with more path after it is found like any site". The plain form `.../svg/more` is found;
   the escaped form `...\/svg\/more` is not. I follow the list. Add `\` to the list for the escaped form, or say
   the difference is meant.
C. **How many U+FFFD.** "An octet run that is not UTF-8 becomes U+FFFD": one for the run, or one for each octet? No
   result depends on it today, because U+FFFD is never part of a match. I take what the standard decoder gives.

## Still not enough (earlier items that stand)

- `lclabel`, the path grammar, the egg steps and canonical with its limits are in `rapp/1`, not here. I use reader2's forms.
- Open question 8: I refuse root `manifest.json` in a known kind; the text says the reference reader accepts it.
- `<` in the manifest text of a page that is not in place is accepted; a browser can end the element elsewhere.
- The pointer-only rule (section 12) is not applied: `link` and `replaces` are unknown kinds to this reader.
- The "is the reference text" member has no name; I do not report it.
- `unpack` in place: my `carried` list holds only carried files; the page comes from `application_page`.
- `agent` with no `/`: I take the whole string as the path. Control octets in the orientation text are accepted.
