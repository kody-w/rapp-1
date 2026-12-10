# Proposal for the store: a rapplication that is only a page

Status: a proposal for the owner of `kody-w/RAPP_Store`. Nothing here is accepted. This file does not change the
store. It records the one change that `rapp-html/1` section 13 needs from the store, so that the container side
can work today without it.

## The gap

`RAPP_Store/SPEC.md` §2 says `agent` is required, and §6 rule 11 refuses a bundle with no agent and no service
(`E_BARE_AGENT_BELONGS_IN_RAR`). §1 says `singleton/<id>_agent.py`, `index_entry.json` and `README.md` are
required.

The owner ruled on 2026-12-10: an application with no agent is allowed, because the page itself is the
application. 858 of the 1,309 pages in `kody-w/localFirstTools` are of this kind: one page, no agent, no outside
file. Today none of them can pass the store's check.

## The smallest change

1. **§2, `agent`:** required becomes *conditional*: required unless the rapplication is page-only. A page-only
   rapplication has `ui` and has no `agent`, no `service` and no `twin`.
2. **§6 rule 11:** keep `E_NO_UI`. Do not raise `E_BARE_AGENT_BELONGS_IN_RAR` when the manifest is page-only.
   (The rule's reason still holds: a thing with no page is an agent and belongs in RAR. A thing that is only a
   page is the opposite case.)
3. **§1:** for a page-only rapplication, `singleton/` is absent. `index_entry.json` has no `singleton_*` fields.
4. **§2, `category`:** the locked list has no word for a game or a toy. Either add one word (for example
   `games`) or let a page-only rapplication leave `category` out. The owner picks.

Nothing else changes. A rapplication with an agent is checked exactly as today.

## What the container does until then

- `rapp-html/1` section 13 reads the label as the store's `rapp-application/1.0` manifest. It checks `schema`,
  `id`, `name` and `ui` only. It lets `agent` be absent.
- `rapp_html.py export` writes `apps/<id>/manifest.json` and the page at `apps/<id>/<ui>`. It writes no agent, no
  `index_entry.json` and no `README.md`, and says so in `LEFT-OUT.txt`. It invents nothing.
- So a page-only application passes the container check and does not yet pass the store check. That is stated in
  section 13.6, not hidden.

## Not proposed

- No new schema name. `rapp-application/1.0` stays.
- No field for the declared network in the store manifest. It rides in the container's own `page.json`. If the
  store later wants to show it, it can read it from there.
- The 500 KB cap on a UI (§6 rule 9) is not touched here. One of the three pages tried is 7.39 MB; it would need
  its own ruling.
