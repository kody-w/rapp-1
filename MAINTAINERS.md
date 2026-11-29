# Maintainers

Who decides each part of rapp/1, and who checks it stays true. This page is non-normative: the rules live in
[SPEC.md](SPEC.md) and [CONSTITUTION.md](CONSTITUTION.md), and the reasons in [DECISIONS.md](DECISIONS.md).
When they and this page disagree, they win.

Kody Wildfeuer has the final say on everything here. The day-to-day work in each area is done by the
AI maintainer lane, which opens proposals; a proposal merges only when the product owner accepts it and the
repo's checks are green. Critical areas have two owners: a change there needs the human owner, never the lane alone.

| Area | What it covers | Who decides | Who checks it stays true |
|---|---|---|---|
| The spec and its anchor chain (critical) | `SPEC.md`, `anchor/` | Two owners: a change needs the human owner (Kody Wildfeuer) | The chain and materialized-view tests in the `protocol` check |
| Registry and release signing (critical) | `rapp_registry.py`, `rapp_trust.py`, signed registry entries | Two owners: a change needs the human owner (Kody Wildfeuer) | `test_registry_lifecycle` and `trust_conformance.py` in the `protocol` check |
| Conformance vectors | `conformance/`, `conformance.py`, the profile conformance runners | AI maintainer lane (proposals gated by the product owner) | `conformance/make_vectors.py --check` and `conformance.py` |
| The checkers and reference code | `rapp.py`, `rapp_check.py`, `parity_check.py`, `realcheck.py`, `examples/` | AI maintainer lane (proposals gated by the product owner) | The `protocol` check: the repo's own linter, parity and every example run end to end |
| Operational profiles | `protocols/` | AI maintainer lane (proposals gated by the product owner) | The operational profile conformance step |
| Guide, book and site | `index.html`, `guide/`, `book/`, `ietf/`, `llms.txt` | AI maintainer lane (proposals gated by the product owner) | The `docs` check and the front-door revision step |
| Lessons and decisions | `LESSONS.md`, `DECISIONS.md` | AI maintainer lane (proposals gated by the product owner); a new decision row records a ruling by Kody Wildfeuer | Review of each proposal against the four questions in [DECISIONS.md](DECISIONS.md) |
| Estate watch workflows | `.github/workflows/` | AI maintainer lane (proposals gated by the product owner) | The weekly `estate-watch` run, which opens an issue on drift |

A change to this table travels as a proposal like any other.
