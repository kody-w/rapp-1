# Decisions

Why RAPP is shaped the way it is. One row per decision: the date, what was decided, why, and what it replaced.
This page is a record, not a rule book. The rules themselves live in [SPEC.md](SPEC.md) and
[CONSTITUTION.md](CONSTITUTION.md); when they and this page disagree, they win.

Add a row when a decision changes how the three parts (the grail, rapp/1, RAR) are built or governed. Newest first.
Keep each row to what a newcomer, human or AI, needs in order not to undo it by accident.

| Date | Decision | Why | What it replaced |
|---|---|---|---|
| 2026-11-29 | Staging graduates by use. A staging agent moves into production RAR after it has been pulled twice from the staging release. The same rule applies to staging rules headed for rapp/1. | A staging area with no measured way out becomes a second production nobody trusts. Use decides, not a meeting. | Graduation by a ruling that a thing "has won". |
| 2026-11-29 | Nothing leaves staging silently. A staging stack either graduates or is retired and kept, and either way the reason is published in the catalog. | A dropped idea is paid tuition. Kept with its reason, it stops the same thing being rebuilt and the same mistake being made twice. | Staging as a label nothing read, with no way out. |
| 2026-11-29 | Every proposal answers four questions before it is merged: what gap it fills, whether it is in the right layer, whether it lengthens the first hour, and who checks it stays true. | Five designs had been proposed into the standard before anyone used them. Each was sound and each was early. | Merging on green checks alone. |
| 2026-11-29 | The three repos get a regular check-up that only counts (stuck proposals, red checks on a main line, dead pointers). Healing is a separate act: one change, measured again. | Fifteen proposals had sat stuck since August because nothing made anyone look. An examiner who also operates hides their own mistakes. | Fixing things when someone happened to notice. |
| 2026-11-05 | The trinity is three things only: the grail (the Brainstem kernel), rapp/1 (the standard) and RAR (the catalog). Everything else is the distro layer. | A day-old experiment had been written into the standard and had to be pulled back out. | A looser idea of "core". |
| 2026-11-05 | A new thing starts as a RAR stack marked `staging`. Only a proven winner moves down into rapp/1 or the grail. | Packaging formats should compete where a loser costs nothing. | Adding new formats to the standard directly. |
| 2026-11-05 | The grail carries no docs. It is just the Brainstem. Orientation for AIs is canonical here, with a checked copy in RAR. | The kernel must stay small enough to read in one sitting and never change for a document's sake. | Orientation files in the kernel repo. |
| 2026-11-05 | Simplicity is the product: RAPP stays teachable in one hour. An addition a learner would meet must replace something. | The audience is the least technical person in the room. | Adding features because they were possible. |
| 2026-10-20 | Delete by aliasing, never by breaking. A retired name gets a status (alias of X, retiring on a date) and every published address keeps working. | The estate is public; other people's files already point at it. | Renaming and removing in place. |
| 2026-10-20 | Spoken names double a letter: RAPP, DOGG (the public, re-pullable object), GODD (the living object on a device). | The Brainstem ships with a voice; a name has to be unmistakable when said aloud. | DOG and GOD, which collide with everyday words. |
| 2026-10-20 | Changes to rapp/1 travel as a proposal on this repo. | One place to read what changed and why. | Direct edits. |
| 2026-09-29 | The grail is treated like a kernel: it never grows for one use case. A new need is built on top as an agent file, a sidecar that talks only through `/chat` and `/health`, or a distro that pins the kernel. | Everything downstream pulls from it; a change there is a change for everyone. | Adding use cases to the kernel. |
