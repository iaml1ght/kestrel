# Attribution and licensing

This bundle mixes three kinds of material. Each file records which one it is in its
frontmatter, so attribution travels with the content.

## 1. Code and original text — Apache-2.0

`kestrel/` (CLI, analyzers, gates, installer), `tools/`, `tests/`, and the
hand-written skills under `skills/core`, `skills/mobile`, `skills/desktop`,
`skills/reporting/writing-the-report`.

Copyright the Kestrel contributors. Licensed under Apache-2.0 — see `LICENSE`.

## 2. The Kestrel/Strix knowledge tree — Apache-2.0

Skills under `skills/vulnerabilities`, `skills/technologies`, `skills/frameworks`,
`skills/protocols`, `skills/cloud`, `skills/reconnaissance`, `skills/tooling`,
`skills/supply-chain`, `skills/code-audit`, `skills/api` marked
`generated_by: tools/build_skills.py` are adapted from the Strix skill tree,
Apache-2.0. The upstream tree is vendored at `vendor/strix-skills/` so this bundle
can be rebuilt without a checkout of the (archived) Strix/Kestrel application.

Changes: frontmatter regenerated for routing, a proof gate appended, headings and
body otherwise preserved. `upstream:` records the original path.

## 3. The trap app — MIT, Claude-BugHunter

`vendor/claude-bughunter/eval/fp_app.py` and `fp_cases.json` are copied unmodified
from Claude-BugHunter's `eval/` directory (MIT). `kestrel/bench.py` is original: it
drives the traps and scores Kestrel packets against them. The upstream NOTICE and
licenses are kept beside the copy at `vendor/claude-bughunter/`.

## 4. Claude-BugHunter — CC BY 4.0

Skills marked `generated_by: tools/import_cbh.py` under
`skills/vulnerabilities/hunt-*`, `skills/protocols`, `skills/frameworks`,
`skills/cloud`, `skills/identity`, `skills/infrastructure`, `skills/mobile`,
`skills/web3`, `skills/reconnaissance`, `skills/core` (imported ones) and
`skills/technologies/hunt-sharepoint` are adapted from:

> **Claude-BugHunter** — © 2026 Sachin Sharma
> https://github.com/elementalsouls/Claude-BugHunter
> Skill content licensed CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/);
> code in that repository is MIT.

The upstream `skills/` tree is vendored at `vendor/claude-bughunter/` together with
its `LICENSE`, `LICENSE-CONTENT`, and `NOTICE`, so this bundle can be rebuilt
offline. The vendored copy is unmodified.

Changes made for this bundle (`modified:` in each file's frontmatter):

* frontmatter regenerated (`name`, `description`, `triggers`, `platform`, `license`,
  `sources`, `upstream`, `modified`) so the file can be routed and gated;
* a **proof gate** section appended at the end of the body;
* the body text itself is **unchanged**, including its own wording and examples.

No endorsement by the original author is implied. If you redistribute this bundle,
keep this file and the per-file `sources` / `upstream` / `license` fields.

## Community references inside imported skills

Some imported skills mention third-party tools, wordlists, or community skill packs
(SecLists, jhaddix, ffuf, dalfox, ghauri, trufflehog, and similar). Those are
references, not redistributed content, and they keep their own licenses.
