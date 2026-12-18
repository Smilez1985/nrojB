# Translation state

This repository is English throughout - that is the rule, not a preference. It
started as a copy of the Bjorn fork, and the fork had grown German in its own
parts. The translation is a work item with a progress list, not a claim.

## Done

- `README.md`, `LICENSE` - rewritten for nrojb, Bjorn credited.
- `dnscheck.py`, `tests/test_dnscheck.py` - recursion, DNSSEC (two probes),
  rebinding per range.
- `nsecheck.py`, `tests/test_nsecheck.py` - nmap's safe scripts, SSH algorithms.
- `smbcheck.py`, `tests/test_smbcheck.py` - SMB negotiation, three signing states.
- **File names and identifiers**: `pruefer` -> `checker`, `takt` -> `cadence`,
  `portstand` -> `portstate`, `erklaeren` -> `explain`, `reaktion` -> `reaction`,
  `panelerkennung` -> `paneldetect`, `portgedaechtnis` -> `portmemory`, including
  tests, `tools/` and the web assets.
- **Finding keys**: `ziel` -> `target`, `pruefung` -> `check`, `schwere` ->
  `severity`, `gemessen` -> `measured`, with the measured keys in English too
  (dialect, signing, recursion, dnssec, title, field, subject, status, kex).
  Severities are `high`, `notice`, `ok` everywhere - the web and TLS findings
  used to say `hoch` / `hinweis` and were not counted; they are now. Read by
  `checker`, `report`, `reaction`, the orchestrator log, `findings.js` and
  `findings.html`.
- **E-paper title**: the ancestor's word is drawn into its own plane and mirrored
  (it reads nrojb); counters and status text are untouched.

Convention from those two: a check module offers `probe(host, port, timeout)`
returning a dict and `findings(result)` returning a list of
`{"check", "severity", "text"}` with severities `high`, `notice`, `ok`.

## Open

- `checker.py`, `webcheck.py`, `findings.py`, `report.py`, `reaction.py`,
  `portstate.py`, `parallel.py`, `cadence.py`, `shared.py` - their own German
  texts, identifiers and (in `webcheck.py`) result keys are still German.
- Everything upstream brought: `actions/`, `display.py`, `orchestrator.py`,
  `webapp.py`, `web/` - comments partly French, UI partly German, entry point
  still `Bjorn.py` with class names carrying the old name.
- `blaupause/design.md`, `roadmap.md`, `changelog.md` - English, but still
  written from the fork's point of view ("this fork", "upstream"). Needs the
  nrojb voice.
- `INSTALL.md`, `CONTRIBUTING.md`, `DEVELOPMENT.md`, `SECURITY.md`,
  `CODE_OF_CONDUCT.md` - upstream files, mention Bjorn as if it were this
  project.
