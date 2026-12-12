# UI skills: vetting record

The studio lead asked for two third-party agent skills for SourceControl's UI. This
page records what they are, what was checked, and the decision. Re-vet when
pinning a newer commit.

## impeccable: used
- Source: https://github.com/pbakaus/impeccable, vetted at commit
  `e2da0608df42e8072da289886c361542ddd70790` (skill version 4.13.0).
- Licence: Apache-2.0. Not vendored into this repo; agents load it from their
  own skill install.
- What it is: one skill with 24 commands for designing, reviewing and
  hardening interfaces. It has an explicit **Operate** mode for app UI and
  tools, which is what SourceControl is.
- Code that runs on its own:
  - `scripts/impeccable` (and `.cmd` on Windows) is a launcher that
    **downloads a native binary** from the project's GitHub releases on first
    use and runs it. It checks the download against SHA-256 digests in
    `engine-checksums.txt`. Those digests come from the same repository as the
    binary, so they catch a corrupted download, not a compromised publisher.
  - The launcher also runs any `impeccable` already on `PATH`, or whatever
    `IMPECCABLE_BIN` points to.
  - Its plugin and `.claude/settings.json` install **hooks** that run the
    binary on session start, after every Edit/Write, and on stop.
  - `scripts/live-browser*.js` inject a picker into a page in a browser for
    the `live` command.
- How we use it: **as instructions only.** Read `SKILL.md` and its
  `reference/` playbooks. Do not install its hooks in a SourceControl
  checkout, and do not run its launcher with secrets in the environment. If
  someone wants the detector, run it in a throwaway container on the built
  HTML only.

## taste-skill: not used
- Source: https://github.com/leonxlnx/taste-skill, vetted at commit
  `952435f63acece7d2fcb4b4d3c1786c1c43603e0` (2.5.1). Licence MIT.
- What it is: a skill for **marketing and company websites** (hero sections,
  photographs, one section per screen, shader effects). Its own house rules
  conflict with a working tool's screen.
- Code that runs on its own: its `SKILL.md` declares a `Stop` hook that runs
  `node scripts/gate.mjs` (up to 600 s) from several possible locations,
  including the home directory; its scripts start a headless browser, a local
  web server, and fetch icons from a CDN.
- Decision: dropped. The studio lead said to stop using it if it is only for websites
  (Dashboard thread, 2026-12-02). SourceControl has no marketing site.
