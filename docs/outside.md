# Reaching outside: GitHub, the web and agent harnesses

While you work locally in SourceControl, you and the agents you run can read
the web, bring in GitHub repositories (all of one or a part), and use
whichever agent program you prefer. This page is the feature plan and the
security design. Asked for by the studio lead, 2026-12-22.

SourceControl's home will be a machine ROMA runs itself, with GitHub as a
source: [design.md](design.md#where-it-runs-direction) says what that asks of
this feature. A shared repository can follow GitHub for everyone today.

Threats: T150 to T189 in [security/threat-model.md](security/threat-model.md).
Research: [security/research/outside.md](security/research/outside.md).

**The host is not "outside".** `sc://` remotes go through `host::Client`, not
the guarded client below: it speaks only `sc/1`, and only to a machine whose
certificate the CA in `SC_HOST_CA` signed ([host.md](host.md)). An agent's
limits here do not cover it; its token's permissions there do.

## Parts
| Part | Gives you | State |
|------|-----------|-------|
| 1. Reach | `sc web fetch`: a page as text. `sc reach`: what agents may reach, and a record of what they did. The guarded HTTPS client under every other part. | Built |
| 2. GitHub | `sc github get`: a whole repository or a part, as files, with where they came from and under which licence. `sc github clone`, `connect`, `pull`: a repository with its history, kept up to date. Look around (`view`, `ls`, `cat`, `search`, `issues`, `prs`). Sign in for private repositories. | Built |
| 3. Agents | `sc agent run`: a task in an isolated workspace, in Claude Code, Codex, Gemini CLI or a program you name, with SourceControl's own tools for the repository, the web and GitHub. `sc agent mcp`: the same tools for any harness that speaks MCP. | Next |
| 4. Screens | The Flutter app shows agent runs, what they reached and where imported files came from. | Planned |

Extras beyond what was asked, and why each earns its place:
- **Origins** (part 2). A game that ships someone's code or art owes them
  their licence terms. Every import records source, exact commit, licence
  text and file hashes, so credits and updates are a command, not a hunt.
- **Update an import** (part 2). Copied code rots. A three-way merge brings
  upstream changes in and keeps local edits.
- **Large files in Git LFS** (part 2). Game repositories keep art there; an
  import that brings pointer files instead of pictures is useless.
- **A record and limits for agents** (part 1). Letting agents out is only
  acceptable if you can see where they went and say where they may go.

Left out, with the reason: a web search of our own (it needs a paid or
scraped service, and every harness brings its own search); posting to GitHub
from an agent (a person's step; see "Open decisions").

## Reading the web
`sc web fetch <url> [--from n] [--chars n] [--raw] [--json]`
- https only. HTML becomes text with headings, lists and links; scripts and
  anything the page hides from a person are dropped. JSON and plain text
  come as they are; a picture or archive is refused.
- At most 8 MiB is read and 40,000 characters shown at once; `--from` gives
  the next part.
- Exit 1 when the address is refused or the site answers with an error
  status, 2 for network trouble.

## GitHub
**Files, without history** (`sc github get SOURCE [FOLDER]`). SOURCE is
`OWNER/NAME`, `OWNER/NAME/PATH` or an address copied from GitHub, for a
whole repository, a folder or one file; `--ref` picks a branch, tag or
commit, `--include`/`--exclude` some of the files (`/docs` is the one at the
top, `docs` any), `--dry-run` shows what
would come. Only the chosen files are downloaded, Git LFS files included.
They become ordinary files here: look, then `sc commit`.
- A file of yours in the way stops it; nothing is written.
- Left out, and listed: symbolic links, submodules, `.env` and key files,
  names some systems cannot hold, `.sc` settings, and files that steer
  agents or editors (`AGENTS.md`, `.claude`, `.vscode`...) unless you ask
  with `--with-agent-files`. The last also counts where the files would go.
- A commit that is not the newest of a branch or tag comes with a warning:
  GitHub shows commits from anyone's copy under the first repository's name.
- It comes in whole or not at all: a write that fails undoes the rest.
- `--force` starts over: files of the import before that you never edited go.

**With history** (`sc github clone REPO`, or `sc github connect REPO` in a
repository you have). `sc github pull` brings in what is new and merges it.
GitHub's branches live here as `github/<branch>` and move with GitHub only:
commits, merges, pushes and imports of yours go on branches of your own. A
first pull into an empty repository makes one, `main` or what GitHub calls
it. It uses [the Git bridge](git-bridge.md), so its rules hold: a secret
anywhere in the history refuses it (then `get` still works), and commits go
back to Git unchanged.
- Files of a public repository are marked public here. Those of a private one
  are private and go to the vault; if its own `.sc-visibility`, or the one
  here, marks its files public, nothing comes in until a person says
  `--as-marked`. A merge that would make them public later asks again.
- A followed repository that turns private stops the pull.
- Files of your own that are private and not committed stop a first pull
  whose rules would make them public; `connect` itself changes no file.
- When GitHub's history was rewritten, `github/<branch>` follows and says so.
  A branch of yours that holds nothing of your own goes along. Otherwise it
  stays until a person says what becomes of the commits GitHub dropped:
  `sc github pull --join` keeps them, `--take-github` goes on from GitHub's
  and keeps yours on a `backup/...` branch. A branch that the rules here
  protect, hold or freeze is not taken back.
- **In a shared repository** (`sc init --bare`) a pull lands GitHub's changes
  on `main` where that needs no judgment, as `sc land` does: not when both
  sides changed a file, GitHub changed a `.sc-` file, a file is not public by
  the rules here, or a new name could be that of a private file. It says why
  and what to do in a clone, and exits 1.
- Branches gone on GitHub, names that cannot be used here and large files
  that came as pointers (Git LFS) are listed.
- An agent does not choose what a repository follows, and does not clone or
  pull files that steer agents and are new here, on any branch; a person
  does. (One that can run commands can fetch them itself: T166.)

**Look around**: `sc github view|ls|cat|search|issues|prs|releases`.

**From the web** (`sc web save URL [PATH] [--license ID]`): one file, such as
a picture or a release archive, with the same record.

### Where things came from
Every import has a small record beside it: `sc-origin.json` in the folder, or
`<file>.sc-origin.json`. It holds the source, the exact commit, the licence
with its text, and each file's hash as it arrived. Commit it.
- `sc origins`: every import, its licence, what you edited since.
- `sc origins check`: exit 1 if a licence needs a person (none found, or one
  with conditions a closed product cannot meet) or files are missing.
- `sc origins update [PATH]`: the newer version, joined with your edits; a
  clash leaves conflict marks and exits 1. A file of yours that never came
  from there stays as it is, with theirs beside it. Says if the licence
  changed. With several imports, one that fails, or whose record is damaged,
  does not stop the others. A file that became a folder at the source, or
  the reverse, is refused: bring it in anew.
- `sc origins credits`: the credits file a product owes, with the licence of
  every part.

Licences are looked for in every folder of the files that came in, and above
them up to the first with a `LICENSE` of its own, whether the licence file
itself was chosen or not. They are recognised by their text,
for common ones only. MIT, BSD, ISC, Zlib, Boost, Apache 2.0, CC0, OFL and
Unlicense count as such only when nothing is left beside their own words, a
name where one belongs, copyright lines and a heading of up to four words;
anything more reads `unknown`, for a person. A term dressed up as a short
name or heading can still pass. What someone
took out of a text is not seen, but for the right to sell in MIT's. The other
Creative Commons licences are known by their name, so terms added to CC-BY are
seen only in the usual phrases. Several licences beside each other, or one for
a part, count by the strictest. The result is a pointer for a person and not
legal advice.

### Signing in
Public repositories need no sign-in, but GitHub allows few requests without
one (60 an hour for looking around; `get` and `clone` do not count).
- `sc github login --gh`: use the sign-in the `gh` program has. Nothing is
  copied; `gh` is asked each time.
- `sc github login --with-token < file`: a token you made on GitHub. A
  fine-grained, read-only one is enough.
- `sc github login`: through the browser, once ROMA has a GitHub App for it
  (below).
- `SC_GITHUB_TOKEN` in the environment wins over all three.

The sign-in is kept in `~/.sc/github.json`, readable by you only. It is sent
to github.com and its API and nowhere else. Agents do not use it unless your
access file says `github account`.

**To turn on browser sign-in** (a person's step, once): on GitHub, under the
organisation's *Settings > Developer settings > GitHub Apps*, make an app with
*Enable Device Flow* on, no webhook, and read-only *Contents*, *Issues*, *Pull
requests* and *Metadata*. Its client id is not a secret: set
`SC_GITHUB_CLIENT_ID` to it. Install the app on the repositories people
should reach.

## What agents may reach
A person is not limited. An agent (`--agent`, `SC_AGENT`, or one started by
`sc agent run`) is held to `~/.sc/access` (`$SC_HOME/access`):
```text
web open                 # off, listed or open
host docs.rs             # opened by `web listed`; *.example.com for subdomains
deny-host ads.example    # never opened
github public            # off, public, or account (also what your sign-in sees)
github-repo ROMAGroup/*  # with `account`: the only repositories it is used for
```
- **Defaults**, with no file: `web open`, `github public`.
- `sc reach` shows the limits in words; `sc reach log` shows what agents
  reached and what was refused, newest first (`--run`, `--refused`, `--json`).
  Every address is there, redirects included, and is written down before the
  request goes out: `sent` with nothing after it means no answer came.
  `refused` always means that nothing was sent to the site (at most its name
  was looked up); a site that sends the agent
  on reads `redirected`, whatever comes of the next address.
- A file with a mistake in it opens nothing.
- **Private files close the open web.** Where an agent can read private
  files, it may only open hosts you listed. That is so when the working
  folder or any commit of this repository holds some, when `SC_VAULT_DIR` and
  a key are set, and, outside a repository, when an `.env` or key file lies
  in the folder or its Git checkout. A page can hold
  text that talks an agent into sending what it can read to the page's
  owner; without private files at hand there is nothing worth sending.
- For the same reason `github account` with `web open` is refused.

## Design
- **One client** (`net.rs`), so no caller can forget a guard: https only,
  certificates checked against the operating system's roots, every address a
  name leads to must be public, the connection goes to the addresses that
  were checked, redirects followed one at a time under the same rules,
  request headers never sent past the first host, limits on size (after
  unpacking), time and redirects.
- **One gate** (`access.rs`, `Outside`): every request for a person or agent
  passes the limits and is recorded. An address that seems to hold a secret
  is refused; one a site redirects to is asked, since download links are
  often signed, and the record leaves the signature out. An agent's request
  that cannot be recorded fails.
- **The limits live with the person, never in a repository.** A cloned
  repository must not be able to widen them.
- **A run's limits lie inside yours.** Both are kept and both are asked, so
  there is no combining to get wrong.
- **Our messages hold no site's words**: only its name, never its path,
  content type or redirect address. The full address of a page stands inside
  the border with its text. Messages about GitHub and imports can hold names
  of files and branches; for an agent they stand inside a border too. `--json`
  has no border: it is for programs, and names are in their own fields.
- **Someone else's words are marked.** Text handed to an agent sits inside a
  border with a random number the text cannot forge, says who wrote it, and
  has no control or invisible characters. This lowers the odds of an agent
  obeying a page; it does not remove them. What does the protecting is what
  the agent can reach and that its work is reviewed.
- **HTTP library:** `ureq` 3 on the `rustls` and `ring` already here, with
  the system's roots from `rustls-native-certs`. Small, blocking, and its
  resolver can be replaced, which the address check needs. `reqwest` pulls
  in far more; our own HTTP code would be one more parser to get wrong.

- **Git moves the files.** The installed `git` fetches from GitHub, held to
  https and the one address, with none of your Git settings but the proxy's,
  no hooks, no helper programs, no redirects and a size limit. The sign-in
  goes to it in the environment, so it is not in the list of programs. Our
  own Git protocol code would be a large new parser of hostile input.
- **Public is proved, not assumed**: a repository counts as public only if it
  answers without your sign-in.
- **No plain copy of private work**: Git's copy of a public repository stays
  in `.sc/local` to make pulls quick; that of a private one is deleted. The
  kept one is not believed, since an agent may be able to write there: its
  settings are written afresh, and if its packs are not exactly those the
  last pull left (their hashes are in `~/.sc/kept`) it is fetched anew.

## Limits, stated plainly
- Tested with a real GitHub for public repositories. Signing in, private
  repositories and Git LFS are tested against a stand-in only.
- An import stopped by `kill -9` or a power cut can leave files missing
  (`sc origins check` names them), and Git's passing copy in the temporary
  folder, also of a private repository. Ctrl-C deletes that copy.
- GitHub only: not GitLab, not GitHub Enterprise on your own server.
- Pull request heads and wikis are not imported.
- The limits bind the tools SourceControl gives an agent. An agent that can
  run commands can do what your account can do: only a sandbox changes that.
- Agent names are self-reported (T56), so an agent that leaves out its name
  is treated as a person when it types commands. `sc agent run` sets it.
- Through a proxy (`HTTPS_PROXY`), the proxy resolves names, so the address
  checked here and the one it connects to can differ, and a name this
  computer cannot resolve is left to the proxy's own rules.
- The record keeps the newest 256 MB, over a million requests. An agent that
  makes more, refused ones included, pushes its oldest out.
- Text hidden by a style sheet, by unusual inline styles or by its colour
  matching the background is shown to the agent. A page nested more than 512
  deep, or built so that reading it would take very long, is cut there, and
  says so.
- Pages built by scripts in the browser come out nearly empty.
- Secrets in addresses are found by pattern; an encoded one passes.

## Open decisions
- May agents post to GitHub (push a branch, open a pull request) from
  SourceControl? Default: no; a person exports with `sc git export`.
