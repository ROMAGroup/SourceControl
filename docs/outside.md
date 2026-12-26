# Reaching outside: GitHub, the web and agent harnesses

While you work locally in SourceControl, you and the agents you run can read
the web, bring in GitHub repositories (all of one or a part), and use
whichever agent program you prefer. This page is the feature plan and the
security design. Asked for by the studio lead, 2026-12-22.

SourceControl's home will be a machine ROMA runs itself, and GitHub is
only read from: [design.md](design.md#where-it-runs-direction) says what that asks of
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
| 3. Agents | `sc agent run`: a task in an isolated workspace, in Claude Code, Codex, Gemini CLI or a program you name, with every permission ([environment.md](environment.md)) and SourceControl's own tools for the repository, the web and GitHub. `sc agent mcp`: the same tools for any harness that speaks MCP. | Built |
| 4. Screens | The Flutter app shows agent runs, what they reached and where imported files came from. It starts and stops runs, merges their work and updates imports ([app/README.md](../app/README.md)). | Built |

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
scraped service, and every harness brings its own search); sending
anything to GitHub (decided: it is only read from).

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
anywhere in the history refuses it, and commits go back to Git unchanged.
(Made-up keys in tests: a person [answers for them once](git-bridge.md#keys-that-are-made-up).
Or `get` brings the files without the history.)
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
- Rules that a commit on GitHub opens reach `github/main` and wait there: your
  branch keeps its own until a person pulls with `--allow-exposure`.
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

## Agents
`sc agent run "Add a pause menu"` gives an agent a task:
1. It gets its own copy of your current branch (`--from` for another),
   without private files and outside your folder. Your work is not touched,
   and any number can run at once.
2. It works in the harness you pick with `--harness` (and `--model`), with
   SourceControl's tools for the web and GitHub, held to your limits.
   `--web`, `--host` and `--github` give one run less; `--host` means only
   the hosts you name.
3. It builds and tests by itself; `sc` does so again when it stops, and
   sends it back when that fails ([environment.md](environment.md)).
4. When it is done, what it changed is committed under its own name on
   `agent/<run>`. The checks every agent's commit gets apply: no secrets, no
   weakened tests, this repository's rules. So does one more: it may not
   change `.sc-visibility` so that anything becomes less private.
5. You look (`sc diff`) and take it (`sc merge`), or not.

`sc agent list` and `sc agent show RUN` tell what was asked, what it did,
what it reached and what it used. Work that is refused, or cut off at
`--minutes` (240; `0.5` works too) or by `sc agent stop`, is never lost: `show` says where it is,
and `sc status`, `sc diff` and `sc commit` work there. The copy is deleted
only when all of its work is confirmed on its branch in your repository.

- **What is not on the branch is named, and its copy kept**: files that are
  private here, never stored (`.env`, keys, a `never` rule), no plain files
  (links) or named in letters that cannot be stored as they are. `sc agent
  forget` asks for `--force` before it deletes such a copy. Build output is not: `target` and `node_modules` at the top,
  and `.git` or `.sc` folders anywhere, go with the copy.
- **Its programs end with the run**: at its end, at the time limit, on Ctrl-C
  and when `sc` itself is killed. A server it left running is stopped too.
  The time limit is the harness's: saving its work afterwards is not counted.
- A task with a secret in it does not start: a task goes into the history.
  Pass secrets with `--env`.

- It has every permission: it runs commands, builds, tests and changes the
  project's settings. Its commands write in its copy
  and in a cache of the run's own, and see the system and the tools installed
  in your home folder, not your other files, keys or sign-ins. They reach the
  common package registries, GitHub's file hosts (unless `github off`) and the
  hosts you listed; nothing with `--web off`. A compiler in an unusual place:
  `--see FOLDER`; one that writes in its own folder: `--write FOLDER`.
- `--whole-computer` lets its commands reach **all that your account can**:
  every file, your keys, any address. It is on record with the run.
- `--confined` lets it edit the files of its copy and nothing else.
- `--with-private` gives it the private files; then only hosts you listed are
  open to it, and its closing words stay out of the commit message, which is
  not private. The first line of your task is in it all the same.
- Of your environment its commands get most, without what looks like a
  credential (`sc settings`, `inherit`), and the project's variables and
  secrets. `--env NAME` passes on more. Confined, it gets what any program
  needs and its own harness's sign-in.
- `sc` run by it, or by anything it starts, is an agent's and does nothing that
  only a person may (T222). Codex is told to leave that in for its commands;
  it is not started on settings of yours that list which variables to keep
  (`include` in `shell_environment_policy.filters`), unless you say
  `--whole-computer`.

### Harnesses
| Harness | With every permission | `--confined` |
|---|---|---|
| `claude` (Claude Code) | Its commands in its own sandbox: 2.1.341 or newer; Linux (needs `bubblewrap` and `socat`), macOS, WSL. They may take as long as the run | Only the tools for files; no commands |
| `codex` (Codex CLI) | Its commands in its own sandbox, by a permission profile made for the run: 0.138.0 or newer | The same sandbox, without network |
| `gemini` (Gemini CLI) | Only with `--whole-computer` | No commands |
| Your own | As you define it: what the commands it starts itself can reach is up to it | As you define it |

Either way the repository's own harness settings and tool servers are off,
and Gemini CLI refuses a repository with a `.gemini` folder unless you say
`--project-settings`: a repository from elsewhere must not start programs.

The harness's own sandbox holds the commands it starts, set up by `sc` for each run
(`agent/confine.rs`). Those that `sc` starts for it, builds and tests above
all, run in a sandbox of `sc`'s with the same limits
([environment.md](environment.md#the-sandbox)). Where that cannot be done (an older version, native
Windows for Claude Code, a setting of yours that would switch it off) the run
does not start and says why, unless you say `--whole-computer`. An agent that
runs commands may only open hosts you listed in your access file, so that what
a command read has no way out.

Its own web search is on where any site is open and it has no private files;
Codex then searches its maker's stored pages, not live ones. `sc agent harnesses`
shows which are installed. Define another in `~/.sc/harnesses.json`:
```json
{"mine": {"program": "my-agent", "args": ["run", "--model", "{model}", "--mcp", "{mcp_config}"],
          "env": ["MY_AGENT_KEY"], "output": "text"}}
```
The task comes on standard input. `{prompt_file}`, `{workspace}`, `{model}`
and `{mcp_config}` (in the common `mcpServers` form) are filled in; `output`
is `text`, or `claude`, `codex` or `gemini` for a program that prints events
like theirs. `"commands": false` says that its agent runs none, so the open web
stays open to it. This file is yours: a repository cannot define a harness. In
`env`, SourceControl's own variables (`SC_...`) are refused.

### A harness you use yourself
`sc agent connect claude` (or `codex`, `gemini`; `--print` only shows the
command) adds the same tools to the program you already work in. They act as
an agent there too, so your limits and the record apply. Any program that
speaks MCP can start them: `sc --agent NAME agent mcp`. What its commands can
reach is up to its own settings. The tools run no program for it: a commit
that ends a merge, which runs the project's checks, is yours to make. In Codex,
whose commands have no network, they open only hosts you listed.

It has a shell already, with its own rules and questions, where `sc test` and
`sc exec` work too. The tools that run commands and change settings
([environment.md](environment.md)) would go around those, so they come only
with `sc agent connect claude --commands`. What they run is in the same
sandbox, in your own folder and without its `.sc` and `.git`, unless you add
`--whole-computer`.

## What agents may reach
A person is not limited. An agent (`--agent`, `SC_AGENT`, or one started by
`sc agent run`) is held to `~/.sc/access` (`$SC_HOME/access`):
```text
web open                 # off, listed or open
host docs.rs             # opened by `web listed`; *.example.com for subdomains
deny-host ads.example    # never opened
deny-ip 203.0.113.7      # nor any name that leads to this address
deny-ip own              # nor to one that this computer has at that moment
github public            # off, public, or account (also what your sign-in sees)
github-repo ROMAGroup/*  # with `account`: the only repositories it is used for
```
- **Defaults**, with no file: `web open`, `github public`.
- `sc reach` shows the limits in words, and what is closed to agents'
  commands by name ([environment.md](environment.md#on-a-shared-computer)); `sc reach log` shows what agents
  reached and what was refused, newest first (`--run`, `--refused`, `--json`).
  Every address is there, redirects included, and is written down before the
  request goes out: `sent` with nothing after it means no answer came.
  `refused` always means that nothing was sent to the site (at most its name
  was looked up); a site that sends the agent
  on reads `redirected`, whatever comes of the next address.
- A file with a mistake in it opens nothing.
- **Private files close the open web.** Where an agent can read private
  files, it may only open hosts you listed. That is so in a run that can run
  commands or was given private files, in Codex, when the working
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
  in `~/.sc/kept` to make pulls quick, one per project; that of a private one
  is deleted. It is not in the project, where an agent can write (T221), and
  an older one there is removed. The kept one is not believed either: its
  settings are written afresh, and if its packs are not exactly those the
  last pull left (their hashes are in `~/.sc/kept`) it is fetched anew.

- **A copy, not your folder.** An agent works where the private files are
  not, so nothing has to stop it from reading them.
- **Nothing the agent writes is read as repository data.** The clone its
  work is committed from sits beside its folder (`~/.sc/agents/<run>/repo`
  and `/work`), and only plain working files are taken from the folder.
  With every permission it also gets a `.sc` to look things up with;
  that one is a copy and is deleted unread. Before, `sc` trusted that `.sc`,
  so a file an agent wrote there could pick the branch, skip the rules or
  make `sc` run a program outside the harness's sandbox.
- **The grant sits outside the copy** too; its tools hold its limits from
  their start and check on every call that the run still goes on.
- **The agent does not commit.** `sc` does, once, after it stops: one place
  to check, and no version control for it to learn. If it commits in its copy
  anyway, its files are taken and its commits are not.
- **Everything ends together** (`running.rs`). The harness leads its own
  process group; on Linux its programs are also known by a variable in their
  environment. A second, tiny `sc` waits on a pipe and ends them when the
  first one dies, which no code in the first could do after `kill -9`.
- **Loosening what is private needs a person who can see it.** An agent's
  run may only add stricter rules, and so may any commit of an agent. Where
  there are private files and no vault, a person needs `--allow-exposure`. A
  merge, or the next commit after a pull, asks before a private file becomes
  public, and before a new `never` rule stops storing one.
- **What is not seen is not deleted.** Without the vault, a merge, switch or
  pull that would bring other private files stops and asks for it.
- **MCP by hand**: the few messages needed are about 100 lines; an MCP
  library would bring an async runtime and a web server.

## Limits, stated plainly
- Harnesses, as tested: Claude Code 2.1.355 starts, connects and gets the
  tools, but no model has run in it here. Codex and Gemini CLI follow their
  published options and are tested against stand-ins only. A whole task was
  done by a real agent through a harness defined in `harnesses.json`.
- **Not proven yet: do not rely on it.** That a command of an agent cannot
  read your keys or send them out rests on settings `sc` writes for Claude
  Code and Codex, and neither has run with them here. `cargo xtask limits
  claude` (or `codex`), on a computer where it is signed in, tries it with
  made-up secrets and says `PASS`, `FAIL` or `NOT RUN` for each limit. On
  Windows itself it says `REFUSED`: `sc` started nothing, and no limit was
  tried. The sandbox of `sc`'s own commands is tried by every test run on
  Linux (`tests/boxed.rs`).
- On Windows itself Claude Code has no sandbox, so it gets no commands there
  without `--whole-computer`: use WSL. Codex brings a sandbox for Windows,
  not tried either.
- `sc agent connect` limits SourceControl's tools only. What a harness you
  use yourself may do on its own stays as you set it.
- What keeps an agent's commands from your files is the harness's sandbox,
  set up by its published settings. `sc` checks the version and refuses
  settings of yours that it knows would undo it; it cannot see whether the
  sandbox holds. The makers themselves do not call it a wall against a hostile
  program: for one, use another account, a container or another computer.
  With `--confined`, Claude Code runs no commands at all.
- In reach of a command all the same: what the system lets everybody read,
  other drives on Windows, the temporary folder, and package registries as a way out for the public
  files of the copy.
- A copy costs disk: the whole history of its branch, twice where the agent
  has every permission. `sc agent forget` removes what is left of a run. Files
  it writes and what it prints as errors have no limit.
- With `--whole-computer`, or in a harness of your own, an agent can do what
  your account can: change your repository directly, edit its own run's
  records, or forge what `sc` keeps in `~/.sc`. With commands it can leave its process group
  and clear its environment so that it outlives the run. On macOS leaving
  the group is enough, and on Windows asking to be started outside the run's
  job. Only a sandbox changes that.
- A run whose `sc` and guard were both killed may go on working. It then
  reads as stopped, `forget` refuses it (not on Windows), and its copy still
  holds the `.sc` the agent made: delete that before you use `sc` in there.
- The rule about `.sc-visibility` compares the rules, not every path, so it
  also refuses some changes that would open nothing, such as a `public` rule
  for a folder that is public already.
- Tested with a real GitHub for public repositories. Signing in, private
  repositories and Git LFS are tested against a stand-in only.
- An import stopped by `kill -9` or a power cut can leave files missing
  (`sc origins check` names them), and Git's passing copy in the temporary
  folder, also of a private repository. Ctrl-C deletes that copy.
- GitHub only: not GitLab, not GitHub Enterprise on your own server.
- Pull request heads and wikis are not imported.
- The limits bind the tools SourceControl gives an agent. What its commands
  can do is up to the sandbox they run in, and with `--whole-computer` that
  is what your account can do.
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
None. Decided by the studio lead, 2026-12-23: GitHub is only read from. No
project has its home there, and neither `sc` nor an agent's tools send
anything to it (a test watches every request). To hand work to somebody who
uses Git, `sc git export` writes a Git repository into a folder.
