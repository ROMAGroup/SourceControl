# Governance: business control

Who may change what, who must approve it, and evidence that the rules were
kept. Rules live in `.sc-governance` at the repository root. The products
and standards behind each rule are in
[security/research/business-control.md](security/research/business-control.md).

## The file
```text
branch     main release            # protected branches
protect    build/ tools/release/** # changes here need approval on protected branches
owner      src/net/**  bob dana    # owners must approve changes here (also protects)
approver   bob   <public key hex>  # people who may approve, from `sc approver keygen`
approver   dana  <public key hex>
approvals  2                       # approvals needed per protected change (default 1)
agent-deny *       .github/**      # no agent may change CI
agent-deny intern-* src/net/**     # agents named intern-* may not touch the network code
freeze     main  2026-12-20  2027-01-05   # nothing lands on main (UTC days, inclusive)
hold                               # legal hold: no branch may be rewound
check      tests  cargo test --workspace   # must pass before anything lands on a protected branch
runner     ci     <public key hex> # who may sign check results, from `sc runner keygen`
queuer     claude <public key hex> # who may put branches in the landing queue, from `sc queue keygen`; without a line, or with `*`, everyone who can write there
integrity  strict                  # strict (default), review or off: see integrity.md
tests      qa/**                   # extra places that hold tests
holdout    hidden-tests/**         # held-out tests: always run from the protected branch
audit      secrets builtin:secrets # an audit or red team: see audits.md
```
- `.sc-governance` itself must be public: a commit that would store it as a
  private file is refused. Everyone the rules bind can then read them, with
  or without the vault key.
- `check`, `runner`, `integrity`, `tests` and `holdout` are explained in
  [integrity.md](integrity.md). `audit` is explained in [audits.md](audits.md),
  `queuer` in [queue.md](queue.md#who-may-put-a-branch-in-line).
- Globs work as in `.sc-visibility` ([what they
  mean](security/data-placement.md#what-a-pattern-means)). They ignore case,
  so `Build/` cannot dodge a `build/` rule. `**` alone names every file. A
  commit that writes one which could match nothing is refused. One that is in
  a commit already binds what it plainly means: `./build/` is `/build/`, and
  `build\x` and `build//x` are `build/x`. Only one with `..` in it still
  matches nothing: write the path from the root.
- A space ends a glob, so write `?` for a space in a name:
  `protect My?Game/**`. Two words there are two globs, and `sc` cannot know
  that one was meant. A comment needs a space in front of its `#`.
- Of several `owner` lines in one file that match a path, the last decides
  alone. Put `owner **` first and narrower ones after it: written last, it
  takes over every path the others named, and their owners are no longer
  asked. A branch's own file cannot do that to `main`'s owners (below).
- On a protected branch, `.sc-visibility` and `.sc-governance` are always
  protected. Making files public, or loosening a rule, therefore always
  needs a person.
- Rules are read **from the protected branch itself**, never from the
  branch being merged. A branch that deletes a rule still meets the rule.
- **A branch whose commit carries no `.sc-governance` follows `main`'s.**
  Deleting the file, or never having one, does not leave a branch without
  rules: commits, merges, undo, pushes, landings and the shared
  repository all judge it by the rules on `main` (studio lead's decision,
  issue #42).
- **A branch's own `.sc-governance` adds to `main`'s**; it never replaces or
  loosens them (studio lead's decision, issue #44). See the next section.
- `main` itself, and a repository with no `main`, read only their own file.
- A file that does not parse is refused in a commit, and a commit that
  holds one is refused by a push, import, merge, pull, undo and new branch:
  on `main` it would stop every branch. On a branch, start again from the
  commit before it. Where `main` already has one (an `sc` from before this
  rule let it in), nothing on that copy works until `main` is good again:
  `sc pull --take-remote` it from a copy where it is.

## Two files: `main`'s and the branch's own
The strictest wins, line by line. Whatever `main`'s file alone refuses on a
branch, the two together refuse. `Governance::merge` does this, and every
path that judges a change asks for the result (`Repo::branch_rules`).

| Line | The two together |
|------|------------------|
| `branch`, `protect`, `agent-deny`, `freeze`, `hold` | All lines of both. One file can name the branch and the other the path. |
| `approvals` | The higher number. |
| `approver` | Not pooled. What `main` asks for on a branch it protects or freezes needs approvers `main` lists, by the keys `main` lists. What the branch's file asks for needs its own. A person in both files counts for both. A file with no `approver` lines uses the other's, except that a branch cannot supply approvers `main` lacks for a branch `main` guards. |
| `owner` | An owner from each file that names one for the path. |
| `integrity` | The stricter. No line counts as `strict`, as in one file. |
| `check` | All of both, `main`'s first. The same name with another command is another check, and both run. |
| `audit` | The same. The same name and command runs once and blocks at the lower severity, with `main`'s timeout. |
| `runner` | The signer must be in both lists, with the same key. On a branch `main` neither protects nor has frozen today, the branch's own list alone, if it has one. |
| `queuer` | Every file that has such a line must name the key (or say `*`). |
| `tests`, `holdout`, and the scripts `check` and `audit` lines name | Both add findings and protection. On a branch `main` protects, or has frozen today, only `main`'s decide what a replay puts back, what comes from the target branch and what audits skip: `tests src/**` in the other file would test the old code. |
| Protected and frozen at once | The freeze decides what must match the approval: everything, not only the protected paths. So a push asks the approvers of every file that guards the branch about every changed path. |

- A branch `main` protects can only start from a branch `main` protected too,
  not from one that only protects itself.
- An old copy of `main`'s file still binds: a rule `main` has dropped stays on
  a branch until its own copy drops it.
- If `main` changes a runner's key, a branch that lists the old one takes no
  signed result. Take the branch out of `main`'s `branch` lines, or put the
  old key back, while its file is updated.
- A line number in a refusal can be in either file; `main`'s is looked up
  first.

## How work flows
1. **Routine work lands without a person.** Commits and merges that touch
   no protected path go straight in, even on `main`. This is the
   agent-first default from BUILD.md section 6.
2. **Protected work waits for a person.**
   - A commit straight onto a protected branch that touches a protected
     path is refused.
   - The work goes on a branch (`sc switch -c fix-tcp`).
   - A person reviews it (`sc show fix-tcp -p`) and signs:
     `sc approve fix-tcp --into main --as bob --key ~/bob.key --note "read it"`.
   - Then anyone merges it with `sc merge fix-tcp`.
3. **What counts as an approval.**
   - It is signed with a key `.sc-governance` lists for that name.
   - It is for the exact commit being merged, in this repository, into
     the named branch. A later commit needs a new approval.
   - If a merge conflict changes the approved contents of a protected
     file, the approval no longer covers it. Resolve conflicts on the
     branch and get that approved instead.
   - The approver is not the person or agent behind any commit in the
     change.
   - Each owned path needs at least one approval from one of its owners.
   - During a freeze, at least one approval must say `--override-freeze`.
4. **Agents never change the rules.** A commit by an agent that changes
   `.sc-governance` is refused on every branch.
5. **Agents never approve.** Approval keys belong to people, and
   `sc approve` refuses to run as an agent. People create a key with
   `sc approver keygen ~/bob.key --as bob` and never hand it to an agent.
6. **Agent rules and freezes apply to every branch**, and every merge
   re-checks the incoming commits, fast-forwards included.
7. **The rules are always readable.** `.sc-governance` must be public
   (`public .sc-governance` in `.sc-visibility`); a commit that would make
   it private is refused. An old commit that stored it privately still
   stops `undo`, `commit` and `merge` when the vault is not set up: they
   never act as if there were no rules.
8. **Protected history only moves forward.**
   - `sc undo` is refused on protected branches.
   - With `hold`, it is refused on every branch.
   - Merges into a protected branch always create a merge commit, so the
     first-parent history lists every change that landed.
   - A protected branch can only be created from a commit already on a
     protected branch: on its first-parent line, and brought there by a
     move that was judged (the journal shows the branch was protected
     before that move, or was created protected). A branch made protected
     by its own unreviewed commit is not a source until a judged commit
     lands on it (T127).

## A yes to making files public
`.sc-visibility` that lets everyone read what was closed needs a person's yes
(`sc commit --allow-exposure`). The commit carries it, so that nobody is asked
again when the change is merged, pushed or pulled. **A yes lasts as long as what
it opened stays open where it was given.** Closing the path again takes it back,
also for whoever merges the older commit, which knows nothing of the closing.
Where it was given is read from the journal of the repository that takes the
commit in (and of the one that sends it, if it is a directory):
- the branch on which the commit first got there, or one that the person who
  said yes put it on themselves;
- the main line (in a shared repository the branch it was set up with, else
  `main`), if that was closed and took it in while the yes stood. So `main`
  stays open when the branch it came from is closed, and what merges `main`
  asks nobody.

One of these has to be open at that path now. Another branch that took it in is
none of them: it stays open itself, but once the yes is taken back where it was
given, nobody brings it from there to `main` or to a third branch without a
person who agrees. Nor is a branch that somebody else started from the old
commit, one that was open before, or one that was removed (a new one of its name
is another). What others close on branches of their own changes nothing. In
doubt a person is asked once more: they merge, and say yes in that commit. A yes
that is given again, in a new commit after the closing, counts like the first.
A working copy that pulls goes by the commit alone, since the shared repository
has judged it.

Whoever brings somebody else's yes to a shared repository, by a push or a pull
there, is told which commits carry one and whose it is, and the journal there
keeps it: when the commits are new there, and when they change the rules of the
branch.

## Checking it afterwards
- `sc audit` checks the journal. Every branch move and approval is one line
  that carries the hash of the line before it, so an edit, deletion or
  reordering breaks the chain. Record the printed tip hash somewhere else
  (a ticket, a chat): a later audit can then prove nothing before it changed.
- `sc evidence --branch main --since 2026-10-01 --out q4.json` writes JSON
  an auditor can use. It holds:
  - every change that landed and who made it (person, agent, model);
  - the protected paths it touched;
  - each approval, and whether its signature holds;
  - the rule it broke, if any;
  - the audit chain, storage health and the leak scan.
  Private file names appear as `(private file)`. It re-checks everything from history, so a change that skipped the local
  check (for example by someone editing `.sc` by hand) shows up as a
  violation.
  On a branch with its own rules file, a change is a violation if it broke
  that file, or `main`'s as it stood when the change landed, each read alone.
  Until issue #44 was built the own file replaced `main`'s, so older changes
  that skipped `main`'s rules now show. A change that breaks only a rule the
  two files make together (one protects the branch, the other names the path)
  is refused on its way in, but not reported afterwards: history does not
  say whether an older `sc`, which had no such rule, took it. On a clone,
  `main` as it stood goes by commit times, which their authors set.
- `sc rules <path>` says who owns a path, whether changing it needs
  approval, and whether the current agent may change it. It reads the
  path as the file system would, links included; a path outside the
  repository has no rules here, so `sc rules` and `sc why` say so and fail.

## A shared remote enforces the rules
`sc push` sends work to another copy of the repository (a folder on a
shared drive or server: `sc init --bare`). The receiving side applies **its
own** rules to what arrives:
- A branch only moves forward. A push that would drop commits is refused.
- No branch is removed that is protected or frozen, or while a hold is on, and
  no approval changes that: take the `branch` line out first, by the rules for
  changing rules. For the others see
  [design.md](design.md) ("Removing a branch").
- On a protected branch, every change that would land is judged again:
  approvals, check results, freezes. A change that got onto someone's local
  `main` by editing `.sc` by hand is refused at the remote.
- On any frozen branch, protected or not, the remote judges every change
  like one on a protected branch, by the day it arrives: only a merge
  commit of a commit a person approved with `--override-freeze`, holding
  exactly what was approved, by someone who wrote none of it. A frozen
  branch is not created at the remote from new commits; a freeze for it in
  the rules of any branch the remote has, or of the pushed tip, counts
  (the pusher writes the tip's rules, so the remote's own decide too).
  Locally, merging
  into a frozen branch always makes a merge commit.
- Approvals and check results travel with every push, including for a tip
  the remote already has (approved after it was first pushed).
- Unsafe file names in a tree are refused before anything is written, and so
  is a public file with a secret, in any commit the remote does not have yet.
  Only a person can let one in, by name or from a list they read
  ([git-bridge.md](git-bridge.md#keys-that-are-made-up)); the remote's journal
  says who and what. A host lets none in ([host.md](host.md)).
- A file that everyone can read is refused where the rules in the same commit
  say private or `never`, in any commit the remote does not have yet. `sc
  commit` makes no such commit; a changed client can. What a branch there held
  so before goes on, but gets onto no other branch. If a commit's own rules
  cannot be read there (they are private, missing or make no sense), the last
  ones before it that can are used, else those of the main line, but for files
  that a person's yes in that commit names; with no rules at all it is taken,
  since nobody there can tell. To a directory a person can let one in with
  `--allow-exposure`; to a host nobody can. Not refused: a file
  that a commit in the middle of a push shows under rules that were open then,
  as on a branch from before they were closed.
- `sc land` (the remote merges a branch by itself) refuses protected and
  held branches, and runs agent rules and freezes like any merge,
  fast-forwards included. For those, `sc queue` tests and lands branches in
  order, through the same merge and push as anyone ([queue.md](queue.md)).
So the remote is where the rules cannot be skipped by one client. See
"Sync" in [design.md](design.md).

## Limits, honestly
- **Local checks are not enforcement.** Until work goes through a shared
  remote that people cannot write to by hand, every check runs on the client. Someone who edits `.sc` by
  hand can get past them. What they cannot do is forge an approval: they
  have no approver key, and `sc evidence` and `sc audit` show what they did.
- **Agent names are self-reported** (`--agent`, `SC_AGENT`). The server
  stage ties them to TLS client certificates.
- **Nobody sits at a check.** What `sc` starts (checks, audits, the queue's
  runs) counts as the agent's that started it, or as nobody's: `sc` in it does
  nothing that only a person may, also when a person or CI started the check.
  It is told by the variable `SOURCECONTROL_STARTED_FOR`. A check that tries
  what a person does, on a repository of its own, has to take that away.
- **The journal chain detects edits, but not a rewrite of the whole file
  from scratch.** That is why the tip should be recorded outside the
  machine.
