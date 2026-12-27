# Agent runs on another computer, through a host

From any computer, start an agent whose copy, commands and builds are on a
computer of the studio's. The way there is your sign-in to a host
([host.md](host.md)): no SSH, no account on that computer. The agent program
itself (Claude Code, Codex, any that speaks MCP) stays where you are.

```sh
cd game
sc agent open --on studio "Make the tests pass"    # answers with the run's number and what to tell the agent
sc agent mcp --on studio --run 7                   # what the agent's program starts for its tools
sc agent list --on studio
sc agent show --on studio 7
sc agent show --on studio 7 --transcript           # what was asked of its tools and what they answered
sc agent stop --on studio 7                        # its work so far goes to its branch; --discard: nowhere
```
The run's work arrives on a branch of its own, `agent/<name>-r7`, as with
`sc agent open` on one computer
([environment.md](environment.md#a-harness-on-another-computer)): look at it,
then merge or land it.

```json
{"mcpServers": {"sourcecontrol": {"command": "sc", "args": ["agent", "mcp", "--on", "studio", "--run", "7"]}}}
```

## Who does what
| Part | Does | Never |
|---|---|---|
| The host (`sc-host`) | keeps the list of runs, decides who may, passes messages on | runs a program |
| A runner (`sc agent runner work studio`) | takes runs, passes messages on, ends what takes too much | takes a connection (it signs in to the host like everyone, from the inside out), or opens anything of a repository |
| The programs of one run, which it starts | fetch the branch; run the tools and commands; take the branch home | see the runner's sign-in or another run |
| `sc agent ... --on studio` | passes your agent's tool calls there | holds anything of the run, or believes what it hears |

The host has every token, the database and the CA's key, so it starts nothing
that somebody sent. The runner has none of these, and it is best on a computer
or a virtual machine of its own: a sandbox shares the kernel with its computer.

**A run has a pass of its own.** With each run the host hands out a new one,
and keeps its hash. It is good for reading that repository's public files and
moving that run's one branch, and ends with the run. The two programs that
speak to the host have it, one before the agent works and one after all of the
run has ended; the one between, which has the tools, has nothing. All three run
where the runner's `~/.sc` cannot be seen. Its own sign-in is good for taking
runs and nothing else.

**What that leaves open.** The programs of a run are the same user as the
runner. One that gets out of its sandbox (through a fault in it, or in `sc`)
still can't read the runner's sign-in, and it can write nothing but its run's
folder. But it can read what else that user can, end other runs' programs, use
its network, and speak to services of that computer that this user may use. So
that user should have nothing but its `~/.sc`. Set up as below, that is so.
Started by hand in your own account, it is not: use that to try things. And what
gets out through the kernel has everything on that computer.

**As root nothing of this is sure.** Root can change how the system works
(`/proc/sys`) with no other right, and have it start a program outside all of
this. So the runner refuses to be root; `as-root yes` is for trying it in a
container that holds nothing else.

## Who may
Nobody, until the host's owner says so, on the host itself. No request over the
network can change any of it.
```sh
sc-host runner add box1            # an account that can only take runs, and its invite. --only game: runs of that one
sc-host runs allow ada game        # she may start 2 at once there; --at-once 4
sc-host runs forbid ada game       # ends hers
sc-host runs off                   # nobody may, and all end
sc-host runs list
```
- **To start one** a person must be allowed, have `push` there, and be signed in
  with a token that is not limited (`--only`). An agent's account may only when
  the owner allowed that account by name.
- **A run is always an agent of whoever started it**, by the host's word: both
  names are in each commit. What only a person does it can't, and nothing is
  merged for it.
- **Whoever owns a runner** sees the code of every repository it works for, and
  could change what a run brings back: let only people you trust with these run
  one, and limit it with `--only`.
- **Whoever has a sign-in** of somebody who may start runs can start them, until
  it is ended (`sc host revoke`). They get a sandbox and that repository.
- **Only who started a run** speaks to it, looks at it and ends it, as long as
  they may read the repository; an agent, its own runs. A second harness is
  told that another one works there, and so is the first once the second said
  something: one at a time.
- **One runner for each name.** Another one with the same sign-in gets nothing
  while the first is there: no run, no word of one that goes on, and it can't
  end any. The host's log and record say so (`runner.twice`): somebody has a
  copy of it.

## What a run gets
- **Only the sandbox** ([environment.md](environment.md#the-sandbox)). There is
  no way past it from elsewhere: `--whole-computer`, `--see` and `--write` are
  refused, and without a sandbox that works the runner does not start.
- **No private files, no secrets,** and none of the runner's variables. (Whoever
  may start a run could have any secret it gets: their code would send it on.)
- **The network** that the runner's owner allows, and less if the run was asked
  for with less (`--web`, `--host`, `--github`). The rules are those of every
  agent ([outside.md](outside.md#what-agents-may-reach)), in
  `~/.sc/runner-access/HOST/REPOSITORY` on the runner for one repository, or
  else in `~/.sc/access`: open a host for the one that needs it. Commands reach
  package registries and the hosts listed there. A registry is a way out, too:
  where a project's code must not leave, write `web off`. Nothing leads to the
  runner, its network, or an address of the host, whatever name it has, also when
  the runner's address changes meanwhile. GitHub
  is seen as a stranger sees it.
- **A fresh copy and folders of its own**, gone when it ends.
- **Language servers** ([language.md](language.md)) that the runner's owner
  named, with `language rust-analyzer` in `~/.sc/runner`; at first none. A
  server runs parts of the project, and here nobody is there to say yes to one:
  that line is the yes, for the runs of every repository. It works in the run's
  sandbox, takes from the same memory and processes, has no network, and ends
  before the work is built, tested and committed. The program is the one on the
  runner's PATH, never one of the project's.
- **Debugging** ([debug.md](debug.md)), where the runner's owner wrote
  `debug yes`; at first it is off. The debugger, the one on the runner, and the
  program are held as the run's commands are, and end with them. A debugger is
  shown the folders around it as well, so this and `sees-sign-in` do not go
  together.

**What your agent hears** from there is what tools answered, marked as others'
words. What tools there are and what it is told first comes from the `sc` on
your computer, and a request from there is thrown away: your agent may do more
on your computer than a stranger's text should be able to ask for.

The runner's owner sets the rest in `~/.sc/runner`. Whoever starts a run can
only ask for less time (`--minutes`).
| Line | Usual | |
|---|---|---|
| `at-once` | 4 | runs at the same time |
| `minutes` | 240 | longest one |
| `memory-gb` | 4 | all its programs together; no swap |
| `processes` | 1000 | with threads |
| `disk-gb` | 10 | its folder, looked at every 15 seconds; a file counts as 4 KB at least |
| `free-gb` | 5 | what stays free on the disk; looked at every second |
| `keep-days` | 7 | how long work stays that is on no branch (below) |
| `language NAME...` | none | language servers that runs may start; counts from the next run on, the lines above from the runner's next start |
| `debug yes` | no | runs may debug programs; counts from the next run on |
| `without-limits yes` | | go on where memory and processes can't be limited. What a run started still ends with it |
| `as-root yes` | | go on as root, to try it in a container with nothing else in it: a program that gets out of its sandbox could then get at the runner's sign-in |
| `sees-sign-in yes` | | go on where a sandbox can't be made in another one: then the programs that handle a repository could read the runner's sign-in |
| `beside-host PLACE` | | a host is on this computer, with data, copies or keys in PLACE (a line each) |

The host lets 20 wait and 32 work, and keeps one message and one answer of 400
KB for each in memory: 26 MB at most.

## When it ends
| | Its work |
|---|---|
| the agent calls `finish` and the project's build and tests pass | on its branch |
| `sc agent stop`, its time is up, the runner is stopped, or its harness said nothing for 30 minutes (`sc agent mcp` says that it is there as long as it runs) | on its branch as it is, not judged |
| `--discard`, or it took too much of the disk | gone |
| its person is switched off, loses the right or the sign-in it was started with, or the runner's is ended | kept on the runner |
| the runner was killed, heard nothing from the host for two minutes, or its push was refused | kept on the runner |

First all that it started ends, then its work is taken home: nothing changes
that meanwhile. (A sign-in that is renewed or runs out ends no run.)

**When a right is taken away,** the run's pass is good for nothing from that
moment. A push that was under way is asked again where its branch would move,
while nobody can change rights: it lands before that or not at all. (Only a
host whose disk stands still for over 5 seconds at that very moment may still let
one push land.) What was
done is not shown to the person any more either. The runner's owner has it,
with `sc agent runner kept` there: 50 of them, for `keep-days`, and the oldest
go first when the disk gets full. The files are in each one's folder
`in`, at `home/agents/*/work`: a stranger's, so look at them as such.

**When the line breaks,** both sides go on asking. Messages have numbers: each is
done once, and answered again if the answer got lost. The host can be started
anew in the middle. It keeps messages in memory only; 400 KB is the longest.

**On record** (`sc-host log show`): who asked for a run and from where, also
when it was refused; which runner took it, when and why it ended; every change
to who may. Not what a run was told or did: that is its transcript.

**Its transcript** (`--transcript`, with `--json` a line for each) has each tool
that was used, when, with what, and how the answer begins: 2,000 letters of a
text, 1 MB in all. The runner sends it on after each tool, also of a run that is
thrown away. Secrets are hidden as in all else; what the agent makes a secret
with `env_set` was on the host until then. A save that was written wrongly is
left out whole. It is there for whoever may see the
run, for 30 days after it ends, of each account's 50 newest runs. It lies in the
host's database, so whoever runs the host can read it, and it is in the host's
backups as long as those are kept.

## Set up a runner
Linux with systemd, best on a computer or VM that holds nothing else. It needs
`bubblewrap`, and what the projects need to build. On the host: `runner add`,
`invite` as above. On the runner:
```sh
sudo install -m 755 target/release/sc /usr/local/bin/
sudo useradd --system --create-home --home-dir /var/lib/sc-runner --shell /usr/sbin/nologin sc-runner
sudo cp crates/sc/deploy/sc-runner@.service /etc/systemd/system/
there() { sudo -u sc-runner env HOME=/var/lib/sc-runner sc "$@"; }
there host join -                          # paste the invite
there agent runner check                   # what is missing. Limits of memory: only the service has them
sudo systemctl enable --now sc-runner@studio   # the name of the host
journalctl -u sc-runner@studio -f
```
It has to make a sandbox in a sandbox, to hide its sign-in. Where the system
forbids that, `runner check` says so. Ubuntu does, with AppArmor. This allows it
to the runner's service and to nobody else on that computer:
```sh
sudo install -m 644 crates/sc/deploy/sc-runner.apparmor /etc/apparmor.d/sc-runner
sudo apparmor_parser -r /etc/apparmor.d/sc-runner
sudo systemctl restart sc-runner@studio
```
Only the service can tell whether it helped, so look at its log. (`runner check`
from a shell is one of the others, and still says no.) To undo it:
```sh
sudo apparmor_parser -R /etc/apparmor.d/sc-runner
sudo rm /etc/apparmor.d/sc-runner
```
How: the service has `bubblewrap` under a name of its own, which is there for no
one else, and the profile is for that name. Ubuntu's own profile stays on. Tried
on Ubuntu 24.04 and 26.04 (2026-12-26), with whole runs. On a computer that also
runs a host it is still more of the kernel to attack for whatever gets out of a
run, beside everybody's data: give the runner a computer or VM of its own.

**Beside a host** only if there is no other computer, since whatever gets out of
a sandbox is then beside everybody's data. The runner does not start there
unless `beside-host` names each place with the host's data, copies and keys. It
then tries to read them, and to become root (`sudo`, Docker and the like), and
stops if it can. Its `~/.sc/runner-runs` has to be on another file system than
these places, so that no run can fill the host's disk.

| Check | See |
|---|---|
| `sc agent open --on studio "say hello"`, then `sc agent tool --on studio --run N run '{"command": "id; ls /"}'` | it answers; the sandbox's own user and folders |
| the same with `perl -e '$x = "a" x 9_000_000_000'` | that ends; the run goes on |
| `sc-host runs off` while it works | the run is over at once, and `systemctl status sc-runner@studio` shows no program of it |
| restart the runner's computer | it takes runs again by itself |

## Not done yet
- Secrets for a run. Its owner would name the secret, the host, the repository
  and the people. But the runner has only the host's word for who started a run,
  and gets every command of it through the host; and the code is the branch's,
  whose `setup` runs before anybody looked at it. So whoever runs the host, and
  whoever can push to the branch that a named person starts from, could have the
  secret as well, and nothing on the runner can keep it from them. It takes
  commands that the person's own computer signs, or a runner that uses the
  secret itself and never gives it to the run.
- Private files for a run.
- Runners on macOS and Windows: there is no sandbox there.
- Build output kept between runs: each starts cold.
