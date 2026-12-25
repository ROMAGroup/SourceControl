# Research: keys and vaults in the app

2026-12-25. How can a person make a key, back it up, and decide who opens the
private files in the app, as safely as with `sc private`? How to use it:
[private-files.md](../../private-files.md#keys-and-backups).

## In short
The app never holds a secret. `sc` makes, reads and writes every key; the app
gives it a place on the disk and gets back facts. Each new step is a small
addition to `sc private`, on what is there (`Vault`, `ring`,
`Remote::share`...). No new cryptography, format, network path or package.

## What a person does, and what runs
| In the app | `sc` | New in `sc` |
|---|---|---|
| see how things stand | `private status --json` | yes: reads only this computer; `--fetch` asks the host as a pull does, without touching a branch |
| make a key and vault | `private setup --recovery-out FILE` | refusals and a proof, below |
| start again, both keys lost | `private setup --put-aside` | yes: renames the old vault and key, deletes nothing |
| new recovery key | `private recovery --out FILE` | yes: `Vault::set_key(Recovery)`, so the old one stops working |
| test a recovery key | `private recovery --check FILE` | yes: opens the vault with it, changes nothing |
| back up the vault | `private backup --to FOLDER` | yes: copies the encrypted files under the vault's lock, then opens the copy |
| everyday key or computer lost | `private recover --recovery-key FILE [--from BACKUP]` | yes: `sc vault recover` cannot do it for the vault in `~/.sc`, because without its key it does not find that vault |
| let in, take out, accept | `private share`, `remove`, `accept` | `--look` (says what would happen, does nothing), `--instead-of`, `--json` |

`status` tells: whether there is a vault and which part of it is missing or
does not open; whether it is one named by the environment; the public key
line; whether a recovery key is set; for this repository the members, each
one's public key, on whose word they are there, doubts, and the last changes;
whether a person or an agent asks.

## Rules
**1. A secret key never leaves `sc`.**
- No `sc private` command prints one, with `--json` or in an error. A test
  runs them all, failures too, and looks for the prefixes and for the hex of
  every key made.
- The app passes paths, names and public keys, never a key's text. It has no
  box for a secret and never opens a key file. So none can reach the screen,
  the state dump, the event lines or a crash report.
- `sc vault get`, `put` and `rm` all refuse the names that `sc` keeps for
  itself: a person's key, repositories' keys, private contents (T387). The
  test of this rule asks each such name.
- Somebody may paste a secret key into one of the boxes. Each text is tidied
  first: spaces, line breaks and characters nobody sees are taken out, and a
  label before the key does not matter. If then one of the four secret
  prefixes is anywhere in it, or 64 hex characters that are no part of a
  person's key, the box is emptied at once and the text goes nowhere. The app
  says that it was a secret key and must go to nobody. What is typed in these
  boxes is never in the dump, only that something is.
- The clipboard is written by one button, "Copy my key", which copies the
  public line. The app never copies anything else and never reads the
  clipboard by itself.

**2. Who can read is a person's decision.**
- `sc` refuses every command above but `status` when an agent runs it (as T374
  does today; the new ones too).
- The app asks `sc` who it is running for. For an agent (`SC_AGENT`, started
  by `sc`), or with `--agent`, these buttons are off, the dump lists them with
  `"person_only": true` and `enabled: false`, and calling the model directly
  does nothing. With `--agent` the app also passes `--agent` to `sc private`,
  so that `sc` refuses even if the app has a bug. An agent still reads the
  members and the state.
- The app opens no port, keeps nothing unlocked and has no program in the
  background: each step starts one `sc`, which opens the vault, does it and
  ends.
- Each step that changes a key or who can read takes two presses, against a slip of the hand (this
  stops no program): the first shows what will happen, in names; the second,
  not within 0.7 seconds, does it. Changing any box takes the question back.
- **What this does not stop:** a program that runs as the person, is not
  marked as an agent, and presses buttons on their desktop. For `sc` that
  program is the person already (T56), and it can read the key file. Hiding
  the buttons from screen readers would slow it down a little, and take the
  screen from people who need one.

**3. The step done is the step shown.**
- Before asking, the app gets `--look` from `sc`: who comes in or goes out,
  who would go along because they are there on that person's word, and whose
  key would be replaced. The app works none of this out itself.
- `--instead-of KEY|nobody` goes with the act: "only if that name has this key
  now". `sc` checks it on the newest list, inside the change, at each of its
  tries. So a name that means another key by now is refused, while somebody
  who keeps changing the list cannot stop their own removal.
- Those who would go along: each is named with their key, and goes too unless
  the person keeps them.
- A new person's key is confirmed outside the app: the question before letting
  somebody in, or accepting them, shows the key whole, in groups, and its yes
  says "bob told me this key". The app never fills in a key that the host or a
  repository brought. When a list waits from somebody not accepted yet, it
  says so and asks for the key they told you, without showing the one that
  came. `sc private share` and `accept` say the same where a name gets another
  key.

**4. A backup is proven, or it is not called one.**
- After writing a recovery key, `sc` reads the file back and opens the vault
  with it before it says so. If that fails, setup leaves neither vault nor key
  behind.
- A recovery key is refused inside the vault or its copies, `~/.sc`, and any
  `sc` or Git repository. On the same disk as the vault it is allowed, and
  said. Nothing is overwritten.
- The recovery key alone brings nothing back when the computer is gone: it
  needs a copy of the vault. The screen says so, and that the two belong in
  two places. The copy is encrypted; who has it alone reads nothing.
- Many USB sticks have no file permissions, and `sc` refuses a key that others
  can read. For a recovery key only: `sc` tries to make it owner-only; where
  the disk cannot, it reads it and says so. The everyday key keeps the strict
  refusal. After such a read the app says that others may have read it, and
  offers a new recovery key.

**5. Nothing is deleted.** Setup, recover and start again rename what was
there and say where it is.

**6. A missing key is never a deletion** (#147). Nothing here writes a commit
or touches a branch. With a new key that nobody let in yet, the screen says
that the private files are there, that they stay, and who can let you in.

## What a person reads
- **No recovery key set:** "If this computer or its key is lost, nobody can
  open your private files for you. Others who can read them can let you in
  again. What only you had is gone."
- **Key lost, vault there:** "Your vault is here, but its key is gone. Your
  recovery key opens it: look for the file you put away when you made the
  vault. A copy of the old key file, from a backup of this computer, works as
  well. Without one of the two nobody can open the vault, and there is no
  reset."
- **Start again** stands apart, below that, and never as the main button:
  "Only when both keys are lost for good. You get a new key, and somebody who
  can read the files has to let you in. Files that only you could open stay
  locked. The old vault is kept in ..., for the case that a key turns up."
- **Before letting in:** "bob will be able to read all private files of this
  repository, old ones too. You cannot take back what bob has read."
- **Before and after taking out:** "bob cannot open what is made private from
  now on. What bob could open until now, bob may have kept: change any
  passwords or keys among it."

## New threats, each with a test
| Id | Threat | Answer |
|---|---|---|
| T440 | A secret key shows in the app, its dump or events, or in what `sc private` prints | rule 1 |
| T441 | An agent changes who can read, or makes or replaces keys, through the app or the new commands | rule 2 |
| T442 | The person agrees to one change and another one happens | rule 3 |
| T443 | A backup does not open when it is needed, or is stored beside what it protects | rule 4 |
| T444 | Setup, recover or start again loses a vault or key, also when cut off half way | rule 5; new files first, renames last, a run cut off can be done again |
| T445 | An old backup brings back an old list, and files are sealed for somebody taken out since | "After a recovery", below |

## After a recovery from a copy
`sc` seals for others in one place, `Remote::send_private`, which only `push`,
`share`, `remove` and `accept` reach. It asks the host first, each time and at
each try, goes on to the newest ring, and only then seals with that ring's
newest key. If the host does not answer, it ends before that. A commit seals
nothing for others: it puts the contents into the person's own vault, under a
key that nobody else has. So there is no moment in which an old ring is used,
and a mark "may be old" would only say again what every push does. The test
shows it from the outside: taken out on the host, recovered from an older
copy, committed offline, pushed with the host away (refused, nothing sealed),
then with the host there; the person who was taken out has all keys of before
and opens nothing.

What is new: the app asks the host right after a recovery, and shows who can
read now. `recover --from` says to run `sc pull` in each repository before
committing there. Without that, a commit beside private files the copy does
not know is refused at the host (#147) and nothing is lost.

**A repository without a host** has no ring and no other readers through one,
so there is nothing old to seal with. Its private files go from vault to
vault, and what the copy lacks is said by `sc`.

**What stays open**, as before: a host that holds back the newest ring cannot
be told from one that has none newer (private-files.md, "Limits").

## Left out
Passphrases, split recovery, keys in the system's key store, and recovery by
an admin: each is a new design. Pull and push in the app. Vaults named by
`SC_VAULT_DIR` are shown but not changed here.

## Accepted
- The limit in rule 2: a program that runs as the person and is not marked as
  an agent is the person to `sc`.
- A recovery key is read from a disk without permissions, with a word and the
  offer of a new one: most USB sticks are such disks, and a key that cannot be
  read when it is needed is none.
