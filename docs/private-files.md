# Private files on a host

A host keeps everything of a repository, also its private files, and can read
none of them. Each person has a key of their own that never leaves their
vault. `sc push`, `sc pull` and `sc clone` do the rest.

Between two folders on one machine, private files go from vault to vault
instead (`sc push --to DIR`). Which files are private: `.sc-visibility`.
Why it is built this way: [research/sharing-keys.md](security/research/sharing-keys.md).

## Use
Once on each computer, for yourself:
```sh
sc private setup --recovery-out /media/usb/recovery.key   # a vault in ~/.sc
```
Then work as always. The first to push a private file can read it, and nobody
else. To let someone in, the two of you exchange two lines, by a way in which
you know it is the other: in person, on a call, in a chat you both use.
```sh
sc private key                              # they: "here is my key"
sc private share bob sc-person-v1:...       # you; it shows your own key
sc private accept --name ada sc-person-v1:...   # they, with that key
```
From then on both of you get all private files of the repository, old and new,
with every pull, and `sc` asks for nothing more. Accepting someone counts for
this repository and every copy of it, not for others: see "Copies" below.

| To | Do |
|----|----|
| see who can read them | `sc private members`: also on whose word each one is there, and what changed last |
| keep new ones from someone | `sc private remove bob`. Did bob let others in? Then `sc` names them, does nothing yet, and you choose: `--with-theirs` takes all of them out, `--keep cy` keeps the one whose key you know is hers |
| work on another computer | `sc private setup` there, and share with it under another name (`ada-laptop`), or bring the vault and its key along |
| replace a lost computer | the same name with the new key: `sc private share ada sc-person-v1:...`, by anybody who is in. Whom the old key let in is asked about as above. Alone? The recovery key opens the vault, and without either the files are gone |
| go on after a commit whose private files nobody can open | `sc private restore`, then `sc push`. See "A commit without its private files" |
| find out which list you go by | `sc private accept --name ada sc-person-v1:...` with ada's key again: it says who can read, and whether ada's list is another one |
| begin although a stranger was first | `sc private accept` with your own key: you are the first in a ring of your own, and theirs says nothing to you |
| go on after the host was put back from an older backup | nothing: the next push of a private file brings the host what it lost. Did you take someone out since that backup? Then do not wait for one: `sc private accept` with your own key sends the newer ring at once |
| work without the key | nothing: public files come and go as always. To commit next to private files: `sc commit --skip-private`, which leaves them as they are |

A private file that you cannot read never counts as deleted. A plain `sc commit`
in a folder that they never came to is refused, with or without a vault, and a
merge, pull or switch leaves those that you have. Only somebody whose vault has
the list can delete from it, one file or all: anybody else's commit is refused
where private files are missing from the folder, and `--skip-private` leaves them
as they are.

All of this is on the **Private files** screen of the app too
([app/README.md](../app/README.md)).

That private files never came to a folder is noted in
`.sc/local/private-missing`. Where that note is gone or damaged, `sc` goes by
whether it ever put the files there itself: if not, they count as never come, and
the next commit of somebody with the key brings them instead of deleting them.
One limit: if an `sc` from before this kept a list of the current commit there,
because somebody with the key had only looked at it, that list says as much as
files that came. Then, without the note, their next commit deletes the files.
`sc status` lists them as deleted before it, and `sc undo` brings them back.

An agent uses the vault that `SC_VAULT_DIR` and the key named with it give it,
never the one in your home directory, and it cannot share, accept or remove,
nor make, replace or copy a key or vault (`status`, `members` and `key` are open
to it): the host takes no ring from an agent's token either. So a person sends a
repository's first private file.

**Names** of members are what a host takes as the name of an account: letters,
digits, `-`, `_` and `.`. No two may look alike (`bob`, `b0b`, `Bob`), and no key
has two of them, so whoever you take out by name is the one you mean.

**`sc` says who came in and who went out, and by whom**, whenever a pull, push,
clone or accept brings that: "mal let zoe in". Read it: any member can let people
in, and this is how the others notice. `sc private members` shows it again.

**When `remove` says it is not sure** (and ends with an error), somebody made a
list that is for one of the others and not for you. That can be rubbish; it can
also be a member who tells people different things. It cannot be told from your
side, so those people run the command it prints.

**When `remove` says it was NOT done** (exit code 3), others sent something in
between each of 20 tries. That can be somebody who does it on purpose, to stay.
Run it again; whoever runs the host can keep them off it meanwhile
(`sc-host account off`).

If a file of your own stands where a private one belongs, nothing is
overwritten: `sc` names it, and goes on once you moved it away.

## Keys and backups
Your vault is in `~/.sc/vault`, and its everyday key beside it in
`~/.sc/vault.key` (`$SC_HOME` if you set it). The recovery key opens the vault
as well. It is made once, into a file of its own, for you to store somewhere else.
No command shows a secret key, and nobody needs yours: what others get is the
line that begins with `sc-person-v1:`.

**To come back after this computer is gone you need two things: the recovery key
and a copy of the vault.** Keep them in different places. Who finds only the copy
reads nothing; the recovery key alone opens nothing.

| To | Do |
|----|----|
| see how your vault, key and backups stand | `sc private status` |
| make a copy of the vault | `sc private backup --to /media/usb`. It is encrypted, and `sc` opens it once to see that it is whole. A copy has what was there that day, so make one again now and then |
| see whether a recovery key works | `sc private recovery --check FILE`. Changes nothing |
| get another recovery key | `sc private recovery --out FILE`. The one before opens only the vault of before, and copies of that |
| go on when `sc` says that others can read your key | `sc private close-key`: only you can read it from then on, and nothing else changes |
| come back when the everyday key is gone | `sc private recover --recovery-key FILE` |
| come back when the vault is gone too | `sc private recover --recovery-key FILE --from COPY`, then `sc pull` in each repository before you commit there |
| begin again when both keys are gone for good | `sc private setup --put-aside`. Look in backups of this computer for `vault.key` first: files that only you could open stay locked without it. Whoever can read the others lets you in again |

- **There is no reset.** Without either key nobody opens the vault, also not
  whoever runs the host.
- `sc` deletes no vault or key: it renames what was there and says where it is.
  A step that was cut off is finished by the next one.
- **Do you back up or sync `~/.sc` yourself?** Then leave out `app-unsaved` in it:
  what you typed in the app and did not save lies there in the clear, also of
  private files. restic, Borg and tar do that with `--exclude-caches`; any other
  program has to be told the folder's name.
- A recovery key or copy goes neither beside the vault nor into a repository. On
  the same disk it may, and `sc` says so: one broken disk takes both.
- USB sticks often have no permissions, so whoever uses the computer can read a
  recovery key there. `sc` says so. Make another one if somebody may have.
- **Windows** gives a file the rights of its folder. `sc` makes key files for you
  alone wherever they are, and refuses an everyday key that others on the
  computer can read or change, as one that was copied by hand to a shared
  folder. `sc private close-key` closes yours to them; for a key elsewhere `sc`
  prints the one line (`icacls ...`) that does. A key
  in your own folder is not affected. The computer's
  administrators can read every file, as on any system.
- A key file must be the file itself. A link in its place is refused, since who
  put it there would choose the key: name the file that it leads to. That goes
  for the shell's `<(...)` too; `SC_VAULT_KEY` takes a key without a file.
- Think a key was seen? Whoever had it and the vault has read what is in there:
  change the passwords among it. Then, if somebody else can read the files too,
  begin again with `setup --put-aside`, and have them share with you under your
  name with the new key, which takes the old one out. If you are alone, a new
  recovery key at least keeps the old one from opening the vault as it goes on.
- **An old copy brings an old list of who can read.** Nothing is sealed by it:
  before `sc` sends anything private it asks the host for the newest list, and
  sends nothing while the host does not answer.
- Vaults that `SC_VAULT_DIR` names are yours to look after (`sc vault`): these
  commands say so and change nothing.

`share` and `remove` say with `--look` what would happen and do nothing, and with
`--instead-of KEY` they work only if that name still has the key you looked at.
`--json` gives all of these for programs. Nothing in it is a secret.

## A commit without its private files
Whoever may push can make a commit that names private files and brings none:
on purpose, or because their vault is gone. Everybody who takes it lacks the
private files in the folder, `sc` says so, and refuses commits that would lose
them. Nothing is lost: earlier commits still have theirs.
```sh
sc private restore          # on the branch with that commit
sc push
```
makes a new commit with the public files as they are and the private files of
the newest earlier commit that you can read. It says which one that was, by whom,
and what it leaves out. `sc private restore <commit>` takes those of another one.
A file of your own in their place is not overwritten.

| You are | Do |
|---------|----|
| on that branch, after a pull, a clone or a switch, also with commits of your own on top | `sc private restore` |
| on another branch, and want to merge it | the merge is refused: `sc switch main`, `sc private restore`, `sc switch` back, merge |
| ahead of it with commits of your own on the same branch | `sc pull --take-remote`, `sc private restore`, then `sc merge` the backup/ branch that the pull made |
| on a protected main | make a branch there, restore on it, and merge it as any other |

Someone who was taken out sees the same words for what came after. They need
`sc private share` from a member instead.

## Copies
A copy of a repository, on another host or under another name, has the same id:
that is why it can be pulled from and pushed to. For your vault the two are
one repository, so that a team can move to another host and go on. So whoever
you accept in a copy is accepted in the original too, and their list becomes the
one you go by there.
- `sc` sends nothing private to a host whose list has nobody who let them in: it
  says "nothing was sent" and whom it is about, and you decide in that
  repository. It cannot tell when the copy's list says that somebody from
  the original let them in and you accepted no other list before; then it only
  says, after the push, whom your list has and that one had not.
- **Working with other people on a copy?** Accept nobody there whom you would not
  let read the original. Use a vault of its own for it (`SC_VAULT_DIR`), or
  begin a new repository (`sc init`) with the files instead of a copy.
- **It happened already:** in the original, `sc private members`, then `sc
  private remove` for whoever does not belong there and `sc private share` for
  whom that list left out.

## What the host sees
That there are private files, how many commits changed them and when, about how
much was added each time, and how many people can read them. A check result
(`sc verify`) says that a private test was put back, not which, and has no hash
of what the checks printed. `.sc-visibility`
is public and may name folders. It sees no contents, no file names, no hashes
and nobody's key but in public form.

## How it works
Private files travel as ordinary public files on a branch of their own,
`sc/private-files`, encrypted before they get there. So all a push does holds
for them too: going on after a break, limits, room, the record. `sc` keeps
that branch out of sight.

```text
p/<ab>/<token>/<n>/<part>   what the commit with that token added, in parts of 512 MB
r/<place>/all               a ring: the list of who can read, and the keys
r/<place>/<person>          130 bytes that open it for one member
```
- **Pack.** A list of the commit's private files with their hashes, then the
  contents that its parents did not have. Encrypted in pieces of 1 MB with
  XChaCha20-Poly1305. Repository, commit, place and "this is the last piece"
  are part of what is checked, so nothing can be moved, cut or put elsewhere.
- **The token is a promise.** It is a hash of that list with 32 random bytes,
  which stand beside the list. So whoever can read the list sees that it is the
  one the commit was made with, the same for everybody, and nobody else learns
  anything from it. Commits by `sc` of before have a random token that promises
  nothing; they are read as ever.
- **Versions.** Whoever may push can be first with rubbish in a commit's place.
  So several versions may stand there, one after the other, and a reader takes
  the first that is right and whole. Whoever sends private files looks at what is
  there for their commits and those before them, and puts a right version beside
  it if none is. `sc private share` looks at all of the history, so the new
  person can open it.
- **Ring.** One list for all: the keys of the repository and who has them,
  encrypted once under a key of its own. Each member gets that key sealed with
  HPKE, together with a hash of exactly these bytes, so two members who can both
  open a ring read the same one. It opens only as "from ada", and counts only if
  ada is in the ring the reader had before it; at first it is someone they
  accepted in this repository. A ring that breaks a rule (more than 500 members
  or 4,000 keys, two names that look alike, a key that had another name) is
  passed over by everybody, and `sc` makes none.
- **Place is not number.** The place says only what came first, and rubbish can
  take one. The number is inside, sealed, and one higher than that of the ring its
  maker had. Everybody counts from their own.
- **On whose word.** Each member's entry says who let them in. A reader works
  that out from what they saw and does not believe the maker: whoever makes a ring
  answers for everything in it that is new. `sc private remove` follows it, so a
  second key that someone let in for themselves goes with them.
- **Leaving.** `sc private remove` makes a new key for what follows, and no
  ring that person makes later counts. What someone could read, they may have
  kept, so nothing is encrypted anew. Change secrets that were among it. Nobody
  takes themselves out: whoever makes the new key knows it.
- **Full.** With more keys than a ring may have, its maker leaves some out: those
  that seal nothing, then what people brought who are gone, then the latest of
  whoever brought most. So nobody can fill it to stay in. Your own vault keeps
  what you had.
- **Two rings with one number** can come from two people who each went on after
  an older backup was put back. Each keeps their own list of people and takes
  the other's keys; the next push of a private file sends one ring with all
  keys. Whoever only one of the two let in is let in again.

**What the host insists on:** the branch only ever grows, by files in those
places that begin like encrypted ones, and a commit with private files comes
only after they did. A version of a commit's packs and a ring each come all at
once, right after the last one there, and a ring has its list, no more than 500
members and no more than 2 MB. Whoever may push can add rubbish in new places,
but not change or remove what is there. What does not open is counted and said,
and stops nothing else.

**No commit takes private files away that its maker could not read.** Without a
vault, or with one that nobody let in yet, a commit could name no private files,
or only its maker's own, and delete everybody's. So a commit that has others than
a parent says that whoever made it could read that parent's (`replaces_private`
in the commit, [design.md](design.md)); `sc` writes that only when the vault has
the list, or for `sc private restore`. A shared repository, a host or a
directory with that branch, refuses a new commit that does not say so, before
anything of it is stored. It takes one that keeps the private files of its
parent, and a merge that keeps those of the side that changed them
(`--skip-private` makes both).

| Refused, and you | Do |
|------------------|----|
| cannot open them yet | have somebody run `sc private share`, `sc pull`, then `sc undo` (your files stay as they are), `sc commit`, and merge again if it was a merge |
| did not mean to touch them | `sc undo`, `sc commit --skip-private` |
| can open them, and made the commit with an older `sc` | the same with a new one: `sc undo`, `sc commit` |
| have more commits after that one | `sc undo` takes back only the last, and a second one puts it back. So bring in what is new there (`sc pull` says how), `sc clone` to another folder, make the files there the same as yours (all but `.sc`: what you deleted goes there too), and commit there |

A repository's first push is not asked, however old its commits are: nothing is
there yet. A second branch of it is, if an older `sc` changed private files on it
after it left the first: copy its files onto a new branch and commit them there.

## Limits
- A repository's private files are for all its members or none. Two groups
  need two repositories.
- The host can hold back the newest ring or files, as it can any push. What it
  shows is never wrong, only old. A host that helps someone who was taken out
  can so keep that from a member who has not pulled since, and show them a ring
  of that person's instead.
- Two people taken out by the same ring still know each other: if one makes a
  ring, the other takes it. What they send then, only the two of them read.
- After an older backup was put back, the host has the ring of then, and
  whoever was taken out since is in it. They get nothing sealed under a newer
  key, but anyone who only knows the old ring still seals for them, until the
  newer one is there.
- Packs that came after such a backup are sent again by whoever still has them,
  with their next push. Whoever sends a commit that nobody there can open, a
  damaged one for example, sends a note in its place, and says so.
- A member can tell one person another list than the rest. `sc` finds that, but
  cannot see from outside who took which list. It says so with every change,
  and `remove` ends with an error, until that person has run `sc private accept`
  with the key of somebody on the right list. The next `sc pull` of the others
  takes that in. Whoever comes later is told as well. Meanwhile, whoever sees
  that a member made another list than theirs sends no private files until they
  have said which one counts. Someone who may push can cause the first with
  made-up bytes; it is settled the same way.
- A member can let in a second key of their own, and have that one take them
  out: then it stays, on its own word. `sc` says it when it happens.
- Any member can take any other out. The rest see who did.
- Commits by `sc` of before: a member can give two people different lists for one
  of those, on a host that does not have it yet.
- `sc` of before wrote names of private tests, and a hash of what was printed,
  into check results. It takes both out before it sends such a result. It cannot
  change a signed one, so that one is not sent: run `sc verify` again.
- That a commit's maker could read the private files it replaces is their word:
  the host cannot look. Someone who may push can write a commit by hand that says
  so, and take private files away as they can delete public ones. It shows in
  the history as theirs, earlier commits still have the files, and `sc private
  restore <commit>` goes on from there.
- In the same way, without a key, they can make a commit that goes back to
  private files of an earlier one. It shows in the history as theirs, and
  `sc private restore <commit>` goes on from the right one.
- Private files take their room twice on a person's computer, in the vault and
  encrypted, besides the folder. The host has them once.
- A computer that records everything today and breaks X25519 one day, with a
  quantum computer, reads the rings it recorded. TLS here has the same limit
  ([crypto.md](security/crypto.md), Decisions).
- A program that runs as you, and does not say that it is an agent, is you: it can
  press the app's buttons, run these commands and read the key's file (T56 in the
  [threat model](security/threat-model.md)). Start agents with `sc agent run`,
  which gives them neither.
- `sc` checks that a key was typed whole, not whose it is. That is why the two
  lines go between people, and not through the host.
