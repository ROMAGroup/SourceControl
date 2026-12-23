# Research: why a landing queue

Question: what is the most useful large thing SourceControl does not have,
now that many agents work on one repository at once?

## Short answer
Getting finished work onto `main`. Agents made writing changes cheap; what is
scarce now is `main` that works. `sc land` refuses protected branches and
branches with checks, so today each change is verified, merged, verified
again and pushed by hand, and whoever is slower starts over. ROMA's own #100
was brought up to date three times before it merged.

## Sources
| Source | What we take from it | Read for this note? |
|--------|----------------------|---------------------|
| [State of merge queues 2026](https://mergify.com/reports/state-of-merge-queues-2026) (Mergify, sells one) | 5.1% of merges that passed alone break `main`; 12.5% in private repositories with 40 or more developers. Testing several together and splitting on failure saves the most | Yes |
| [Keeping master green at scale](https://blog.acolyer.org/2019/04/18/keeping-master-green-at-scale/) (summary of Uber's SubmitQueue paper) | `main` was green 52% of the time before theirs; about 40% chance of a real conflict with 16 changes at once | Yes, the summary |
| [arXiv 2501.03440](https://arxiv.org/abs/2501.03440) | Ordering and choosing what to test cut CI use by 53% | Abstract only |
| GitHub merge queue incident, April 2026 | A queue silently took merged work out again | Found by search, not opened: unverified |
| ROMA's own pull requests in this repository | The same change brought up to date again and again before it could merge | Yes |

What follows from the last-but-one row: "holds everything `main` had" is
checked before every landing here, not assumed (T203).

## Turned down
| Idea | Why not now |
|------|-------------|
| Every save kept, undo anything an agent did | Close second. People do lose uncommitted agent work; but it helps one clone at a time, and commits already cover most of it |
| Visual diff and merge for assets | Needs asset formats no game of ours has yet |
| Partial clones for very large repositories | No repository of ours is large; large storage is its own step (BUILD.md section 8) |
| Automatic hunt for the commit that broke something | With a queue, `main` does not get such commits. The hunt is needed inside the queue and comes there |
| Syntax-tree merge | Word merge already settles most; errors would be silent |
| A playable build per commit | Needs a game and an engine |

## Options for the design
| Option | For | Against |
|--------|-----|---------|
| Queue inside `sc push` (the shared repository tests while the pusher waits) | No extra process | Holds the lock for as long as the tests take; private files need a key there |
| Server with its own rights to `main` | Simple | A second way in, with its own copy of the rules |
| **A client like any other, on the hosting machine** | The rules judge it like everyone; the server stays simple | Must be started; two merge commits per landing |
