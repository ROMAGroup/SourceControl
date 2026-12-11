# Research: business control over source code

Stage 1 research for the governance features (`crates/sc/src/gov.rs`,
`docs/governance.md`). Question: what control do businesses need over who
changes their source, and what do auditors ask to see? Sources were read on
2026-12-11. A claim without a link is marked "unverified".

## What products offer
- **Perforce Helix Core.** `p4 protect` sets nested access levels per path
  ([doc](https://www.perforce.com/manuals/v21.2/cmdref/Content/CmdRef/p4_protect.html)).
  A `change-submit` trigger that exits non-zero blocks a submit
  ([doc](https://perforce.com/manuals/p4sag/Content/P4SAG/scripting.triggers.submits.html)).
  Audit events go to `audit.csv`
  ([doc](https://perforce.com/manuals/p4sag/Content/P4SAG/structure-logging-using.html)).
  In Swarm, required reviewers block approval, and moderators cannot override
  them ([doc](https://perforce.com/manuals/swarm/Content/Swarm/code_reviews.activities.html)).
- **GitHub.**
  - Rulesets can require reviews (optionally from code owners), signed
    commits and a merge queue
    ([doc](https://docs.github.com/en/enterprise-cloud@latest/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets)).
  - Push protection blocks secrets before they land
    ([doc](https://docs.github.com/en/code-security/concepts/secret-security/push-protection)).
  - Audit logs are not kept forever, so GitHub advises streaming them out
    ([doc](https://docs.github.com/en/enterprise-cloud@latest/admin/overview/establishing-a-governance-framework-for-your-enterprise)).
  - The approval of the person who assigned work to the Copilot agent does
    not count towards required approvals
    ([doc](https://docs.github.com/en/copilot/how-tos/use-copilot-agents/coding-agent/review-copilot-prs)).
- **GitLab.**
  - Approval settings include "Prevent approval by author" and "Prevent
    approvals by users who add commits"
    ([doc](https://docs.gitlab.com/user/project/merge_requests/approvals/settings/)).
  - Deploy freeze periods block changes for a set time
    ([doc](https://docs.gitlab.com/api/freeze_periods)).
- **Azure DevOps.** Branch policies can add required reviewers by path, and
  a separate setting controls whether authors may approve their own changes
  ([doc](https://learn.microsoft.com/en-us/azure/devops/repos/git/branch-policies)).
- **Unity Version Control.** Smart Locks enforce exclusive checkout of
  assets that cannot be merged
  ([doc](https://docs.unity.com/en-us/unity-version-control/smart-locks)).

## What audits ask for
- **SOC 2 CC8.1.** Changes are authorized, tested, approved and implemented,
  with separation of duties
  ([summary](https://www.isms.online/soc-2/controls/change-management-cc8-1-explained/)).
  The AICPA text itself was not read.
- **ISO 27001:2022.**
  - A.8.4 covers access to source code.
  - A.8.32 covers change management.
  - Both from vendor summaries, since the ISO text is paywalled
    ([8.4](https://www.isms.online/iso-27001/annex-a-2022/8-4-access-to-source-code-2022/),
    [8.32](https://www.isms.online/iso-27001/annex-a/8-32-change-management-2022)).
- **SOX ITGC.** The author of a change must not also authorize it
  (practitioner source, not PCAOB text:
  [Wolters Kluwer](https://wolterskluwer.com/en/expert-insights/mastering-it-change-management-audits-best-practices-for-success)).
- **NIST SSDF (SP 800-218).** PS.1 says to protect all forms of code from
  unauthorized access and tampering
  ([pdf](https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-218.pdf)).
- **SLSA v1.2 source track.**
  - Branch history is continuous, immutable and retained, and identities
    are managed.
  - Higher levels require the system to enforce the organization's controls
    and a review by two trusted persons
    ([spec](https://slsa.dev/spec/v1.2/source-requirements)).
  - Our mapping of requirements to levels is unverified: re-check it against
    the spec.

## AI agents
- The Linux kernel's policy for coding assistants says agents must not add
  `Signed-off-by`, and a person is responsible for the code
  ([doc](https://docs.kernel.org/next/process/coding-assistants.html)).
  Reports from October 2026 suggest the tag rules are changing, so their
  current status is unverified.
- OWASP's agentic top 10 frames the principle as "least agency"
  ([post](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/)).

## What we built from it, and what we left
| Built | Mirrors |
|-------|---------|
| Separate person / agent / model on every commit | SLSA identity; the kernel's rule that a person is responsible |
| Protected branches and paths, owners, N approvals | Rulesets, CODEOWNERS, Swarm, Azure path reviewers |
| Approvals signed by a person's key and bound to one commit; authors and agents never count | GitLab "prevent author approval"; GitHub's Copilot rule; dismiss-on-push |
| Rules read from the protected branch, not the incoming one | Prevents a change from approving its own rules |
| Agent deny rules per path | p4 protect, least agency |
| Freeze windows with signed override | GitLab freeze periods |
| Hash-chained journal plus `sc audit` | Perforce audit log, SLSA verified history |
| Legal hold, and forward-only protected history | SLSA continuity and retention |
| `sc evidence`: per-change JSON for auditors | SOC 2 CC8.1 / ISO 8.32 evidence |
| `sc guard` Git hook | p4 triggers, GitHub push protection |

Left for the server stage: enforcement no client can bypass, audit-log
streaming, per-agent quotas, and asset locks that work across machines (all
need a shared server; see BUILD.md 4, 8 and 10).

## Signatures
Approvals use Ed25519 from `ring`, which is already a dependency (the
rustls crypto provider). This is a new use of an existing library, not new
cryptography: see [../crypto.md](../crypto.md).
