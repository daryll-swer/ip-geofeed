# Maintaining this geofeed

## Resume

1. Read [PLANS.md](PLANS.md), then the [architecture](ARCHITECTURE.md)
   and relevant decisions. The [operator guide](README.md) owns usage.
2. Confirm the checkout, origin, default branch, accepted commit and
   working changes. Inspect tracked, staged and untracked files. Start
   new work from the accepted revision, not a pre-squash branch tip.
3. Identify whether this is an operator data edit or a software change.
   Record intended behaviour, risk, verification and the next safe action
   in PLANS. Checkpoints do not grant permission to publish.

## Preserve the fork contract

- Software changes must not change `geofeed.csv`. For data work, review
  the actual diff, postal strings, deliberate blanks and more-specific
  exceptions. Do not invent locations or silently inherit parent data.
  A fork may replace every row. Use fixtures, never live rows, counts,
  geography, filenames outside the publication contract or operator IDs
  as test expectations.
- Keep UTF-8 without BOM, final CRLF, five fields, canonical uniqueness,
  IPv4/IPv6, overlaps and unrouted eligibility. Validate ISO country and
  subdivision codes. The operator owns geographic accuracy and consent.
  Accept a canonical IPv6 address with or without `/128`, but never
  both for the same address. Reject noncanonical spelling on publication;
  never rewrite the operator's address or mask.
  Plain local `validate` may repair formatting after full validation;
  `validate --check`, CI, comparison and live checks never edit the file.
- For parser changes, test both validation modes, failed repair without
  writes, advisory comparison with older input and rejection before
  registry access. Follow the [data path](ARCHITECTURE.md#data-path)
  rather than adding validation rules to each command.
- The only live geofeed question is whether the closest registration
  covering each entire listed CIDR names this repository's raw CSV.
  Select the range before examining links. Never inherit a URL or issue
  parent queries. Test a linkless closer record and a broader-only match
  on both address families. Derive the expected URL
  from trusted publication metadata, not observed links, the current
  working branch, PR head, ASN or a hardcoded owner. No external requests
  to registered URLs. Keep IANA and RIR access bounded and credential-free.
- Preserve the [registration rules](docs/adr/0023-network-safety.md) and
  [notification boundary](docs/adr/0024-issue-recovery.md). No hidden
  lease, routing, downloaded-byte or issue-management requirements.
  Do not add a reporting framework or repository-specific configuration.
- Keep `validate` required, PR checks offline, action pins immutable,
  checkout credentials non-persistent, and workflow access read-only.
  Do not emit secrets, raw registry data, unexpected URLs, local paths,
  arbitrary exception text or customer information.

## Verify and hand off

For first setup or a toolchain change, follow the
[local tools guide](README.md#optional-local-tools). Never overwrite an
existing `.tooling` path. With the pinned tools and an up-to-date
default-branch tracking ref:

```sh
./geofeed validate --check
./geofeed compare --base-revision="$(git rev-parse --verify 'origin/HEAD^{commit}')"
./geofeed check
git diff --check
git diff --cached --check
```

If `origin/HEAD` is missing or stale, use an independently verified
accepted SHA for comparison. Never guess the production branch. A
comparison warning is not evidence of an unchanged file. Compare the Git
blob itself for software changes. Inspect new files and public diffs
manually; the secret scan is limited.

Use offline fixtures through the affected entry point, including a
successful control and a meaningful negative case. Do not run real
registry queries, contact external targets, change registrations or
experiment with live workflows without authority. Keep engineering
changes small; no unapproved dependencies or global installations.

For consequential changes require protected independent review and final
verification, with at most one targeted remediation recheck per review.
Do not substitute advisory inspection, self-approve or start an open-ended
audit. Stop release for missing controls, failed gates or material defects.

Only with release authority: use a protected PR, confirm the reviewed,
GitHub-tested and accepted trees agree, inspect the actual validation and
registration summaries and verify the intended CSV bytes and required checks.
Record post-merge evidence on that PR. Carry the verified checkpoint into
PLANS with the next substantive change. Revert a material regression through
a protected PR. Check for permission changes before restoring older workflows.
