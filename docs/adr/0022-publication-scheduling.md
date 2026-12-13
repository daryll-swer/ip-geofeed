# ADR 0022: Explicit publication scheduling

Date: 2026-12-13

Status: Accepted. Retain the [full-body rule](0016-publication-integrity.md),
[timing policy](0017-final-evidence-and-http.md) and
[revision checkpoints](0021-execution-receipts.md#revision-checkpoints).

## Context

A poll can start on time but finish too late. In particular, a
revision lookup can use the rest of the download window without
starting another sweep. Mixing the clock arithmetic with HTTP and
report updates made it hard to tell which evidence survived a delay.

## Decision

Use monotonic time and explicit scheduling decisions. Supply the time
and result of each operation to the scheduler. Keep actual sleeps,
registration queries, revision lookups, downloads and evidence changes
in the executor. Never shorten the revision channel to a download
deadline. Only the executor can establish that a body was read.

1. Confirm the revision and discover managed URLs. A blocked discovery
   cannot be treated as an empty managed set. Confirm currency before
   reporting a proven empty set as a warning.
2. Check currency before each URL. Compare fresh complete bodies in
   one sweep. A complete match can proceed directly to final
   confirmation. Otherwise allow bounded retries.
3. Before declaring persistent divergence, rediscover and discard the
   earlier selection and results, even if the URL set is unchanged.
   Keep the first refreshed sweep distinct from optional repeats.
4. Confirm currency separately before a conclusive result. Lost
   currency is incomplete. Confirmed supersession stops issue handling.
   An interrupted sweep cannot borrow earlier bodies.

The first guard of a possible replacement does not itself start a new
sweep. If that guard consumes the remaining download time, it cannot
turn an earlier mismatch into a match. Once the replacement starts,
missing results are missing evidence. A completed byte mismatch is
still negative evidence if an optional diagnostic parse runs out of time.

## Timing

For a full two-hour window, measured in elapsed seconds:

| Time | Boundary |
| ---: | --- |
| 6,510 | Stop starting optional guards before rediscovery |
| 6,600 | Rediscover if still unresolved |
| 7,095 | Last planned wake for another sweep |
| 7,110 | Stop starting regular guards for downloads |
| 7,155 | Stop downloads |
| 7,200 | Outer expiry, including final confirmation |

For shorter windows apply the proportional reserves in ADR 0017.
Optional repeats still need two full 45-second guard budgets.
An expired opportunity is not an instruction to retry immediately.
Recheck pending work at dispatch: a fresh rediscovery guard cannot
start at or after the regular guard cutoff. Do not interrupt a
revision check already in progress to enforce its start cutoff.
Use absolute wake times. A sleep without clock progress must stop
incomplete rather than spin.

The cutoffs protect time for mandatory work; they do not guarantee
that external services will respond in time. A process can still be
suspended between reading the clock and entering a system call.
Reassess timing after waking; do not extend the outer budget.

## Verification and rollback

Use the [independent trace rules](../../tests/reference/scheduling.py)
for one-URL order, timing and terminal checks. The rules do not model
cache arithmetic, multi-URL coverage or byte equality. Exercise
[executor and parent](../../tests/properties/test_receipt_compaction.py)
together for multi-URL receipt handling.

In the [publication controls](../../tests/unit/test_publication.py),
`test_currency_crossing_cutoff_preserves_sweep_only_when_no_download_starts`
retains the refreshed mismatch when there is no replacement:
`failure` if still current, otherwise `superseded`. In contrast,
`test_an_attempted_replacement_timeout_does_not_reuse_the_previous_mismatch`
expects `incomplete` with one attempt and zero evaluations.

Compare traces with the previous release. Vary response delays,
window length, changed selections, interrupted downloads and lost
revision replies. Check actual report outcomes and parent acceptance,
not just the order of scheduled actions. Use synthetic clocks and
transports. Roll back executor, scheduler and associated tests together
through a protected PR. Keep v4 recovery and workflow permissions intact.
