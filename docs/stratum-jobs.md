# Stratum jobs and share accounting

The scheduling policy always switches to the newest validated notification.
Cancelling a scan does not by itself invalidate its already-found shares.
`clean_jobs=true` removes earlier jobs from the valid set; `false` retains them.
The valid set retains at most 64 job IDs, evicting the oldest publication first.
Reusing an ID replaces its publication even if the payload is identical: shares
from the previous generation are ineligible. This conservative replacement policy
avoids interpreting changed parameters through an older snapshot.

Each notification freezes its difficulty/target and extranonce settings. Difficulty
updates apply to the next notification. The `mining.set_extranonce` extension also
takes effect with the next notification, which expires the previous extranonce
scope. Existing work remains unchanged between the extension and that notification.
An initial subscribe response may arrive after authorization and notifications;
it attaches the negotiated extranonce values to the not-yet-started jobs. Subsequent
subscription responses invalidate old work and require another notification.
Failed authorization (false result or an explicit RPC error) disables mining and
invalidates all jobs. Disconnect clears validity and advances the session token.
An old socket reader cannot publish messages into a replacement connection.

These rules follow the [Stratum V1 protocol reference](https://en.bitcoin.it/wiki/Stratum_mining_protocol),
including clean_jobs and next-job difficulty/extranonce semantics. [VIP Pool's
published specification](https://vippool.net/index.php?page=specification) identifies
its Stratum endpoint and Lyra2REv2, but does not publish custom job-validity rules
or server source. The implementation uses the documented V1 behavior; local
loopback fixtures validate it. This is not a claim of live-pool share acceptance.

Workers enqueue shares without waiting for network writes. The dedicated writer
checks job ID, generation, authorization and session eligibility at actual send
time. Unclean updates permit an older valid job's queued shares; clean updates,
ID replacement, extranonce-scope changes and reconnects suppress obsolete ones.
An already captured request is in flight, so its eventual pool response determines
acceptance even if a subsequent clean job invalidated its generation.

Pending submissions record job/generation/session, difficulty, extranonce2, rolled
ntime, nonce and send timestamp. `share_status(st)` returns submitted, accepted,
rejected, stale, suppressed, transport failure, abandoned and timeout counters,
plus pending/queued counts and the last result/reason. Stale is a subset of rejected
(error 21 or an explicit stale/job-not-found reason); local suppression is separate.
Hashrate summary logs include this status.

Response tracking is capped at 256 entries. The runtime also bounds queued plus
pending entries at enqueue time; the writer can own one additional popped item
before registering it, so retained runtime items remain bounded at 257. Queue
overflow drops the candidate and records a count/reason. A response outstanding
for 60 seconds expires on enqueue, send or status inspection. No dedicated timer
is needed and an idle connection may retain an expired entry until the next such
activity. Duplicate, expired or disconnected response IDs cannot count twice.
Disconnect abandons outstanding responses and clears queued work before reuse.

`test/stratum_job_validity.jl` covers scheduling versus eligibility, delayed and
malformed responses, bounded retention/timeout, subscription ordering, authorization
errors, socket replacement and the queued writer path for every validity transition.
