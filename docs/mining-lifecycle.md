# Mining generations and state ownership

The socket loop publishes validated connection fields and jobs under `rpc_lock`.
Each generation owns a `MiningContext`: a private job copy, extranonce settings,
difficulty, initial counter, cancellation flag, start time and atomic statistics.
Workers read this context and their local scan scratch; they do not reread the
mutable connection job, difficulty, extranonce settings or statistics array.
`MiningJob` fields are immutable; its Merkle array is copied for each context.

`lifecycle_lock` serializes restart and reset. Restart cancels the previous context,
detaches its task list under `rpc_lock`, releases that lock, and joins every old
task before publishing or spawning the next generation. Old workers can finish a
scan chunk and update their own counters safely. Counters are never recycled into
another generation. A completed scan chunk yields to keep the socket loop
responsive when only one Julia thread is available.

Reset first disables authorization, cancels the context and detaches the socket
under `rpc_lock`. It then closes the detached socket and joins workers before
clearing connection fields, pending responses and the published statistics.
The main reconnect path uses this reset instead of closing a shared socket itself.

RPC writes use `rpc_write_lock` to serialize complete messages. Send eligibility,
request ID allocation, socket capture and pending-response publication occur under
`rpc_lock` after acquiring the writer lock. State and lifecycle locks are not held
over network IO. Reset can close a captured socket to interrupt an in-flight write;
that request cannot migrate to a new connection. A failed write removes its pending
entry. The dedicated writer treats transport failures as context cancellation.

Workers enqueue through their context. A cancelled or superseded generation cannot
start a submit, even if its queued share was waiting for the writer lock. A request already captured for writing is in flight; pool
responses determine its final acceptance. Retiring tasks never hold `rpc_lock`
while waiting, avoiding a join/submission deadlock.

Job switching cancels prior scanning work. Share eligibility is tracked separately:
an unclean notification can leave an older job eligible for submission. See
[Stratum job validity](stratum-jobs.md) for the clean_jobs, session, and accounting
rules.

`test/mining_lifecycle.jl` covers private snapshots, a worker paused before its
last statistics update, a queued obsolete share, and actual multi-worker nonce
scans across repeated clean and unclean notifications. The tests use loopback
sockets or no socket and never connect to a pool.

Mining workers enqueue shares into a bounded 256-entry queue protected by
`rpc_lock`; they never wait for socket writes or `rpc_write_lock`. A dedicated
writer task consumes that queue and rechecks context eligibility immediately
before sending. A full queue drops the new share without blocking and records
`dropped_share_count` and `last_share_drop_reason`. The writer is not part of
`mining_tasks`, so a slow pool cannot prevent joining a retired mining generation.
Reset detaches/closes the socket, closes and clears the queue, wakes the writer,
then joins both mining workers and writer outside the state lock before reuse.

Every handled response/notification checks mining readiness; an authorization or
job notification arriving before subscription cannot leave a fully ready miner
idle. Tests exercise this response ordering and a writer blocked on its lock
while mining workers publish and a generation retires.
