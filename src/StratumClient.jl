# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

struct PublishedJob
    job::MiningJob
    difficulty::Float64
    target_lo::UInt128
    target_hi::UInt128
    extranonce1::Union{Nothing,String}
    extranonce2_size::Union{Nothing,Int}
    generation::Int
    session::UInt64
end

struct ShareSubmission
    job_id::String
    generation::Int
    session::UInt64
    difficulty::Float64
    extranonce2::String
    ntime::String
    nonce::UInt32
    sent_ns::UInt64
end

Base.@kwdef mutable struct ShareCounters
    submitted::UInt64 = 0
    accepted::UInt64 = 0
    rejected::UInt64 = 0
    stale::UInt64 = 0
    suppressed::UInt64 = 0
    transport_failed::UInt64 = 0
    abandoned::UInt64 = 0
    timed_out::UInt64 = 0
end

struct MiningContext
    job::MiningJob
    extranonce1::String
    extranonce2_size::Int
    difficulty::Float64
    extranonce2_counter::UInt128
    generation::Int
    cancelled::Base.Threads.Atomic{Bool}
    worker_hash_counts::Vector{Base.Threads.Atomic{UInt64}}
    started_ns::UInt64
    target_lo::UInt128
    target_hi::UInt128
    session::UInt64
end

struct QueuedShare
    context::MiningContext
    extranonce2::String
    nonce::UInt32
    ntime::String
end
const MAX_PENDING_SHARES = 256

mutable struct StratumState
    sock::Union{Nothing,TCPSocket}
    next_id::Int
    extranonce1::Union{Nothing,String}
    extranonce2_size::Union{Nothing,Int}
    difficulty::Float64
    authorized::Bool
    username::String
    password::String
    current_job::Union{Nothing,MiningJob}
    extranonce2_counter::UInt128
    job_seq::Int
    mining_tasks::Vector{Task}
    pending::Dict{Int,String}
    last_submit_error::Union{Nothing,String}
    rpc_lock::ReentrantLock
    stats_lock::ReentrantLock
    active_job_seq::Int
    mining_started_ns::Int64
    worker_hash_counts::Vector{Base.Threads.Atomic{UInt64}}
    mining_context::Union{Nothing,MiningContext}
    lifecycle_lock::ReentrantLock
    rpc_write_lock::ReentrantLock
    session::UInt64
    valid_jobs::Dict{String,PublishedJob}
    pending_shares::Dict{Int,ShareSubmission}
    share_counters::ShareCounters
    last_share_result::Union{Nothing,NamedTuple}
    pending_extranonce_change::Bool
    share_queue::Vector{QueuedShare}
    share_condition::Base.Threads.Condition
    share_writer::Union{Nothing,Task}
    share_queue_closed::Bool
    dropped_share_count::UInt64
    last_share_drop_reason::Union{Nothing,String}
end

function StratumState(
    username::String,
    password::String;
    sock::Union{Nothing,TCPSocket} = nothing,
)
    rpc_lock = ReentrantLock()
    return StratumState(
        sock,
        1,
        nothing,
        nothing,
        1.0,
        false,
        username,
        password,
        nothing,
        UInt128(0),
        0,
        Task[],
        Dict{Int,String}(),
        nothing,
        rpc_lock,
        ReentrantLock(),
        -1,
        0,
        Base.Threads.Atomic{UInt64}[],
        nothing,
        ReentrantLock(),
        ReentrantLock(),
        UInt64(0),
        Dict{String,PublishedJob}(),
        Dict{Int,ShareSubmission}(),
        ShareCounters(),
        nothing,
        false,
        QueuedShare[],
        Base.Threads.Condition(rpc_lock),
        nothing,
        false,
        UInt64(0),
        nothing,
    )
end

const MAX_VALID_JOBS = 64
const SUBMIT_RESPONSE_TIMEOUT_NS = UInt64(60_000_000_000)

function invalidate_jobs!(st::StratumState)
    empty!(st.valid_jobs)
    st.current_job = nothing
    st.job_seq += 1
    st.mining_context === nothing || (st.mining_context.cancelled[] = true)
    return nothing
end

function revoke_authorization!(st::StratumState)
    st.authorized = false
    st.session += UInt64(1)
    invalidate_jobs!(st)
    return nothing
end

function publish_job!(st::StratumState, job::MiningJob)
    if st.pending_extranonce_change
        st.session += UInt64(1)
        empty!(st.valid_jobs)
        st.pending_extranonce_change = false
    end
    job.clean_jobs && empty!(st.valid_jobs)
    st.job_seq += 1
    target_lo, target_hi = share_target_words_from_difficulty(st.difficulty)
    publication = PublishedJob(deepcopy(job), st.difficulty, target_lo, target_hi,
        st.extranonce1, st.extranonce2_size, st.job_seq, st.session)
    st.valid_jobs[job.job_id] = publication
    if length(st.valid_jobs) > MAX_VALID_JOBS
        oldest_generation = minimum(pub.generation for pub in values(st.valid_jobs))
        for (key, pub) in st.valid_jobs
            if pub.generation == oldest_generation
                delete!(st.valid_jobs, key)
                break
            end
        end
    end
    st.current_job = publication.job
    st.mining_context === nothing || (st.mining_context.cancelled[] = true)
    return publication
end

function share_eligibility_reason(st::StratumState, ctx::MiningContext)
    st.sock === nothing && return "disconnected"
    st.authorized || return "unauthorized"
    ctx.session == st.session || return "connection or subscription changed"
    pub = get(st.valid_jobs, ctx.job.job_id, nothing)
    pub === nothing && return "job invalidated or retention limit reached"
    pub.generation == ctx.generation || return "job ID replaced"
    return nothing
end

function apply_extranonce!(st::StratumState, extranonce1, size; subscription::Bool = true)
    validate_hex(extranonce1; maxbytes = 256)
    size isa Integer && !(size isa Bool) && 1 <= size <= 16 ||
        throw(ArgumentError("extranonce2 size must be an integer from 1 to 16"))
    if !subscription
        # The extension takes effect with the next notify; active snapshots stay valid.
        st.extranonce1 = String(extranonce1)
        st.extranonce2_size = Int(size)
        st.pending_extranonce_change = true
        return nothing
    end
    initial_subscription = st.extranonce1 === nothing && st.extranonce2_size === nothing && st.mining_context === nothing
    st.session += UInt64(1)
    if initial_subscription
        # A notify may precede the initial subscribe response. No work has started,
        # so attach the negotiated extranonce settings to those frozen jobs.
        for (id, pub) in st.valid_jobs
            st.valid_jobs[id] = PublishedJob(pub.job, pub.difficulty, pub.target_lo, pub.target_hi,
                String(extranonce1), Int(size), pub.generation, st.session)
        end
    else
        invalidate_jobs!(st)
    end
    st.extranonce1 = String(extranonce1)
    st.extranonce2_size = Int(size)
    st.extranonce2_counter = UInt128(0)
    st.pending_extranonce_change = false
    return nothing
end

function record_share_response!(st::StratumState, id::Int, err, result)
    result === nothing || result isa Bool || throw(ArgumentError("submit result must be boolean"))
    share = pop!(st.pending_shares, id, nothing)
    accepted = err === nothing && result === true
    reason = accepted ? nothing : something(extract_rpc_error_reason(err), "share rejected")
    st.last_submit_error = reason
    if share !== nothing
        code = err isa AbstractVector && !isempty(err) && err[1] isa Integer ? err[1] : nothing
        stale = !accepted && (code == 21 || occursin("stale", lowercase(reason)) || occursin("job not found", lowercase(reason)))
        if accepted
            st.share_counters.accepted += 1
        else
            st.share_counters.rejected += 1
            stale && (st.share_counters.stale += 1)
        end
        st.last_share_result = (status = accepted ? :accepted : stale ? :stale : :rejected,
            id = id, job_id = share.job_id, generation = share.generation,
            session = share.session, difficulty = share.difficulty, nonce = share.nonce,
            extranonce2 = share.extranonce2, ntime = share.ntime, reason = reason, code = code)
    end
    return nothing
end

function expire_pending_submits!(st::StratumState; now_ns::UInt64 = time_ns())
    return lock(st.rpc_lock) do
        for (id, share) in st.pending_shares
            if now_ns - share.sent_ns >= SUBMIT_RESPONSE_TIMEOUT_NS
                delete!(st.pending_shares, id)
                delete!(st.pending, id)
                st.share_counters.timed_out += 1
                st.last_share_result = (status = :timed_out, id = id,
                    job_id = share.job_id, generation = share.generation,
                    reason = "submit response timeout")
            end
        end
        nothing
    end
end

function share_status(st::StratumState)
    return lock(st.rpc_lock) do
        expire_pending_submits!(st)
        counts = st.share_counters
        (submitted = counts.submitted, accepted = counts.accepted,
            rejected = counts.rejected, stale = counts.stale, suppressed = counts.suppressed,
            transport_failed = counts.transport_failed, abandoned = counts.abandoned,
            timed_out = counts.timed_out, queued = length(st.share_queue),
            queue_dropped = st.dropped_share_count, queue_drop_reason = st.last_share_drop_reason,
            pending = length(st.pending_shares), valid_jobs = length(st.valid_jobs),
            last_result = st.last_share_result)
    end
end

function send_rpc!(st::StratumState, method::String, params; context::Union{Nothing,MiningContext} = nothing)
    return lock(st.rpc_write_lock) do
        publication = lock(st.rpc_lock) do
            if context !== nothing
                expire_pending_submits!(st)
                reason = share_eligibility_reason(st, context)
                reason === nothing && length(st.pending_shares) >= MAX_PENDING_SHARES && (reason = "pending submit limit reached")
                if reason !== nothing
                    st.share_counters.suppressed += 1
                    st.last_share_result = (status = :suppressed, job_id = context.job.job_id,
                        generation = context.generation, reason = reason)
                    return nothing
                end
            end
            st.sock === nothing && error("Stratum socket is not connected")
            id = st.next_id
            st.pending[id] = method
            if context !== nothing
                st.pending_shares[id] = ShareSubmission(context.job.job_id, context.generation,
                    context.session, context.difficulty, params[3], params[4], bswap(parse(UInt32, params[5]; base = 16)), time_ns())
                st.share_counters.submitted += 1
            end
            st.next_id += 1
            (id, st.sock)
        end
        publication === nothing && return nothing
        id, socket = publication
        try
            msg = Dict("id" => id, "method" => method, "params" => params)
            # Only the writer lock spans network IO, never the state/lifecycle lock.
            write(socket, JSON.json(msg) * "\n")
            flush(socket)
        catch
            lock(st.rpc_lock) do
                delete!(st.pending, id)
                if pop!(st.pending_shares, id, nothing) !== nothing
                    st.share_counters.transport_failed += 1
                end
            end
            rethrow()
        end
        id
    end
end

function subscribe_and_authorize!(st::StratumState)
    send_rpc!(st, "mining.subscribe", ["JuliaStratum/0.1.0"])
    send_rpc!(st, "mining.authorize", [st.username, st.password])
    return nothing
end

function submit_share!(
    st::StratumState,
    job::MiningJob,
    extranonce2::String,
    nonce::UInt32;
    ntime::String = job.ntime,
)
    nonce_hex = hex_le_u32(nonce)
    params = [st.username, job.job_id, extranonce2, ntime, nonce_hex]
    id = send_rpc!(st, "mining.submit", params)
    @debug "submitted share id=$id job=$(job.job_id) extranonce2=$extranonce2 ntime=$ntime nonce=$nonce_hex"
    return id
end

const MAX_STRATUM_LINE_BYTES = 2_200_000

function submit_share!(st::StratumState, ctx::MiningContext, extranonce2::String, nonce::UInt32; ntime::String = ctx.job.ntime)
    validate_hex(extranonce2; width = ctx.extranonce2_size)
    validate_hex(ntime; width = 4)
    try
        params = [st.username, ctx.job.job_id, extranonce2, ntime, hex_le_u32(nonce)]
        return send_rpc!(st, "mining.submit", params; context = ctx)
    catch err
        err isa Base.IOError || err isa EOFError || rethrow()
        ctx.cancelled[] = true
        @debug "Share transport failed" exception = err
        return nothing
    end
end

# Workers never wait for the writer lock or socket IO.
function enqueue_share!(st::StratumState, ctx::MiningContext, extranonce2::String,
                        nonce::UInt32; ntime::String = ctx.job.ntime)
    validate_hex(extranonce2; width = ctx.extranonce2_size)
    validate_hex(ntime; width = 4)
    return lock(st.rpc_lock) do
        expire_pending_submits!(st)
        st.share_queue_closed && return false
        reason = share_eligibility_reason(st, ctx)
        if reason !== nothing
            st.share_counters.suppressed += 1
            st.last_share_result = (status = :suppressed, job_id = ctx.job.job_id,
                generation = ctx.generation, reason = reason)
            return false
        end
        if length(st.share_queue) + length(st.pending_shares) >= MAX_PENDING_SHARES
            st.dropped_share_count += UInt64(1)
            st.last_share_drop_reason = "share queue full"
            return false
        end
        push!(st.share_queue, QueuedShare(ctx, extranonce2, nonce, ntime))
        if st.share_writer === nothing || istaskdone(st.share_writer)
            st.share_writer = errormonitor(@spawn share_writer_loop!(st))
        end
        notify(st.share_condition)
        true
    end
end

function share_writer_loop!(st::StratumState)
    while true
        share = lock(st.rpc_lock) do
            while isempty(st.share_queue) && !st.share_queue_closed
                wait(st.share_condition)
            end
            st.share_queue_closed && return nothing
            popfirst!(st.share_queue)
        end
        share === nothing && return nothing
        submit_share!(st, share.context, share.extranonce2, share.nonce; ntime=share.ntime)
    end
end

function read_stratum_line(sock::IO)
    line = UInt8[]
    while !eof(sock)
        byte = read(sock, UInt8)
        byte == 0x0a && return String(line)
        length(line) < MAX_STRATUM_LINE_BYTES ||
            throw(ArgumentError("Stratum line exceeds size limit"))
        push!(line, byte)
    end
    return String(line)
end

function parse_line(line::String)
    if ncodeunits(line) > MAX_STRATUM_LINE_BYTES
        @warn "Stratum line exceeds size limit"
        return nothing
    end
    try
        return JSON.parse(line)
    catch e
        @warn "JSON parse failed" exception = (e, catch_backtrace())
        return nothing
    end
end

function reset_connection_state!(st::StratumState)
    lock(st.lifecycle_lock) do
        # Disable submissions before retiring workers or disposing of statistics.
        socket = lock(st.rpc_lock) do
            st.authorized = false
            st.session += UInt64(1)
            invalidate_jobs!(st)
            st.mining_context === nothing || (st.mining_context.cancelled[] = true)
            socket = st.sock
            st.sock = nothing
            st.share_queue_closed = true
            empty!(st.share_queue)
            notify(st.share_condition; all=true)
            socket
        end
        socket === nothing || close(socket)
        stop_mining_workers!(st)
        writer = lock(st.rpc_lock) do
            st.share_writer
        end
        if writer !== nothing
            try
                wait(writer)
            catch err
                err isa TaskFailedException || rethrow()
                @warn "Share writer failed while retiring" exception=err
            end
        end
        lock(st.rpc_lock) do
            st.share_writer = nothing
            # All old writers are joined before this state may be reused.
            st.share_queue_closed = false
            st.current_job = nothing
            st.extranonce1 = nothing
            st.extranonce2_size = nothing
            st.extranonce2_counter = UInt128(0)
            st.difficulty = 1.0
            st.pending_extranonce_change = false
            st.last_submit_error = nothing
            st.active_job_seq = -1
            st.mining_started_ns = 0
            empty!(st.pending)
            st.share_counters.abandoned += UInt64(length(st.pending_shares))
            empty!(st.pending_shares)
            prepare_worker_hash_counts!(st, 0)
        end
    end
    return st
end

function connect_stratum(host::String, port::Integer, username::String, password::String)
    st = StratumState(username, password; sock = connect(host, port))
    subscribe_and_authorize!(st)
    return st
end

connect_stratum(cfg::MinerConfig) =
    connect_stratum(cfg.host, cfg.port, cfg.username, cfg.password)

function extract_rpc_error_reason(err)
    err === nothing && return nothing
    if err isa AbstractVector && length(err) >= 2
        return string(err[2])
    end
    return string(err)
end

function handle_message!(st::StratumState, msg)
    lock(st.rpc_lock)
    try
        return handle_validated_message!(st, msg)
    catch err
        err isa ArgumentError || err isa MethodError || err isa InexactError ||
            err isa TypeError || err isa BoundsError || rethrow()
        @warn "Rejected malformed Stratum message" reason = sprint(showerror, err)
        return nothing
    finally
        unlock(st.rpc_lock)
    end
end

function validate_notify(params)
    params isa AbstractVector && length(params) == 9 ||
        throw(ArgumentError("notify requires nine parameters"))
    params[1] isa AbstractString && 0 < ncodeunits(params[1]) <= 256 ||
        throw(ArgumentError("invalid job ID"))
    validate_hex(params[2]; width = 32)
    validate_hex(params[3]; maxbytes = 524_288)
    validate_hex(params[4]; maxbytes = 524_288)
    params[5] isa AbstractVector && length(params[5]) <= 64 ||
        throw(ArgumentError("invalid Merkle branch list"))
    for branch in params[5]
        validate_hex(branch; width = 32)
    end
    for i in 6:8
        validate_hex(params[i]; width = 4)
    end
    params[9] isa Bool || throw(ArgumentError("clean_jobs must be boolean"))
    return nothing
end

function handle_validated_message!(st::StratumState, msg)
    msg === nothing && return nothing
    msg isa JSON.Object ||
        throw(ArgumentError("Stratum message must be an object"))

    if haskey(msg, :method)
        msg.method isa AbstractString || throw(ArgumentError("method must be a string"))
        method = String(msg.method)

        if method == "mining.set_difficulty"
            if !haskey(msg, :params) || length(msg.params) < 1
                @warn "set_difficulty missing params" msg = msg
                return nothing
            end
            msg.params isa AbstractVector || throw(ArgumentError("invalid difficulty parameters"))
            value = msg.params[1]
            value isa Real && !(value isa Bool) || throw(ArgumentError("difficulty must be numeric"))
            difficulty = Float64(value)
            isfinite(difficulty) && difficulty > 0 || throw(ArgumentError("difficulty must be finite and positive"))
            st.difficulty = difficulty
            @debug "set_difficulty = $(st.difficulty)"

        elseif method == "mining.notify"
            params = haskey(msg, :params) ? msg.params : nothing
            if params === nothing || length(params) < 9
                @warn "mining.notify missing params" msg = msg
                return nothing
            end

            validate_notify(params)
            job = MiningJob(
                job_id = String(params[1]),
                prevhash = String(params[2]),
                coinb1 = String(params[3]),
                coinb2 = String(params[4]),
                merkle_branch = [String(x) for x in params[5]],
                version = String(params[6]),
                nbits = String(params[7]),
                ntime = String(params[8]),
                clean_jobs = Bool(params[9]),
            )
            publish_job!(st, job)

            @debug "new job: $(job.job_id) difficulty=$(st.difficulty) clean_jobs=$(job.clean_jobs)"

        elseif method == "mining.set_extranonce"
            params = haskey(msg, :params) ? msg.params : nothing
            params isa AbstractVector && length(params) == 2 ||
                throw(ArgumentError("set_extranonce requires two parameters"))
            apply_extranonce!(st, params[1], params[2]; subscription = false)
        else
            nothing
        end

        return nothing
    end

    if haskey(msg, :id)
        msg.id isa Integer && !(msg.id isa Bool) || throw(ArgumentError("response ID must be an integer"))
        id = Int(msg.id)
        lock(st.rpc_lock)
        try
            method = get(st.pending, id, "unknown")
        finally
            unlock(st.rpc_lock)
        end

        if method == "unknown"
            @warn "response for unknown id=$id" msg = msg
            return nothing
        end

        err = haskey(msg, :error) ? msg.error : nothing
        result = haskey(msg, :result) ? msg.result : nothing

        if method == "mining.submit"
            record_share_response!(st, id, err, result)
            delete!(st.pending, id)
            @debug "Submit response" id result reason = st.last_submit_error
            return nothing
        end
        delete!(st.pending, id)

        if err !== nothing
            reason = extract_rpc_error_reason(err)
            method == "mining.authorize" && revoke_authorization!(st)
            if method == "mining.submit"
                st.last_submit_error = reason
            end
            @warn "response error for id=$id method=$method err=$err"
            return nothing
        end

        if method == "mining.subscribe"
            if !(result isa AbstractVector) || length(result) < 3
                @warn "subscribe response missing fields" id = id result = result
                return nothing
            end
            apply_extranonce!(st, result[2], result[3])
            @debug "subscribed extranonce1=$(st.extranonce1) extranonce2_size=$(st.extranonce2_size)"

        elseif method == "mining.authorize"
            if result === nothing
                @warn "authorize response missing result" id = id
                return nothing
            end
            result isa Bool || throw(ArgumentError("authorization result must be boolean"))
            result ? (st.authorized = true) : revoke_authorization!(st)
            @debug "authorized = $(st.authorized)"

        else
            nothing
        end

        return nothing
    end

    @warn "unknown message shape" msg = msg
    return nothing
end
