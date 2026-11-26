# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

Base.@kwdef mutable struct JobMiningState
    extranonce2_counter::UInt128 = 0
    ntime::UInt32
    ntime_hex::String
    worker_offset::UInt128 = 0
    counter_step::UInt128 = 1
end

const PROGRESS_LOG_MASK = UInt32(0x000fffff)
const SUMMARY_PROGRESS_LOG_MASK = UInt32(0x003fffff)
const WORKER_STATS_SYNC_MASK = UInt64(0x00003fff)
const NONCE_SCAN_CHUNK_SIZE = UInt32(0x00004000)

function ntime_hex(x::UInt32)
    return lowercase(string(x, base = 16, pad = 8))
end

function should_report_progress(nonce::UInt32; mask::UInt32 = PROGRESS_LOG_MASK)
    return (nonce & mask) == UInt32(0)
end

function should_report_summary_progress(
    worker_id::Integer,
    nonce::UInt32;
    mask::UInt32 = SUMMARY_PROGRESS_LOG_MASK,
)
    worker_id == 1 || return false
    nonce == UInt32(0) && return false
    return (nonce & mask) == UInt32(0)
end

function should_sync_worker_stats(hash_count::UInt64; mask::UInt64 = WORKER_STATS_SYNC_MASK)
    return hash_count == UInt64(1) || (hash_count & mask) == UInt64(0)
end

function hashrate_khs(hash_count::Integer, elapsed_ns::Integer)
    elapsed_ns <= 0 && return 0.0
    return float(hash_count) / (float(elapsed_ns) / 1.0e9) / 1.0e3
end

function format_hashrate_label(rate_khs::Real)
    rate_khs = float(rate_khs)
    if rate_khs < 1.0
        return "$(round(rate_khs * 1.0e3; digits = 3)) H/s"
    elseif rate_khs < 1.0e3
        return "$(round(rate_khs; digits = 3)) kH/s"
    end
    return "$(round(rate_khs / 1.0e3; digits = 3)) MH/s"
end

function prepare_worker_hash_counts!(st::StratumState, nworkers::Integer)
    nworkers >= 0 || error("nworkers must be non-negative")
    lock(st.rpc_lock) do
        st.worker_hash_counts = [Base.Threads.Atomic{UInt64}(0) for _ = 1:Int(nworkers)]
    end
    return st
end

function update_worker_hash_count!(st::StratumState, worker_id::Integer, hash_count::UInt64)
    lock(st.rpc_lock) do
        st.worker_hash_counts[Int(worker_id)][] = hash_count
    end
    return st
end

function update_worker_hash_count!(ctx::MiningContext, worker_id::Integer, hash_count::UInt64)
    ctx.worker_hash_counts[Int(worker_id)][] = hash_count
    return ctx
end

function total_hashes(st::StratumState)
    counts = lock(st.rpc_lock) do
        st.worker_hash_counts
    end
    total = UInt64(0)
    @inbounds for count in counts
        total += count[]
    end
    return total
end

function total_hashrate_khs(st::StratumState, now_ns::Integer = time_ns())
    started_ns, counts = lock(st.rpc_lock) do
        st.mining_started_ns, st.worker_hash_counts
    end
    started_ns <= 0 && return 0.0
    hashes = sum((count[] for count in counts); init = UInt64(0))
    return hashrate_khs(hashes, now_ns - started_ns)
end

function max_extranonce2_counter(size::Integer)
    size < 1 && error("extranonce2_size must be positive")
    if size >= sizeof(UInt128)
        return typemax(UInt128)
    end
    return (UInt128(1) << (8 * size)) - UInt128(1)
end

function worker_nonce_start(worker_id::Integer)
    worker_id < 1 && error("worker_id must be positive")
    return UInt32(worker_id - 1)
end

function worker_nonce_range(worker_id::Integer, nworkers::Integer)
    worker_id < 1 && error("worker_id must be positive")
    nworkers < 1 && error("nworkers must be positive")
    worker_id <= nworkers || error("worker_id must not exceed nworkers")

    total_nonces = UInt64(1) << 32
    start_nonce = div(total_nonces * UInt64(worker_id - 1), UInt64(nworkers))
    stop_nonce_exclusive = div(total_nonces * UInt64(worker_id), UInt64(nworkers))
    return UInt32(start_nonce), UInt32(stop_nonce_exclusive - UInt64(1))
end

function next_worker_nonce(nonce::UInt32, nworkers::Integer)
    nworkers < 1 && error("nworkers must be positive")
    step = UInt32(nworkers)
    if typemax(UInt32) - nonce < step
        return nothing
    end
    return nonce + step
end

function init_job_mining_state(
    st::Union{StratumState,MiningContext},
    job::MiningJob;
    worker_id::Integer = 1,
    nworkers::Integer = 1,
)
    worker_id < 1 && error("worker_id must be positive")
    nworkers < 1 && error("nworkers must be positive")
    base_ntime = parse(UInt32, job.ntime, base = 16)
    counter = st.extranonce2_counter + UInt128(worker_id - 1)
    return JobMiningState(
        extranonce2_counter = counter,
        ntime = base_ntime,
        ntime_hex = ntime_hex(base_ntime),
        worker_offset = UInt128(worker_id - 1),
        counter_step = UInt128(nworkers),
    )
end

function advance_job_mining_state(st::Union{StratumState,MiningContext}, job::MiningJob, state::JobMiningState)
    st.extranonce2_size === nothing && error("extranonce2_size is not initialized")
    limit = max_extranonce2_counter(st.extranonce2_size)

    if state.extranonce2_counter >= limit
        state.ntime == typemax(UInt32) && return nothing
        next_ntime = state.ntime + UInt32(1)
        return JobMiningState(
            extranonce2_counter = state.worker_offset,
            ntime = next_ntime,
            ntime_hex = ntime_hex(next_ntime),
            worker_offset = state.worker_offset,
            counter_step = state.counter_step,
        )
    end

    next_counter = state.extranonce2_counter + state.counter_step
    if next_counter > limit
        state.ntime == typemax(UInt32) && return nothing
        next_ntime = state.ntime + UInt32(1)
        return JobMiningState(
            extranonce2_counter = state.worker_offset,
            ntime = next_ntime,
            ntime_hex = ntime_hex(next_ntime),
            worker_offset = state.worker_offset,
            counter_step = state.counter_step,
        )
    end

    return JobMiningState(
        extranonce2_counter = next_counter,
        ntime = state.ntime,
        ntime_hex = state.ntime_hex,
        worker_offset = state.worker_offset,
        counter_step = state.counter_step,
    )
end

function should_stop_mining(st::StratumState, my_job_seq::Int)
    return lock(st.rpc_lock) do
        st.job_seq != my_job_seq || st.current_job === nothing
    end
end

should_stop_mining(ctx::MiningContext) = ctx.cancelled[]

function current_extranonce2(st::Union{StratumState,MiningContext}, state::JobMiningState)
    st.extranonce2_size === nothing && error("extranonce2_size is not initialized")
    return make_extranonce2(state.extranonce2_counter, st.extranonce2_size)
end

function should_report_summary_progress_chunk(
    worker_id::Integer,
    start_nonce::UInt32,
    hashes_done::UInt64,
)
    worker_id == 1 || return false
    hashes_done == UInt64(0) && return false

    period = UInt64(SUMMARY_PROGRESS_LOG_MASK) + UInt64(1)
    first_nonce = UInt64(start_nonce)
    last_nonce = first_nonce + hashes_done - UInt64(1)
    first_multiple = max(period, cld(first_nonce, period) * period)
    return first_multiple <= last_nonce
end

function init_worker_scan_scratch()
    if Sys.ARCH == :aarch64
        return init_unified_scan_scratch_4way(; n_rows = 4, n_cols = 4)
    end
    return init_unified_scan_scratch_2way(; n_rows = 4, n_cols = 4)
end

function mining_loop!(
    st::StratumState,
    ctx::MiningContext,
    worker_id::Integer = 1,
    nworkers::Integer = 1,
)
    job = ctx.job

    # @assert st.extranonce1 !== nothing
    # @assert st.extranonce2_size !== nothing

    total_hashes = UInt64(0)
    report_started_ns = time_ns()
    should_stop_mining(ctx) && return nothing

    state = init_job_mining_state(ctx, job; worker_id, nworkers)
    scan_scratch = init_worker_scan_scratch()
    pow_hash_value = Vector{UInt8}(undef, 32)
    header_bytes = Vector{UInt8}(undef, 80)
    matched_nonces = UInt32[]
    coinbase_bytes = UInt8[]
    merkle_root = Vector{UInt8}(undef, 32)
    merkle_branch_buf = Vector{UInt8}(undef, 32)
    merkle_concat_buf = Vector{UInt8}(undef, 64)
    while !should_stop_mining(ctx)

        extranonce2 = current_extranonce2(ctx, state)
        resize!(coinbase_bytes, coinbase_bytes_length(ctx, job))
        build_coinbase_bytes!(coinbase_bytes, ctx, job, extranonce2)
        coinbase_hash = dsha256(coinbase_bytes)
        merkle_root_from_coinbase!(
            merkle_root,
            job,
            coinbase_hash,
            merkle_branch_buf,
            merkle_concat_buf,
        )
        share_target_lo, share_target_hi = ctx.target_lo, ctx.target_hi
        build_block_header_prefix!(header_bytes, job, merkle_root; ntime = state.ntime_hex)

        nonce, nonce_limit = worker_nonce_range(worker_id, nworkers)
        while UInt64(nonce) <= UInt64(nonce_limit)
            if should_stop_mining(ctx)
                update_worker_hash_count!(ctx, worker_id, total_hashes)
                return nothing
            end

            chunk_hashes = min(
                UInt64(NONCE_SCAN_CHUNK_SIZE),
                UInt64(nonce_limit) - UInt64(nonce) + UInt64(1),
            )
            hashes_done = scan_nonce_range!(
                matched_nonces,
                pow_hash_value,
                header_bytes,
                scan_scratch,
                nonce,
                Int(chunk_hashes);
                target_lo = share_target_lo,
                target_hi = share_target_hi,
            )
            total_hashes += hashes_done
            update_worker_hash_count!(ctx, worker_id, total_hashes)
            # Keep socket/control tasks responsive even with one Julia thread.
            yield()

            for matched_nonce in matched_nonces
                enqueue_share!(st, ctx, extranonce2, matched_nonce; ntime = state.ntime_hex)
            end

            if should_report_summary_progress_chunk(worker_id, nonce, hashes_done)
                elapsed_ns = time_ns() - report_started_ns
                rate_khs = hashrate_khs(total_hashes, elapsed_ns)
                elapsed_total = time_ns() - ctx.started_ns
                total_rate_khs = hashrate_khs(sum(count[] for count in ctx.worker_hash_counts), elapsed_total)
                worker_rate_label = format_hashrate_label(rate_khs)
                total_rate_label = format_hashrate_label(total_rate_khs)
                worker_rate_khs = round(rate_khs; digits = 3)
                total_rate_khs = round(total_rate_khs; digits = 3)
                shares = share_status(st)
                @info "HASHRATE worker=$(worker_rate_label) total=$(total_rate_label)" job =
                    job.job_id hashes = total_hashes worker_rate_khs total_rate_khs shares
            end

            hashes_done == UInt64(0) && break
            next_nonce = UInt64(nonce) + hashes_done
            next_nonce > UInt64(nonce_limit) && break
            nonce = UInt32(next_nonce)
        end

        next_state = advance_job_mining_state(ctx, job, state)
        next_state === nothing && return nothing
        update_worker_hash_count!(ctx, worker_id, total_hashes)
        state = next_state
    end

    update_worker_hash_count!(ctx, worker_id, total_hashes)
    return nothing
end

function maybe_restart_mining!(
    st::StratumState;
    spawn_task::Bool = true,
    nworkers::Integer = Base.Threads.nthreads(),
)
    lock(st.lifecycle_lock) do
        action = lock(st.rpc_lock) do
            if st.current_job === nothing || !st.authorized || st.extranonce1 === nothing || st.extranonce2_size === nothing
                :stop
            elseif nworkers < 1 || st.active_job_seq == st.job_seq
                :none
            else
                :restart
            end
        end
        action == :none && return nothing
        stop_mining_workers!(st)
        action == :stop && return nothing
        lock(st.rpc_lock) do
            job = st.current_job
            job === nothing && return nothing
            !st.authorized && return nothing
            (st.extranonce1 === nothing || st.extranonce2_size === nothing) && return nothing
            pub = get(st.valid_jobs, job.job_id, nothing)
            if pub === nothing || pub.generation != st.job_seq
                # Internal callers may publish a fixture by assigning current_job.
                target_lo, target_hi = share_target_words_from_difficulty(st.difficulty)
                pub = PublishedJob(deepcopy(job), st.difficulty, target_lo, target_hi,
                    st.extranonce1, st.extranonce2_size, st.job_seq, st.session)
                st.valid_jobs[job.job_id] = pub
            end
            (pub.extranonce1 === nothing || pub.extranonce2_size === nothing) && return nothing
            ctx = MiningContext(
                deepcopy(pub.job), pub.extranonce1, pub.extranonce2_size, pub.difficulty,
                st.extranonce2_counter, st.job_seq, Base.Threads.Atomic{Bool}(false),
                [Base.Threads.Atomic{UInt64}(0) for _ in 1:nworkers], time_ns(),
                pub.target_lo, pub.target_hi, pub.session,
            )
            st.mining_context = ctx
            st.active_job_seq = ctx.generation
            st.mining_started_ns = Int64(ctx.started_ns)
            st.worker_hash_counts = ctx.worker_hash_counts
            if spawn_task
                for worker_id = 1:nworkers
                    push!(st.mining_tasks, errormonitor(@spawn mining_loop!(st, ctx, worker_id, nworkers)))
                end
            end
        end
    end
    return nothing
end

function stop_mining_workers!(st::StratumState)
    lock(st.lifecycle_lock)
    try
        lock(st.rpc_lock)
        tasks = try
            st.mining_context === nothing || (st.mining_context.cancelled[] = true)
            st.mining_context = nothing
            retired = copy(st.mining_tasks)
            empty!(st.mining_tasks)
            st.active_job_seq = -1
            retired
        finally
            unlock(st.rpc_lock)
        end
        # Workers may acquire rpc_lock to submit: never hold it while joining.
        for task in tasks
            try
                wait(task)
            catch err
                err isa TaskFailedException || rethrow()
                @warn "Mining worker failed while retiring" exception = err
            end
        end
    finally
        unlock(st.lifecycle_lock)
    end
    return nothing
end
