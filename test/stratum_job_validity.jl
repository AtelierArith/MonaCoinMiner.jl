# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

function validity_notify(st, job_id; clean = false)
    msg = Dict("method" => "mining.notify", "params" =>
        Any[job_id, repeat("00", 32), "01000000", "ffffffff", [], "20000000", "1b44dfdb", "66112233", clean])
    MonaCoinMiner.handle_message!(st, JSON.parse(JSON.json(msg)))
    MonaCoinMiner.maybe_restart_mining!(st; spawn_task = false, nworkers = 2)
    return st.mining_context
end

@testset "pending submissions expire and stay bounded" begin
    server = listen(ip"127.0.0.1", 0)
    accepted = @async accept(server)
    st = runtime_test_state()
    st.sock = connect(ip"127.0.0.1", getsockname(server)[2])
    peer = fetch(accepted)
    st.authorized = true
    try
        ctx = validity_notify(st, "pending")
        sent_ns = time_ns()
        for id in 1:MonaCoinMiner.MAX_PENDING_SHARES
            st.pending[id] = "mining.submit"
            st.pending_shares[id] = MonaCoinMiner.ShareSubmission(ctx.job.job_id, ctx.generation,
                ctx.session, ctx.difficulty, "00000000", ctx.job.ntime, UInt32(id), sent_ns)
        end
        st.share_counters.submitted = UInt64(MonaCoinMiner.MAX_PENDING_SHARES)
        @test MonaCoinMiner.submit_share!(st, ctx, "00000000", UInt32(0)) === nothing
        @test MonaCoinMiner.share_status(st).pending == MonaCoinMiner.MAX_PENDING_SHARES
        @test !MonaCoinMiner.enqueue_share!(st, ctx, "00000000", UInt32(1))
        @test st.dropped_share_count == 1
        @test isempty(st.share_queue)
        MonaCoinMiner.expire_pending_submits!(st; now_ns = sent_ns + MonaCoinMiner.SUBMIT_RESPONSE_TIMEOUT_NS - UInt64(1))
        @test length(st.pending_shares) == MonaCoinMiner.MAX_PENDING_SHARES
        MonaCoinMiner.expire_pending_submits!(st; now_ns = sent_ns + MonaCoinMiner.SUBMIT_RESPONSE_TIMEOUT_NS)
        status = MonaCoinMiner.share_status(st)
        @test status.pending == 0
        @test status.timed_out == MonaCoinMiner.MAX_PENDING_SHARES
        @test status.submitted == status.accepted + status.rejected + status.transport_failed + status.abandoned + status.timed_out + status.pending
        @test isempty(st.pending)
    finally
        MonaCoinMiner.reset_connection_state!(st)
        close(peer)
        close(server)
    end
end

@testset "clean_jobs separates active work from share eligibility" begin
    server = listen(ip"127.0.0.1", 0)
    accepted = @async accept(server)
    st = runtime_test_state()
    st.sock = connect(ip"127.0.0.1", getsockname(server)[2])
    peer = fetch(accepted)
    st.authorized = true
    try
        old = validity_notify(st, "old"; clean = true)
        new = validity_notify(st, "new")
        @test old.cancelled[]
        @test st.mining_context === new
        @test haskey(st.valid_jobs, "old")
        @test MonaCoinMiner.share_eligibility_reason(st, old) === nothing
        id = MonaCoinMiner.submit_share!(st, old, "01000000", UInt32(7); ntime = "66112234")
        request = JSON.parse(readline(peer))
        @test request.params[2:5] == ["old", "01000000", "66112234", "07000000"]
        @test st.pending_shares[id].generation == old.generation
        @test st.pending_shares[id].nonce == UInt32(7)
        validity_notify(st, "clean"; clean = true)
        @test !haskey(st.valid_jobs, "old")
        @test MonaCoinMiner.submit_share!(st, old, "01000000", UInt32(8)) === nothing
        @test MonaCoinMiner.share_status(st).suppressed == 1
        # An in-flight old share is accounted for using the pool response.
        MonaCoinMiner.handle_message!(st, JSON.parse(JSON.json(Dict("id" => id, "result" => true))))
        status = MonaCoinMiner.share_status(st)
        @test status.accepted == 1
        @test status.last_result.job_id == "old"
        @test status.pending == 0
        @test_logs (:warn, r"unknown id") MonaCoinMiner.handle_message!(st, JSON.parse(JSON.json(Dict("id" => id, "result" => true))))
        @test MonaCoinMiner.share_status(st).accepted == 1
        ctx = st.mining_context
        stale_id = MonaCoinMiner.submit_share!(st, ctx, "00000000", UInt32(9))
        readline(peer)
        MonaCoinMiner.handle_message!(st, JSON.parse(JSON.json(Dict("id" => stale_id, "error" => [21, "job not found", nothing], "result" => false))))
        status = MonaCoinMiner.share_status(st)
        @test status.rejected == 1
        @test status.stale == 1
        @test status.last_result.status == :stale
        @test st.last_submit_error == "job not found"
        pending_id = MonaCoinMiner.submit_share!(st, ctx, "00000000", UInt32(10))
        readline(peer)
        @test_logs (:warn, r"Rejected malformed") MonaCoinMiner.handle_message!(st,
            JSON.parse(JSON.json(Dict("id" => pending_id, "result" => "true"))))
        @test haskey(st.pending_shares, pending_id)
        @test haskey(st.pending, pending_id)
        MonaCoinMiner.reset_connection_state!(st)
        status = MonaCoinMiner.share_status(st)
        @test status.pending == 0
        @test status.abandoned == 1
        @test status.accepted == 1
        @test_logs (:warn, r"unknown id") MonaCoinMiner.handle_message!(st,
            JSON.parse(JSON.json(Dict("id" => pending_id, "result" => true))))
        @test MonaCoinMiner.share_status(st).accepted == 1
    finally
        MonaCoinMiner.reset_connection_state!(st)
        close(peer)
        close(server)
    end
end

@testset "initial subscribe may follow authorization and notification" begin
    st = MonaCoinMiner.StratumState("user", "pass")
    st.pending[1] = "mining.subscribe"
    st.pending[2] = "mining.authorize"
    MonaCoinMiner.handle_message!(st, JSON.parse("{\"id\":2,\"result\":true}"))
    @test validity_notify(st, "early") === nothing
    pub = st.valid_jobs["early"]
    MonaCoinMiner.handle_message!(st, JSON.parse("{\"id\":1,\"result\":[[],\"aabb\",4]}"))
    MonaCoinMiner.maybe_restart_mining!(st; spawn_task = false)
    @test st.mining_context !== nothing
    @test st.mining_context.job.job_id == "early"
    @test st.mining_context.extranonce1 == "aabb"
    @test st.mining_context.difficulty == pub.difficulty
    @test st.mining_context.target_lo == pub.target_lo
    @test st.mining_context.session == st.session
    # Re-subscription on the established connection invalidates old work.
    st.pending[3] = "mining.subscribe"
    MonaCoinMiner.handle_message!(st, JSON.parse("{\"id\":3,\"result\":[[],\"aabb\",4]}"))
    MonaCoinMiner.maybe_restart_mining!(st; spawn_task = false)
    @test st.mining_context === nothing
    @test isempty(st.valid_jobs)
end

@testset "job snapshots, repeated IDs and bounded retention" begin
    st = runtime_test_state()
    st.authorized = true
    old = validity_notify(st, "same")
    old_target = (old.target_lo, old.target_hi)
    MonaCoinMiner.handle_message!(st, JSON.parse("{\"method\":\"mining.set_difficulty\",\"params\":[32]}"))
    @test old.difficulty == 16
    @test (old.target_lo, old.target_hi) == old_target
    @test st.valid_jobs["same"].difficulty == 16
    new = validity_notify(st, "same")
    @test new.generation != old.generation
    @test new.difficulty == 32
    @test st.valid_jobs["same"].generation == new.generation
    for i in 1:(MonaCoinMiner.MAX_VALID_JOBS + 1)
        validity_notify(st, "retained-$i")
    end
    @test length(st.valid_jobs) == MonaCoinMiner.MAX_VALID_JOBS
    @test !haskey(st.valid_jobs, "same")
    @test !haskey(st.valid_jobs, "retained-1")
    MonaCoinMiner.handle_message!(st, JSON.parse("{\"method\":\"mining.set_extranonce\",\"params\":[\"ffff\",2]}"))
    MonaCoinMiner.maybe_restart_mining!(st; spawn_task = false)
    @test !isempty(st.valid_jobs)
    @test st.mining_context !== nothing
    @test st.mining_context.extranonce1 == "abcd1234"
    @test old.extranonce1 == "abcd1234"
    @test old.extranonce2_size == 4
    @test st.extranonce1 == "ffff"
    @test st.extranonce2_size == 2
    ctx = validity_notify(st, "after-extranonce")
    @test length(st.valid_jobs) == 1
    @test ctx.session != old.session
    @test ctx.extranonce1 == "ffff"
    st.pending[100] = "mining.authorize"
    MonaCoinMiner.handle_message!(st, JSON.parse("{\"id\":100,\"result\":false}"))
    MonaCoinMiner.maybe_restart_mining!(st; spawn_task = false)
    @test !st.authorized
    @test isempty(st.valid_jobs)
    @test st.mining_context === nothing
end

@testset "explicit authorization error invalidates established work" begin
    st = runtime_test_state()
    st.authorized = true
    ctx = validity_notify(st, "authorized")
    st.pending[50] = "mining.authorize"
    @test_logs (:warn, r"response error") MonaCoinMiner.handle_message!(st,
        JSON.parse("{\"id\":50,\"result\":false,\"error\":[24,\"unauthorized\",null]}"))
    MonaCoinMiner.maybe_restart_mining!(st; spawn_task = false)
    @test !st.authorized
    @test ctx.cancelled[]
    @test isempty(st.valid_jobs)
    @test st.mining_context === nothing
end

@testset "queued shares follow clean, replacement and extranonce policy" begin
    for policy in (:unclean, :clean, :replacement, :extranonce)
        server = listen(ip"127.0.0.1", 0)
        accepted = @async accept(server)
        st = runtime_test_state()
        st.sock = connect(ip"127.0.0.1", getsockname(server)[2])
        peer = fetch(accepted)
        st.authorized = true
        old = validity_notify(st, "queued-old"; clean = true)
        lock(st.rpc_write_lock)
        try
            @test MonaCoinMiner.enqueue_share!(st, old, "00000001", UInt32(0x12345678); ntime = "66112234")
            @test timedwait(() -> lock(st.rpc_lock) do
                isempty(st.share_queue)
            end, 30) == :ok
            MonaCoinMiner.handle_message!(st, JSON.parse("{\"method\":\"mining.set_difficulty\",\"params\":[32]}"))
            if policy == :extranonce
                MonaCoinMiner.handle_message!(st, JSON.parse("{\"method\":\"mining.set_extranonce\",\"params\":[\"ffff\",2]}"))
                @test MonaCoinMiner.share_eligibility_reason(st, old) === nothing
            end
            validity_notify(st, policy == :replacement ? "queued-old" : "queued-new"; clean = policy == :clean)
            @test old.cancelled[]
            unlock(st.rpc_write_lock)
            if policy == :unclean
                received = @async readline(peer)
                done = timedwait(() -> istaskdone(received), 30)
                @test done == :ok
                if done == :ok
                    request = JSON.parse(fetch(received))
                    @test request.params[2:5] == ["queued-old", "00000001", "66112234", "78563412"]
                    share = st.pending_shares[Int(request.id)]
                    @test share.generation == old.generation
                    @test share.difficulty == 16
                    @test share.nonce == UInt32(0x12345678)
                end
            else
                @test timedwait(() -> MonaCoinMiner.share_status(st).suppressed == 1, 30) == :ok
                @test st.next_id == 1
                @test isempty(st.pending_shares)
                @test bytesavailable(peer) == 0
            end
        finally
            islocked(st.rpc_write_lock) && unlock(st.rpc_write_lock)
            MonaCoinMiner.reset_connection_state!(st)
            close(peer)
            close(server)
        end
    end
end

@testset "an old socket reader cannot publish into a replacement connection" begin
    server = listen(ip"127.0.0.1", 0)
    port = getsockname(server)[2]
    accepted = @async accept(server)
    old_client = connect(ip"127.0.0.1", port)
    old_peer = fetch(accepted)
    st = MonaCoinMiner.StratumState("user", "pass"; sock = old_client)
    reader = @async MonaCoinMiner.process_socket!(st)
    yield() # The sticky reader has captured old_client and yielded on socket IO.
    @test istaskstarted(reader)
    accepted = @async accept(server)
    new_client = connect(ip"127.0.0.1", port)
    new_peer = fetch(accepted)
    try
        lock(st.rpc_lock) do
            st.sock = new_client
        end
        message = Dict("method" => "mining.notify", "params" =>
            Any["obsolete", repeat("00", 32), "01000000", "ffffffff", [], "20000000", "1b44dfdb", "66112233", true])
        write(old_peer, JSON.json(message) * "\n")
        flush(old_peer)
        done = timedwait(() -> istaskdone(reader), 30)
        @test done == :ok
        done == :ok && wait(reader)
        @test st.current_job === nothing
        @test isempty(st.valid_jobs)
    finally
        close(old_client)
        close(old_peer)
        MonaCoinMiner.reset_connection_state!(st)
        close(new_peer)
        close(server)
    end
end
