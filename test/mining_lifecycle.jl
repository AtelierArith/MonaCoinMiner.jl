# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

@testset "generation snapshots own their fields and counters" begin
    st = runtime_test_state()
    st.authorized = true
    st.current_job = runtime_test_job(merkle_branch = [repeat("00", 32)])
    MonaCoinMiner.maybe_restart_mining!(st; spawn_task = false, nworkers = 2)
    ctx = st.mining_context
    @test ctx isa MonaCoinMiner.MiningContext
    st.current_job.merkle_branch[1] = repeat("ff", 32)
    st.extranonce1 = "ffff"
    st.difficulty = 32
    @test ctx.extranonce1 == "abcd1234"
    @test ctx.difficulty == 16
    @test ctx.job.merkle_branch == [repeat("00", 32)]
    @test MonaCoinMiner.current_extranonce2(ctx, MonaCoinMiner.init_job_mining_state(ctx, ctx.job)) == "00000000"
    old_counts = ctx.worker_hash_counts
    st.job_seq += 1
    MonaCoinMiner.maybe_restart_mining!(st; spawn_task = false, nworkers = 2)
    @test ctx.cancelled[]
    @test st.mining_context !== ctx
    @test st.worker_hash_counts !== old_counts
    MonaCoinMiner.update_worker_hash_count!(ctx, 1, UInt64(17))
    @test old_counts[1][] == 17
    @test MonaCoinMiner.total_hashes(st) == 0
    @test MonaCoinMiner.submit_share!(st, ctx, "00000000", UInt32(0)) === nothing
end

@testset "queued old-generation shares are checked at send time" begin
    server = listen(ip"127.0.0.1", 0)
    port = getsockname(server)[2]
    accepted = @async accept(server)
    client = connect(ip"127.0.0.1", port)
    peer = fetch(accepted)
    st = runtime_test_state()
    st.sock = client
    st.authorized = true
    st.current_job = runtime_test_job()
    MonaCoinMiner.maybe_restart_mining!(st; spawn_task = false)
    ctx = st.mining_context
    lock(st.rpc_write_lock)
    try
        queued = Channel{Bool}(1)
        share = Threads.@spawn begin
            put!(queued, true)
            MonaCoinMiner.submit_share!(st, ctx, "00000000", UInt32(0))
        end
        take!(queued)
        notify = JSON.parse(JSON.json(Dict("method" => "mining.notify", "params" =>
            Any["next", repeat("00", 32), "01000000", "ffffffff", [], "20000000", "1b44dfdb", "66112233", true])))
        MonaCoinMiner.handle_message!(st, notify)
        @test ctx.cancelled[]
        unlock(st.rpc_write_lock)
        @test fetch(share) === nothing
        @test st.next_id == 1
        @test isempty(st.pending)
        @test bytesavailable(peer) == 0
    finally
        islocked(st.rpc_write_lock) && unlock(st.rpc_write_lock)
        MonaCoinMiner.reset_connection_state!(st)
        close(peer)
        close(server)
    end
end

@testset "real scan workers retire across frequent notifications" begin
    st = runtime_test_state(difficulty = floatmax(Float64))
    st.authorized = true
    st.current_job = runtime_test_job()
    MonaCoinMiner.maybe_restart_mining!(st; nworkers = 2)
    ctx = st.mining_context
    workers = copy(st.mining_tasks)
    try
        @test timedwait(() -> any(count[] > 0 for count in ctx.worker_hash_counts), 600) == :ok
        for i in 1:3
            notify = JSON.parse(JSON.json(Dict("method" => "mining.notify", "params" =>
                Any["job-$i", repeat("00", 32), "01000000", "ffffffff", [], "20000000", "1b44dfdb", "66112233", isodd(i)])))
            MonaCoinMiner.handle_message!(st, notify)
            MonaCoinMiner.maybe_restart_mining!(st; nworkers = 2)
            @test all(istaskdone, workers)
            @test all(task -> !istaskfailed(task), workers)
            @test ctx.cancelled[]
            @test st.mining_context !== ctx
            ctx = st.mining_context
            workers = copy(st.mining_tasks)
        end
    finally
        MonaCoinMiner.reset_connection_state!(st)
    end
    @test all(istaskdone, workers)
    @test all(task -> !istaskfailed(task), workers)
    @test isempty(st.mining_tasks)
end

@testset "reset joins a worker paused before its final statistics update" begin
    st = runtime_test_state()
    st.authorized = true
    st.current_job = runtime_test_job()
    MonaCoinMiner.maybe_restart_mining!(st; spawn_task = false, nworkers = 2)
    ctx = st.mining_context
    paused, resume = Channel{Bool}(1), Channel{Bool}(1)
    worker = Threads.@spawn begin
        put!(paused, true)
        take!(resume)
        MonaCoinMiner.update_worker_hash_count!(ctx, 2, UInt64(29))
    end
    push!(st.mining_tasks, worker)
    take!(paused)
    reset = Threads.@spawn MonaCoinMiner.reset_connection_state!(st)
    @test timedwait(() -> ctx.cancelled[], 10) == :ok
    @test !istaskdone(reset)
    @test length(ctx.worker_hash_counts) == 2
    put!(resume, true)
    wait(reset)
    @test istaskdone(worker)
    @test ctx.worker_hash_counts[2][] == 29
    @test isempty(st.worker_hash_counts)
    @test isempty(st.mining_tasks)
    @test st.mining_context === nothing
end

@testset "a retired context cannot submit on a reconnected socket" begin
    server = listen(ip"127.0.0.1", 0)
    port = getsockname(server)[2]
    accepted = @async accept(server)
    client = connect(ip"127.0.0.1", port)
    peer = fetch(accepted)
    st = runtime_test_state()
    st.sock = client
    st.authorized = true
    st.current_job = runtime_test_job()
    MonaCoinMiner.maybe_restart_mining!(st; spawn_task = false)
    old = st.mining_context
    MonaCoinMiner.reset_connection_state!(st)
    @test !isopen(client)
    close(peer)
    accepted = @async accept(server)
    st.sock = connect(ip"127.0.0.1", port)
    peer = fetch(accepted)
    try
        st.authorized = true
        st.extranonce1 = "abcd1234"
        st.extranonce2_size = 4
        st.current_job = runtime_test_job(job_id = "reconnected")
        MonaCoinMiner.maybe_restart_mining!(st; spawn_task = false)
        @test MonaCoinMiner.submit_share!(st, old, "00000000", UInt32(0)) === nothing
        id = MonaCoinMiner.submit_share!(st, st.mining_context, "00000000", UInt32(7))
        @test id == 1
        request = JSON.parse(readline(peer))
        @test request.params[2] == "reconnected"
        @test request.params[5] == "07000000"
    finally
        MonaCoinMiner.reset_connection_state!(st)
        close(peer)
        close(server)
    end
end

@testset "blocked share writer cannot delay generation retirement" begin
    server = listen(ip"127.0.0.1", 0)
    accepted = @async accept(server)
    client = connect(ip"127.0.0.1", getsockname(server)[2])
    peer = fetch(accepted)
    st = runtime_test_state()
    st.sock = client
    st.authorized = true
    st.current_job = runtime_test_job()
    MonaCoinMiner.maybe_restart_mining!(st; spawn_task=false, nworkers=1)
    old = st.mining_context
    lock(st.rpc_write_lock)
    try
        @test MonaCoinMiner.enqueue_share!(st, old, "00000000", UInt32(7))
        writer = st.share_writer
        @test timedwait(() -> lock(st.rpc_lock) do
            isempty(st.share_queue)
        end, 10) == :ok
        # A mining worker publishes without touching the held writer lock.
        worker = Threads.@spawn MonaCoinMiner.enqueue_share!(st, old, "00000000", UInt32(8))
        push!(st.mining_tasks, worker)
        @test fetch(worker)
        for i in 1:(MonaCoinMiner.MAX_PENDING_SHARES - 1)
            @test MonaCoinMiner.enqueue_share!(st, old, "00000000", UInt32(i))
        end
        @test !MonaCoinMiner.enqueue_share!(st, old, "00000000", UInt32(0))
        @test st.dropped_share_count == 1
        @test st.last_share_drop_reason == "share queue full"
        message = JSON.parse(JSON.json(Dict("method"=>"mining.notify", "params"=>
            Any["new", repeat("00",32), "01000000", "ffffffff", [], "20000000", "1b44dfdb", "66112233", true])))
        MonaCoinMiner.handle_message!(st, message)
        restart = Threads.@spawn MonaCoinMiner.maybe_restart_mining!(st; spawn_task=false, nworkers=1)
        @test timedwait(() -> istaskdone(restart), 10) == :ok
        wait(restart)
        @test istaskdone(worker)
        @test st.mining_context !== old
        @test !istaskdone(writer)
        @test isempty(st.pending)
        unlock(st.rpc_write_lock)
        @test timedwait(() -> lock(st.rpc_lock) do
            isempty(st.share_queue)
        end, 10) == :ok
        MonaCoinMiner.reset_connection_state!(st)
        @test istaskdone(writer)
        @test st.share_writer === nothing
        @test isempty(st.share_queue)
        @test bytesavailable(peer) == 0
    finally
        islocked(st.rpc_write_lock) && unlock(st.rpc_write_lock)
        MonaCoinMiner.reset_connection_state!(st)
        close(peer)
        close(server)
    end
end

@testset "subscription arriving last starts ready mining" begin
    server = listen(ip"127.0.0.1", 0)
    accepted = @async accept(server)
    client = connect(ip"127.0.0.1", getsockname(server)[2])
    peer = fetch(accepted)
    st = MonaCoinMiner.StratumState("worker", "password"; sock=client)
    st.difficulty = floatmax(Float64)
    st.pending[1] = "mining.subscribe"
    st.pending[2] = "mining.authorize"
    processor = Threads.@spawn begin
        try
            MonaCoinMiner.process_socket!(st)
        catch err
            err isa Base.IOError || err isa EOFError || rethrow()
        end
    end
    try
        write(peer, "{\"id\":2,\"result\":true}\n")
        write(peer, JSON.json(Dict("method"=>"mining.notify", "params"=>
            Any["new", repeat("00",32), "01000000", "ffffffff", [], "20000000", "1b44dfdb", "66112233", true])) * "\n")
        write(peer, "{\"id\":1,\"result\":[[],\"abcd1234\",4]}\n")
        flush(peer)
        @test timedwait(() -> lock(st.rpc_lock) do
            st.mining_context !== nothing
        end, 600) == :ok
        @test st.authorized
        @test st.current_job.job_id == "new"
        @test st.mining_context.extranonce1 == "abcd1234"
    finally
        close(peer)
        wait(processor)
        MonaCoinMiner.reset_connection_state!(st)
        close(server)
    end
end
