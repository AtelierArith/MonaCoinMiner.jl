# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

@testset "checked hex decoding" begin
    @test MonaCoinMiner.share_target_words_from_difficulty(nextfloat(0.0)) ==
        (typemax(UInt128), typemax(UInt128))
    for decode in (MonaCoinMiner.hex2bytes_into!, MonaCoinMiner.hex2bytes_reversed_into!, MonaCoinMiner.hex2bytes_swab32_into!)
        for input in ("0", "gg", "é0", "0011223344")
            out = fill(0xaa, 4)
            @test_throws ArgumentError decode(out, 1, input)
            @test out == fill(0xaa, 4)
        end
        @test_throws ArgumentError decode(zeros(UInt8, 4), 0, "00112233")
        @test_throws ArgumentError decode(zeros(UInt8, 3), 1, "00112233")
    end
    @test_throws ArgumentError MonaCoinMiner.hex2bytes_vec("0")
    @test MonaCoinMiner.hex2bytes_vec("aB01") == UInt8[0xab, 0x01]
    for decode in (MonaCoinMiner.hex2bytes_into!, MonaCoinMiner.hex2bytes_reversed_into!, MonaCoinMiner.hex2bytes_swab32_into!)
        out = fill(0xaa, 6)
        decode(out, 2, "00112233")
        @test out[[1, 6]] == UInt8[0xaa, 0xaa]
        @test out[2:5] == (decode === MonaCoinMiner.hex2bytes_into! ? UInt8[0, 0x11, 0x22, 0x33] : UInt8[0x33, 0x22, 0x11, 0])
    end
end

@testset "subscribe validation is atomic" begin
    st = runtime_test_state()
    for size in (0, 17, -1, 1.5, true, "4"), extranonce in ("abcd", "0", "zz", 42)
        st.pending[1] = "mining.subscribe"
        old = (st.extranonce1, st.extranonce2_size, st.extranonce2_counter)
        response = JSON.parse(JSON.json(Dict("id" => 1, "result" => [Any[], extranonce, size])))
        @test_logs (:warn, r"Rejected malformed") MonaCoinMiner.handle_message!(st, response)
        @test (st.extranonce1, st.extranonce2_size, st.extranonce2_counter) == old
    end
    st.pending[2] = "mining.subscribe"
    MonaCoinMiner.handle_message!(st, JSON.parse("{\"id\":2,\"result\":[[],\"abcd\",16]}"))
    @test st.extranonce2_size == 16
end

@testset "Stratum JSON parsing" begin
    msg = MonaCoinMiner.parse_line("""{"id":7,"result":false,"error":[23,"low difficulty share",null]}""")
    @test msg isa JSON.Object
    @test msg.id === 7
    @test msg.result === false
    @test msg.error == Any[23, "low difficulty share", nothing]

    st = runtime_test_state()
    MonaCoinMiner.handle_message!(st, MonaCoinMiner.parse_line(
        """{"method":"mining.set_difficulty","params":[32]}"""))
    @test st.difficulty == 32.0

    for raw in ("{", "", "{\"params\":[NaN]}", "{\"params\":[Infinity]}")
        @test_logs (:warn, r"JSON parse failed") begin
            @test MonaCoinMiner.parse_line(raw) === nothing
        end
    end
end

@testset "bounded Stratum framing and malformed message shapes" begin
    @test MonaCoinMiner.read_stratum_line(IOBuffer("one\ntwo\n")) == "one"
    @test_throws ArgumentError MonaCoinMiner.read_stratum_line(IOBuffer(repeat("a", MonaCoinMiner.MAX_STRATUM_LINE_BYTES + 1)))
    st = runtime_test_state()
    for raw in ("[]", "42", "{\"id\":null}", "{\"method\":42}", "{\"method\":\"mining.notify\",\"params\":42}")
        @test_logs (:warn, r"Rejected malformed|missing params") MonaCoinMiner.handle_message!(st, JSON.parse(raw))
        @test st.current_job === nothing
    end
    # Deterministic malformed-length sweep only invokes checked boundaries.
    for n in 0:130
        n == 64 && continue
        params = Any["job", repeat("0", n), "", "", [], "20000000", "1b44dfdb", "66112233", true]
        @test_throws ArgumentError MonaCoinMiner.validate_notify(params)
    end
end

@testset "Stratum rejects malformed fields without publishing jobs" begin
    valid = Any["job", repeat("00", 32), "0100", "ff", Any[repeat("ab", 32)], "20000000", "1b44dfdb", "66112233", true]
    st = runtime_test_state()
    send(params) = MonaCoinMiner.handle_message!(st, JSON.parse(JSON.json(Dict("method" => "mining.notify", "params" => params))))
    send(valid)
    @test st.job_seq == 1
    previous = st.current_job
    for index in (3, 4)
        params = copy(valid)
        params[index] = repeat("00", 524_289)
        @test_logs (:warn, r"Rejected malformed") send(params)
        @test st.current_job === previous
    end
    for index in 1:9
        for value in (nothing, 1, false, Dict("x" => 1))
            index == 9 && value === false && continue
            params = copy(valid)
            params[index] = value
            @test_logs (:warn, r"Rejected malformed") send(params)
            @test st.current_job === previous
            @test st.job_seq == 1
        end
    end
    for index in (2, 3, 4, 6, 7, 8), value in ("0", "zz", "é0")
        params = copy(valid)
        params[index] = value
        @test_logs (:warn, r"Rejected malformed") send(params)
        @test st.current_job === previous
    end
    for value in (Any["00"], Any[repeat("00", 33)], fill(repeat("00", 32), 65))
        params = copy(valid)
        params[5] = value
        @test_logs (:warn, r"Rejected malformed") send(params)
    end
    for value in (0, -1, Inf, NaN, true, "1")
        before = st.difficulty
        @test_logs (:warn, r"Rejected malformed") MonaCoinMiner.handle_message!(st,
            JSON.parse(JSON.json(Dict("method" => "mining.set_difficulty", "params" => [value]); allownan = true); allownan = true))
        @test st.difficulty == before
    end
end
