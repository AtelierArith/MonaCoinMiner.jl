# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

function hex2bytes(hex::AbstractString)
    # @assert iseven(length(hex))
    out = Vector{UInt8}(undef, length(hex) ÷ 2)
    for i in eachindex(out)
        j = 2 * i - 1
        out[i] = parse(UInt8, hex[j:(j+1)], base = 16)
    end
    return out
end

function runtime_test_job(;
    job_id = "job-1",
    prevhash = repeat("00", 32),
    coinb1 = "01000000",
    coinb2 = "ffffffff",
    merkle_branch = String[],
    version = "20000000",
    nbits = "1b44dfdb",
    ntime = "66112233",
    clean_jobs = true,
)
    return MonaCoinMiner.MiningJob(
        job_id = job_id,
        prevhash = prevhash,
        coinb1 = coinb1,
        coinb2 = coinb2,
        merkle_branch = merkle_branch,
        version = version,
        nbits = nbits,
        ntime = ntime,
        clean_jobs = clean_jobs,
    )
end

function runtime_test_state(;
    extranonce1 = "abcd1234",
    extranonce2_size = 4,
    difficulty = 16.0,
)
    st = MonaCoinMiner.StratumState("user", "pass"; sock = nothing)
    st.extranonce1 = extranonce1
    st.extranonce2_size = extranonce2_size
    st.difficulty = difficulty
    return st
end
