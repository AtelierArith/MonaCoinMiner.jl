# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Satoshi Terasaki and contributors

using Test
using Aqua
using MonaCoinMiner

@testset "Aqua" begin
    Aqua.test_all(MonaCoinMiner)
end
