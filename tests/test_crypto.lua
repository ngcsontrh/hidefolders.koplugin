local mocks = dofile("tests/mocks.lua")
mocks.installBase()

if not package.path:find("src/%?%.lua") then
    package.path = "src/?.lua;" .. package.path
end
package.loaded["hidefolders_crypto"] = nil
local crypto = require("hidefolders_crypto")

local passed = 0
local function check(name, fn)
    fn()
    passed = passed + 1
    print("  [PASS] " .. name)
end

print("Running test_crypto.lua...")

check("uuid4 produces valid RFC 4122 v4 strings", function()
    local pattern = "^[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]%-[0-9a-f][0-9a-f][0-9a-f][0-9a-f]%-4[0-9a-f][0-9a-f][0-9a-f]%-[89ab][0-9a-f][0-9a-f][0-9a-f]%-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]$"
    local seen = {}
    for _ = 1, 20 do
        local u = crypto.uuid4()
        assert(u:match(pattern), "Invalid UUIDv4: " .. tostring(u))
        assert(not seen[u], "Duplicate UUIDv4 generated: " .. tostring(u))
        seen[u] = true
    end
end)

check("randomBytes and hexToBin/binToHex roundtrip", function()
    local rb = crypto.randomBytes(32)
    assert(#rb == 32, "Expected 32 random bytes")
    local hex = crypto.binToHex(rb)
    assert(#hex == 64, "Expected 64 hex chars")
    assert(crypto.hexToBin(hex) == rb, "Hex roundtrip mismatch")
    assert(crypto.randomBytes(0) == "", "Expected empty string for 0 bytes")
end)

check("encryptBuffer/decryptBuffer roundtrip and MAC tamper detection", function()
    local key = crypto.randomBytes(32)
    local samples = {
        "",
        "hello",
        string.rep("KOReader secret data 12345!\n", 500),
    }
    for _, msg in ipairs(samples) do
        local ct, err = crypto.encryptBuffer(msg, key)
        assert(ct and not err, "encryptBuffer failed: " .. tostring(err))
        assert(ct:sub(1, 4) == "HFV1", "Missing HFV1 header")
        local pt, derr = crypto.decryptBuffer(ct, key)
        assert(pt == msg and not derr, "decryptBuffer mismatch: " .. tostring(derr))

        local flipped = string.char((string.byte(ct, -1) + 1) % 256)
        local tampered = ct:sub(1, -2) .. flipped
        local bad_pt, bad_err = crypto.decryptBuffer(tampered, key)
        assert(bad_pt == nil and bad_err and bad_err:find("MAC"), "Tamper not detected")
    end
end)

check("encryptFile/decryptFile (empty, small, multi-chunk >64KB, SHA-256 mismatch)", function()
    local key = crypto.randomBytes(32)
    local tmp = os.getenv("TEMP") or os.getenv("TMP") or "/tmp"
    local sep = package.config:sub(1, 1)
    local payloads = {
        "",
        "short file content",
        string.rep("0123456789ABCDEF", 9000), -- 144 KB (> 2 chunks of 64 KB)
    }

    for idx, payload in ipairs(payloads) do
        local src = tmp .. sep .. "hf_tc_src_" .. idx .. ".bin"
        local enc = tmp .. sep .. "hf_tc_enc_" .. idx .. ".bin"
        local dec = tmp .. sep .. "hf_tc_dec_" .. idx .. ".bin"

        local f = assert(io.open(src, "wb"))
        f:write(payload)
        f:close()

        local info, eerr = crypto.encryptFile(src, enc, key)
        assert(info and not eerr, "encryptFile failed: " .. tostring(eerr))
        assert(info.size == #payload, "Encrypted size mismatch")
        assert(#info.sha256 == 64, "Expected 64-char SHA-256 hex")

        local dinfo, derr = crypto.decryptFile(enc, dec, key, info.sha256)
        assert(dinfo and not derr, "decryptFile failed: " .. tostring(derr))
        assert(dinfo.size == #payload, "Decrypted size mismatch")
        assert(dinfo.sha256 == info.sha256, "SHA-256 digest mismatch")

        local rf = assert(io.open(dec, "rb"))
        local out = rf:read("*a")
        rf:close()
        assert(out == payload, "File roundtrip content mismatch for sample " .. idx)

        local bad_dec, herr = crypto.decryptFile(enc, dec, key, string.rep("0", 64))
        assert(bad_dec == nil and herr and herr:find("SHA%-256"), "Expected SHA-256 mismatch error")

        os.remove(src)
        os.remove(enc)
        os.remove(dec)
    end
end)

check("hashPin and verifyPin", function()
    local salt = crypto.binToHex(crypto.randomBytes(16))
    local h = crypto.hashPin("1234", salt)
    assert(#h == 64, "Expected 64-char PIN hash")
    assert(crypto.verifyPin("1234", salt, h) == true, "Expected valid PIN to pass")
    assert(crypto.verifyPin("4321", salt, h) == false, "Expected wrong PIN to fail")
end)

return passed
