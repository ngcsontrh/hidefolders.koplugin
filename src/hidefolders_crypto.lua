local bit = require("bit")

local ok_sha2, sha2 = pcall(require, "ffi/sha2")
if not ok_sha2 or not sha2 then
    sha2 = require("sha2")
end

local crypto = {}

local MAGIC = "HFV1"
local NONCE_LEN = 16
local MAC_LEN = 32
local CHUNK_SIZE = 65536 -- Must be a multiple of 32 for aligned SHA-256 block counters
local PIN_ROUNDS = 2000

local _drbg_state = nil
local _drbg_counter = 0

function crypto.hexToBin(hex)
    return (hex:gsub("..", function(cc)
        return string.char(tonumber(cc, 16))
    end))
end

function crypto.binToHex(bin)
    return (bin:gsub(".", function(c)
        return string.format("%02x", string.byte(c))
    end))
end

function crypto.sha256Hex(str)
    return sha2.sha256(str)
end

function crypto.sha256Bin(str)
    return crypto.hexToBin(sha2.sha256(str))
end

function crypto.newHasher()
    local append = sha2.sha256()
    return {
        update = function(_, chunk)
            if chunk and #chunk > 0 then
                append(chunk)
            end
        end,
        finalize = function()
            return append()
        end,
    }
end

local function urandomBytes(n)
    local f = io.open("/dev/urandom", "rb")
    if not f then
        return nil
    end
    local data = f:read(n)
    f:close()
    if data and #data == n then
        return data
    end
    return nil
end

local function fallbackRandomBytes(n)
    if not _drbg_state then
        local t = {}
        math.randomseed(os.time() + math.floor(os.clock() * 1000000))
        _drbg_state = crypto.sha256Bin(table.concat({
            tostring(os.time()),
            tostring(os.clock()),
            tostring({}),
            tostring(t),
            tostring(math.random(0, 2147483647)),
            tostring(math.random(0, 2147483647)),
        }, "|"))
    end
    local out = {}
    local produced = 0
    while produced < n do
        _drbg_counter = _drbg_counter + 1
        local block = crypto.sha256Bin(
            _drbg_state .. "|" .. tostring(_drbg_counter) .. "|" .. tostring(os.clock()) .. "|" .. tostring(math.random(0, 2147483647))
        )
        _drbg_state = crypto.sha256Bin(_drbg_state .. block)
        out[#out + 1] = block
        produced = produced + #block
    end
    return table.concat(out):sub(1, n)
end

function crypto.randomBytes(n)
    if n <= 0 then
        return ""
    end
    return urandomBytes(n) or fallbackRandomBytes(n)
end

function crypto.uuid4()
    local b = { string.byte(crypto.randomBytes(16), 1, 16) }
    -- RFC 4122 version 4 (0100xxxx)
    b[7] = bit.bor(bit.band(b[7], 0x0F), 0x40)
    -- RFC 4122 variant 1 (10xxxxxx)
    b[9] = bit.bor(bit.band(b[9], 0x3F), 0x80)
    return string.format(
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        b[1], b[2], b[3], b[4],
        b[5], b[6],
        b[7], b[8],
        b[9], b[10],
        b[11], b[12], b[13], b[14], b[15], b[16]
    )
end

local function encodeCounterBE8(counter)
    local b8 = counter % 256
    counter = math.floor(counter / 256)
    local b7 = counter % 256
    counter = math.floor(counter / 256)
    local b6 = counter % 256
    counter = math.floor(counter / 256)
    local b5 = counter % 256
    counter = math.floor(counter / 256)
    local b4 = counter % 256
    counter = math.floor(counter / 256)
    local b3 = counter % 256
    counter = math.floor(counter / 256)
    local b2 = counter % 256
    counter = math.floor(counter / 256)
    local b1 = counter % 256
    return string.char(b1, b2, b3, b4, b5, b6, b7, b8)
end

local function constantTimeEqual(a, b)
    if type(a) ~= "string" or type(b) ~= "string" or #a ~= #b then
        return false
    end
    local diff = 0
    for i = 1, #a do
        diff = bit.bor(diff, bit.bxor(string.byte(a, i), string.byte(b, i)))
    end
    return diff == 0
end

local sbyte = string.byte
local schar = string.char
local bxor = bit.bxor
local tconcat = table.concat
local table_unpack = table.unpack or unpack

function crypto.xorStreamChunk(chunk, key_bin, nonce_bin, counter)
    local len = #chunk
    if len == 0 then
        return "", counter
    end
    local parts = {}
    local part_idx = 0
    local pos = 1
    local block_out = {}

    while pos <= len do
        local keystream = crypto.sha256Bin(key_bin .. nonce_bin .. encodeCounterBE8(counter))
        counter = counter + 1
        local remaining = len - pos + 1
        local n = remaining < 32 and remaining or 32
        for i = 1, n do
            block_out[i] = bxor(sbyte(chunk, pos + i - 1), sbyte(keystream, i))
        end
        for i = n + 1, 32 do
            block_out[i] = nil
        end
        part_idx = part_idx + 1
        parts[part_idx] = schar(table_unpack(block_out, 1, n))
        pos = pos + n
    end

    return tconcat(parts), counter
end

function crypto.encryptBuffer(plaintext, key_bin)
    if type(plaintext) ~= "string" then
        return nil, "Plaintext must be a string"
    end
    if type(key_bin) ~= "string" or #key_bin ~= 32 then
        return nil, "Invalid encryption key"
    end
    local nonce = crypto.randomBytes(NONCE_LEN)
    local mac = crypto.sha256Bin(key_bin .. nonce .. plaintext)
    local encrypted = crypto.xorStreamChunk(plaintext, key_bin, nonce, 0)
    return MAGIC .. nonce .. mac .. encrypted
end

function crypto.decryptBuffer(ciphertext, key_bin)
    if type(ciphertext) ~= "string" then
        return nil, "Ciphertext must be a string"
    end
    if type(key_bin) ~= "string" or #key_bin ~= 32 then
        return nil, "Invalid decryption key"
    end
    local header_len = #MAGIC + NONCE_LEN + MAC_LEN
    if #ciphertext < header_len then
        return nil, "Corrupted vault data (too short)"
    end
    local magic = ciphertext:sub(1, #MAGIC)
    if magic ~= MAGIC then
        return nil, "Invalid vault format header"
    end
    local nonce_start = #MAGIC + 1
    local mac_start = nonce_start + NONCE_LEN
    local data_start = mac_start + MAC_LEN

    local nonce = ciphertext:sub(nonce_start, mac_start - 1)
    local stored_mac = ciphertext:sub(mac_start, data_start - 1)
    local encrypted = ciphertext:sub(data_start)

    local plaintext = crypto.xorStreamChunk(encrypted, key_bin, nonce, 0)
    local computed_mac = crypto.sha256Bin(key_bin .. nonce .. plaintext)
    if not constantTimeEqual(stored_mac, computed_mac) then
        return nil, "Integrity check failed (MAC mismatch)"
    end
    return plaintext
end

function crypto.encryptFile(src_path, dst_path, key_bin)
    if type(key_bin) ~= "string" or #key_bin ~= 32 then
        return nil, "Invalid encryption key"
    end
    local src, src_err = io.open(src_path, "rb")
    if not src then
        return nil, "Cannot open source file: " .. tostring(src_err)
    end
    local dst, dst_err = io.open(dst_path, "wb")
    if not dst then
        src:close()
        return nil, "Cannot create destination file: " .. tostring(dst_err)
    end

    local nonce = crypto.randomBytes(NONCE_LEN)
    local ok_hdr, hdr_err = dst:write(MAGIC, nonce)
    if not ok_hdr then
        src:close()
        dst:close()
        os.remove(dst_path)
        return nil, "Write error (header): " .. tostring(hdr_err)
    end

    local hasher = crypto.newHasher()
    local counter = 0
    local total_bytes = 0

    while true do
        local chunk = src:read(CHUNK_SIZE)
        if not chunk or #chunk == 0 then
            break
        end
        total_bytes = total_bytes + #chunk
        hasher:update(chunk)
        local enc_chunk
        enc_chunk, counter = crypto.xorStreamChunk(chunk, key_bin, nonce, counter)
        local ok_w, w_err = dst:write(enc_chunk)
        if not ok_w then
            src:close()
            dst:close()
            os.remove(dst_path)
            return nil, "Write error: " .. tostring(w_err)
        end
    end

    src:close()
    local ok_c, c_err = dst:close()
    if not ok_c then
        os.remove(dst_path)
        return nil, "Close error: " .. tostring(c_err)
    end

    return {
        size = total_bytes,
        sha256 = hasher:finalize(),
    }
end

function crypto.decryptFile(src_path, dst_path, key_bin, expected_sha256)
    if type(key_bin) ~= "string" or #key_bin ~= 32 then
        return nil, "Invalid decryption key"
    end
    local src, src_err = io.open(src_path, "rb")
    if not src then
        return nil, "Cannot open encrypted blob: " .. tostring(src_err)
    end

    local magic = src:read(#MAGIC)
    if magic ~= MAGIC then
        src:close()
        return nil, "Invalid encrypted file header"
    end
    local nonce = src:read(NONCE_LEN)
    if not nonce or #nonce ~= NONCE_LEN then
        src:close()
        return nil, "Corrupted encrypted file nonce"
    end

    local dst, dst_err = io.open(dst_path, "wb")
    if not dst then
        src:close()
        return nil, "Cannot create restored file: " .. tostring(dst_err)
    end

    local hasher = crypto.newHasher()
    local counter = 0
    local total_bytes = 0

    while true do
        local chunk = src:read(CHUNK_SIZE)
        if not chunk or #chunk == 0 then
            break
        end
        local dec_chunk
        dec_chunk, counter = crypto.xorStreamChunk(chunk, key_bin, nonce, counter)
        total_bytes = total_bytes + #dec_chunk
        hasher:update(dec_chunk)
        local ok_w, w_err = dst:write(dec_chunk)
        if not ok_w then
            src:close()
            dst:close()
            os.remove(dst_path)
            return nil, "Write error: " .. tostring(w_err)
        end
    end

    src:close()
    local ok_c, c_err = dst:close()
    if not ok_c then
        os.remove(dst_path)
        return nil, "Close error: " .. tostring(c_err)
    end

    local actual_sha256 = hasher:finalize()
    if expected_sha256 and expected_sha256 ~= "" and actual_sha256 ~= expected_sha256 then
        os.remove(dst_path)
        return nil, "Integrity check failed (SHA-256 mismatch)"
    end

    return {
        size = total_bytes,
        sha256 = actual_sha256,
    }
end

function crypto.hashPin(pin, salt_hex)
    local acc = salt_hex .. ":" .. pin
    for _ = 1, PIN_ROUNDS do
        acc = crypto.sha256Hex(acc .. ":" .. salt_hex)
    end
    return acc
end

function crypto.verifyPin(pin, salt_hex, expected_hash)
    if type(pin) ~= "string" or type(salt_hex) ~= "string" or type(expected_hash) ~= "string" then
        return false
    end
    local computed = crypto.hashPin(pin, salt_hex)
    return constantTimeEqual(computed, expected_hash)
end

return crypto
