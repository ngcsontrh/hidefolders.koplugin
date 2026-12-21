local bit = require("bit")

local ok_sha2, sha2 = pcall(require, "ffi/sha2")
if not ok_sha2 or not sha2 then
    sha2 = require("sha2")
end

local ffi
do
    local ok_ffi, mod = pcall(require, "ffi")
    if ok_ffi and mod and mod.abi and mod.abi("le") then
        ffi = mod
    end
end

local crypto = {}

local MAGIC = "HFV2"
local MAGIC_LEN = 4
local NONCE_LEN = 16
local CHECKSUM_HEX_LEN = 8
local CHUNK_SIZE = 65536
local PIN_ROUNDS = 2000
local MASK32 = 0xffffffff
local CHECKSUM_INIT = 0x811c9dc5

local band, bor, bxor = bit.band, bit.bor, bit.bxor
local lshift, rshift = bit.lshift, bit.rshift
local rol, tobit = bit.rol, bit.tobit
local sbyte = string.byte
local schar = string.char
local sfmt = string.format
local tconcat = table.concat
local table_unpack = table.unpack or unpack

local drbg_state = nil
local drbg_counter = 0

function crypto.hexToBin(hex)
    return (hex:gsub("..", function(cc)
        return schar(tonumber(cc, 16))
    end))
end

function crypto.binToHex(bin)
    return (bin:gsub(".", function(c)
        return sfmt("%02x", sbyte(c))
    end))
end

function crypto.sha256Hex(str)
    return sha2.sha256(str)
end

function crypto.sha256Bin(str)
    return crypto.hexToBin(sha2.sha256(str))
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
    if not drbg_state then
        local t = {}
        math.randomseed(os.time() + math.floor(os.clock() * 1000000))
        drbg_state = crypto.sha256Bin(tconcat({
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
        drbg_counter = drbg_counter + 1
        local block = crypto.sha256Bin(
            drbg_state .. "|" .. tostring(drbg_counter) .. "|" .. tostring(os.clock()) .. "|" .. tostring(math.random(0, 2147483647))
        )
        drbg_state = crypto.sha256Bin(drbg_state .. block)
        out[#out + 1] = block
        produced = produced + #block
    end
    return tconcat(out):sub(1, n)
end

function crypto.randomBytes(n)
    if n <= 0 then
        return ""
    end
    return urandomBytes(n) or fallbackRandomBytes(n)
end

function crypto.uuid4()
    local b = { sbyte(crypto.randomBytes(16), 1, 16) }
    b[7] = bor(band(b[7], 0x0F), 0x40)
    b[9] = bor(band(b[9], 0x3F), 0x80)
    return sfmt(
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        b[1], b[2], b[3], b[4],
        b[5], b[6],
        b[7], b[8],
        b[9], b[10],
        b[11], b[12], b[13], b[14], b[15], b[16]
    )
end

local function constantTimeEqual(a, b)
    if type(a) ~= "string" or type(b) ~= "string" or #a ~= #b then
        return false
    end
    local diff = 0
    for i = 1, #a do
        diff = bor(diff, bxor(sbyte(a, i), sbyte(b, i)))
    end
    return diff == 0
end

local function hex32(h)
    if bit.tohex then
        return bit.tohex(h, 8)
    end
    if h < 0 then
        h = h + 4294967296
    end
    return sfmt("%08x", h)
end

local Stream = {}
Stream.__index = Stream

function crypto.newStream(key_bin, nonce_bin, decrypting)
    local seed = crypto.sha256Bin(key_bin .. nonce_bin)
    local w = {}
    for i = 0, 3 do
        local b1, b2, b3, b4 = sbyte(seed, i * 4 + 1, i * 4 + 4)
        w[i + 1] = band(b1 + b2 * 256 + b3 * 65536 + b4 * 16777216, MASK32)
    end
    if w[1] == 0 and w[2] == 0 and w[3] == 0 and w[4] == 0 then
        w[1] = 1
    end
    return setmetatable({
        x = w[1], y = w[2], z = w[3], w = w[4],
        h = band(CHECKSUM_INIT, MASK32),
        decrypting = decrypting and true or false,
    }, Stream)
end

local ffi_buf, ffi_buf_size

local function processFFI(self, chunk, n)
    if not ffi_buf or ffi_buf_size < n then
        ffi_buf_size = math.max(n, CHUNK_SIZE)
        ffi_buf = ffi.new("uint8_t[?]", ffi_buf_size)
    end
    local buf = ffi_buf
    ffi.copy(buf, chunk, n)
    local words = ffi.cast("int32_t*", buf)
    local x, y, z, w, h = self.x, self.y, self.z, self.w, self.h
    local nwords = rshift(n, 2)
    if self.decrypting then
        for i = 0, nwords - 1 do
            local t = bxor(x, lshift(x, 11))
            x, y, z = y, z, w
            w = bxor(bxor(w, rshift(w, 19)), bxor(t, rshift(t, 8)))
            local o = bxor(words[i], w)
            words[i] = o
            h = tobit(rol(h, 5) + o)
        end
    else
        for i = 0, nwords - 1 do
            local t = bxor(x, lshift(x, 11))
            x, y, z = y, z, w
            w = bxor(bxor(w, rshift(w, 19)), bxor(t, rshift(t, 8)))
            local v = words[i]
            words[i] = bxor(v, w)
            h = tobit(rol(h, 5) + v)
        end
    end
    local tail_start = lshift(nwords, 2)
    if tail_start < n then
        local t = bxor(x, lshift(x, 11))
        x, y, z = y, z, w
        w = bxor(bxor(w, rshift(w, 19)), bxor(t, rshift(t, 8)))
        for k = 0, n - tail_start - 1 do
            local v = buf[tail_start + k]
            local o = bxor(v, band(rshift(w, 8 * k), 255))
            buf[tail_start + k] = o
            h = tobit(rol(h, 5) + (self.decrypting and o or v))
        end
    end
    self.x, self.y, self.z, self.w, self.h = x, y, z, w, h
    return ffi.string(buf, n)
end

local function processLua(self, chunk, n)
    local x, y, z, w, h = self.x, self.y, self.z, self.w, self.h
    local dec = self.decrypting
    local parts, part_idx = {}, 0
    local bytes, bcount = {}, 0
    local nw_end = n - n % 4
    for pos = 1, nw_end, 4 do
        local t = bxor(x, lshift(x, 11))
        x, y, z = y, z, w
        w = bxor(bxor(w, rshift(w, 19)), bxor(t, rshift(t, 8)))
        local a, b, c, d = sbyte(chunk, pos, pos + 3)
        local oa = bxor(a, band(w, 255))
        local ob = bxor(b, band(rshift(w, 8), 255))
        local oc = bxor(c, band(rshift(w, 16), 255))
        local od = bxor(d, band(rshift(w, 24), 255))
        local word = dec
            and (oa + ob * 256 + oc * 65536 + od * 16777216)
            or (a + b * 256 + c * 65536 + d * 16777216)
        h = band(bor(lshift(h, 5), rshift(h, 27)) + word, MASK32)
        bytes[bcount + 1], bytes[bcount + 2], bytes[bcount + 3], bytes[bcount + 4] = oa, ob, oc, od
        bcount = bcount + 4
        if bcount >= 4096 then
            part_idx = part_idx + 1
            parts[part_idx] = schar(table_unpack(bytes, 1, bcount))
            bcount = 0
        end
    end
    if nw_end < n then
        local t = bxor(x, lshift(x, 11))
        x, y, z = y, z, w
        w = bxor(bxor(w, rshift(w, 19)), bxor(t, rshift(t, 8)))
        for k = 0, n - nw_end - 1 do
            local v = sbyte(chunk, nw_end + k + 1)
            local o = bxor(v, band(rshift(w, 8 * k), 255))
            h = band(bor(lshift(h, 5), rshift(h, 27)) + (dec and o or v), MASK32)
            bcount = bcount + 1
            bytes[bcount] = o
        end
    end
    if bcount > 0 then
        part_idx = part_idx + 1
        parts[part_idx] = schar(table_unpack(bytes, 1, bcount))
    end
    self.x, self.y, self.z, self.w, self.h = x, y, z, w, h
    return tconcat(parts)
end

function Stream:process(chunk)
    local n = #chunk
    if n == 0 then
        return ""
    end
    if ffi then
        return processFFI(self, chunk, n)
    end
    return processLua(self, chunk, n)
end

function Stream:checksum()
    return hex32(self.h)
end

local function checkKey(key_bin)
    return type(key_bin) == "string" and #key_bin == 32
end

function crypto.encryptBuffer(plaintext, key_bin)
    if type(plaintext) ~= "string" then
        return nil, "Plaintext must be a string"
    end
    if not checkKey(key_bin) then
        return nil, "Invalid encryption key"
    end
    local nonce = crypto.randomBytes(NONCE_LEN)
    local stream = crypto.newStream(key_bin, nonce, false)
    local encrypted = stream:process(plaintext)
    return MAGIC .. nonce .. stream:checksum() .. encrypted
end

function crypto.decryptBuffer(ciphertext, key_bin)
    if type(ciphertext) ~= "string" then
        return nil, "Ciphertext must be a string"
    end
    if not checkKey(key_bin) then
        return nil, "Invalid decryption key"
    end
    local header_len = MAGIC_LEN + NONCE_LEN + CHECKSUM_HEX_LEN
    if #ciphertext < header_len then
        return nil, "Corrupted vault data (too short)"
    end
    if ciphertext:sub(1, MAGIC_LEN) ~= MAGIC then
        return nil, "Invalid vault format header"
    end
    local nonce = ciphertext:sub(MAGIC_LEN + 1, MAGIC_LEN + NONCE_LEN)
    local stored = ciphertext:sub(MAGIC_LEN + NONCE_LEN + 1, header_len)
    local stream = crypto.newStream(key_bin, nonce, true)
    local plaintext = stream:process(ciphertext:sub(header_len + 1))
    if not constantTimeEqual(stored, stream:checksum()) then
        return nil, "Integrity check failed (checksum mismatch)"
    end
    return plaintext
end

local FileJob = {}
FileJob.__index = FileJob

function FileJob:_closeAll()
    if self.src then
        pcall(self.src.close, self.src)
        self.src = nil
    end
    if self.dst then
        pcall(self.dst.close, self.dst)
        self.dst = nil
    end
end

function FileJob:abort()
    self:_closeAll()
    if self.dst_path and not self.finished then
        os.remove(self.dst_path)
    end
end

function FileJob:_fail(msg)
    self:abort()
    return nil, msg
end

function FileJob:_finish()
    self.src:close()
    self.src = nil
    local ok_c, c_err = self.dst:close()
    self.dst = nil
    if not ok_c then
        return self:_fail("Close error: " .. tostring(c_err))
    end

    local actual = self.stream:checksum()
    if self.decrypting and self.expected and self.expected ~= "" and actual ~= self.expected then
        return self:_fail("Integrity check failed (checksum mismatch)")
    end
    self.finished = true
    self.result = { size = self.size, checksum = actual }
    return true, 0
end

function FileJob:step()
    if self.finished then
        return true, 0
    end
    local chunk = self.src:read(CHUNK_SIZE)
    if not chunk or #chunk == 0 then
        return self:_finish()
    end
    local out = self.stream:process(chunk)
    self.size = self.size + #chunk
    local ok_w, w_err = self.dst:write(out)
    if not ok_w then
        return self:_fail("Write error: " .. tostring(w_err))
    end
    return false, #chunk
end

function crypto.openEncryptJob(src_path, dst_path, key_bin)
    if not checkKey(key_bin) then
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
    local job = setmetatable({
        src = src, dst = dst, dst_path = dst_path,
        decrypting = false, size = 0,
    }, FileJob)
    local nonce = crypto.randomBytes(NONCE_LEN)
    local ok_hdr, hdr_err = dst:write(MAGIC, nonce)
    if not ok_hdr then
        return job:_fail("Write error (header): " .. tostring(hdr_err))
    end
    job.stream = crypto.newStream(key_bin, nonce, false)
    return job
end

function crypto.openDecryptJob(src_path, dst_path, key_bin, expected)
    if not checkKey(key_bin) then
        return nil, "Invalid decryption key"
    end
    local src, src_err = io.open(src_path, "rb")
    if not src then
        return nil, "Cannot open encrypted blob: " .. tostring(src_err)
    end
    local magic = src:read(MAGIC_LEN)
    local nonce = src:read(NONCE_LEN)
    if magic ~= MAGIC or not nonce or #nonce ~= NONCE_LEN then
        src:close()
        return nil, "Invalid encrypted file header"
    end
    local dst, dst_err = io.open(dst_path, "wb")
    if not dst then
        src:close()
        return nil, "Cannot create restored file: " .. tostring(dst_err)
    end
    return setmetatable({
        src = src, dst = dst, dst_path = dst_path,
        decrypting = true, size = 0, expected = expected,
        stream = crypto.newStream(key_bin, nonce, true),
    }, FileJob)
end

local function runToEnd(job)
    while true do
        local done, err = job:step()
        if done == nil then
            return nil, err
        end
        if done then
            return job.result
        end
    end
end

function crypto.encryptFile(src_path, dst_path, key_bin)
    local job, err = crypto.openEncryptJob(src_path, dst_path, key_bin)
    if not job then
        return nil, err
    end
    return runToEnd(job)
end

function crypto.decryptFile(src_path, dst_path, key_bin, expected)
    local job, err = crypto.openDecryptJob(src_path, dst_path, key_bin, expected)
    if not job then
        return nil, err
    end
    return runToEnd(job)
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
    return constantTimeEqual(crypto.hashPin(pin, salt_hex), expected_hash)
end

return crypto
