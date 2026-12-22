local M = {}

local function isWindows()
    return package.config:sub(1, 1) == "\\"
end

M.isWindows = isWindows

local function psQuote(str)
    return "'" .. tostring(str):gsub("'", "''") .. "'"
end

local function shQuote(str)
    return "'" .. tostring(str):gsub("'", "'\\''") .. "'"
end

local function fakeHash(s)
    local h1, h2, h3, h4 = 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a
    local h5, h6, h7, h8 = 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    local bxor, band, rshift
    local ok_bit, bit = pcall(require, "bit")
    if ok_bit and bit then
        bxor, band, rshift = bit.bxor, bit.band, bit.rshift
    else
        local ops = assert(load([[
            return function(a, b) return a ~ b end,
                   function(a, b) return a & b end,
                   function(a, b) return a >> b end
        ]]))
        bxor, band, rshift = ops()
    end
    for i = 1, #s do
        local b = string.byte(s, i)
        h1 = band(bxor(h1 * 33 + b + i, rshift(h2, 3)), 0xffffffff)
        h2 = band(bxor(h2 * 31 + b + h1, rshift(h3, 5)), 0xffffffff)
        h3 = band(bxor(h3 * 29 + b + h2, rshift(h4, 7)), 0xffffffff)
        h4 = band(bxor(h4 * 23 + b + h3, rshift(h5, 11)), 0xffffffff)
        h5 = band(bxor(h5 * 19 + b + h4, rshift(h6, 13)), 0xffffffff)
        h6 = band(bxor(h6 * 17 + b + h5, rshift(h7, 17)), 0xffffffff)
        h7 = band(bxor(h7 * 13 + b + h6, rshift(h8, 19)), 0xffffffff)
        h8 = band(bxor(h8 * 11 + b + h7, rshift(h1, 23)), 0xffffffff)
    end
    return string.format("%08x%08x%08x%08x%08x%08x%08x%08x",
        h1 % 0x100000000, h2 % 0x100000000, h3 % 0x100000000, h4 % 0x100000000,
        h5 % 0x100000000, h6 % 0x100000000, h7 % 0x100000000, h8 % 0x100000000)
end

function M.installBase()
    package.loaded["gettext"] = function(s) return s end

    if not pcall(require, "bit") then
        local bit_src = [[
            return {
                bxor   = function(a, b) return a ~ b end,
                band   = function(a, b) return a & b end,
                bor    = function(a, b) return a | b end,
                lshift = function(a, b) return (a << b) & 0xffffffff end,
                rshift = function(a, b) return (a & 0xffffffff) >> b end,
            }
        ]]
        local fn = assert(load(bit_src))
        package.loaded["bit"] = fn()
    end

    package.loaded["ffi/sha2"] = {
        sha256 = function(str)
            if str ~= nil then
                return fakeHash(str)
            end
            local buf = {}
            return function(chunk)
                if chunk ~= nil then
                    buf[#buf + 1] = chunk
                else
                    return fakeHash(table.concat(buf))
                end
            end
        end,
    }

    -- Deterministic Lua-table serializer mock matching json.encode/decode roundtrip contract
    package.loaded["json"] = {
        encode = function(tbl)
            local function ser(v)
                local t = type(v)
                if t == "string" then
                    return string.format("%q", v)
                elseif t == "number" or t == "boolean" then
                    return tostring(v)
                elseif t == "table" then
                    local parts = {}
                    for k, val in pairs(v) do
                        local ks = type(k) == "number"
                            and ("[" .. k .. "]")
                            or ("[" .. string.format("%q", k) .. "]")
                        parts[#parts + 1] = ks .. "=" .. ser(val)
                    end
                    return "{" .. table.concat(parts, ",") .. "}"
                end
                return "nil"
            end
            return "return " .. ser(tbl)
        end,
        decode = function(str)
            return assert(load(str))()
        end,
    }

    package.loaded["logger"] = {
        warn = function() end,
        err = function() end,
        dbg = function() end,
        info = function() end,
    }
end

function M.createTempFS(prefix)
    local tmp_root = (os.getenv("TEMP") or os.getenv("TMP") or "/tmp"):gsub("\\", "/")
    local base = tmp_root .. "/" .. (prefix or "hf_test") .. "_" .. tostring(os.time()) .. "_" .. tostring(math.random(10000, 99999))
    local win = isWindows()

    local function runPS(script)
        return os.execute('powershell -NoProfile -Command "' .. script .. '"')
    end

    local function attr(p, field)
        local mode
        if win then
            local wp = p:gsub("/", "\\")
            local fh = io.popen('powershell -NoProfile -Command "if (Test-Path -LiteralPath ' .. psQuote(wp) .. ') { $it = Get-Item -LiteralPath ' .. psQuote(wp) .. ' -Force; if ($it.PSIsContainer) { \'directory\' } else { \'file\' } }"')
            if fh then
                mode = fh:read("*l")
                fh:close()
            end
        else
            local fh = io.popen('if [ -L ' .. shQuote(p) .. ' ]; then echo link; elif [ -d ' .. shQuote(p) .. ' ]; then echo directory; elif [ -f ' .. shQuote(p) .. ' ]; then echo file; fi')
            if fh then
                mode = fh:read("*l")
                fh:close()
            end
        end
        if not mode or mode == "" then
            return nil
        end
        if field == "mode" then
            return mode
        end
        return { mode = mode, modification = os.time() }
    end

    local function dirIter(p)
        local items = { ".", ".." }
        local fh
        if win then
            local wp = p:gsub("/", "\\")
            fh = io.popen('powershell -NoProfile -Command "Get-ChildItem -LiteralPath ' .. psQuote(wp) .. ' -Force -Name"')
        else
            fh = io.popen('ls -A ' .. shQuote(p))
        end
        if fh then
            for line in fh:lines() do
                if line ~= "" then
                    items[#items + 1] = line
                end
            end
            fh:close()
        end
        local i = 0
        return function()
            i = i + 1
            return items[i]
        end
    end

    local function makePath(p)
        if win then
            local wp = p:gsub("/", "\\")
            runPS("New-Item -ItemType Directory -Force -Path " .. psQuote(wp) .. " | Out-Null")
        else
            os.execute("mkdir -p " .. shQuote(p))
        end
        return true
    end

    local function rmdir(p)
        if win then
            local wp = p:gsub("/", "\\")
            return runPS("Remove-Item -LiteralPath " .. psQuote(wp) .. " -Force")
        else
            return os.execute("rmdir " .. shQuote(p))
        end
    end

    local function purgeDir(p)
        if win then
            local wp = p:gsub("/", "\\")
            runPS("if (Test-Path -LiteralPath " .. psQuote(wp) .. ") { Remove-Item -LiteralPath " .. psQuote(wp) .. " -Recurse -Force }")
        else
            os.execute("rm -rf " .. shQuote(p))
        end
        return true
    end

    local function install(data_dir)
        package.loaded["libs/libkoreader-lfs"] = {
            attributes = attr,
            symlinkattributes = attr,
            dir = dirIter,
            rmdir = rmdir,
        }
        package.loaded["datastorage"] = {
            getDataDir = function() return data_dir end,
        }
        package.loaded["util"] = {
            makePath = makePath,
        }
        package.loaded["ffi/util"] = {
            purgeDir = purgeDir,
        }
    end

    return {
        base = base,
        attr = attr,
        makePath = makePath,
        purgeDir = purgeDir,
        install = install,
        cleanup = function() purgeDir(base) end,
    }
end

return M
