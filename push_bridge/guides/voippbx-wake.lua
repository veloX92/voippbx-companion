-- Install voippbx-wake in /usr/local/bin and this script in scripts/.
local function shell_arg(value)
    return "'" .. tostring(value or ""):gsub("'", "'\\''") .. "'"
end

if not session then return end
local account = argv[1]
local event = argv[2] or "incoming_call"
local call_id = session:getVariable("sip_call_id") or session:get_uuid()
local number = session:getVariable("caller_id_number")
local name = session:getVariable("caller_id_name")
os.execute("/usr/local/bin/voippbx-wake " .. table.concat({
    shell_arg(account), shell_arg(event), shell_arg(call_id),
    shell_arg(number), shell_arg(name)
}, " "))
