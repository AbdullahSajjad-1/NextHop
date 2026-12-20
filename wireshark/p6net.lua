-- Wireshark dissector for P6NET/1.0 (the Mini Internet overlay protocol).
--
-- Registered as a UDP heuristic: any UDP payload that starts with "P6" and is
-- at least 34 bytes long is decoded, whatever the port.
--
--   wireshark -X lua_script:wireshark/p6net.lua captures/p6_mvp.pcapng
--   tshark   -X lua_script:wireshark/p6net.lua -r captures/p6_mvp.pcapng -Y p6net
--
-- Or copy this file to ~/.local/lib/wireshark/plugins/ to load it every time.

-- Loaded both as a plugin and via -X lua_script? Register only once.
if P6NET_DISSECTOR_LOADED then return end
P6NET_DISSECTOR_LOADED = true

local p6 = Proto("p6net", "P6NET/1.0 Mini Internet")

local msg_types = {
  [1] = "HELLO", [2] = "LSA", [3] = "DV", [4] = "DATA",
  [5] = "ACK", [6] = "TRACE_TTL_EXCEEDED", [7] = "CTRL_LINK_STATE", [8] = "DEST_UNREACHABLE",
}

local f = p6.fields
f.magic    = ProtoField.string("p6net.magic", "Magic")
f.version  = ProtoField.uint8("p6net.version", "Version", base.HEX)
f.type     = ProtoField.uint8("p6net.type", "MsgType", base.HEX, msg_types)
f.ttl      = ProtoField.uint8("p6net.ttl", "TTL", base.DEC)
f.flags    = ProtoField.uint8("p6net.flags", "Flags", base.HEX)
f.f_ack    = ProtoField.bool("p6net.flags.requires_ack", "Requires ACK", 8, nil, 0x01)
f.f_pr     = ProtoField.bool("p6net.flags.poisoned_reverse", "Poisoned reverse", 8, nil, 0x02)
f.checksum = ProtoField.uint16("p6net.checksum", "Checksum", base.HEX)
f.src      = ProtoField.ipv4("p6net.src", "Src VIP")
f.dst      = ProtoField.ipv4("p6net.dst", "Dst VIP")
f.len      = ProtoField.uint16("p6net.len", "Payload length", base.DEC)
f.hmac     = ProtoField.bytes("p6net.hmac", "HMAC-SHA256/128")
f.payload  = ProtoField.string("p6net.payload", "Payload")

local HEADER_LEN = 34

function p6.dissector(buf, pinfo, tree)
  if buf:len() < HEADER_LEN or buf(0, 2):string() ~= "P6" then
    return 0
  end
  local mtype = buf(3, 1):uint()
  local plen = buf(16, 2):uint()
  local name = msg_types[mtype] or string.format("0x%02x", mtype)

  pinfo.cols.protocol = "P6NET"
  pinfo.cols.info = string.format("%s %s -> %s TTL=%d len=%d", name,
    tostring(buf(8, 4):ipv4()), tostring(buf(12, 4):ipv4()), buf(4, 1):uint(), plen)

  local t = tree:add(p6, buf(0, math.min(buf:len(), HEADER_LEN + plen)),
    string.format("P6NET/1.0, %s", name))
  t:add(f.magic, buf(0, 2))
  t:add(f.version, buf(2, 1))
  t:add(f.type, buf(3, 1))
  t:add(f.ttl, buf(4, 1))
  local fl = t:add(f.flags, buf(5, 1))
  fl:add(f.f_ack, buf(5, 1))
  fl:add(f.f_pr, buf(5, 1))
  t:add(f.checksum, buf(6, 2))
  t:add(f.src, buf(8, 4))
  t:add(f.dst, buf(12, 4))
  t:add(f.len, buf(16, 2))
  t:add(f.hmac, buf(18, 16))
  if plen > 0 and buf:len() >= HEADER_LEN + plen then
    t:add(f.payload, buf(HEADER_LEN, plen))
  end
  return buf:len()
end

local function heuristic(buf, pinfo, tree)
  if buf:len() >= HEADER_LEN and buf(0, 2):string() == "P6" and buf(2, 1):uint() == 1 then
    p6.dissector(buf, pinfo, tree)
    return true
  end
  return false
end

p6:register_heuristic("udp", heuristic)
