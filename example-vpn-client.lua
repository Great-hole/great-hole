function string.fromhex(str)
  return (str:gsub('..', function(cc)
    return string.char(tonumber(cc, 16))
  end))
end

-- Create a TUN interface (using tun0)
tun = hole.tun("tun0")

-- Create a dynamic UDP multiplexer
udp = hole.udp_dyn_mux()

tun:start()
udp:start()

-- Create a peer channel with a 16-byte PSK
key = "662069c972f50b26b3a75d03265e9eb1"
channel = udp:create_channel(key:fromhex(), "server:port")

-- Create a XOR filter for packet encryption/decryption
filter_key = "25c55aeeed1c3c194ac3ecc51ad7197a33844a453500842b0e38416c8b39cf22e757f95ef441bc4f60367e6e165722f3c46913a530f6a165571e70e11cb2f0ee"
xor_filter = hole.filter_xor(filter_key:fromhex())

-- Build and start the DAG pipeline graph: tun <-> xor_filter <-> channel
g = hole.graph("vpn-client")
g:start()
link = g:connect(tun, channel, {
  filters = { xor_filter },
  name_a = "tun0",
  name_b = "uplink",
})

hole.wait_for_exit()

g:stop()
udp:stop()
tun:stop()

print("VPN Client stopped.")
