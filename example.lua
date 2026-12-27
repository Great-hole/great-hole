u1 = hole.udp(25525)
u2 = hole.udp(24252)

u1:start()
u2:start()

c1 = u1:create_channel("127.0.0.1", 24252)
c2 = u2:create_channel("127.0.0.1", 25525)

f = hole.filter_xor("adfasfasghagertasknldgfowpgnhophgoasndgflanhgopwehtgweopgfhweiopgfhiopafnhoawenfopw")

g = hole.graph("udp-bridge")
g:start()
link = g:connect(c1, c2, {
  filters = { f },
  name_a = "c1",
  name_b = "c2",
})

hole.wait_for_exit()

g:stop()

u2:stop()
u1:stop()
