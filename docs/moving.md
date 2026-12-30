# What happens when a laptop moves to another network?

Connections inside the mesh go on. The laptop's node notices the move at once, tells the others through the relay, and finds a new direct path if there is one. In the lab, a TCP connection to a computer behind a port-restricted NAT stands still for about a quarter of a second:

| The laptop moves from home to | Path there | Pause: median | Longest | On the way back: median | Longest |
|---|---|---|---|---|---|
| Public | direct | 286 ms | 333 ms | 270 ms | 309 ms |
| Port-restricted | direct | 265 ms | 329 ms | 273 ms | 312 ms |
| Symmetric | relay | 261 ms | 332 ms | 261 ms | 352 ms |
| UDP blocked | relay | 274 ms | 333 ms | 343 ms | 350 ms |

These are 25 moves of each kind, from the first of [six runs](https://github.com/Parthi-bun/mesh-vpn/actions/runs/52586403532) with 200 moves each. The longest pause in all six was 421 ms. For every change, CI repeats each of the moves 20 times, and fails if more than one of ten pauses is longer than 0.7 seconds. A round trip between two nodes takes 40 ms. A real laptop also needs time to join the other network, and until then nobody can do anything. [Decision record 14](decisions/0014-starting-over-after-a-move.md) explains what happens in which order, and what is different after a sleep. CI also sends a virtual laptop to sleep for 200 seconds while it writes to another member. After it has woken up, the next line arrives within about 0.25 seconds.
