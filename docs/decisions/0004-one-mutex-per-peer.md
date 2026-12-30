# 4. One mutex per peer

**Decision:** Everything that changes about a peer is guarded by one mutex. What takes long happens outside of it: while the mutex is held, a batch of packets only gets its session and its numbers, or the numbers of those that have arrived are checked. Timers run their action with the mutex held, after checking that they haven't been stopped or postponed in the meantime.

**Considered**

- *A lock or atomic variable for each field.* This is what fast implementations do. It takes careful reasoning to be sure that every combination of states is valid.
- *A goroutine per peer that receives events over a channel.* Equally easy to reason about, but every packet would pass through one more channel.
- *Encrypting in parallel on several cores.* Needs extra work to keep packets in order. This is planned, and will be guided by measurements.

**Consequences**

- One peer uses at most one core for encryption.
- The timer check matters. A Go timer that is stopped may already have started its function, which then waits for the mutex. Without the check it would act on a situation that no longer exists.
