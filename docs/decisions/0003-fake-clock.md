# 3. Tests with a fake clock

**Decision:** The code calls the `time` package directly. Tests run inside a `testing/synctest` bubble, where time stands still until every goroutine is waiting and then jumps to the next event.

**Considered**

- *Passing a clock interface to everything that needs the time.* The usual approach before `synctest`. It adds a parameter and an abstraction to every type for the benefit of tests alone.
- *Making the intervals configurable and short in tests.* Tests become slow, or fail on a busy machine. They also check other timings than the ones that matter.

**Consequences**

- The production code has no trace of its tests. An hour of protocol time takes milliseconds.
- The simulated network must use channels, because `synctest` can't tell when a goroutine is waiting for a real socket.
- Go reads the monotonic clock, which stops while a Linux machine is suspended. After waking up, a node may believe that a session is still fresh when its peer has already dropped it. The node notices the silence and starts a new handshake 15 seconds later.
