# 3. Tests with a fake clock

**Decision:** The code calls the `time` package directly. Tests run inside a `testing/synctest` bubble, where time stands still until every goroutine is waiting and then jumps to the next event.

**Considered**

- *Passing a clock interface to everything that needs the time.* The usual approach before `synctest`. It adds a parameter and an abstraction to every type for the benefit of tests alone.
- *Making the intervals configurable and short in tests.* Tests become slow, or fail on a busy machine. They also check other timings than the ones that matter.

**Consequences**

- The production code has no trace of its tests. An hour of protocol time takes milliseconds.
- The simulated network must use channels, because `synctest` can't tell when a goroutine is waiting for a real socket.
- Go reads the monotonic clock, which stands still while a computer sleeps. A simulated clock can't show what that does to a node, so another test really sends a computer to sleep. [Decision record 14](0014-starting-over-after-a-move.md) explains both.
