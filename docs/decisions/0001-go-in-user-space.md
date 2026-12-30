# 1. Go in user space

**Decision:** Write the VPN in Go as an ordinary process that exchanges packets with the kernel through a TUN device. Take every cryptographic primitive from the standard library or `golang.org/x/crypto`.

**Considered**

- *A kernel module or eBPF.* Packets would never have to leave the kernel. But a bug can crash the machine, it only runs on Linux, and the later parts of this project (NAT traversal, a control plane) belong in user space anyway.
- *Rust.* Has no garbage collector and gives finer control over memory. Go was preferred for goroutines, which match the shape of the problem, and for a standard library that covers X25519, HKDF and ML-KEM.
- *Driving the kernel's WireGuard.* The practical choice for a product. It would skip the protocol, which is what this project is meant to explore.

**Consequences**

- Every packet crosses between kernel and user space twice. As long as each of them did that alone, a connection was limited to less than 1 Gbit/s. Now up to 45 cross together, and the tunnel is [faster than the kernel's WireGuard](../performance.md) on all processors that were tried, at least as long as one computer plays both sides.
- Go can't promise that a key is gone from memory once it is dropped. The code drops references as soon as the protocol says so, and that is all it can do.
