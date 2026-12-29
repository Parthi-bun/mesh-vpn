// Package firewall keeps other networks away from a node's address in the mesh.
//
// Without it, a computer on the same Wi-Fi could send packets to that address directly, or
// pretend to be a member. Such packets would never pass through the tunnel, where the mesh's
// own rules are enforced.
package firewall
