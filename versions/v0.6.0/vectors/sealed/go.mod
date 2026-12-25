module sealedvec

go 1.27.5

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit 3724ec6 (tag v0.6.0, branch main).
// The generator derives the keys of a pair (06 §6.4), seals and opens frames independently with the Go
// standard library (ChaCha20-Poly1305 written out in aead.go), and checks them against a live client/pq
// manager on 127.0.0.1 that seals and opens the same frames.
replace github.com/team-mirae/subspace => ../../../../../subspace
