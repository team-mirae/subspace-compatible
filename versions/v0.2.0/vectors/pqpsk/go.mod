module pqvec

go 1.27

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit 48b692a (v0.2.0).
// The generator cross-checks its independent derivation against core/pqpsk.
replace github.com/team-mirae/subspace => ../../../../../subspace
