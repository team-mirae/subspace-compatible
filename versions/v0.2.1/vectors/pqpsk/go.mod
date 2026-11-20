module pqvec

go 1.27

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit 0193685 (v0.2.1; core/pqpsk is unchanged from 48b692a).
// The generator cross-checks its independent derivation against core/pqpsk.
replace github.com/team-mirae/subspace => ../../../../../subspace
