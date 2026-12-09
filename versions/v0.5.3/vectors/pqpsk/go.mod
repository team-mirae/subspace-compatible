module pqvec

go 1.27

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit a84d63c (v0.5.3; core/pqpsk is unchanged since 48b692a).
// The generator cross-checks its independent derivation against core/pqpsk and, for the
// authenticated Init (type 7), against a live client/pq responder on 127.0.0.1.
replace github.com/team-mirae/subspace => ../../../../../subspace
