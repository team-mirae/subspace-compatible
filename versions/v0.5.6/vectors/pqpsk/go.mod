module pqvec

go 1.27

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit 8f16cec (v0.5.6; core/pqpsk is unchanged
// since v0.5.5, where it lost the v1 exchange; the wire format of what remains is unchanged since
// 48b692a).
// The generator cross-checks its independent derivation against core/pqpsk and, for the
// authenticated Init (type 7) and the retired v1 Init (type 1), against a live client/pq responder on
// 127.0.0.1.
replace github.com/team-mirae/subspace => ../../../../../subspace
