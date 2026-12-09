module pqvec

go 1.27

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit f90ed2f (v0.5.8; core/pqpsk's wire format
// and key schedule are unchanged since v0.5.5, where it lost the v1 exchange, and the exchange that
// remains is unchanged since 48b692a. client/pq changed in v0.5.8: it no longer answers a plain
// Init2, and it takes and sends two fragments of 1200 bytes besides three of 1100).
// The generator cross-checks its independent derivation against core/pqpsk and, for the
// authenticated Init (type 7), the larger fragments, the plain Init2 and the retired v1 Init
// (type 1), against a live client/pq responder on 127.0.0.1.
replace github.com/team-mirae/subspace => ../../../../../subspace
