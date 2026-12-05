module pqvec

go 1.27

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit c0f35a3 (tag v0.5.12).
// The generator cross-checks its independent derivation against core/pqpsk and, for the
// authenticated Init (type 7) and both fragment sizes, against a live client/pq responder on
// 127.0.0.1. The v1 exchange (types 1 and 2) was removed upstream in v0.5.5 and has no vector here.
replace github.com/team-mirae/subspace => ../../../../../subspace
