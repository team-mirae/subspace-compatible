module keyxvec

go 1.27

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit fded081 (branch next).
// The generator builds a deterministic keyx exchange (06 §3–§6) independently with the Go
// standard library and checks it against core/keyx (both directions, forged response) and a live
// client/pq responder on 127.0.0.1 (InitAuth, both fragment sizes, copies, Conf/Ack, installed PSK).
replace github.com/team-mirae/subspace => ../../../../../subspace
