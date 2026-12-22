module keyxvec

go 1.27.5

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit 6e1fb4a (tag v0.5.20, branch main).
// The generator builds a deterministic keyx exchange (06 §3–§6) independently with the Go
// standard library, in both forms (Init/Resp and the tagged Init2/Resp2 of 06 §3.5), and checks it
// against core/keyx (both directions, forged responses, PreCheck, the known answers of
// testdata/keyx_kat.txt), a live client/pq responder on 127.0.0.1 (InitAuth, both fragment sizes,
// copies, Conf/Ack, installed PSK) and a live client/pq initiator (which form it sends and takes).
replace github.com/team-mirae/subspace => ../../../../../subspace
