module compactvec

go 1.27.5

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit 3447d07 (tag v0.5.22, branch main).
// The generator builds compact Delivers (07 §3.16) in both transports independently with the Go
// standard library, takes them apart again by the rules of the text, and checks both against core/relayproto.
replace github.com/team-mirae/subspace => ../../../../../subspace
