module relayvec

go 1.27

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit b5a5b7a (v0.3.3).
// The generator builds every frame independently and checks it byte for byte against
// core/relayproto (builders, parsers, MAC, PunchKey).
replace github.com/team-mirae/subspace => ../../../../../subspace
