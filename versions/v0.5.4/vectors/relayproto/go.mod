module relayvec

go 1.27

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit 7ba3c31 (v0.5.4).
// The generator builds every frame independently and checks it byte for byte against
// core/relayproto (builders, parsers, MAC, PunchKey).
replace github.com/team-mirae/subspace => ../../../../../subspace
