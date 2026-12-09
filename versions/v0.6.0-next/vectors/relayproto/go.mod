module relayvec

go 1.27

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit fded081 (branch next, v0.6.0-next).
// The output is byte for byte the same as against v0.5.10-v0.5.12: no frame changed.
// The generator builds every frame independently and checks it byte for byte against
// core/relayproto (builders, parsers, MAC, PunchKey).
replace github.com/team-mirae/subspace => ../../../../../subspace
