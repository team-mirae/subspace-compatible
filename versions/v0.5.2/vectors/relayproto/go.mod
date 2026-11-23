module relayvec

go 1.27

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit c439d83 (v0.5.2).
// The generator builds every frame independently and checks it byte for byte against
// core/relayproto (builders, parsers, MAC, PunchKey).
replace github.com/team-mirae/subspace => ../../../../../subspace
