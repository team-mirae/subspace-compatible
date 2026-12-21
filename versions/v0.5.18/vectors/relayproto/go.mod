module relayvec

go 1.27.5

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at tag v0.5.18 (commit 531a0a2, branch main).
// The frames of v0.5.10-v0.5.12 are unchanged: their lines of the output are byte for byte the
// same. v0.5.16 adds the PunchCall lines (type 0x33).
// The generator builds every frame independently and checks it byte for byte against
// core/relayproto (builders, parsers, MAC, PunchKey).
replace github.com/team-mirae/subspace => ../../../../../subspace
