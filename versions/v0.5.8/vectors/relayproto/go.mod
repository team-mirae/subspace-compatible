module relayvec

go 1.27

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit f90ed2f (tag v0.5.8). The frames
// of v0.5.7 are unchanged; v0.5.8 adds BindCheck, BindAck and Punch2, and AppendStream
// now returns an error (empty or > 65535 bytes).
// The generator builds every frame independently and checks it byte for byte against
// core/relayproto (builders, parsers, MAC, PunchKey, PunchTag).
replace github.com/team-mirae/subspace => ../../../../../subspace
