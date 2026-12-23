module pinsvec

go 1.27.5

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit 3447d07 (tag v0.5.22, branch main).
// The generator computes the key pin of a peer and what a full store forgets (04 §10.2), and writes out, by hand, the
// JSON of the fields that go with it (the state file's pins, key_changes in a sync request and its
// report hash, call_mapped_only in a peer entry, commit and go in a release manifest), and
// checks each against the upstream types (client/state, core/api, core/release).
replace github.com/team-mirae/subspace => ../../../../../subspace
