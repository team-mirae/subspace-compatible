module reldeltavec

go 1.27.5

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit 3447d07 (tag v0.5.22, branch main).
// The generator writes an SSDELTA1 delta by hand (10 §4.4), applies it by the rules of the text, and
// checks it, one made by upstream and broken ones against core/release.
replace github.com/team-mirae/subspace => ../../../../../subspace
