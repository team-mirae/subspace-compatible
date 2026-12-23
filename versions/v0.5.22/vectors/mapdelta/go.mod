module mapdeltavec

go 1.27.5

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit 3447d07 (tag v0.5.22, branch main).
// The generator signs two small maps, writes a change by hand, applies it by the rules of 03 §5.8, and
// checks every body, good and broken, against core/api and core/delta.
replace github.com/team-mirae/subspace => ../../../../../subspace
