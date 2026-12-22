module suitevec

go 1.27.5

require github.com/team-mirae/subspace v0.0.0

// Point this at a checkout of upstream subspace at commit 6e1fb4a (tag v0.5.20, branch main).
// The generator computes the sx1 suite (06 §2) independently with the Go standard library
// and checks it against core/crypto/suite (known answers of testdata/sx1_kat.txt, decapsulation
// both ways, signature verification) and core/api (SignedNetMap.Verify, CoordinatorFingerprint).
replace github.com/team-mirae/subspace => ../../../../../subspace
