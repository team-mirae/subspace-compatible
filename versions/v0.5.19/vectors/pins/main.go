// SPDX-License-Identifier: BSD-2-Clause

// Command pins prints vectors for what clients do outside the key exchange:
// the key pin of a peer (04 §10.2), the rule that leaves a peer out, and the
// JSON of the fields that go with it (12 §12.5.1, 03 §5.1, 04 §8.3); then, in
// parts of their own, the exit choice in the state file (12 §12.5.1) and the
// provenance and freshness of a release manifest (10 §1.1, §3), which a client
// without that feature leaves out. The values are computed with the Go standard
// library alone and the JSON is written out by hand; each is then checked
// against the upstream types at commit 90cb22d (tag v0.5.19).
//
//	go run .     print the vectors (compare with expected-output.txt)
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"

	"github.com/team-mirae/subspace/client/state"
	"github.com/team-mirae/subspace/core/api"
	"github.com/team-mirae/subspace/core/release"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func seq(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func hx(b []byte) string  { return hex.EncodeToString(b) }
func sha(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

// same checks a hand-written JSON text against what upstream's type encodes.
func same(what, own string, upstream any) {
	b, err := json.Marshal(upstream)
	must(err)
	if string(b) != own {
		panic(fmt.Sprintf("%s:\n own      %s\n upstream %s", what, own, b))
	}
}

// pin is what a client remembers of a peer (04 §10.2): two digests.
type pin struct{ wg, kem []byte }

// judge is the rule of 04 §10.2 for one peer of a map against the pin held
// for its node id (nil: none). It returns what is done and the pin after.
func judge(held *pin, wgKey, kemKey []byte) (string, *pin) {
	wg := sha(wgKey)
	var kem []byte
	if len(kemKey) != 0 {
		kem = sha(kemKey)
	}
	switch {
	case held == nil:
		return "configured; pinned as seen", &pin{wg, kem}
	case !bytes.Equal(held.wg, wg):
		return "LEFT OUT (WireGuard key differs)", held
	case held.kem != nil && kem != nil && !bytes.Equal(held.kem, kem):
		return "LEFT OUT (static KEM key differs)", held
	case held.kem == nil && kem != nil:
		return "configured; KEM digest added to the pin", &pin{held.wg, kem}
	}
	return "configured", held
}

func main() {
	// A peer's keys. The KEM key is 1701 bytes of filler, not a valid sx1
	// key: a pin is a digest of bytes and never parses them.
	wgKey := seq(32, 0x00)
	kemKey := make([]byte, 1701)
	for i := range kemKey {
		kemKey[i] = byte(i % 251)
	}
	otherWG := seq(32, 0x80)
	otherKEM := bytes.Clone(kemKey)
	otherKEM[1700] ^= 1
	const peerID = "k2v6xq4m7b3nqz5wfh2c8r1t9y"

	fmt.Println("=== pin (04 §10.2)")
	fmt.Println("node_id", peerID)
	fmt.Println("wg_pubkey", hx(wgKey))
	fmt.Println("pin_wg = sha256(wg_pubkey)", hx(sha(wgKey)))
	fmt.Println("static KEM key: 1701 bytes, byte i = i mod 251 (filler, not a valid key)")
	fmt.Println("pin_kem = sha256(static KEM key) = mlkem_static_sha256", hx(sha(kemKey)))
	if !bytes.Equal(api.KEMHash(kemKey), sha(kemKey)) {
		panic("api.KEMHash")
	}

	fmt.Println("=== the rule, peer by peer (own implementation of 04 §10.2)")
	var held *pin
	step := func(what string, wg, kem []byte) {
		var res string
		res, held = judge(held, wg, kem)
		fmt.Printf("%-52s %s\n", what, res)
	}
	step("first map: the id is new, map names the key by hash", wgKey, nil)
	step("same WireGuard key, KEM key now known", wgKey, kemKey)
	step("same keys", wgKey, kemKey)
	step("same keys, the entry carries no KEM key", wgKey, nil)
	step("another WireGuard key under the id", otherWG, kemKey)
	step("another static KEM key under the id", wgKey, otherKEM)
	step("the first keys again", wgKey, kemKey)

	fmt.Println("=== state.json: pins (12 §12.5.1)")
	seen := time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)
	ownPin := `{"wg":"` + b64(sha(wgKey)) + `","kem":"` + b64(sha(kemKey)) + `","seen":"2026-12-22T11:00:00Z"}`
	ownPinNoKEM := `{"wg":"` + b64(sha(wgKey)) + `","seen":"2026-12-22T11:00:00Z"}`
	same("PeerPin", ownPin, state.PeerPin{WG: sha(wgKey), KEM: sha(kemKey), Seen: seen})
	same("PeerPin without kem", ownPinNoKEM, state.PeerPin{WG: sha(wgKey), Seen: seen})
	fmt.Println(`"pins":{"` + peerID + `":` + ownPin + `}`)
	fmt.Println(`"pins":{"` + peerID + `":` + ownPinNoKEM + `}    (no KEM key seen yet)`)
	var st state.State
	must(json.Unmarshal([]byte(`{"pins":{"`+peerID+`":`+ownPin+`},"exit_node":"exit1","exit_hold":true,"exit_node_id":"`+peerID+`"}`), &st))
	if p := st.Pins[peerID]; !bytes.Equal(p.WG, sha(wgKey)) || !bytes.Equal(p.KEM, sha(kemKey)) || !p.Seen.Equal(seen) || st.ExitNodeID != peerID || st.ExitNode != "exit1" || !st.ExitHold {
		panic("state fields")
	}

	fmt.Println("=== sync request with key_changes (03 §5.1)")
	req := api.SyncRequest{KnownVersion: 7, WGPort: 41820, PQPort: 41821, ClientVersion: "v0.5.19", Datapath: "userspace",
		OS: "linux", Arch: "arm64", Caps: []string{"kem-hash", "pq-resp-tag", "pq-sealed-frames", "pq-wg-port", "report-hash", "map-delta"}, Instance: "5f0c2a9be41d7730",
		KeyChanges: []string{peerID, "p7c2m9x4q1w8e5r3t6y0u2i4oa"}}
	ownReq := `{"known_version":7,"wg_port":41820,"pq_port":41821,"client_version":"v0.5.19","datapath":"userspace","os":"linux","arch":"arm64","caps":["kem-hash","pq-resp-tag","pq-sealed-frames","pq-wg-port","report-hash","map-delta"],"instance":"5f0c2a9be41d7730","key_changes":["` + peerID + `","p7c2m9x4q1w8e5r3t6y0u2i4oa"]}`
	same("SyncRequest", ownReq, req)
	fmt.Println(ownReq)
	// The report hash: the same JSON with known_version 0 (03 §5.1.2).
	hashed := bytes.Replace([]byte(ownReq), []byte(`"known_version":7`), []byte(`"known_version":0`), 1)
	if !bytes.Equal(api.ReportDigest(req), sha(hashed)) {
		panic("report digest")
	}
	fmt.Println("report_hash", hx(sha(hashed)))
	i := bytes.Index(hashed, []byte(`,"key_changes"`))
	without := append(bytes.Clone(hashed[:i]), '}')
	req.KeyChanges = nil
	if !bytes.Equal(api.ReportDigest(req), sha(without)) {
		panic("report digest without key_changes")
	}
	fmt.Println("report_hash of the same report without key_changes (what a coordinator before v0.5.18 stores)", hx(sha(without)))

	fmt.Println("=== peer entry with call_mapped_only (04 §8.3)")
	p := api.Peer{NodeID: "g4t1h8s2k6d9f3a7z5x0c2v4bn", Name: "gw1", FQDN: "gw1.gate.mesh.example.net", Tranche: "gate",
		WGPublicKey: wgKey, MLKEMHash: sha(kemKey), MeshIP4: netip.MustParseAddr("10.99.0.2"), PQPort: 41821,
		ClientVersion: "v0.5.19", MayOpen: true, Caps: []string{"punch2", "pq-large-fragments", "pq-resp-tag", "pq-sealed-frames", "pq-wg-port"}, CallMappedOnly: true}
	ownPeer := `{"node_id":"g4t1h8s2k6d9f3a7z5x0c2v4bn","name":"gw1","fqdn":"gw1.gate.mesh.example.net","tranche":"gate","wg_pubkey":"` + b64(wgKey) +
		`","mlkem_static_sha256":"` + b64(sha(kemKey)) + `","mesh_ip4":"10.99.0.2","pq_port":41821,"client_version":"v0.5.19","may_open":true,"caps":["punch2","pq-large-fragments","pq-resp-tag","pq-sealed-frames","pq-wg-port"],"call_mapped_only":true}`
	same("Peer", ownPeer, p)
	fmt.Println(ownPeer)
	var back api.Peer
	must(json.Unmarshal([]byte(ownPeer), &back))
	fmt.Println("decoded: call_mapped_only", back.CallMappedOnly, "may_open", back.MayOpen)
	p.CallMappedOnly = false
	b, _ := json.Marshal(p)
	fmt.Println("without the mark the field is absent                ", !bytes.Contains(b, []byte("call_mapped_only")))

	fmt.Println("=== only for a client that can use an exit: the choice in state.json (12 §12.5.1)")
	fmt.Println(`"exit_node":"exit1","exit_hold":true,"exit_node_id":"` + peerID + `"`)

	fmt.Println("=== only for a client that updates itself from signed releases: commit and go of a manifest (10 §1.1, §3 rule 8)")
	for _, c := range [][2]string{
		{"", ""},
		{"90cb22db568b2434b0d4d1333afa15c629f86584", "go1.27.5"},
		{"90cb22db568b2434b0d4d1333afa15c629f86584", ""},
		{"", "go1.27.5"},
		{"90cb22db568b2434b0d4d1333afa15c629f8658490cb22db568b2434b0d4d133", "go1.28rc1"},
		{"90cb22d", "go1.27.5"},
		{"90CB22DB568B2434B0D4D1333AFA15C629F86584", "go1.27.5"},
		{"90cb22db568b2434b0d4d1333afa15c629f8658g", "go1.27.5"},
		{"90cb22db568b2434b0d4d1333afa15c629f86584", "go1.27.5-X:nocoverageredesign"},
		{"90cb22db568b2434b0d4d1333afa15c629f86584", "devel go1.28-abcdef"},
		{"90cb22db568b2434b0d4d1333afa15c629f86584", "go2.0"},
		{"90cb22db568b2434b0d4d1333afa15c629f86584", "go1.27.5+experiment"},
		{"90cb22db568b2434b0d4d1333afa15c629f86584", "go1.27.5.aaaaaaaaaaaaaaaaaaaaaaaaaa"},
	} {
		own := ownProvenance(c[0], c[1])
		if up := release.ValidProvenance(c[0], c[1]); up != own {
			panic(fmt.Sprintf("provenance %q %q: own %v, upstream %v", c[0], c[1], own, up))
		}
		fmt.Printf("commit %-66q go %-36q valid %v\n", c[0], c[1], own)
	}
	m := release.Manifest{Version: "v0.5.19", Created: time.Date(2026, 12, 22, 10, 37, 46, 0, time.UTC), Expires: time.Date(2027, 6, 20, 10, 37, 46, 0, time.UTC),
		Sequence: 1797935866, Commit: "90cb22db568b2434b0d4d1333afa15c629f86584", Go: "go1.27.5", Files: []release.File{}}
	ownManifest := `{"version":"v0.5.19","created":"2026-12-22T10:37:46Z","expires":"2027-06-20T10:37:46Z","sequence":1797935866,"commit":"90cb22db568b2434b0d4d1333afa15c629f86584","go":"go1.27.5","files":[]}`
	same("Manifest", ownManifest, m)
	fmt.Println("field order (files left empty here):", ownManifest)

	fmt.Println("=== only for such a client: freshness (10 §3.2): Manifest.Freshness(now, lastSeq) at 2026-12-22T11:00:00Z")
	at := time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)
	for _, last := range []uint64{0, 1797935866, 1797935867} {
		_, err := m.Freshness(at, last)
		fmt.Printf("sequence 1797935866, lastSeq %-10d refused %v\n", last, err != nil)
	}
	old := release.Manifest{Version: "v0.5.10", Created: at.Add(-time.Hour)}
	for _, last := range []uint64{0, 1797935866} {
		_, err := old.Freshness(at, last)
		fmt.Printf("no expires and no sequence, lastSeq %-10d refused %v\n", last, err != nil)
	}
	fmt.Println("ALL CROSS-CHECKS PASSED")
}

// ownProvenance is 10 §3 rule 8.
func ownProvenance(commit, goVersion string) bool {
	if commit != "" {
		if len(commit) != 40 && len(commit) != 64 {
			return false
		}
		for _, c := range []byte(commit) {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
				return false
			}
		}
	}
	if goVersion != "" {
		if len(goVersion) > 32 || len(goVersion) < 4 || goVersion[:4] != "go1." {
			return false
		}
		for _, c := range []byte(goVersion) {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c == '.' || c == '-' || c == '+') {
				return false
			}
		}
	}
	return true
}
