// SPDX-License-Identifier: BSD-2-Clause

// Command keyx prints a deterministic keyx exchange (06 §3–§6) computed by an
// independent implementation (Go standard library only), and checks it against
// upstream core/keyx and a live client/pq responder at commit fded081.
//
//	go run .     print the vectors (compare with expected-output.txt)
//
// The live check binds 127.0.0.1 on two ephemeral UDP ports and takes about
// three seconds.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/team-mirae/subspace/client/pq"
	"github.com/team-mirae/subspace/core/crypto/chacha20poly1305"
	"github.com/team-mirae/subspace/core/keyx"
	"github.com/team-mirae/subspace/core/wireguard"
)

const (
	suiteName = "subspace-sx1"
	ekSize    = 1568 + 133 // ML-KEM-1024 ek ‖ P-521 point
	ctSize    = 1568 + 133 // ML-KEM-1024 ct ‖ ephemeral P-521 point
	hdrSize   = 1 + 2 + 8  // type, suite id, session id
	tagSize   = 32

	typeInit, typeResp, typeConf, typeAck = 0x11, 0x12, 0x13, 0x14
	typeInitAuth                          = 7
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func fill(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func hx(b []byte) string { return hex.EncodeToString(b) }
func sh(b []byte) string { s := sha256.Sum256(b); return hx(s[:]) }

// ---------------------------------------------------------------- sx1 (06 §2)

func lpInput(label string, parts ...[]byte) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint32(b, uint32(len(label)))
	b = append(b, label...)
	for _, p := range parts {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return b
}

func suiteHash(label string, parts ...[]byte) []byte {
	s := sha512.Sum512(lpInput(suiteName+" "+label, parts...))
	return s[:]
}

func kdf(secret, salt []byte, info string, n int) []byte {
	k, err := hkdf.Key(sha512.New, secret, salt, suiteName+" "+info, n)
	must(err)
	return k
}

// kemKey is a hybrid decapsulation key: ML-KEM-1024 seed (64) ‖ P-521 scalar (66).
type kemKey struct {
	raw []byte
	pq  *mlkem.DecapsulationKey1024
	dh  *ecdh.PrivateKey
}

func newKEM(raw []byte) *kemKey {
	pq, err := mlkem.NewDecapsulationKey1024(raw[:64])
	must(err)
	dh, err := ecdh.P521().NewPrivateKey(raw[64:])
	must(err)
	return &kemKey{raw, pq, dh}
}

func (k *kemKey) ek() []byte {
	return append(k.pq.EncapsulationKey().Bytes(), k.dh.PublicKey().Bytes()...)
}

func combine(ssPQ, ssDH, ctPQ, ctDH, pkDH []byte) []byte {
	return suiteHash("kem", ssPQ, ssDH, ctPQ, ctDH, pkDH)[:32]
}

// encaps is a hybrid encapsulation with fixed randomness: m for ML-KEM, eph
// as the ephemeral P-521 scalar.
func encaps(ek []byte, r encRand) (ss, ct []byte) {
	pqEK, err := mlkem.NewEncapsulationKey1024(ek[:1568])
	must(err)
	dhPub, err := ecdh.P521().NewPublicKey(ek[1568:])
	must(err)
	ssPQ, ctPQ, err := mlkemtest.Encapsulate1024(pqEK, r.m)
	must(err)
	e, err := ecdh.P521().NewPrivateKey(r.eph)
	must(err)
	ssDH, err := e.ECDH(dhPub)
	must(err)
	ctDH := e.PublicKey().Bytes()
	return combine(ssPQ, ssDH, ctPQ, ctDH, ek[1568:]), append(append([]byte{}, ctPQ...), ctDH...)
}

func (k *kemKey) decaps(ct []byte) []byte {
	ssPQ, err := k.pq.Decapsulate(ct[:1568])
	must(err)
	e, err := ecdh.P521().NewPublicKey(ct[1568:])
	must(err)
	ssDH, err := k.dh.ECDH(e)
	must(err)
	return combine(ssPQ, ssDH, ct[:1568], ct[1568:], k.dh.PublicKey().Bytes())
}

type encRand struct{ m, eph []byte }

func p521Scalar(start byte) []byte {
	b := fill(66, start)
	b[0] = 0 // below the group order
	return b
}

// ---------------------------------------------------------------- keyx (06 §3–§5)

func header(t byte, sid []byte) []byte {
	return append([]byte{t, 0x00, 0x01}, sid...) // suite id 1 (sx1), big-endian
}

func idKey(ssR, sid []byte) []byte { return kdf(ssR, sid, "keyx identity", 32) }

func seal(key, aad, pt []byte) []byte {
	a, err := chacha20poly1305.New(key)
	must(err)
	return a.Seal(nil, make([]byte, 12), pt, aad)
}

func open(key, aad, ct []byte) ([]byte, error) {
	a, err := chacha20poly1305.New(key)
	must(err)
	return a.Open(nil, make([]byte, 12), ct, aad)
}

func transcript(wgI, wgR, spkI, spkR, init, ctE, ctI []byte) []byte {
	return suiteHash("keyx transcript", wgI, wgR, spkI, spkR, init, ctE, ctI)
}

// derive = KDF(ssE ‖ ssR ‖ ssI, salt = th, "keyx psk", 128): psk ‖ confirm ‖ conf ‖ ack.
func derive(ssE, ssR, ssI, th []byte) (okm, psk, confirm, conf, ack []byte) {
	ikm := append(append(append([]byte{}, ssE...), ssR...), ssI...)
	okm = kdf(ikm, th, "keyx psk", 32+3*tagSize)
	return okm, okm[:32], okm[32:64], okm[64:96], okm[96:128]
}

type node struct {
	wgPriv wireguard.PrivateKey
	wg     wireguard.PublicKey
	kem    *kemKey
}

func newNode(wgStart, kemStart byte) *node {
	n := &node{}
	copy(n.wgPriv[:], fill(32, wgStart))
	n.wg = n.wgPriv.Public()
	n.kem = newKEM(append(fill(64, kemStart), p521Scalar(kemStart+0x40)...))
	return n
}

// buildInit: Init = hdr(0x11, sid) ‖ epk ‖ ct_R ‖ AEAD(idKey, nonce 0, aad = all before, WG_I).
func buildInit(I, R *node, esk *kemKey, sid []byte, rR encRand) (init, ssR []byte) {
	ssR, ctR := encaps(R.kem.ek(), rR)
	init = header(typeInit, sid)
	init = append(init, esk.ek()...)
	init = append(init, ctR...)
	return append(init, seal(idKey(ssR, sid), init, I.wg[:])...), ssR
}

// respond: the responder's side with fixed randomness for ct_E and ct_I.
func respond(R *node, init []byte, spkOf func([]byte) []byte, rE, rI encRand) (resp []byte, who []byte, okm, psk, conf, ack []byte) {
	if len(init) != hdrSize+ekSize+ctSize+32+16 || init[0] != typeInit || init[1] != 0 || init[2] != 1 {
		panic("not an Init")
	}
	sid := init[3:hdrSize]
	epk := init[hdrSize : hdrSize+ekSize]
	ctR := init[hdrSize+ekSize : hdrSize+ekSize+ctSize]
	ssR := R.kem.decaps(ctR)
	who, err := open(idKey(ssR, sid), init[:hdrSize+ekSize+ctSize], init[hdrSize+ekSize+ctSize:])
	must(err)
	spkI := spkOf(who)
	ssE, ctE := encaps(epk, rE)
	ssI, ctI := encaps(spkI, rI)
	th := transcript(who, R.wg[:], spkI, R.kem.ek(), init, ctE, ctI)
	okm, psk, confirm, conf, ack := derive(ssE, ssR, ssI, th)
	resp = header(typeResp, sid)
	resp = append(append(append(resp, ctE...), ctI...), confirm...)
	return
}

// finish: the initiator's side over any Resp.
func finish(I, R *node, esk *kemKey, init, resp, ssR []byte) (th, okm, psk, conf, ack []byte, ok bool) {
	if len(resp) != hdrSize+2*ctSize+tagSize || resp[0] != typeResp || !bytes.Equal(resp[1:hdrSize], init[1:hdrSize]) {
		return nil, nil, nil, nil, nil, false
	}
	ctE := resp[hdrSize : hdrSize+ctSize]
	ctI := resp[hdrSize+ctSize : hdrSize+2*ctSize]
	ssE := esk.decaps(ctE)
	ssI := I.kem.decaps(ctI)
	th = transcript(I.wg[:], R.wg[:], I.kem.ek(), R.kem.ek(), init, ctE, ctI)
	okm, psk, confirm, conf, ack := derive(ssE, ssR, ssI, th)
	return th, okm, psk, conf, ack, hmac.Equal(confirm, resp[hdrSize+2*ctSize:])
}

// ---------------------------------------------------------------- InitAuth and framing (06 §3.4, §6)

// initAuthKey = HKDF-SHA256(X25519(own WG private, peer WG public), salt =
// lower WG key ‖ higher WG key, info "subspace-pq-init-auth", 32).
func initAuthKey(priv wireguard.PrivateKey, self, peer wireguard.PublicKey) []byte {
	k, err := ecdh.X25519().NewPrivateKey(priv[:])
	must(err)
	pub, err := ecdh.X25519().NewPublicKey(peer[:])
	must(err)
	ss, err := k.ECDH(pub)
	must(err)
	a, b := self[:], peer[:]
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}
	key, err := hkdf.Key(sha256.New, ss, append(append([]byte{}, a...), b...), "subspace-pq-init-auth", 32)
	must(err)
	return key
}

// sealInit = 0x07 ‖ ts (u64be, Unix ns) ‖ HMAC-SHA256(key, sender WG ‖ ts ‖ Init)[:16] ‖ Init.
func sealInit(key []byte, sender wireguard.PublicKey, ts uint64, init []byte) []byte {
	tsb := binary.BigEndian.AppendUint64(nil, ts)
	m := hmac.New(sha256.New, key)
	m.Write(sender[:])
	m.Write(tsb)
	m.Write(init)
	out := append([]byte{typeInitAuth}, tsb...)
	out = append(out, m.Sum(nil)[:16]...)
	return append(out, init...)
}

// frames cuts msg into "SQ" frames: 'S' 'Q' 0x01 ‖ msg id (4) ‖ index ‖ count ‖ payload.
func frames(msg []byte, id []byte, size int) [][]byte {
	var out [][]byte
	count := (len(msg) + size - 1) / size
	for i := 0; i < count; i++ {
		part := msg[i*size : min((i+1)*size, len(msg))]
		f := append([]byte{'S', 'Q', 1}, id...)
		f = append(f, byte(i), byte(count))
		out = append(out, append(f, part...))
	}
	return out
}

func sendSQ(c *net.UDPConn, to netip.AddrPort, msg []byte, size int) {
	id := binary.BigEndian.AppendUint32(nil, uint32(time.Now().UnixNano()))
	for _, f := range frames(msg, id, size) {
		_, err := c.WriteToUDPAddrPort(f, to)
		must(err)
	}
}

func recvSQ(c *net.UDPConn, wait time.Duration) ([]byte, int) {
	c.SetReadDeadline(time.Now().Add(wait))
	parts := map[string][][]byte{}
	buf := make([]byte, 2048)
	for {
		n, _, err := c.ReadFromUDPAddrPort(buf)
		if err != nil {
			return nil, 0
		}
		f := buf[:n]
		if n < 9 || f[0] != 'S' || f[1] != 'Q' || f[2] != 1 {
			continue
		}
		id, idx, cnt := string(f[3:7]), int(f[7]), int(f[8])
		if parts[id] == nil {
			parts[id] = make([][]byte, cnt)
		}
		parts[id][idx] = append([]byte(nil), f[9:]...)
		done := true
		for _, p := range parts[id] {
			done = done && p != nil
		}
		if done {
			return bytes.Join(parts[id], nil), cnt
		}
	}
}

// ---------------------------------------------------------------- live check

// liveCheck plays the initiator, with the independent code above, against a
// real client/pq Manager as responder.
func liveCheck(I, R *node) {
	realR, err := keyx.LoadStatic(R.wg, R.kem.raw)
	must(err)
	installed := make(chan wireguard.PresharedKey, 4)
	mgr, err := pq.New(realR, netip.MustParseAddrPort("127.0.0.1:0"), func(_ wireguard.PublicKey, psk wireguard.PresharedKey, _ bool) {
		installed <- psk
	}, nil)
	must(err)
	defer mgr.Close()
	must(mgr.SetIdentity(R.wgPriv))
	mgr.SetPeers([]pq.Peer{{WG: I.wg, SPK: I.kem.ek()}}) // no endpoints: R only answers
	dst := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), mgr.Port())
	listen := func() *net.UDPConn {
		c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
		must(err)
		return c
	}
	c1, c2 := listen(), listen()
	defer c1.Close()
	defer c2.Close()
	key := initAuthKey(I.wgPriv, I.wg, R.wg)
	silent := func(what string) {
		if m, _ := recvSQ(c1, 700*time.Millisecond); m != nil {
			panic("real responder answered " + what)
		}
		fmt.Println("live: no answer to", what)
	}
	exchange := func(size, wantFrags int, n byte) {
		esk := newKEM(append(fill(64, n), p521Scalar(n+1)...))
		sid := fill(8, n)
		init, ssR := buildInit(I, R, esk, sid, encRand{fill(32, n+2), p521Scalar(n + 3)})
		sealed := sealInit(key, I.wg, uint64(time.Now().UnixNano()), init)
		if size == 1100 {
			sendSQ(c1, dst, init, size) // the bare keyx Init, unwrapped: never answered
			silent("a bare Init (0x11)")
			bad := bytes.Clone(sealed)
			bad[9] ^= 1
			sendSQ(c1, dst, bad, size)
			silent("an InitAuth with a bad MAC")
			stale := sealInit(key, I.wg, uint64(time.Now().Add(-3*time.Minute).UnixNano()), init)
			sendSQ(c1, dst, stale, size)
			silent("an InitAuth 3 minutes old")
		}
		sendSQ(c1, dst, sealed, size)
		resp, frags := recvSQ(c1, 5*time.Second)
		if resp == nil || resp[0] != typeResp || frags != wantFrags {
			panic(fmt.Sprintf("real responder: response %v in %d fragments, want %d", resp != nil, frags, wantFrags))
		}
		_, _, psk, conf, ack, ok := finish(I, R, esk, init, resp, ssR)
		if !ok {
			panic("real responder's confirm tag")
		}
		if size == 1100 {
			sendSQ(c2, dst, sealed, size) // a copy on another path gets the same Resp
			if r2, _ := recvSQ(c2, 3*time.Second); !bytes.Equal(r2, resp) {
				panic("copy of the InitAuth on another path did not get the same Resp")
			}
			fmt.Println("live: a copy from a second source gets the same Resp")
		}
		sendSQ(c1, dst, append(header(typeConf, sid), conf...), size)
		got, _ := recvSQ(c1, 3*time.Second)
		if !bytes.Equal(got, append(header(typeAck, sid), ack...)) {
			panic("no valid Ack")
		}
		select {
		case p := <-installed:
			if !bytes.Equal(p[:], psk) {
				panic("responder installed another PSK")
			}
		case <-time.After(3 * time.Second):
			panic("responder installed nothing")
		}
		fmt.Printf("live: InitAuth in %d-byte fragments: Resp in %d fragments, Conf, Ack, same PSK installed\n", size, wantFrags)
	}
	exchange(1100, 4, 0x50)
	time.Sleep(1100 * time.Millisecond) // the responder takes one Init per peer per second
	exchange(1200, 3, 0x70)
}

// ---------------------------------------------------------------- main

func main() {
	I, R := newNode(0x10, 0x40), newNode(0x30, 0x80)
	esk := newKEM(append(fill(64, 0xc0), p521Scalar(0xd0)...))
	sid := fill(8, 0xa0)
	rR := encRand{fill(32, 0x01), p521Scalar(0x11)}
	rE := encRand{fill(32, 0x21), p521Scalar(0x31)}
	rI := encRand{fill(32, 0x41), p521Scalar(0x51)}
	spkI, spkR := I.kem.ek(), R.kem.ek()
	spkOf := func(wg []byte) []byte {
		if !bytes.Equal(wg, I.wg[:]) {
			panic("unknown initiator")
		}
		return spkI
	}

	if keyx.InitSize != hdrSize+ekSize+ctSize+32+16 || keyx.RespSize != hdrSize+2*ctSize+tagSize || keyx.ConfSize != hdrSize+tagSize {
		panic("sizes differ from upstream")
	}
	fmt.Println("=== sizes")
	fmt.Println("init", keyx.InitSize, "resp", keyx.RespSize, "conf/ack", keyx.ConfSize, "initauth", keyx.InitSize+25)
	fmt.Println("rotate", keyx.Rotate, "max_age", keyx.MaxAge)

	// --- The deterministic exchange.
	init, ssR := buildInit(I, R, esk, sid, rR)
	resp, who, okm, psk, conf, ack := respond(R, init, spkOf, rE, rI)
	if !bytes.Equal(who, I.wg[:]) {
		panic("identity")
	}
	th, okm2, psk2, conf2, ack2, ok := finish(I, R, esk, init, resp, ssR)
	if !ok || !bytes.Equal(okm, okm2) || !bytes.Equal(psk, psk2) || !bytes.Equal(conf, conf2) || !bytes.Equal(ack, ack2) {
		panic("own initiator and responder disagree")
	}
	ctE, ctI := resp[hdrSize:hdrSize+ctSize], resp[hdrSize+ctSize:hdrSize+2*ctSize]
	confMsg := append(header(typeConf, sid), conf...)
	ackMsg := append(header(typeAck, sid), ack...)

	fmt.Println("=== inputs")
	fmt.Println("wg_priv_I", hx(I.wgPriv[:]))
	fmt.Println("wg_pub_I", hx(I.wg[:]))
	fmt.Println("wg_priv_R", hx(R.wgPriv[:]))
	fmt.Println("wg_pub_R", hx(R.wg[:]))
	fmt.Println("static_dk_I", hx(I.kem.raw))
	fmt.Println("static_dk_R", hx(R.kem.raw))
	fmt.Println("ephemeral_dk", hx(esk.raw))
	fmt.Println("sid", hx(sid))
	fmt.Println("encaps_R  mlkem_m", hx(rR.m), "p521_eph", hx(rR.eph))
	fmt.Println("encaps_E  mlkem_m", hx(rE.m), "p521_eph", hx(rE.eph))
	fmt.Println("encaps_I  mlkem_m", hx(rI.m), "p521_eph", hx(rI.eph))
	fmt.Println("spk_I_sha256", sh(spkI))
	fmt.Println("spk_R_sha256", sh(spkR))
	fmt.Println("epk_sha256", sh(esk.ek()))

	fmt.Println("=== derivation")
	fmt.Println("ssR", hx(ssR))
	fmt.Println("idKey", hx(idKey(ssR, sid)))
	fmt.Println("init_id_ct", hx(init[len(init)-48:]))
	fmt.Println("ssE", hx(esk.decaps(ctE)))
	fmt.Println("ssI", hx(I.kem.decaps(ctI)))
	fmt.Println("th", hx(th))
	fmt.Println("okm", hx(okm))
	fmt.Println("psk", hx(psk))
	fmt.Println("confirm", hx(okm[32:64]))

	fmt.Println("=== messages")
	fmt.Println("init_len", len(init), "sha256", sh(init))
	fmt.Println("resp_len", len(resp), "sha256", sh(resp))
	fmt.Println("ctE_sha256", sh(ctE))
	fmt.Println("ctI_sha256", sh(ctI))
	fmt.Println("conf", hx(confMsg))
	fmt.Println("ack", hx(ackMsg))

	// InitAuth over the deterministic Init, at a fixed time.
	const ts = 1796774400000000000 // 2026-12-09T00:00:00Z in Unix ns
	authKey := initAuthKey(I.wgPriv, I.wg, R.wg)
	if !bytes.Equal(authKey, initAuthKey(R.wgPriv, R.wg, I.wg)) {
		panic("init auth key not symmetric")
	}
	sealed := sealInit(authKey, I.wg, ts, init)
	fmt.Println("=== initauth")
	fmt.Println("x25519_auth_key", hx(authKey))
	fmt.Println("ts", ts)
	fmt.Println("initauth_len", len(sealed), "head", hx(sealed[:25]), "sha256", sh(sealed))

	fmt.Println("=== frames (msg id deadbeef)")
	for _, m := range []struct {
		name string
		msg  []byte
	}{{"initauth", sealed}, {"resp", resp}, {"conf", confMsg}} {
		for _, size := range []int{1100, 1200} {
			for i, f := range frames(m.msg, []byte{0xde, 0xad, 0xbe, 0xef}, size) {
				fmt.Printf("%s/%d frame%d len %d head %s\n", m.name, size, i, len(f), hx(f[:min(12, len(f))]))
			}
		}
	}

	// --- Cross-checks against upstream core/keyx.
	realI, err := keyx.LoadStatic(I.wg, I.kem.raw)
	must(err)
	realR, err := keyx.LoadStatic(R.wg, R.kem.raw)
	must(err)
	if !bytes.Equal(realI.Public(), spkI) || !bytes.Equal(realR.Public(), spkR) {
		panic("static public keys differ from upstream")
	}
	lookupR := func(k wireguard.PublicKey) ([]byte, bool) { return spkI, k == I.wg }
	// 1. Our deterministic Init against the real responder; we finish its Resp.
	rresp, rc, err := realR.Respond(init, lookupR)
	must(err)
	if rc.Peer != I.wg {
		panic("real responder identified another initiator")
	}
	_, _, p, c, a, ok := finish(I, R, esk, init, rresp, ssR)
	if !ok || !bytes.Equal(p, rc.PSK[:]) || !rc.CheckConf(append(header(typeConf, sid), c...)) ||
		!bytes.Equal(rc.Ack(), append(header(typeAck, sid), a...)) {
		panic("initiator reimplementation vs real responder")
	}
	// 2. The real initiator against our responder.
	rinit, pend, err := realI.Initiate(R.wg, spkR)
	must(err)
	myResp, _, _, mpsk, _, mack := respond(R, rinit, spkOf, rE, rI)
	rc2, err := realI.Finish(pend, myResp)
	must(err)
	if !bytes.Equal(rc2.PSK[:], mpsk) || !rc2.CheckAck(append(header(typeAck, rinit[3:hdrSize]), mack...)) {
		panic("responder reimplementation vs real initiator")
	}
	// 3. A forged Resp (bad confirm) is refused without ending the exchange.
	rinit, pend, err = realI.Initiate(R.wg, spkR)
	must(err)
	myResp, _, _, mpsk, _, _ = respond(R, rinit, spkOf, rE, rI)
	forged := bytes.Clone(myResp)
	forged[len(forged)-1] ^= 1
	if _, err := realI.Finish(pend, forged); err == nil {
		panic("forged Resp accepted")
	}
	if rc3, err := realI.Finish(pend, myResp); err != nil || !bytes.Equal(rc3.PSK[:], mpsk) {
		panic("exchange did not survive a forged Resp")
	}
	fmt.Println("=== upstream core/keyx")
	fmt.Println("own Init -> real Respond -> own finish: same PSK, Conf accepted, same Ack")
	fmt.Println("real Initiate -> own respond -> real Finish: same PSK, Ack accepted")
	fmt.Println("forged Resp refused; the genuine one still finishes")

	fmt.Println("=== live client/pq responder")
	liveCheck(I, R)

	fmt.Println("=== full messages")
	fmt.Println("INIT_HEX", hx(init))
	fmt.Println("RESP_HEX", hx(resp))
	fmt.Println("INITAUTH_HEX", hx(sealed))
}
