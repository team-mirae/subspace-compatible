// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/team-mirae/subspace/client/pq"
	"github.com/team-mirae/subspace/core/crypto/chacha20poly1305"
	"github.com/team-mirae/subspace/core/pqpsk"
	"github.com/team-mirae/subspace/core/wireguard"
)

const label = "subspace-pq-psk-v1"

func fill(n int, start byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}
	return b
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

type vec struct {
	wgPrivI, wgPrivR    wireguard.PrivateKey
	wgI, wgR            wireguard.PublicKey
	seedI, seedR, seedE []byte
	sid                 []byte
	mR, mE, mI          []byte
	dkI, dkR, esk       *mlkem.DecapsulationKey768
}

func idKey(ssR, sid []byte) []byte {
	k, err := hkdf.Key(sha256.New, ssR, sid, label+" identity", 32)
	must(err)
	return k
}

func transcript(wgI, wgR wireguard.PublicKey, spkI, spkR, init, ctE, ctI []byte) []byte {
	h := sha256.New()
	h.Write([]byte(label + " v2"))
	for _, b := range [][]byte{wgI[:], wgR[:], spkI, spkR, init, ctE, ctI} {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(b)))
		h.Write(l[:])
		h.Write(b)
	}
	return h.Sum(nil)
}

func derive(ssE, ssR, ssI, th []byte) (psk, okm, confirm, initConf, ack []byte) {
	ikm := append(append(append([]byte{}, ssE...), ssR...), ssI...)
	out, err := hkdf.Key(sha256.New, ikm, th, label+" psk+confirm", 64)
	must(err)
	tag := func(pre string) []byte {
		m := hmac.New(sha256.New, out[32:])
		m.Write([]byte(pre))
		m.Write(th)
		return m.Sum(nil)[:16]
	}
	return out[:32], out, tag(""), tag("initiator confirm"), tag("responder ack")
}

// initiator: build an Init2 (typ 3). typ is a parameter only for the negative
// checks: 1 gives the Init of the v1 exchange as releases up to v0.5.4 built
// it (the same layout; the type byte is part of the identity AEAD's
// associated data), which v0.5.5 must refuse.
func buildInit(v *vec, typ byte) (msg, ssR []byte) {
	ekR := v.dkR.EncapsulationKey()
	ssR, ctR, err := mlkemtest.Encapsulate768(ekR, v.mR)
	must(err)
	msg = append([]byte{typ}, v.sid...)
	msg = append(msg, v.esk.EncapsulationKey().Bytes()...)
	msg = append(msg, ctR...)
	a, _ := chacha20poly1305.New(idKey(ssR, v.sid))
	msg = a.Seal(msg, make([]byte, 12), v.wgI[:], msg[:1+8+1184+1088])
	return msg, ssR
}

// responder: build a Resp2 from an Init2 (deterministic encaps).
func buildResp(v *vec, init []byte, wgI wireguard.PublicKey, spkI []byte) (resp []byte, ssR, ssE, ssI, th, psk, okm, confirm, ic, ack []byte) {
	ctR := init[1+8+1184 : 1+8+1184+1088]
	ssR, err := v.dkR.Decapsulate(ctR)
	must(err)
	a, _ := chacha20poly1305.New(idKey(ssR, init[1:9]))
	id, err := a.Open(nil, make([]byte, 12), init[1+8+1184+1088:], init[:1+8+1184+1088])
	must(err)
	if !bytes.Equal(id, wgI[:]) {
		panic("id mismatch")
	}
	ekE, err := mlkem.NewEncapsulationKey768(init[9 : 9+1184])
	must(err)
	ekI, err := mlkem.NewEncapsulationKey768(spkI)
	must(err)
	ssE, ctE, err := mlkemtest.Encapsulate768(ekE, v.mE)
	must(err)
	ssI, ctI, err := mlkemtest.Encapsulate768(ekI, v.mI)
	must(err)
	th = transcript(wgI, v.wgR, spkI, v.dkR.EncapsulationKey().Bytes(), init, ctE, ctI)
	psk, okm, confirm, ic, ack = derive(ssE, ssR, ssI, th)
	resp = append([]byte{4}, init[1:9]...)
	resp = append(resp, ctE...)
	resp = append(resp, ctI...)
	resp = append(resp, confirm...)
	return
}

// initiator finish with a given esk/dkI over a response.
func finish(v *vec, esk *mlkem.DecapsulationKey768, init, resp []byte, ssR []byte) (psk, confirm, ic, ack []byte) {
	ctE := resp[9 : 9+1088]
	ctI := resp[9+1088 : 9+2*1088]
	ssE, err := esk.Decapsulate(ctE)
	must(err)
	ssI, err := v.dkI.Decapsulate(ctI)
	must(err)
	th := transcript(v.wgI, v.wgR, v.dkI.EncapsulationKey().Bytes(), v.dkR.EncapsulationKey().Bytes(), init, ctE, ctI)
	psk, _, confirm, ic, ack = derive(ssE, ssR, ssI, th)
	return
}

// frames cuts msg into SQ frames of at most size payload bytes: 1100 (every
// client) or 1200 (the larger fragments, v0.5.8 and later).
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

// ---- authenticated Init (type 7, v0.3.0+; client/pq, not core/pqpsk) ----

// initAuthKey = HKDF-SHA256(ikm = X25519(own WG private, peer WG public),
// salt = lower WG public key || higher WG public key, info =
// "subspace-pq-init-auth", 32). Both sides derive the same key.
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

// sealInit = 0x07 | ts (u64 BE, Unix ns) | HMAC(key, sender WG | ts | Init2)[:16] | Init2.
func sealInit(key []byte, sender wireguard.PublicKey, ts uint64, init []byte) []byte {
	tsb := binary.BigEndian.AppendUint64(nil, ts)
	m := hmac.New(sha256.New, key)
	m.Write(sender[:])
	m.Write(tsb)
	m.Write(init)
	out := append([]byte{7}, tsb...)
	out = append(out, m.Sum(nil)[:16]...)
	return append(out, init...)
}

func sendSQ(c *net.UDPConn, to netip.AddrPort, msg []byte) { sendSQSize(c, to, msg, 1100) }

func sendSQSize(c *net.UDPConn, to netip.AddrPort, msg []byte, size int) {
	id := binary.BigEndian.AppendUint32(nil, uint32(time.Now().UnixNano())) // new per message
	for _, f := range frames(msg, id, size) {
		_, err := c.WriteToUDPAddrPort(f, to)
		must(err)
	}
}

// recvSQ reassembles one message (nil on timeout).
func recvSQ(c *net.UDPConn, wait time.Duration) []byte {
	msg, _ := recvSQCount(c, wait)
	return msg
}

// recvSQCount is recvSQ that also reports how many fragments the message came in.
func recvSQCount(c *net.UDPConn, wait time.Duration) ([]byte, int) {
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

// liveCheck runs the independent sealed-Init code against a real
// client/pq Manager (responder R, which requires authenticated Inits from I).
func liveCheck(v *vec, realI, realR *pqpsk.Static, spkI, spkR []byte) {
	installed := make(chan wireguard.PresharedKey, 4)
	mgr, err := pq.New(realR, netip.MustParseAddrPort("127.0.0.1:0"), func(_ wireguard.PublicKey, psk wireguard.PresharedKey, _ bool) {
		installed <- psk
	}, nil)
	must(err)
	defer mgr.Close()
	must(mgr.SetIdentity(v.wgPrivR))
	mgr.SetPeers([]pq.Peer{{WG: v.wgI, SPK: spkI, AuthInit: true}})
	dst := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), mgr.Port())
	open := func() *net.UDPConn {
		c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
		must(err)
		return c
	}
	c1, c2 := open(), open()
	defer c1.Close()
	defer c2.Close()
	key := initAuthKey(v.wgPrivI, v.wgI, v.wgR)

	init, pend, err := realI.Initiate2(v.wgR, spkR)
	must(err)
	sendSQ(c1, dst, init) // unauthenticated Init2: dropped (since v0.5.8 from every peer, in reassembly)
	if recvSQ(c1, 700*time.Millisecond) != nil {
		panic("real responder answered an unauthenticated Init2")
	}
	sealed := sealInit(key, v.wgI, uint64(time.Now().UnixNano()), init)
	bad := append([]byte(nil), sealed...)
	bad[9] ^= 1 // MAC
	sendSQ(c1, dst, bad)
	if recvSQ(c1, 700*time.Millisecond) != nil {
		panic("real responder answered a sealed Init with a bad MAC")
	}
	stale := sealInit(key, v.wgI, uint64(time.Now().Add(-3*time.Minute).UnixNano()), init)
	sendSQ(c1, dst, stale)
	if recvSQ(c1, 700*time.Millisecond) != nil {
		panic("real responder answered a sealed Init 3 min old")
	}
	sendSQ(c1, dst, sealed)
	resp, n := recvSQCount(c1, 3*time.Second)
	if resp == nil || resp[0] != pqpsk.TypeResp2 {
		panic("real responder did not answer our sealed Init")
	}
	if n != 3 {
		panic("a sealed Init in three fragments was answered in another count")
	}
	c, err := realI.Finish2(pend, resp)
	must(err)
	sendSQ(c2, dst, sealed) // the same Init over a second path: same Resp2, no new work
	if r2 := recvSQ(c2, 3*time.Second); !bytes.Equal(r2, resp) {
		panic("copy of the sealed Init on another path did not get the cached Resp2")
	}
	sendSQ(c1, dst, c.InitConf())
	ack := recvSQ(c1, 3*time.Second)
	if ack == nil || !c.CheckAck(ack) {
		panic("no valid Ack")
	}
	select {
	case psk := <-installed:
		if psk != c.PSK {
			panic("responder installed another PSK")
		}
	case <-time.After(3 * time.Second):
		panic("responder installed nothing")
	}
}

// liveRetired sends a real client/pq Manager (responder R) the Init of the
// removed v1 exchange (type 1) and a plain, unauthenticated Init2 (type 3),
// from a peer whose AuthInit flag is off (a peer the map shows on a release
// below v0.3.0, the only kind that could be given v1 up to v0.5.4 and plain
// Init2 up to v0.5.7). It must answer neither and install nothing (v0.5.8
// refuses the bare Init2 from every peer, in either fragment size); an
// authenticated Init sent next from the same address is answered and
// completes, so the silence was about the message, not the address.
func liveRetired(v *vec, realI, realR *pqpsk.Static, spkI, spkR []byte) {
	installed := make(chan wireguard.PresharedKey, 4)
	mgr, err := pq.New(realR, netip.MustParseAddrPort("127.0.0.1:0"), func(_ wireguard.PublicKey, psk wireguard.PresharedKey, _ bool) {
		installed <- psk
	}, nil)
	must(err)
	defer mgr.Close()
	must(mgr.SetIdentity(v.wgPrivR))
	mgr.SetPeers([]pq.Peer{{WG: v.wgI, SPK: spkI}}) // no endpoints: R does not initiate
	dst := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), mgr.Port())
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	must(err)
	defer c.Close()

	init1, _ := buildInit(v, 1)
	sendSQ(c, dst, init1)
	if recvSQ(c, 700*time.Millisecond) != nil {
		panic("real responder answered a v1 Init (type 1)")
	}
	init, pend, err := realI.Initiate2(v.wgR, spkR)
	must(err)
	sendSQ(c, dst, init)
	if recvSQ(c, 700*time.Millisecond) != nil {
		panic("real responder answered a plain Init2 (three fragments)")
	}
	sendSQSize(c, dst, init, 1200)
	if recvSQ(c, 700*time.Millisecond) != nil {
		panic("real responder answered a plain Init2 (two fragments)")
	}
	select {
	case <-installed:
		panic("real responder installed a PSK on a v1 Init or a plain Init2")
	default:
	}
	key := initAuthKey(v.wgPrivI, v.wgI, v.wgR)
	sendSQ(c, dst, sealInit(key, v.wgI, uint64(time.Now().UnixNano()), init))
	resp := recvSQ(c, 3*time.Second)
	if resp == nil || resp[0] != pqpsk.TypeResp2 {
		panic("real responder did not answer an authenticated Init from the same peer")
	}
	cf, err := realI.Finish2(pend, resp)
	must(err)
	sendSQ(c, dst, cf.InitConf())
	ack := recvSQ(c, 3*time.Second)
	if ack == nil || !cf.CheckAck(ack) {
		panic("no valid Ack")
	}
	select {
	case psk := <-installed:
		if psk != cf.PSK {
			panic("responder installed another PSK")
		}
	case <-time.After(3 * time.Second):
		panic("responder installed nothing")
	}
}

// liveLarge (v0.5.8): a real client/pq responder takes an authenticated Init
// cut into two fragments of 1200 bytes and answers it in the same form (two
// fragments), whatever it knows of the peer; the InitConf and Ack are one
// fragment as always, and the PSK is installed. A cut into four fragments
// (700 bytes) is refused.
func liveLarge(v *vec, realI, realR *pqpsk.Static, spkI, spkR []byte) {
	installed := make(chan wireguard.PresharedKey, 4)
	mgr, err := pq.New(realR, netip.MustParseAddrPort("127.0.0.1:0"), func(_ wireguard.PublicKey, psk wireguard.PresharedKey, _ bool) {
		installed <- psk
	}, nil)
	must(err)
	defer mgr.Close()
	must(mgr.SetIdentity(v.wgPrivR))
	mgr.SetPeers([]pq.Peer{{WG: v.wgI, SPK: spkI}}) // LargeFragments off: R doesn't know I takes them
	dst := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), mgr.Port())
	c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	must(err)
	defer c.Close()
	key := initAuthKey(v.wgPrivI, v.wgI, v.wgR)

	init, pend, err := realI.Initiate2(v.wgR, spkR)
	must(err)
	sendSQSize(c, dst, sealInit(key, v.wgI, uint64(time.Now().UnixNano()), init), 700)
	if recvSQ(c, 700*time.Millisecond) != nil {
		panic("real responder answered an Init in four fragments")
	}
	time.Sleep(1100 * time.Millisecond) // the per-peer second (minInitInterval), had it been taken
	sendSQSize(c, dst, sealInit(key, v.wgI, uint64(time.Now().UnixNano()), init), 1200)
	resp, n := recvSQCount(c, 3*time.Second)
	if resp == nil || resp[0] != pqpsk.TypeResp2 {
		panic("real responder did not answer an Init in two fragments")
	}
	if n != 2 {
		panic(fmt.Sprintf("an Init in two fragments was answered in %d", n))
	}
	cf, err := realI.Finish2(pend, resp)
	must(err)
	sendSQ(c, dst, cf.InitConf())
	ack, n := recvSQCount(c, 3*time.Second)
	if ack == nil || !cf.CheckAck(ack) || n != 1 {
		panic("no valid Ack in one fragment")
	}
	select {
	case psk := <-installed:
		if psk != cf.PSK {
			panic("responder installed another PSK")
		}
	case <-time.After(3 * time.Second):
		panic("responder installed nothing")
	}
}

func sh(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
func hx(b []byte) string { return hex.EncodeToString(b) }

func main() {
	v := &vec{}
	copy(v.wgPrivI[:], fill(32, 0x10))
	copy(v.wgPrivR[:], fill(32, 0x30))
	v.wgI, v.wgR = v.wgPrivI.Public(), v.wgPrivR.Public()
	v.seedI, v.seedR, v.seedE = fill(64, 0x40), fill(64, 0x80), fill(64, 0xc0)
	v.sid = fill(8, 0xa0)
	v.mR, v.mE, v.mI = fill(32, 0x01), fill(32, 0x21), fill(32, 0x41)
	var err error
	v.dkI, err = mlkem.NewDecapsulationKey768(v.seedI)
	must(err)
	v.dkR, err = mlkem.NewDecapsulationKey768(v.seedR)
	must(err)
	v.esk, err = mlkem.NewDecapsulationKey768(v.seedE)
	must(err)
	spkI, spkR := v.dkI.EncapsulationKey().Bytes(), v.dkR.EncapsulationKey().Bytes()

	realI, err := pqpsk.LoadStatic(v.wgI, v.seedI)
	must(err)
	realR, err := pqpsk.LoadStatic(v.wgR, v.seedR)
	must(err)
	lookupR := func(k wireguard.PublicKey) ([]byte, bool) { return spkI, k == v.wgI }
	lookupI := func(k wireguard.PublicKey) ([]byte, bool) { return spkR, k == v.wgR }
	_ = lookupI

	// --- Cross-check 1: our initiator vs real responder.
	init2, ssR := buildInit(v, 3)
	rresp, rc, err := realR.Respond2(init2, lookupR)
	must(err)
	psk, confirm, ic, ack := finish(v, v.esk, init2, rresp, ssR)
	if !bytes.Equal(psk, rc.PSK[:]) || !bytes.Equal(confirm, rresp[len(rresp)-16:]) {
		panic("initiator reimpl mismatch")
	}
	icMsg := append(append([]byte{5}, v.sid...), ic...)
	if !rc.CheckInitConf(icMsg) {
		panic("real responder rejected our InitConf")
	}
	if !bytes.Equal(rc.Ack(), append(append([]byte{6}, v.sid...), ack...)) {
		panic("ack mismatch")
	}
	// --- Cross-check 2: real initiator vs our responder.
	rinit, pend, err := realI.Initiate2(v.wgR, spkR)
	must(err)
	myResp, _, _, _, _, mpsk, _, _, _, mack := buildResp(v, rinit, v.wgI, spkI)
	c, err := realI.Finish2(pend, myResp)
	must(err)
	if !bytes.Equal(c.PSK[:], mpsk) || !c.CheckAck(append(append([]byte{6}, rinit[1:9]...), mack...)) {
		panic("responder reimpl mismatch")
	}
	// --- Cross-check 3: the retired types 1 and 2 (the v1 exchange, removed
	// in v0.5.5) are refused by core/pqpsk and by a live client/pq responder.
	init1, _ := buildInit(v, 1)
	if _, _, err := realR.Respond2(init1, lookupR); err != pqpsk.ErrMalformed {
		panic("real Respond2 did not refuse a v1 Init (type 1) as malformed")
	}
	// A type-2 message is refused by its type byte before any cryptography,
	// so a valid Resp2 with the type byte changed is probe enough; the
	// pending exchange survives it and still accepts the Resp2.
	rinit3, pend3, err := realI.Initiate2(v.wgR, spkR)
	must(err)
	resp3, _, _, _, _, _, _, _, _, _ := buildResp(v, rinit3, v.wgI, spkI)
	resp3[0] = 2
	if _, ok := pqpsk.SessionOf(resp3); ok {
		panic("real SessionOf read a type-2 message")
	}
	if _, err := realI.Finish2(pend3, resp3); err != pqpsk.ErrMalformed {
		panic("real Finish2 did not refuse a type-2 message as malformed")
	}
	resp3[0] = 4
	if _, err := realI.Finish2(pend3, resp3); err != nil {
		panic("the pending exchange did not survive the refused type-2 message")
	}
	liveRetired(v, realI, realR, spkI, spkR)

	// --- Fully deterministic vector. The block keeps the heading "v2", the
	// name the exchange had while v1 existed, so that its lines stay
	// byte-identical to the vectors of earlier contract versions.
	{
		init, ssR := buildInit(v, 3)
		resp, ssR2, ssE, ssI, th, psk, okm, confirm, ic, ack := buildResp(v, init, v.wgI, spkI)
		if !bytes.Equal(ssR, ssR2) {
			panic("ssR")
		}
		// Real-code validation of the deterministic transcript.
		if _, rc, err := realR.Respond2(init, lookupR); err != nil || rc.Peer != v.wgI {
			panic("real rejected det init2")
		}
		fmt.Println("=== v2")
		fmt.Println("ssR", hx(ssR))
		fmt.Println("ssE", hx(ssE))
		fmt.Println("ssI", hx(ssI))
		fmt.Println("idKey", hx(idKey(ssR, v.sid)))
		fmt.Println("init_len", len(init), "sha256", sh(init))
		fmt.Println("init_idct", hx(init[len(init)-48:]))
		fmt.Println("resp_len", len(resp), "sha256", sh(resp))
		fmt.Println("ctE_sha256", sh(resp[9:9+1088]))
		fmt.Println("ctI_sha256", sh(resp[9+1088:9+2176]))
		fmt.Println("th", hx(th))
		fmt.Println("okm", hx(okm))
		fmt.Println("psk", hx(psk))
		fmt.Println("confirm", hx(confirm))
		fmt.Println("initconf_msg", hx(append(append([]byte{5}, v.sid...), ic...)))
		fmt.Println("ack_msg", hx(append(append([]byte{6}, v.sid...), ack...)))
		for i, f := range frames(init, []byte{0xde, 0xad, 0xbe, 0xef}, 1100) {
			fmt.Printf("init_frame%d len %d head %s\n", i, len(f), hx(f[:12]))
		}
		for i, f := range frames(resp, []byte{0xde, 0xad, 0xbe, 0xef}, 1100) {
			fmt.Printf("resp_frame%d len %d head %s\n", i, len(f), hx(f[:12]))
		}
		fmt.Println("INIT_HEX", hx(init))
		fmt.Println("RESP_HEX", hx(resp))
	}
	// --- Authenticated Init (v0.3.0+): key agreement both ways, live
	// cross-check against a real client/pq responder, deterministic vector.
	kI, kR := initAuthKey(v.wgPrivI, v.wgI, v.wgR), initAuthKey(v.wgPrivR, v.wgR, v.wgI)
	if !bytes.Equal(kI, kR) {
		panic("init auth keys differ")
	}
	liveCheck(v, realI, realR, spkI, spkR)
	liveLarge(v, realI, realR, spkI, spkR)
	init2det, _ := buildInit(v, 3)
	ts := uint64(time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC).UnixNano())
	sealed := sealInit(kI, v.wgI, ts, init2det)
	fmt.Println("=== init-auth (type 7)")
	fmt.Println("init_auth_key", hx(kI))
	fmt.Println("ts", hx(sealed[1:9]))
	fmt.Println("mac", hx(sealed[9:25]))
	fmt.Println("sealed_len", len(sealed), "sha256", sh(sealed))
	fmt.Println("sealed_head", hx(sealed[:34]))
	for i, f := range frames(sealed, []byte{0xde, 0xad, 0xbe, 0xef}, 1100) {
		fmt.Printf("sealed_frame%d len %d head %s\n", i, len(f), hx(f[:12]))
	}
	fmt.Println("wgPrivI", hx(v.wgPrivI[:]), "wgI", hx(v.wgI[:]))
	fmt.Println("wgPrivR", hx(v.wgPrivR[:]), "wgR", hx(v.wgR[:]))
	fmt.Println("spkI_sha256", sh(spkI), "spkR_sha256", sh(spkR), "epk_sha256", sh(v.esk.EncapsulationKey().Bytes()))
	// --- The larger fragments (v0.5.8): the same InitAuth and the Resp2 of
	// the deterministic block, cut at 1200 bytes. (A plain Init2 is never
	// sent any more and is not cut here.)
	{
		resp, _, _, _, _, _, _, _, _, _ := buildResp(v, init2det, v.wgI, spkI)
		fmt.Println("=== large fragments (1200, v0.5.8)")
		for i, f := range frames(sealed, []byte{0xde, 0xad, 0xbe, 0xef}, 1200) {
			fmt.Printf("sealed_large_frame%d len %d head %s\n", i, len(f), hx(f[:12]))
		}
		for i, f := range frames(resp, []byte{0xde, 0xad, 0xbe, 0xef}, 1200) {
			fmt.Printf("resp_large_frame%d len %d head %s\n", i, len(f), hx(f[:12]))
		}
	}
	fmt.Println("ALL CROSS-CHECKS PASSED")
}
