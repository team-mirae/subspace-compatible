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

// initiator: build the Init2 (type 3).
func buildInit(v *vec) (msg, ssR []byte) {
	const typ = 3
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

// responder: build the Resp2 (type 4) from an Init2 (deterministic encaps).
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

// frames cuts msg into SQ frames of at most size payload bytes: 1100 (the
// form every client takes) or 1200 (v0.5.8+, two fragments instead of three).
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

// ---- authenticated Init (type 7; client/pq, not core/pqpsk). Since v0.5.8 the only Init accepted ----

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

func sendSQ(c *net.UDPConn, to netip.AddrPort, msg []byte, size int) {
	id := binary.BigEndian.AppendUint32(nil, uint32(time.Now().UnixNano())) // new per message
	for _, f := range frames(msg, id, size) {
		_, err := c.WriteToUDPAddrPort(f, to)
		must(err)
	}
}

// recvSQ reassembles one message (nil on timeout) and returns the number of
// fragments it came in.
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

// liveCheck runs the independent sealed-Init code against a real
// client/pq Manager (responder R).
func liveCheck(v *vec, realI, realR *pqpsk.Static, spkI, spkR []byte) {
	installed := make(chan wireguard.PresharedKey, 4)
	mgr, err := pq.New(realR, netip.MustParseAddrPort("127.0.0.1:0"), func(_ wireguard.PublicKey, psk wireguard.PresharedKey, _ bool) {
		installed <- psk
	}, nil)
	must(err)
	defer mgr.Close()
	must(mgr.SetIdentity(v.wgPrivR))
	// No Endpoints: R never initiates in this check, it only answers.
	mgr.SetPeers([]pq.Peer{{WG: v.wgI, SPK: spkI}})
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
	silent := func(what string) {
		if m, _ := recvSQ(c1, 700*time.Millisecond); m != nil {
			panic("real responder answered " + what)
		}
	}

	init, pend, err := realI.Initiate2(v.wgR, spkR)
	must(err)
	sendSQ(c1, dst, init, 1100) // a bare Init2 (type 3): not handled at all since v0.5.8
	silent("a bare Init2")
	v1 := append([]byte{1}, init[1:]...) // a v1 Init (type 1): removed in v0.5.5
	sendSQ(c1, dst, v1, 1100)
	silent("a v1 Init")
	sealed := sealInit(key, v.wgI, uint64(time.Now().UnixNano()), init)
	bad := append([]byte(nil), sealed...)
	bad[9] ^= 1 // MAC
	sendSQ(c1, dst, bad, 1100)
	silent("a sealed Init with a bad MAC")
	stale := sealInit(key, v.wgI, uint64(time.Now().Add(-3*time.Minute).UnixNano()), init)
	sendSQ(c1, dst, stale, 1100)
	silent("a sealed Init 3 min old")
	sendSQ(c1, dst, sealed, 1100)
	resp, n := recvSQ(c1, 3*time.Second)
	if resp == nil || resp[0] != pqpsk.TypeResp2 {
		panic("real responder did not answer our sealed Init")
	}
	if n != 3 {
		panic("the response to an Init in three fragments did not come in three")
	}
	c, err := realI.Finish2(pend, resp)
	must(err)
	sendSQ(c2, dst, sealed, 1100) // the same Init over a second path: same Resp2, no new work
	if r2, _ := recvSQ(c2, 3*time.Second); !bytes.Equal(r2, resp) {
		panic("copy of the sealed Init on another path did not get the cached Resp2")
	}
	sendSQ(c2, dst, sealed, 1100) // and again from there: each source is answered once
	if r3, _ := recvSQ(c2, 700*time.Millisecond); r3 != nil {
		panic("a second copy from the same source was answered again")
	}
	sendSQ(c1, dst, c.InitConf(), 1100)
	ack, _ := recvSQ(c1, 3*time.Second)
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
	sendSQ(c1, dst, c.InitConf(), 1100) // a retransmitted InitConf: the same Ack again
	if again, _ := recvSQ(c1, 3*time.Second); !bytes.Equal(again, ack) {
		panic("a retransmitted InitConf did not get the same Ack")
	}

	// The two-fragment form (v0.5.8+): a sealed Init cut at 1200 bytes is
	// accepted from any peer and answered in two fragments. (More than
	// minInitInterval = 1 s after the Init above, with a newer timestamp.)
	time.Sleep(1100 * time.Millisecond)
	init, pend, err = realI.Initiate2(v.wgR, spkR)
	must(err)
	sendSQ(c1, dst, sealInit(key, v.wgI, uint64(time.Now().UnixNano()), init), 1200)
	resp, n = recvSQ(c1, 3*time.Second)
	if resp == nil || n != 2 {
		panic("the response to an Init in two fragments did not come in two")
	}
	c, err = realI.Finish2(pend, resp)
	must(err)
	sendSQ(c1, dst, c.InitConf(), 1200)
	if ack, _ = recvSQ(c1, 3*time.Second); ack == nil || !c.CheckAck(ack) {
		panic("no valid Ack (two-fragment exchange)")
	}
	select {
	case psk := <-installed:
		if psk != c.PSK {
			panic("responder installed another PSK (two-fragment exchange)")
		}
	case <-time.After(3 * time.Second):
		panic("responder installed nothing (two-fragment exchange)")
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
	init2, ssR := buildInit(v)
	rresp, rc, err := realR.Respond2(init2, lookupR)
	must(err)
	psk, confirm, ic, ack := finish(v, v.esk, init2, rresp, ssR)
	if !bytes.Equal(psk, rc.PSK[:]) || !bytes.Equal(confirm, rresp[len(rresp)-16:]) {
		panic("v2 initiator reimpl mismatch")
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
		panic("v2 responder reimpl mismatch")
	}
	// (The v1 exchange, types 1 and 2, was removed upstream in v0.5.5:
	// there is nothing left to cross-check it against, and no v1 vector.)

	// --- Fully deterministic vector.
	{
		init, ssR := buildInit(v)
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
		// (The bare Init2 is never framed on its own since v0.5.8: see the
		// sealed frames below.)
		for i, f := range frames(resp, []byte{0xde, 0xad, 0xbe, 0xef}, 1100) {
			fmt.Printf("resp_frame%d len %d head %s\n", i, len(f), hx(f[:min(12, len(f))]))
		}
		for i, f := range frames(resp, []byte{0xde, 0xad, 0xbe, 0xef}, 1200) {
			fmt.Printf("resp_large_frame%d len %d head %s\n", i, len(f), hx(f[:12]))
		}
		fmt.Println("INIT_HEX", hx(init))
		fmt.Println("RESP_HEX", hx(resp))
	}
	// --- Authenticated Init: key agreement both ways, live
	// cross-check against a real client/pq responder, deterministic vector.
	kI, kR := initAuthKey(v.wgPrivI, v.wgI, v.wgR), initAuthKey(v.wgPrivR, v.wgR, v.wgI)
	if !bytes.Equal(kI, kR) {
		panic("init auth keys differ")
	}
	liveCheck(v, realI, realR, spkI, spkR)
	init2det, _ := buildInit(v)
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
	for i, f := range frames(sealed, []byte{0xde, 0xad, 0xbe, 0xef}, 1200) {
		fmt.Printf("sealed_large_frame%d len %d head %s\n", i, len(f), hx(f[:12]))
	}
	fmt.Println("wgPrivI", hx(v.wgPrivI[:]), "wgI", hx(v.wgI[:]))
	fmt.Println("wgPrivR", hx(v.wgPrivR[:]), "wgR", hx(v.wgR[:]))
	fmt.Println("spkI_sha256", sh(spkI), "spkR_sha256", sh(spkR), "epk_sha256", sh(v.esk.EncapsulationKey().Bytes()))
	fmt.Println("ALL CROSS-CHECKS PASSED")
}
