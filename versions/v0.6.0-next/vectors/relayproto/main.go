// SPDX-License-Identifier: BSD-2-Clause

// Deterministic relayproto (wire version 2, "SR" 0x02) vectors for
// 07-relay-protocol.md (frames unchanged since subspace v0.5.10; checked against v0.6.0-next, fded081), built independently and cross-checked against the
// upstream core/relayproto package.
package main

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"time"

	"github.com/team-mirae/subspace/core/relayproto"
	"github.com/team-mirae/subspace/core/wireguard"
)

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

func mac(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)[:16]
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
func u64(x uint64) []byte        { return binary.BigEndian.AppendUint64(nil, x) }

var magic = []byte{'S', 'R', 2}

func check(name string, mine, real []byte) {
	if !bytes.Equal(mine, real) {
		panic(name + ": independent encoding differs from core/relayproto\n" + hex.EncodeToString(mine) + "\n" + hex.EncodeToString(real))
	}
	fmt.Printf("%s len %d\n  %s\n", name, len(mine), hex.EncodeToString(mine))
}

func main() {
	var privI, privR wireguard.PrivateKey
	copy(privI[:], fill(32, 0x10))
	copy(privR[:], fill(32, 0x30))
	wgI, wgR := privI.Public(), privR.Public()
	var session [16]byte
	copy(session[:], fill(16, 0x00))
	key := fill(32, 0x20) // session MAC key (RelayRegistered.key)
	var txid [12]byte
	copy(txid[:], fill(12, 0xa0))
	obs4 := netip.MustParseAddrPort("198.51.100.7:41641")
	obs6 := netip.MustParseAddrPort("[2001:db8::7]:41641")
	payload := []byte{0x04, 0x00, 0x00, 0x00, 0xde, 0xad}
	resume := time.Date(2026, 11, 21, 15, 0, 0, 0, time.UTC)

	// Echo: magic | 01 | txid | 19 zero bytes.
	check("echo", cat(magic, []byte{0x01}, txid[:], make([]byte, 19)), relayproto.Echo(txid))
	check("echo_reply_v4", cat(magic, []byte{0x02}, txid[:], []byte{4, 198, 51, 100, 7, 0xa2, 0xa9}), relayproto.EchoReply(txid, obs4))
	a6 := obs6.Addr().As16()
	check("echo_reply_v6", cat(magic, []byte{0x02}, txid[:], []byte{6}, a6[:], []byte{0xa2, 0xa9}), relayproto.EchoReply(txid, obs6))

	// Node -> relay over UDP: magic | type | session | counter | body | MAC(all before).
	up := func(t byte, ctr uint64, body []byte) []byte {
		b := cat(magic, []byte{t}, session[:], u64(ctr), body)
		return cat(b, mac(key, b))
	}
	check("bind_ctr1", up(0x10, 1, nil), relayproto.Bind(session, key, 1))
	check("keepalive_ctr2", up(0x11, 2, nil), relayproto.Keepalive(session, key, 2))
	var dst [32]byte = wgR
	dataUDP := up(0x20, 3, cat(dst[:], []byte{relayproto.ChannelWG}, payload))
	check("data_udp_ctr3", dataUDP, relayproto.Data(session, key, 3, dst, relayproto.ChannelWG, payload))
	if !relayproto.CheckMAC(key, dataUDP) {
		panic("real CheckMAC rejected our Data")
	}
	if s, c, ok := relayproto.SessionOf(dataUDP); !ok || s != session || c != 3 {
		panic("SessionOf")
	}
	// Confirmed bindings (v0.5.8, capability "bind-check").
	// BindCheck: magic | 12 | session | counter | nonce (8) | 4 zero bytes | MAC; 56 bytes.
	var zeroNonce, nonce [8]byte
	copy(nonce[:], fill(8, 0xb0))
	bc0 := up(0x12, 4, cat(zeroNonce[:], make([]byte, 4)))
	check("bind_check_ctr4_first", bc0, relayproto.BindCheck(session, key, 4, zeroNonce))
	bc1 := up(0x12, 5, cat(nonce[:], make([]byte, 4)))
	check("bind_check_ctr5_echo", bc1, relayproto.BindCheck(session, key, 5, nonce))
	if n, err := relayproto.ParseBindCheck(bc1); err != nil || n != nonce || !relayproto.CheckMAC(key, bc1) {
		panic("ParseBindCheck")
	}
	if s, c, ok := relayproto.SessionOf(bc1); !ok || s != session || c != 5 {
		panic("SessionOf(BindCheck)")
	}
	check("data_stream", cat(magic, []byte{0x20}, dst[:], []byte{relayproto.ChannelPQ}, payload),
		relayproto.Data(session, nil, 0, dst, relayproto.ChannelPQ, payload))

	// Relay -> node over UDP: magic | type | counter | body | MAC, key = the
	// receiving node's session key, counter = the relay's per-session counter.
	down := func(t byte, ctr uint64, body []byte) []byte {
		b := cat(magic, []byte{t}, u64(ctr), body)
		return cat(b, mac(key, b))
	}
	var src [32]byte = wgI
	dl := down(0x21, 1, cat(src[:], []byte{relayproto.ChannelWG}, payload))
	check("deliver_udp_ctr1", dl, relayproto.Deliver(key, 1, src, relayproto.ChannelWG, payload))
	if c, s, ch, p, err := relayproto.ParseDeliver(dl, key); err != nil || c != 1 || s != src || ch != 1 || !bytes.Equal(p, payload) {
		panic("ParseDeliver")
	}
	check("deliver_stream", cat(magic, []byte{0x21}, src[:], []byte{relayproto.ChannelWG}, payload),
		relayproto.Deliver(nil, 0, src, relayproto.ChannelWG, payload))
	st := down(0x22, 2, cat([]byte{relayproto.StatusLimitReached}, dst[:], u64(uint64(resume.Unix()))))
	check("status_udp_ctr2_limit", st, relayproto.Status(key, 2, relayproto.StatusLimitReached, dst, resume))
	if c, code, d, r, err := relayproto.ParseStatus(st, key); err != nil || c != 2 || code != 1 || d != dst || !r.Equal(resume) {
		panic("ParseStatus")
	}
	// BindAck: magic | 13 | counter | flags | nonce (8) | observed address | MAC; 44 (IPv4) or 56 (IPv6) bytes.
	var nonce2 [8]byte
	copy(nonce2[:], fill(8, 0xc0))
	ba4 := down(0x13, 3, cat([]byte{0x00}, nonce[:], []byte{4, 198, 51, 100, 7, 0xa2, 0xa9}))
	check("bind_ack_ctr3_unconfirmed_v4", ba4, relayproto.BindAck(key, 3, 0, nonce, obs4))
	if c, fl, n, o, err := relayproto.ParseBindAck(ba4, key); err != nil || c != 3 || fl != 0 || n != nonce || o != obs4 {
		panic("ParseBindAck v4")
	}
	ba6 := down(0x13, 4, cat([]byte{relayproto.BindConfirmed}, nonce2[:], []byte{6}, a6[:], []byte{0xa2, 0xa9}))
	check("bind_ack_ctr4_confirmed_v6", ba6, relayproto.BindAck(key, 4, relayproto.BindConfirmed, nonce2, obs6))
	if c, fl, n, o, err := relayproto.ParseBindAck(ba6, key); err != nil || c != 4 || fl != 1 || n != nonce2 || o != obs6 {
		panic("ParseBindAck v6")
	}
	check("status_stream_notregistered", cat(magic, []byte{0x22, relayproto.StatusNotRegistered}, dst[:], u64(0)),
		relayproto.Status(nil, 0, relayproto.StatusNotRegistered, dst, time.Time{}))

	// Punch key: HKDF-SHA256(X25519(own priv, peer pub), salt = lower key | higher key, "subspace-punch", 32).
	k, _ := ecdh.X25519().NewPrivateKey(privI[:])
	pub, _ := ecdh.X25519().NewPublicKey(wgR[:])
	ss, err := k.ECDH(pub)
	must(err)
	lo, hi := wgI[:], wgR[:]
	if bytes.Compare(lo, hi) > 0 {
		lo, hi = hi, lo
	}
	pk, err := hkdf.Key(sha256.New, ss, cat(lo, hi), "subspace-punch", 32)
	must(err)
	realI, err := relayproto.PunchKey(privI, wgI, wgR)
	must(err)
	realR, err := relayproto.PunchKey(privR, wgR, wgI)
	must(err)
	if !bytes.Equal(pk, realI) || !bytes.Equal(pk, realR) {
		panic("punch key")
	}
	fmt.Printf("punch_key\n  %s\n", hex.EncodeToString(pk))
	pb := cat(magic, []byte{0x30}, wgI[:], txid[:])
	check("punch_from_I", cat(pb, mac(pk, pb)), relayproto.Punch(pk, wgI, txid))
	ab := cat(magic, []byte{0x31}, txid[:], []byte{4, 198, 51, 100, 7, 0xa2, 0xa9})
	check("punch_ack_v4", cat(ab, mac(pk, ab)), relayproto.PunchAck(pk, txid, obs4))

	// Punch2 (v0.5.8): magic | 32 | tag (8) | time ms (8) | txid | 4 zero bytes | MAC(punch key); 52 bytes.
	// tag = HMAC-SHA256(punch_key, "subspace-punch-tag" | epoch (u64 BE) | sender WG key)[0:8], epoch = unix seconds / 3600.
	epoch := uint64(resume.Unix()) / 3600
	if epoch != relayproto.PunchEpochOf(resume) {
		panic("epoch")
	}
	th := hmac.New(sha256.New, pk)
	th.Write([]byte("subspace-punch-tag"))
	th.Write(u64(epoch))
	th.Write(wgI[:])
	var tag [8]byte
	copy(tag[:], th.Sum(nil))
	if tag != relayproto.PunchTag(pk, epoch, wgI) {
		panic("punch tag")
	}
	fmt.Printf("punch_tag_I epoch %d\n  %s\n", epoch, hex.EncodeToString(tag[:]))
	thR := relayproto.PunchTag(pk, epoch, wgR)
	fmt.Printf("punch_tag_R epoch %d\n  %s\n", epoch, hex.EncodeToString(thR[:]))
	ms := uint64(resume.UnixMilli()) + 123
	p2 := cat(magic, []byte{0x32}, tag[:], u64(ms), txid[:], make([]byte, 4))
	p2 = cat(p2, mac(pk, p2))
	check("punch2_from_I", p2, relayproto.Punch2(pk, tag, ms, txid))
	if tg, m, tx, err := relayproto.ParsePunch2(p2); err != nil || tg != tag || m != ms || tx != txid || !relayproto.CheckMAC(pk, p2) {
		panic("ParsePunch2")
	}

	// Replay window (1024): counters seen or >= 1024 behind the highest are refused.
	var w relayproto.Replay
	for _, c := range []uint64{0, 1, 1, 5, 3, 2000, 976, 977} {
		fmt.Printf("replay accept(%d) = %v\n", c, w.Accept(c))
	}
	// The top of the counter space (the loop that clears the window must end there: fixed after v0.5.0).
	var w2 relayproto.Replay
	for _, c := range []uint64{1<<64 - 2, 1<<64 - 1, 1<<64 - 1, 1<<64 - 1024, 1<<64 - 1025} {
		fmt.Printf("replay2 accept(%d) = %v\n", c, w2.Accept(c))
	}
	fmt.Println("wgI", hex.EncodeToString(wgI[:]))
	fmt.Println("wgR", hex.EncodeToString(wgR[:]))
	fmt.Println("ALL CROSS-CHECKS PASSED")
}
