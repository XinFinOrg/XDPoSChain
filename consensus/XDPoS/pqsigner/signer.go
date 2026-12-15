// Copyright 2026 The XDPoSChain Authors
// This file is part of the XDPoSChain library.
//
// The XDPoSChain library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The XDPoSChain library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the XDPoSChain library. If not, see <http://www.gnu.org/licenses/>.

// Package pqsigner signs XDPoS consensus messages with an XMSS key while
// guaranteeing, on this node, that no XMSS leaf ever signs two different
// messages.
//
// Every leaf is bound to a (round, message type) pair by LeafIndex. Before a
// signature leaves the signer, the (leaf, message digest) pair is appended to
// a slashing-protection log and fsynced. A later request for the same leaf
// with the same message returns the same (deterministic) signature; a request
// with a different message is refused. The log survives restarts; losing it
// is the one way this node could reuse a leaf, so it lives in the data
// directory next to the chain data.
package pqsigner

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto/pq/xmss"
	"github.com/XinFinOrg/XDPoSChain/log"
)

// MsgType is the kind of consensus message a leaf signs.
type MsgType uint8

const (
	MsgSeal    MsgType = 0 // block seal
	MsgVote    MsgType = 1 // vote
	MsgTimeout MsgType = 2 // timeout
	msgTypes           = 3
)

func (t MsgType) String() string {
	switch t {
	case MsgSeal:
		return "seal"
	case MsgVote:
		return "vote"
	case MsgTimeout:
		return "timeout"
	}
	return fmt.Sprintf("MsgType(%d)", uint8(t))
}

// LeafIndex returns the leaf bound to a message type in a round, for a key
// that became active at activationRound:
//
//	leaf = (round - activationRound) * 3 + msgType
//
// Binding leaves to rounds makes reuse visible: two signatures with one leaf
// are two messages of the same type in the same round, i.e. equivocation.
func LeafIndex(activationRound, round uint64, t MsgType) (uint64, error) {
	if t >= msgTypes {
		return 0, fmt.Errorf("pqsigner: unknown message type %d", t)
	}
	if round < activationRound {
		return 0, fmt.Errorf("pqsigner: round %d is before key activation round %d", round, activationRound)
	}
	d := round - activationRound
	if d > (math.MaxUint64-uint64(t))/msgTypes {
		return 0, errors.New("pqsigner: leaf index overflow")
	}
	return d*msgTypes + uint64(t), nil
}

// domain separates consensus signatures from any other use of the key, such
// as the registration proof of possession.
var domain = []byte("XDPoS-PQ-consensus/v1")

// SigningMessage is the exact byte string signed for a consensus message
// whose hash (vote/timeout/seal sig hash) is digest.
func SigningMessage(t MsgType, digest common.Hash) []byte {
	m := make([]byte, 0, len(domain)+1+common.HashLength)
	m = append(m, domain...)
	m = append(m, byte(t))
	return append(m, digest[:]...)
}

var (
	ErrLeafReused   = errors.New("pqsigner: leaf already signed a different message")
	ErrBelowFloor   = errors.New("pqsigner: leaf is below the protection floor")
	ErrKeyExhausted = errors.New("pqsigner: key has no leaf left for this round; rotate the key")
	ErrClosed       = errors.New("pqsigner: signer is closed")
)

// Window is how many leaves below the highest signed leaf keep their records.
// Older leaves are refused outright. 30,000 leaves are 10,000 rounds, about
// 5.5 hours at 2 s rounds.
const Window = 10000 * msgTypes

const (
	recSigned byte = 1
	recFloor  byte = 2
	recSize        = 1 + 8 + 32 + 4
)

var logMagic = []byte("XDPQSP1\n")

// Signer signs consensus messages with one XMSS key and enforces one message
// per leaf. It is safe for concurrent use.
type Signer struct {
	mu   sync.Mutex
	key  *xmss.PrivateKey
	path string
	f    *os.File

	used    map[uint64][32]byte // leaf -> digest of the signed message, leaves >= floor
	highest uint64              // highest leaf signed; valid when hasAny
	hasAny  bool
	floor   uint64 // leaves below floor are refused
	records int    // records in the log file

	window    uint64 // Window, smaller in tests
	compactAt int    // record count at which the log is rewritten
}

// LogPath returns the protection log path for a key inside dir. The name is
// derived from the public key so that a rotated key gets a fresh log while
// the old key's log stays in place.
func LogPath(dir string, pk *xmss.PublicKey) string {
	id := sha256.Sum256(pk.Bytes())
	return filepath.Join(dir, fmt.Sprintf("pq-protection-%x.log", id[:8]))
}

// Open loads (or creates) the protection log for key in dir.
func Open(key *xmss.PrivateKey, dir string) (*Signer, error) {
	if !key.HasTree() {
		return nil, xmss.ErrNoTree
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	return open(key, dir, Window)
}

func open(key *xmss.PrivateKey, dir string, window uint64) (*Signer, error) {
	s := &Signer{
		key:       key,
		path:      LogPath(dir, &key.PublicKey),
		used:      make(map[uint64][32]byte),
		window:    window,
		compactAt: 4 * int(window),
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Signer) header() []byte {
	return append(append([]byte{}, logMagic...), s.key.PublicKey.Bytes()...)
}

func (s *Signer) load() error {
	f, err := os.OpenFile(s.path, os.O_RDWR, 0600)
	if errors.Is(err, os.ErrNotExist) {
		log.Warn("Creating a new PQ slashing-protection log; if this key signed before on any node, stop and restore that node's log", "path", s.path)
		return s.rewrite()
	}
	if err != nil {
		return err
	}
	r := bufio.NewReader(f)
	head := make([]byte, len(s.header()))
	if _, err := io.ReadFull(r, head); err != nil || !bytes.Equal(head, s.header()) {
		f.Close()
		return fmt.Errorf("pqsigner: %s is not the protection log of this key", s.path)
	}
	valid := int64(len(head))
	rec := make([]byte, recSize)
	for {
		if _, err := io.ReadFull(r, rec); err != nil {
			// A torn tail record was never fsynced, so its signature never
			// left the node: dropping it is safe.
			break
		}
		if crc32.ChecksumIEEE(rec[:recSize-4]) != binary.BigEndian.Uint32(rec[recSize-4:]) {
			f.Close()
			return fmt.Errorf("pqsigner: corrupt record at offset %d of %s", valid, s.path)
		}
		var digest [32]byte
		copy(digest[:], rec[9:41])
		s.apply(rec[0], binary.BigEndian.Uint64(rec[1:9]), digest)
		valid += recSize
	}
	if err := f.Truncate(valid); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Seek(valid, io.SeekStart); err != nil {
		f.Close()
		return err
	}
	s.f = f
	return nil
}

// apply updates the in-memory state with one record.
func (s *Signer) apply(kind byte, leaf uint64, digest [32]byte) {
	s.records++
	switch kind {
	case recSigned:
		s.used[leaf] = digest
		if !s.hasAny || leaf > s.highest {
			s.highest, s.hasAny = leaf, true
		}
		if s.highest >= s.window && s.highest-s.window+1 > s.floor {
			s.raiseFloor(s.highest - s.window + 1)
		}
	case recFloor:
		if leaf > s.floor {
			s.raiseFloor(leaf)
		}
	}
}

func (s *Signer) raiseFloor(floor uint64) {
	s.floor = floor
	for l := range s.used {
		if l < floor {
			delete(s.used, l)
		}
	}
}

func (s *Signer) appendRecord(kind byte, leaf uint64, digest [32]byte) error {
	rec := make([]byte, recSize)
	rec[0] = kind
	binary.BigEndian.PutUint64(rec[1:9], leaf)
	copy(rec[9:41], digest[:])
	binary.BigEndian.PutUint32(rec[41:], crc32.ChecksumIEEE(rec[:41]))
	if _, err := s.f.Write(rec); err != nil {
		return err
	}
	return s.f.Sync()
}

// rewrite replaces the log with the current state: a floor record plus every
// retained signed leaf.
func (s *Signer) rewrite() error {
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	w.Write(s.header())
	n := 0
	put := func(kind byte, leaf uint64, digest [32]byte) {
		rec := make([]byte, recSize)
		rec[0] = kind
		binary.BigEndian.PutUint64(rec[1:9], leaf)
		copy(rec[9:41], digest[:])
		binary.BigEndian.PutUint32(rec[41:], crc32.ChecksumIEEE(rec[:41]))
		w.Write(rec)
		n++
	}
	if s.floor > 0 {
		put(recFloor, s.floor, [32]byte{})
	}
	for leaf, d := range s.used {
		put(recSigned, leaf, d)
	}
	if err := w.Flush(); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		f.Close()
		return err
	}
	if d, err := os.Open(filepath.Dir(s.path)); err == nil {
		d.Sync()
		d.Close()
	}
	if s.f != nil {
		s.f.Close()
	}
	s.f = f
	s.records = n
	return nil
}

// PublicKey returns the signer's XMSS public key.
func (s *Signer) PublicKey() *xmss.PublicKey { return &s.key.PublicKey }

// Floor returns the lowest leaf the signer still accepts.
func (s *Signer) Floor() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.floor
}

// Remaining returns the number of leaves above the highest one signed.
func (s *Signer) Remaining() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.floor
	if s.hasAny && s.highest+1 > next {
		next = s.highest + 1
	}
	if next >= s.key.Leaves() {
		return 0
	}
	return s.key.Leaves() - next
}

// RaiseFloor permanently refuses every leaf below floor. The engine calls it
// at startup with the first leaf of the current round, so a node that lost
// its log cannot sign for rounds it may already have signed in.
func (s *Signer) RaiseFloor(floor uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return ErrClosed
	}
	if floor <= s.floor {
		return nil
	}
	if err := s.appendRecord(recFloor, floor, [32]byte{}); err != nil {
		return err
	}
	s.apply(recFloor, floor, [32]byte{})
	return nil
}

// Sign signs the consensus message (t, digest) with leaf. The leaf usage is
// on disk before the signature is returned.
func (s *Signer) Sign(leaf uint64, t MsgType, digest common.Hash) ([]byte, error) {
	msg := SigningMessage(t, digest)
	msgDigest := sha256.Sum256(msg)

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil, ErrClosed
	}
	if leaf%msgTypes != uint64(t) {
		return nil, fmt.Errorf("pqsigner: leaf %d is not a %s leaf", leaf, t)
	}
	if leaf >= s.key.Leaves() {
		return nil, ErrKeyExhausted
	}
	if leaf < s.floor {
		return nil, ErrBelowFloor
	}
	if prev, ok := s.used[leaf]; ok {
		if prev != msgDigest {
			return nil, ErrLeafReused
		}
	} else {
		if err := s.appendRecord(recSigned, leaf, msgDigest); err != nil {
			return nil, fmt.Errorf("pqsigner: persist leaf %d: %w", leaf, err)
		}
		s.apply(recSigned, leaf, msgDigest)
	}
	sig, err := s.key.Sign(leaf, msg)
	if err != nil {
		return nil, err
	}
	// Catches a corrupted node tree before a bad signature goes out.
	if !xmss.Verify(&s.key.PublicKey, msg, sig) {
		return nil, errors.New("pqsigner: produced signature does not verify; the tree cache may be corrupt")
	}
	if s.records >= s.compactAt {
		if err := s.rewrite(); err != nil {
			log.Warn("Failed to compact the PQ protection log", "path", s.path, "err", err)
		}
	}
	return sig, nil
}

// Verify checks a consensus signature of (t, digest) and that it uses the
// leaf the round requires. A verifier must not accept a valid signature made
// with any other leaf: that is what makes leaf reuse equal equivocation.
func Verify(pk *xmss.PublicKey, leaf uint64, t MsgType, digest common.Hash, sig []byte) bool {
	if got, err := xmss.SignatureLeaf(sig); err != nil || got != leaf || leaf%msgTypes != uint64(t) {
		return false
	}
	return xmss.Verify(pk, SigningMessage(t, digest), sig)
}

// Close closes the protection log.
func (s *Signer) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f == nil {
		return nil
	}
	err := s.f.Close()
	s.f = nil
	return err
}
