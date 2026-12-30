// Copyright 2026 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package quic

import (
	"crypto/sha256"
	"crypto/tls"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/log"
)

func TestCertRotatorExpiryAndRotation(t *testing.T) {
	r, err := NewCertRotator(log.Root())
	if err != nil {
		t.Fatal(err)
	}
	if got := len(r.QHEntry().(CertHashEntry)); got != 2*sha256.Size {
		t.Fatalf("qh length %d, want %d", got, 2*sha256.Size)
	}
	if r.Get() == nil {
		t.Fatal("fresh certificate is not valid")
	}

	now := time.Now()
	r.mu.Lock()
	original := r.current
	r.current.Leaf.NotAfter = now.Add(-time.Second)
	r.mu.Unlock()

	if got := r.Get(); got != nil {
		t.Fatal("Get returned an expired certificate")
	}
	cfg := NewTLSConfig(r)
	if _, err := cfg.GetCertificate(&tls.ClientHelloInfo{}); err == nil {
		t.Fatal("GetCertificate succeeded with an expired certificate")
	}
	if err := r.rotate(now); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	promoted, next := r.current, r.next
	r.mu.Unlock()
	if promoted == original {
		t.Fatal("next certificate was not promoted")
	}
	if next == nil {
		t.Fatal("next certificate was not regenerated")
	}
	if r.Get() != promoted {
		t.Fatal("Get did not return the promoted certificate")
	}
	if got := len(r.QHEntry().(CertHashEntry)); got != 2*sha256.Size {
		t.Fatalf("qh length %d after rotation, want %d", got, 2*sha256.Size)
	}

	// A missing next certificate is regenerated on retry without replacing a
	// still-valid current certificate.
	r.mu.Lock()
	r.next = nil
	r.mu.Unlock()
	if got := len(r.QHEntry().(CertHashEntry)); got != 2*sha256.Size {
		t.Fatalf("qh length %d without next certificate, want %d", got, 2*sha256.Size)
	}
	if delay := r.nextRotation(); delay <= 0 || delay > quicCertRetry {
		t.Fatalf("retry delay = %v, want (0, %v]", delay, quicCertRetry)
	}
	if err := r.rotate(time.Now()); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	stillCurrent, regenerated := r.current, r.next
	r.mu.Unlock()
	if stillCurrent != promoted {
		t.Fatal("valid current certificate was replaced while regenerating next")
	}
	if regenerated == nil {
		t.Fatal("missing next certificate was not regenerated")
	}
	// If both certificates expire and generating a replacement fails, the
	// rotator must back off instead of spinning on a zero timer.
	now = time.Now()
	r.mu.Lock()
	r.current.Leaf.NotAfter = now.Add(-time.Second)
	r.next.Leaf.NotAfter = now.Add(-time.Second)
	r.mu.Unlock()
	if delay := r.nextRotation(); delay <= 0 || delay > quicCertRetry {
		t.Fatalf("expired pair retry delay = %v, want (0, %v]", delay, quicCertRetry)
	}
}

func TestCertRotatorReplacesExpiredNext(t *testing.T) {
	r, err := NewCertRotator(log.Root())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r.mu.Lock()
	r.next.Leaf.NotAfter = now.Add(-time.Second)
	r.mu.Unlock()
	if delay := r.nextRotation(); delay <= 0 || delay > quicCertRetry {
		t.Fatalf("expired next retry delay = %v, want (0, %v]", delay, quicCertRetry)
	}
	if err := r.rotate(now); err != nil {
		t.Fatalf("rotate failed: %v", err)
	}
	r.mu.Lock()
	next := r.next
	r.mu.Unlock()
	if next == nil || !next.Leaf.NotAfter.After(now) {
		t.Fatalf("expired next certificate was not replaced: %v", next)
	}
}
