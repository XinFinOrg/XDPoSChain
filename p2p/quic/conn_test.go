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
	"bytes"
	"io"
	"testing"

	"github.com/quic-go/webtransport-go"
)

type requestTrackingReader struct {
	data    []byte
	maxRead int
}

func (r *requestTrackingReader) Read(p []byte) (int, error) {
	if len(p) > r.maxRead {
		r.maxRead = len(p)
	}
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func TestReadFramePayloadChunked(t *testing.T) {
	payload := bytes.Repeat([]byte{0x5a}, 3*frameReadChunk+17)
	r := &requestTrackingReader{data: payload}
	got, err := readFramePayload(r, uint32(len(payload)))
	if err != nil {
		t.Fatal(err)
	}
	if r.maxRead > frameReadChunk {
		t.Fatalf("read requested %d bytes at once, want <= %d", r.maxRead, frameReadChunk)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("payload mismatch")
	}
	if _, err := readFramePayload(r, 1); err == nil {
		t.Fatal("short payload read succeeded")
	}
}

func TestWaitSessionAlreadyAttached(t *testing.T) {
	session := &webtransport.Session{}
	str := &webtransport.Stream{}
	conn := NewConn(nil, session, str, nil)
	if err := conn.WaitSession(); err != nil {
		t.Fatalf("WaitSession on attached connection: %v", err)
	}
}
