package pipes

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestTCPPipe(t *testing.T) {
	c1, c2, err := TCPPipe()
	if err != nil {
		t.Fatalf("TCPPipe failed: %v", err)
	}
	defer c1.Close()
	defer c2.Close()

	for _, pair := range []struct {
		src, dst net.Conn
		msg      []byte
	}{
		{c1, c2, []byte("hello from c1")},
		{c2, c1, []byte("hello from c2")},
	} {
		errCh := make(chan error, 1)
		go func() {
			_, err := pair.src.Write(pair.msg)
			errCh <- err
		}()
		buf := make([]byte, len(pair.msg))
		if _, err := io.ReadFull(pair.dst, buf); err != nil {
			t.Fatalf("read failed: %v", err)
		}
		if err := <-errCh; err != nil {
			t.Fatalf("write failed: %v", err)
		}
		if !bytes.Equal(buf, pair.msg) {
			t.Fatalf("got %q, want %q", buf, pair.msg)
		}
	}
}

func TestTCPPipeDialFailureDoesNotDeadlock(t *testing.T) {
	wantErr := errors.New("dial failed")
	done := make(chan error, 1)
	go func() {
		c1, c2, err := tcpPipe(net.Listen, func(string, string) (net.Conn, error) {
			return nil, wantErr
		})
		if c1 != nil || c2 != nil {
			done <- errors.New("expected nil connections on dial error")
			return
		}
		done <- err
	}()

	select {
	case err := <-done:
		if !errors.Is(err, wantErr) {
			t.Fatalf("got error %v, want %v", err, wantErr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("tcpPipe deadlocked after dial failure")
	}
}

type trackingConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *trackingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

type trackingListener struct {
	net.Listener
	accepted   *trackingConn
	acceptedCh chan struct{}
}

func (l *trackingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.accepted = &trackingConn{Conn: conn}
	close(l.acceptedCh)
	return l.accepted, nil
}

func TestTCPPipeDialFailureClosesAcceptedConn(t *testing.T) {
	wantErr := errors.New("dial failed after stray accept")
	var tl *trackingListener
	var strayClient net.Conn
	defer func() {
		if strayClient != nil {
			strayClient.Close()
		}
	}()

	c1, c2, err := tcpPipe(
		func(network, address string) (net.Listener, error) {
			l, err := net.Listen(network, address)
			if err != nil {
				return nil, err
			}
			tl = &trackingListener{Listener: l, acceptedCh: make(chan struct{})}
			return tl, nil
		},
		func(network, address string) (net.Conn, error) {
			// Simulate an unexpected client completing the TCP handshake before dial fails.
			var dialErr error
			strayClient, dialErr = net.Dial(network, address)
			if dialErr != nil {
				return nil, dialErr
			}
			<-tl.acceptedCh
			return nil, wantErr
		},
	)
	if !errors.Is(err, wantErr) {
		t.Fatalf("got error %v, want %v", err, wantErr)
	}
	if c1 != nil || c2 != nil {
		t.Fatalf("expected nil conns on dial error, got %v, %v", c1, c2)
	}
	if tl == nil || tl.accepted == nil {
		t.Fatal("expected listener to accept stray connection")
	}
	if !tl.accepted.closed.Load() {
		t.Fatal("accepted connection was not closed after dial failure")
	}
}
