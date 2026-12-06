// Package testutil provides helpers shared by tests in this repository.
package testutil

import (
	"runtime"
	"strings"
	"testing"
	"time"
)

// CountStackFrames reports how many goroutines currently sit in a function
// whose stack line contains name. The snapshot is grown until it fits, so a
// truncated read cannot hide a match.
func CountStackFrames(name string) int {
	buf := make([]byte, 1<<16)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			return strings.Count(string(buf[:n]), name)
		}
		buf = make([]byte, 2*len(buf))
	}
}

// WaitForStackFrames waits until exactly want goroutines run in name.
func WaitForStackFrames(t testing.TB, name string, want int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if got := CountStackFrames(name); got == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("stack frames for %s = %d, want %d", name, CountStackFrames(name), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
