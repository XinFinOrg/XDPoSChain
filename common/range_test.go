// Copyright 2025 The go-ethereum Authors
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

package common

import (
	"slices"
	"testing"
)

func TestRangeIter(t *testing.T) {
	r := NewRange[uint32](1, 7)
	values := slices.Collect(r.Iter())
	if !slices.Equal(values, []uint32{1, 2, 3, 4, 5, 6, 7}) {
		t.Fatalf("wrong iter values: %v", values)
	}

	empty := NewRange[uint32](1, 0)
	values = slices.Collect(empty.Iter())
	if !slices.Equal(values, []uint32{}) {
		t.Fatalf("wrong iter values: %v", values)
	}
}

func TestRangeUnion(t *testing.T) {
	tests := []struct {
		name      string
		a, b      Range[uint64]
		want      Range[uint64]
		wantPanic bool
	}{
		{"overlapping", NewRange[uint64](1, 4), NewRange[uint64](3, 4), NewRange[uint64](1, 6), false},
		{"adjacent", NewRange[uint64](1, 2), NewRange[uint64](3, 2), NewRange[uint64](1, 4), false},
		{"identical", NewRange[uint64](1, 4), NewRange[uint64](1, 4), NewRange[uint64](1, 4), false},
		{"gapped", NewRange[uint64](1, 2), NewRange[uint64](10, 2), Range[uint64]{}, true},
		{"empty first", Range[uint64]{}, NewRange[uint64](10, 5), NewRange[uint64](10, 5), false},
		{"empty second", NewRange[uint64](10, 5), Range[uint64]{}, NewRange[uint64](10, 5), false},
		{"both empty", Range[uint64]{}, Range[uint64]{}, Range[uint64]{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.wantPanic {
				defer func() {
					if recover() == nil {
						t.Fatal("expected panic for gapped ranges")
					}
				}()
				tt.a.Union(tt.b)
				return
			}
			got := tt.a.Union(tt.b)
			if got.First() != tt.want.First() || got.AfterLast() != tt.want.AfterLast() {
				t.Fatalf("wrong union: got [%d,%d), want [%d,%d)", got.First(), got.AfterLast(), tt.want.First(), tt.want.AfterLast())
			}
		})
	}
}

func TestRangeIntersection(t *testing.T) {
	tests := []struct {
		name string
		a, b Range[uint64]
		want Range[uint64]
	}{
		{"overlapping", NewRange[uint64](1, 6), NewRange[uint64](3, 7), NewRange[uint64](3, 4)},
		{"identical", NewRange[uint64](1, 6), NewRange[uint64](1, 6), NewRange[uint64](1, 6)},
		{"adjacent", NewRange[uint64](1, 2), NewRange[uint64](3, 2), NewRange[uint64](3, 0)},
		{"disjoint", NewRange[uint64](1, 2), NewRange[uint64](10, 2), Range[uint64]{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.a.Intersection(tt.b)
			if got.First() != tt.want.First() || got.AfterLast() != tt.want.AfterLast() {
				t.Fatalf("wrong intersection: got [%d,%d), want [%d,%d)", got.First(), got.AfterLast(), tt.want.First(), tt.want.AfterLast())
			}
		})
	}
}

func TestRangeSetters(t *testing.T) {
	r := NewRange[uint32](5, 5) // [5,10)
	r.SetFirst(12)
	if r.First() != 12 || r.AfterLast() != 12 {
		t.Fatalf("SetFirst past the end: got [%d,%d), want [12,12)", r.First(), r.AfterLast())
	}

	r = NewRange[uint32](5, 5)
	r.SetAfterLast(2)
	if r.First() != 2 || r.AfterLast() != 2 {
		t.Fatalf("SetAfterLast before the start: got [%d,%d), want [2,2)", r.First(), r.AfterLast())
	}

	r = NewRange[uint32](5, 5)
	r.SetLast(3) // afterLast = 4, before the start
	if r.First() != 4 || r.AfterLast() != 4 {
		t.Fatalf("SetLast before the start: got [%d,%d), want [4,4)", r.First(), r.AfterLast())
	}

	r = NewRange[uint32](5, 5)
	r.SetLast(7)
	if r.First() != 5 || r.AfterLast() != 8 {
		t.Fatalf("SetLast inside the range: got [%d,%d), want [5,8)", r.First(), r.AfterLast())
	}
}

func TestRangeIncludesCountLast(t *testing.T) {
	r := NewRange[uint32](5, 3) // [5,8)
	for _, v := range []uint32{5, 6, 7} {
		if !r.Includes(v) {
			t.Fatalf("expected %d to be included", v)
		}
	}
	for _, v := range []uint32{4, 8} {
		if r.Includes(v) {
			t.Fatalf("expected %d to be excluded", v)
		}
	}
	if r.Count() != 3 {
		t.Fatalf("wrong count: got %d, want 3", r.Count())
	}
	if r.Last() != 7 {
		t.Fatalf("wrong last: got %d, want 7", r.Last())
	}

	empty := Range[uint32]{}
	if empty.Count() != 0 || empty.Includes(0) {
		t.Fatal("empty range should have no elements")
	}
	defer func() {
		if recover() == nil {
			t.Fatal("expected panic for the last item of an empty range")
		}
	}()
	empty.Last()
}

func TestRangeOverflow(t *testing.T) {
	max32, max64 := ^uint32(0), ^uint64(0)

	empty := NewRange[uint32](max32, 0)
	if !empty.IsEmpty() || empty.First() != max32 || empty.AfterLast() != max32 {
		t.Fatalf("wrong empty range at max: got [%d,%d)", empty.First(), empty.AfterLast())
	}
	r := NewRange[uint32](max32-1, 1)
	if r.Count() != 1 || r.Last() != max32-1 {
		t.Fatalf("wrong range ending at max: got [%d,%d)", r.First(), r.AfterLast())
	}

	panics := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s did not panic", name)
			}
		}()
		fn()
	}
	panics("uint32 count overflow", func() { NewRange[uint32](max32, 1) })
	panics("uint64 count overflow", func() { NewRange[uint64](max64, 1) })

	r = NewRange[uint32](5, 5)
	panics("SetLast max", func() { r.SetLast(max32) })
	if r.First() != 5 || r.AfterLast() != 10 {
		t.Fatalf("SetLast panic changed the range: got [%d,%d)", r.First(), r.AfterLast())
	}
	r.SetLast(max32 - 1)
	if r.First() != 5 || r.AfterLast() != max32 {
		t.Fatalf("wrong range after SetLast max-1: got [%d,%d)", r.First(), r.AfterLast())
	}
}
