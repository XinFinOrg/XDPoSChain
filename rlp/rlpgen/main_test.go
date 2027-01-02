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

package main

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestConfigProcess(t *testing.T) {
	cfg := Config{
		Dir:             filepath.Join("..", "..", "core", "types"),
		Type:            "StateAccount",
		GenerateEncoder: true,
		GenerateDecoder: true,
	}
	code, err := cfg.process()
	if err != nil {
		t.Fatalf("Config.process() failed: %v", err)
	}
	if !bytes.Contains(code, []byte("func (obj *StateAccount) EncodeRLP(")) {
		t.Fatalf("generated code missing EncodeRLP method:\n%s", code)
	}
	if !bytes.Contains(code, []byte("func (obj *StateAccount) DecodeRLP(")) {
		t.Fatalf("generated code missing DecodeRLP method:\n%s", code)
	}
}
