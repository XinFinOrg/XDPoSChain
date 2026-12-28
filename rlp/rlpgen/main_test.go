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
