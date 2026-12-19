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

package filtermaps

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
)

func TestWriteFileAtomically(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "checkpoints.json")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomically(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "new" {
		t.Fatalf("wrong file content %q, want %q", content, "new")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); runtime.GOOS != "windows" && perm != 0o600 {
		t.Fatalf("destination mode changed: got %o, want %o", perm, 0o600)
	}

	missing := filepath.Join(dir, "missing", "checkpoints.json")
	if err := writeFileAtomically(missing, []byte("new")); err == nil {
		t.Fatal("expected an error for a missing destination directory")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatalf("destination was created despite the error: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != "checkpoints.json" {
			t.Fatalf("unexpected file left behind: %s", entry.Name())
		}
	}
}

func TestWriteFileAtomicallyResolvesParent(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("directory permissions are Unix-specific")
	}
	dir := t.TempDir()
	realDir := filepath.Join(dir, "real")
	linkDir := filepath.Join(dir, "link")
	if err := os.MkdirAll(filepath.Join(realDir, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(linkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(realDir, "sub"), filepath.Join(linkDir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(linkDir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(linkDir, 0o755)

	// The lexical parent is linkDir, but the filesystem parent is realDir.
	path := linkDir + string(filepath.Separator) + "link" + string(filepath.Separator) +
		".." + string(filepath.Separator) + "checkpoints.json"
	if err := writeFileAtomically(path, []byte("new")); err != nil {
		t.Fatal(err)
	}
	content, err := os.ReadFile(filepath.Join(realDir, "checkpoints.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "new" {
		t.Fatalf("wrong file content %q, want %q", content, "new")
	}
	entries, err := os.ReadDir(linkDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "link" {
		t.Fatalf("unexpected files left behind: %v", entries)
	}
}

func TestWriteFileAtomicallyFollowsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires privileges")
	}
	for _, existingTarget := range []bool{true, false} {
		name := "dangling"
		if existingTarget {
			name = "existing"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			targetDir := filepath.Join(dir, "target")
			if err := os.MkdirAll(targetDir, 0o755); err != nil {
				t.Fatal(err)
			}
			target := filepath.Join(targetDir, "checkpoints.json")
			if existingTarget {
				if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			link := filepath.Join(dir, "checkpoints.json")
			if err := os.Symlink(filepath.Join("target", "checkpoints.json"), link); err != nil {
				t.Fatal(err)
			}
			if err := writeFileAtomically(link, []byte("new")); err != nil {
				t.Fatal(err)
			}
			info, err := os.Lstat(link)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode()&os.ModeSymlink == 0 {
				t.Fatal("destination symlink was replaced")
			}
			content, err := os.ReadFile(target)
			if err != nil {
				t.Fatal(err)
			}
			if string(content) != "new" {
				t.Fatalf("wrong file content %q, want %q", content, "new")
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 2 || entries[0].Name() != "checkpoints.json" || entries[1].Name() != "target" {
				t.Fatalf("unexpected files left behind: %v", entries)
			}
			entries, err = os.ReadDir(targetDir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != "checkpoints.json" {
				t.Fatalf("unexpected files left behind in target directory: %v", entries)
			}
		})
	}
}

func TestWriteFileAtomicallyPreservesOnFailure(t *testing.T) {
	// A failed rename must leave the destination and its contents untouched and
	// remove the temporary file.
	dir := t.TempDir()
	dest := filepath.Join(dir, "dest")
	if err := os.Mkdir(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "keep"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomically(dest, []byte("new")); err == nil {
		t.Fatal("expected rename over a directory to fail")
	}
	if content, err := os.ReadFile(filepath.Join(dest, "keep")); err != nil || string(content) != "old" {
		t.Fatalf("destination directory content changed: %q, %v", content, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "dest" {
		t.Fatalf("unexpected files left behind: %v", entries)
	}

	// A read-only directory must fail without touching the existing file.
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("directory permissions are Unix-specific")
	}
	roDir := filepath.Join(dir, "readonly")
	if err := os.Mkdir(roDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(roDir, "checkpoints.json")
	if err := os.WriteFile(target, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roDir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(roDir, 0o755)

	if err := writeFileAtomically(target, []byte("new")); err == nil {
		t.Fatal("expected an error for a read-only destination directory")
	}
	content, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "old" {
		t.Fatalf("previous file content changed: %q", content)
	}
}

func TestExportCheckpointsRetryAfterReorg(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()

	ts.chain.addBlocks(100, 4, 2, 3, false)
	forks := make([][]common.Hash, 2)
	forks[0] = ts.chain.getCanonicalChain()
	ts.chain.setHead(80)
	ts.chain.addBlocks(20, 4, 2, 3, false)
	forks[1] = ts.chain.getCanonicalChain()
	if len(forks[0]) != len(forks[1]) || forks[0][len(forks[0])-1] == forks[1][len(forks[1])-1] {
		t.Fatal("test forks are not distinct at the same height")
	}
	ts.chain.setCanonicalChain(forks[0])

	path := filepath.Join(t.TempDir(), "missing", "checkpoints.json")
	head := ts.chain.CurrentBlock()
	view := NewChainView(ts.chain, head.Number.Uint64(), head.Hash())
	fm, err := NewFilterMaps(ts.db, view, 0, 40, ts.params, Config{ExportFileName: path})
	if err != nil {
		t.Fatal(err)
	}
	ts.fm = fm
	fm.Start()
	fm.WaitIdle()

	if fm.lastFinal != 0 || fm.lastFinalEpoch != 0 {
		t.Fatalf("failed export advanced completion state: final=%d epoch=%d", fm.lastFinal, fm.lastFinalEpoch)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("checkpoint file exists after failed export: %v", err)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	// A reorg at the same height with the finalized block unchanged must not
	// retry the failed export.
	ts.fm = nil
	ts.chain.setCanonicalChain(forks[1])
	ts.fm = fm
	reorgHead := ts.chain.CurrentBlock()
	reorgView := NewChainView(ts.chain, reorgHead.Number.Uint64(), reorgHead.Hash())
	fm.SetTarget(reorgView, 0, 40)
	fm.WaitIdle()

	if fm.lastFinal != 0 || fm.lastFinalEpoch != 0 {
		t.Fatalf("same finalized block retried the failed export: final=%d epoch=%d", fm.lastFinal, fm.lastFinalEpoch)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("checkpoint file created without a finalized block change: %v", err)
	}

	// Advancing the finalized block on a new head retries the export.
	ts.fm = nil
	ts.chain.addBlocks(1, 4, 2, 3, false)
	ts.fm = fm
	nextHead := ts.chain.CurrentBlock()
	nextView := NewChainView(ts.chain, nextHead.Number.Uint64(), nextHead.Hash())
	fm.SetTarget(nextView, 0, 60)
	fm.WaitIdle()
	if fm.lastFinal != 60 || fm.lastFinalEpoch == 0 {
		t.Fatalf("retry did not complete export: final=%d epoch=%d", fm.lastFinal, fm.lastFinalEpoch)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var checkpoints []json.RawMessage
	if err := json.Unmarshal(content, &checkpoints); err != nil {
		t.Fatal(err)
	}
	if len(checkpoints) == 0 {
		t.Fatal("exported checkpoint list is empty")
	}
}

func TestExportCheckpointsRetry(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()

	params := Params{
		logMapHeight:       4,
		logMapWidth:        24,
		logMapsPerEpoch:    0,
		logValuesPerMap:    2, // four values per map, one map per epoch
		baseRowGroupSize:   1,
		baseRowLengthRatio: 16,
		logLayerDiff:       4,
	}
	if err := params.sanitize(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "missing", "checkpoints.json")
	f := &FilterMaps{
		Params:         params,
		db:             db,
		lastBlockCache: lru.NewCache[uint32, lastBlockOfMap](16),
		lvPointerCache: lru.NewCache[uint64, uint64](16),
		exportFileName: path,
		finalBlock:     8,
	}
	id0 := common.HexToHash("0x04")
	id1 := common.HexToHash("0x08")
	id2 := common.HexToHash("0x0a")
	id3 := common.HexToHash("0x0c")
	rawdb.WriteBlockLvPointer(db, 9, 8) // finalBlock 8 -> 2 epochs
	rawdb.WriteBlockLvPointer(db, 13, 16)
	rawdb.WriteBlockLvPointer(db, 4, 0)
	rawdb.WriteBlockLvPointer(db, 8, 4)
	rawdb.WriteBlockLvPointer(db, 10, 8)
	rawdb.WriteBlockLvPointer(db, 12, 10)
	rawdb.WriteFilterMapLastBlock(db, 0, 4, id0)
	rawdb.WriteFilterMapLastBlock(db, 1, 8, id1)
	rawdb.WriteFilterMapLastBlock(db, 2, 10, id2)
	rawdb.WriteFilterMapLastBlock(db, 3, 12, id3)

	// The first export fails because the destination directory is missing.
	f.tryExportCheckpoints()
	if f.lastExportFinal != f.finalBlock {
		t.Fatalf("export attempt not recorded: export=%d final=%d", f.lastExportFinal, f.finalBlock)
	}
	if f.lastFinalEpoch != 0 || f.lastFinal == f.finalBlock {
		t.Fatalf("failed export advanced completion state: epoch=%d final=%d", f.lastFinalEpoch, f.lastFinal)
	}
	// A persistent failure is not retried until the finalized block changes.
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f.tryExportCheckpoints()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("same finalized block retried the failed export: %v", err)
	}
	// A finalized block change retries the export.
	f.finalBlock = 12
	f.tryExportCheckpoints()
	if f.lastFinalEpoch != 4 || f.lastFinal != f.finalBlock {
		t.Fatalf("successful export did not advance completion state: epoch=%d final=%d", f.lastFinalEpoch, f.lastFinal)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var checkpoints []struct {
		BlockNumber uint64 `json:"blockNumber"`
		BlockID     string `json:"blockId"`
		FirstIndex  uint64 `json:"firstIndex"`
	}
	if err := json.Unmarshal(content, &checkpoints); err != nil {
		t.Fatal(err)
	}
	if len(checkpoints) != 4 ||
		checkpoints[0].BlockNumber != 4 || checkpoints[0].FirstIndex != 0 || checkpoints[0].BlockID != id0.Hex() ||
		checkpoints[1].BlockNumber != 8 || checkpoints[1].FirstIndex != 4 || checkpoints[1].BlockID != id1.Hex() ||
		checkpoints[2].BlockNumber != 10 || checkpoints[2].FirstIndex != 8 || checkpoints[2].BlockID != id2.Hex() ||
		checkpoints[3].BlockNumber != 12 || checkpoints[3].FirstIndex != 10 || checkpoints[3].BlockID != id3.Hex() {
		t.Fatalf("unexpected checkpoint content: %s", content)
	}

	id4 := common.HexToHash("0x10")
	rawdb.WriteBlockLvPointer(db, 16, 12)
	rawdb.WriteBlockLvPointer(db, 17, 20)
	rawdb.WriteFilterMapLastBlock(db, 4, 16, id4)
	retryPath := filepath.Join(t.TempDir(), "missing", "checkpoints.json")
	f.exportFileName = retryPath
	f.finalBlock = 16
	f.tryExportCheckpoints()
	if f.lastFinal != 12 || f.lastExportFinal != 16 {
		t.Fatalf("failed revisit attempt state mismatch: export=%d final=%d", f.lastExportFinal, f.lastFinal)
	}
	f.finalBlock = 12
	f.tryExportCheckpoints()
	if f.lastExportFinal != 12 {
		t.Fatalf("completed target did not clear failed attempt: export=%d", f.lastExportFinal)
	}
	if err := os.MkdirAll(filepath.Dir(retryPath), 0o755); err != nil {
		t.Fatal(err)
	}
	f.finalBlock = 16
	f.tryExportCheckpoints()
	if f.lastFinal != 16 || f.lastFinalEpoch != 5 {
		t.Fatalf("revisited target did not retry: epoch=%d final=%d", f.lastFinalEpoch, f.lastFinal)
	}
	if _, err := os.Stat(retryPath); err != nil {
		t.Fatal(err)
	}
}
