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
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/lru"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
)

func TestWriteFileAtomically(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "checkpoints.json")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o640); err != nil {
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
	if perm := info.Mode().Perm(); runtime.GOOS != "windows" && perm != 0o640 {
		t.Fatalf("destination mode changed: got %o, want %o", perm, 0o640)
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

	freshDir := t.TempDir()
	fresh := filepath.Join(freshDir, "checkpoints.json")
	if err := writeFileAtomically(fresh, []byte("new")); err != nil {
		t.Fatal(err)
	}
	info, err = os.Stat(fresh)
	if err != nil {
		t.Fatal(err)
	}
	if perm := info.Mode().Perm(); runtime.GOOS != "windows" && perm != 0o600 {
		t.Fatalf("new destination mode: got %o, want %o", perm, 0o600)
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

func TestResolveSymlinkTarget(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows root-relative symlink targets are Windows-specific")
	}
	for _, tt := range []struct {
		dir, target, want string
	}{
		{`C:\exports`, `\data\checkpoints.json`, `C:\data\checkpoints.json`},
		{`C:\exports`, `/data/checkpoints.json`, `C:/data/checkpoints.json`},
		{`C:\exports`, `target\checkpoints.json`, `C:\exports\target\checkpoints.json`},
	} {
		if got := resolveSymlinkTarget(tt.dir, tt.target); got != tt.want {
			t.Errorf("resolveSymlinkTarget(%q, %q) = %q, want %q", tt.dir, tt.target, got, tt.want)
		}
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
	// A failed export must leave the destination and its contents untouched and
	// leave no temporary file behind.
	dir := t.TempDir()
	dest := filepath.Join(dir, "dest")
	if err := os.Mkdir(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "keep"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomically(dest, []byte("new")); err == nil {
		t.Fatal("expected a directory destination to be rejected")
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

type injectedTempFile struct {
	*os.File
	failWrite bool
	failSync  bool
	failClose bool
}

func (f *injectedTempFile) Write(p []byte) (int, error) {
	if !f.failWrite {
		return f.File.Write(p)
	}
	if len(p) < 2 {
		return 0, errors.New("injected partial write failure")
	}
	if _, err := f.File.Write(p[:len(p)/2]); err != nil {
		return 0, err
	}
	return len(p) / 2, errors.New("injected partial write failure")
}

func (f *injectedTempFile) Sync() error {
	if f.failSync {
		return errors.New("injected sync failure")
	}
	return f.File.Sync()
}

func (f *injectedTempFile) Close() error {
	err := f.File.Close()
	if f.failClose {
		return errors.New("injected close failure")
	}
	return err
}

func TestExportCheckpointsPreservesFileOnFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file mode preservation is Unix-specific")
	}
	cases := []struct {
		name      string
		configure func(*injectedTempFile)
		renameErr error
	}{
		{"partial write", func(f *injectedTempFile) { f.failWrite = true }, nil},
		{"sync", func(f *injectedTempFile) { f.failSync = true }, nil},
		{"close", func(f *injectedTempFile) { f.failClose = true }, nil},
		{"rename", func(*injectedTempFile) {}, errors.New("injected rename failure")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := rawdb.NewMemoryDatabase()
			defer db.Close()

			params := Params{
				logMapHeight:       4,
				logMapWidth:        24,
				logMapsPerEpoch:    0,
				logValuesPerMap:    2,
				baseRowGroupSize:   1,
				baseRowLengthRatio: 16,
				logLayerDiff:       4,
			}
			if err := params.sanitize(); err != nil {
				t.Fatal(err)
			}
			rawdb.WriteBlockLvPointer(db, 9, 8)
			rawdb.WriteBlockLvPointer(db, 13, 16)
			rawdb.WriteBlockLvPointer(db, 4, 0)
			rawdb.WriteBlockLvPointer(db, 8, 4)
			rawdb.WriteBlockLvPointer(db, 10, 8)
			rawdb.WriteBlockLvPointer(db, 12, 10)
			rawdb.WriteFilterMapLastBlock(db, 0, 4, common.HexToHash("0x04"))
			rawdb.WriteFilterMapLastBlock(db, 1, 8, common.HexToHash("0x08"))
			rawdb.WriteFilterMapLastBlock(db, 2, 10, common.HexToHash("0x0a"))
			rawdb.WriteFilterMapLastBlock(db, 3, 12, common.HexToHash("0x0c"))

			attempted := false
			dir := t.TempDir()
			path := filepath.Join(dir, "checkpoints.json")
			if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, 0o640); err != nil {
				t.Fatal(err)
			}
			f := &FilterMaps{
				Params:         params,
				db:             db,
				lastBlockCache: lru.NewCache[uint32, lastBlockOfMap](16),
				lvPointerCache: lru.NewCache[uint64, uint64](16),
				exportFileName: path,
				finalBlock:     12,
				targetView:     &ChainView{headNumber: 12},
				indexedRange: filterMapsRange{
					maps: common.NewRange[uint32](0, 4),
				},
			}

			origHooks := atomicFileHooks
			t.Cleanup(func() { atomicFileHooks = origHooks })
			atomicFileHooks.createTemp = func(dir, pattern string) (atomicTempFile, error) {
				attempted = true
				tmp, err := os.CreateTemp(dir, pattern)
				if err != nil {
					return nil, err
				}
				injected := &injectedTempFile{File: tmp}
				tc.configure(injected)
				return injected, nil
			}
			atomicFileHooks.rename = func(oldpath, newpath string) error {
				if tc.renameErr != nil {
					return tc.renameErr
				}
				return os.Rename(oldpath, newpath)
			}

			f.tryExportCheckpoints()
			if !attempted {
				t.Fatal("export failure fixture did not reach exporter")
			}
			if f.lastFinalEpoch != 0 {
				t.Fatalf("failed export advanced lastFinalEpoch to %d", f.lastFinalEpoch)
			}
			content, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(content) != "old" {
				t.Fatalf("previous file content changed: %q", content)
			}
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Mode().Perm() != 0o640 {
				t.Fatalf("previous file mode changed: got %o, want %o", info.Mode().Perm(), 0o640)
			}
			entries, err := os.ReadDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != "checkpoints.json" {
				t.Fatalf("temporary files left behind: %v", entries)
			}
		})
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

	if fm.lastFinal != 40 || fm.lastFinalEpoch != 0 {
		t.Fatalf("failed export state mismatch: final=%d epoch=%d", fm.lastFinal, fm.lastFinalEpoch)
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
	fm.SetTarget(reorgView, 0, 40, finalizedHash(reorgView, 40))
	fm.WaitIdle()

	if fm.lastFinal != 40 || fm.lastFinalEpoch != 0 {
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
	fm.SetTarget(nextView, 0, 60, finalizedHash(nextView, 60))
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

func TestExportCheckpointsFinalizedOnlyUpdate(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()

	ts.chain.addBlocks(100, 4, 2, 3, false)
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

	if fm.lastFinal != 40 || fm.lastFinalEpoch != 0 {
		t.Fatalf("failed export state mismatch: final=%d epoch=%d", fm.lastFinal, fm.lastFinalEpoch)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	// Advance only the finalized block target while the indexed head stays the same.
	fm.SetTarget(view, 0, 60, finalizedHash(view, 60))
	fm.WaitIdle()
	if fm.lastFinal != 60 || fm.lastFinalEpoch == 0 {
		t.Fatalf("finalized-only update did not export: final=%d epoch=%d", fm.lastFinal, fm.lastFinalEpoch)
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

func TestExportCheckpointsAtIndexedHead(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()

	ts.chain.addBlocks(100, 4, 2, 3, false)
	path := filepath.Join(t.TempDir(), "checkpoints.json")
	head := ts.chain.CurrentBlock()
	view := NewChainView(ts.chain, head.Number.Uint64(), head.Hash())
	fm, err := NewFilterMaps(ts.db, view, 0, head.Number.Uint64(), ts.params, Config{ExportFileName: path})
	if err != nil {
		t.Fatal(err)
	}
	ts.fm = fm
	fm.Start()
	fm.WaitIdle()

	if fm.lastFinal != head.Number.Uint64() || fm.lastFinalEpoch == 0 {
		t.Fatalf("export at indexed head did not complete: final=%d epoch=%d", fm.lastFinal, fm.lastFinalEpoch)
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

func TestExportCheckpointsDisabledWithoutFinality(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()

	path := filepath.Join(t.TempDir(), "checkpoints.json")
	if err := os.WriteFile(path, []byte("previous"), 0o600); err != nil {
		t.Fatal(err)
	}
	rawdb.WriteBlockLvPointer(db, 1, 0)
	f := &FilterMaps{
		db:             db,
		lvPointerCache: lru.NewCache[uint64, uint64](16),
		exportFileName: path,
		targetView:     &ChainView{headNumber: 12},
		finalBlock:     0,
		lastFinal:      8,
		lastFinalEpoch: 1,
	}
	f.tryExportCheckpoints()
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "previous" {
		t.Fatalf("checkpoint file was replaced without finality: %q", content)
	}
	if f.lastFinal != 8 || f.lastFinalEpoch != 1 {
		t.Fatalf("zero finality changed export state: final=%d epoch=%d", f.lastFinal, f.lastFinalEpoch)
	}
}

func TestExportCheckpointsWritesEmptyListWithoutCompleteEpochs(t *testing.T) {
	params := Params{
		logMapHeight:       4,
		logMapWidth:        24,
		logMapsPerEpoch:    0,
		logValuesPerMap:    2,
		baseRowGroupSize:   1,
		baseRowLengthRatio: 16,
		logLayerDiff:       4,
	}
	if err := params.sanitize(); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name         string
		indexedRange filterMapsRange
	}{
		{"empty maps", filterMapsRange{}},
		{"partial map zero", filterMapsRange{
			blocks:      common.NewRange[uint64](0, 1),
			maps:        common.NewRange[uint32](0, 1),
			headIndexed: true,
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			db := rawdb.NewMemoryDatabase()
			defer db.Close()
			path := filepath.Join(t.TempDir(), "checkpoints.json")
			if err := os.WriteFile(path, []byte("stale"), 0o644); err != nil {
				t.Fatal(err)
			}
			f := &FilterMaps{
				Params:         params,
				db:             db,
				lastBlockCache: lru.NewCache[uint32, lastBlockOfMap](16),
				lvPointerCache: lru.NewCache[uint64, uint64](16),
				exportFileName: path,
				targetView:     &ChainView{headNumber: 8},
				finalBlock:     8,
				indexedRange:   tc.indexedRange,
			}
			f.tryExportCheckpoints()
			content, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(content) != "[\n]\n" {
				t.Fatalf("stale checkpoint file not replaced with empty list: %q", content)
			}
			if !f.lastExported || f.lastFinalEpoch != 0 {
				t.Fatalf("empty export state mismatch: exported=%v epoch=%d", f.lastExported, f.lastFinalEpoch)
			}
		})
	}
}

func TestExportCheckpointsDeferredUntilTailComplete(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()

	params := Params{
		logMapHeight:       4,
		logMapWidth:        24,
		logMapsPerEpoch:    0,
		logValuesPerMap:    2,
		baseRowGroupSize:   1,
		baseRowLengthRatio: 16,
		logLayerDiff:       4,
	}
	if err := params.sanitize(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "checkpoints.json")
	f := &FilterMaps{
		Params:         params,
		db:             db,
		lastBlockCache: lru.NewCache[uint32, lastBlockOfMap](16),
		lvPointerCache: lru.NewCache[uint64, uint64](16),
		exportFileName: path,
		targetView:     &ChainView{headNumber: 12},
		finalBlock:     8,
		indexedRange: filterMapsRange{
			blocks: common.NewRange[uint64](1, 12),
			maps:   common.NewRange[uint32](1, 1),
		},
	}
	rawdb.WriteBlockLvPointer(db, 9, 8) // finalBlock 8 -> 2 epochs
	rawdb.WriteBlockLvPointer(db, 4, 0)
	rawdb.WriteBlockLvPointer(db, 8, 4)
	rawdb.WriteFilterMapLastBlock(db, 0, 4, common.HexToHash("0x04"))
	rawdb.WriteFilterMapLastBlock(db, 1, 8, common.HexToHash("0x08"))

	f.tryExportCheckpoints()
	if f.lastFinal != 0 || f.lastFinalEpoch != 0 {
		t.Fatalf("incomplete tail consumed export attempt: final=%d epoch=%d", f.lastFinal, f.lastFinalEpoch)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("checkpoint file written while tail incomplete: %v", err)
	}
	f.indexedRange.blocks.SetFirst(0)
	f.indexedRange.maps.SetFirst(0)
	f.tryExportCheckpoints()
	if f.lastFinal != 8 || f.lastFinalEpoch != 2 {
		t.Fatalf("completed tail did not export checkpoints: final=%d epoch=%d", f.lastFinal, f.lastFinalEpoch)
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
	if len(checkpoints) != 2 ||
		checkpoints[0].BlockNumber != 4 || checkpoints[0].FirstIndex != 0 || checkpoints[0].BlockID != common.HexToHash("0x04").Hex() ||
		checkpoints[1].BlockNumber != 8 || checkpoints[1].FirstIndex != 4 || checkpoints[1].BlockID != common.HexToHash("0x08").Hex() {
		t.Fatalf("unexpected checkpoint content: %s", content)
	}
}

func TestExportCheckpointsExcludesPartialHeadMap(t *testing.T) {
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
	path := filepath.Join(t.TempDir(), "checkpoints.json")
	f := &FilterMaps{
		Params:         params,
		db:             db,
		lastBlockCache: lru.NewCache[uint32, lastBlockOfMap](16),
		lvPointerCache: lru.NewCache[uint64, uint64](16),
		exportFileName: path,
		targetView:     &ChainView{headNumber: 8},
		finalBlock:     8,
		indexedRange: filterMapsRange{
			blocks:      common.NewRange[uint64](0, 9),
			maps:        common.NewRange[uint32](0, 2),
			headIndexed: true,
		},
	}
	rawdb.WriteBlockLvPointer(db, 4, 0)
	rawdb.WriteBlockLvPointer(db, 8, 4)
	rawdb.WriteFilterMapLastBlock(db, 0, 4, common.HexToHash("0x04"))
	rawdb.WriteFilterMapLastBlock(db, 1, 8, common.HexToHash("0x08"))

	f.tryExportCheckpoints()
	if f.lastFinal != 8 || f.lastFinalEpoch != 1 {
		t.Fatalf("partial head map closed an epoch: final=%d epoch=%d", f.lastFinal, f.lastFinalEpoch)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var checkpoints []struct {
		BlockNumber uint64 `json:"blockNumber"`
	}
	if err := json.Unmarshal(content, &checkpoints); err != nil {
		t.Fatal(err)
	}
	if len(checkpoints) != 1 || checkpoints[0].BlockNumber != 4 {
		t.Fatalf("unexpected checkpoint content: %s", content)
	}
}

func TestExportCheckpointsIncludesFullHeadMap(t *testing.T) {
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
	path := filepath.Join(t.TempDir(), "checkpoints.json")
	f := &FilterMaps{
		Params:         params,
		db:             db,
		lastBlockCache: lru.NewCache[uint32, lastBlockOfMap](16),
		lvPointerCache: lru.NewCache[uint64, uint64](16),
		exportFileName: path,
		targetView:     &ChainView{headNumber: 8},
		finalBlock:     8,
		indexedRange: filterMapsRange{
			blocks:        common.NewRange[uint64](0, 9),
			maps:          common.NewRange[uint32](0, 2),
			headIndexed:   true,
			headDelimiter: 8, // start of the next map: map 1 is full
		},
	}
	rawdb.WriteBlockLvPointer(db, 4, 0)
	rawdb.WriteBlockLvPointer(db, 8, 4)
	rawdb.WriteFilterMapLastBlock(db, 0, 4, common.HexToHash("0x04"))
	rawdb.WriteFilterMapLastBlock(db, 1, 8, common.HexToHash("0x08"))

	f.tryExportCheckpoints()
	if f.lastFinal != 8 || f.lastFinalEpoch != 2 {
		t.Fatalf("full head map was not exported: final=%d epoch=%d", f.lastFinal, f.lastFinalEpoch)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var checkpoints []struct {
		BlockNumber uint64 `json:"blockNumber"`
		FirstIndex  uint64 `json:"firstIndex"`
	}
	if err := json.Unmarshal(content, &checkpoints); err != nil {
		t.Fatal(err)
	}
	if len(checkpoints) != 2 || checkpoints[0].BlockNumber != 4 || checkpoints[1].BlockNumber != 8 || checkpoints[1].FirstIndex != 4 {
		t.Fatalf("unexpected checkpoint content: %s", content)
	}
}

func TestExportCheckpointsAfterTailPruning(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()

	ts.chain.addBlocks(100, 4, 2, 3, false)
	head := ts.chain.CurrentBlock()
	view := NewChainView(ts.chain, head.Number.Uint64(), head.Hash())
	if view == nil {
		t.Fatal("failed to create chain view")
	}

	// First start prunes the tail with finality unavailable.
	fm, err := NewFilterMaps(ts.db, view, 0, 0, ts.params, Config{History: 20})
	if err != nil {
		t.Fatal(err)
	}
	fm.Start()
	fm.WaitIdle()
	fm.Stop()
	if fm.indexedRange.blocks.First() == 0 {
		t.Fatalf("history pruning left the index starting at genesis: %v", fm.indexedRange.blocks)
	}

	// Restarting on the pruned index with finality and export enabled must not
	// spin or deadlock WaitIdle, SyncLogIndex or Stop.
	path := filepath.Join(t.TempDir(), "checkpoints.json")
	fm, err = NewFilterMaps(ts.db, view, 0, 90, ts.params, Config{History: 20, ExportFileName: path})
	if err != nil {
		t.Fatal(err)
	}
	ts.fm = fm
	fm.Start()

	idle := make(chan struct{})
	go func() {
		fm.WaitIdle()
		close(idle)
	}()
	select {
	case <-idle:
	case <-time.After(5 * time.Second):
		ts.fm = nil
		t.Fatal("WaitIdle did not return on a pruned index with checkpoint export")
	}
	if fm.lastFinal != 90 || fm.lastFinalEpoch == 0 {
		t.Fatalf("checkpoint export did not complete: final=%d epoch=%d", fm.lastFinal, fm.lastFinalEpoch)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("checkpoint file missing: %v", err)
	}

	mb := fm.NewMatcherBackend()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	syncRange, err := mb.SyncLogIndex(ctx)
	cancel()
	mb.Close()
	if err != nil {
		t.Fatalf("SyncLogIndex failed: %v", err)
	}
	if syncRange.IndexedBlocks.IsEmpty() || syncRange.IndexedBlocks.Last() != head.Number.Uint64() {
		t.Fatalf("unexpected indexed range %v", syncRange.IndexedBlocks)
	}

	stopped := make(chan struct{})
	go func() {
		fm.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(5 * time.Second):
		ts.fm = nil
		t.Fatal("Stop did not return on a pruned index with checkpoint export")
	}
	ts.fm = nil
}

func TestExportCheckpointsFinalityInsidePrunedHistory(t *testing.T) {
	ts := newTestSetup(t)
	defer ts.close()

	ts.chain.addBlocks(100, 4, 2, 3, false)
	head := ts.chain.CurrentBlock()
	view := NewChainView(ts.chain, head.Number.Uint64(), head.Hash())
	if view == nil {
		t.Fatal("failed to create chain view")
	}

	fm, err := NewFilterMaps(ts.db, view, 0, 0, ts.params, Config{History: 20})
	if err != nil {
		t.Fatal(err)
	}
	fm.Start()
	fm.WaitIdle()
	fm.Stop()

	const finalBlock = 10
	if _, err := rawdb.ReadBlockLvPointer(ts.db, finalBlock+1); err == nil {
		t.Fatalf("test setup expected block pointer %d to be pruned", finalBlock+1)
	}

	path := filepath.Join(t.TempDir(), "checkpoints.json")
	fm, err = NewFilterMaps(ts.db, view, 0, finalBlock, ts.params, Config{History: 20, ExportFileName: path})
	if err != nil {
		t.Fatal(err)
	}
	ts.fm = fm
	fm.Start()
	fm.WaitIdle()
	if fm.lastFinal != finalBlock || fm.lastFinalEpoch == 0 {
		t.Fatalf("checkpoint export did not complete: final=%d epoch=%d", fm.lastFinal, fm.lastFinalEpoch)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var checkpoints []struct {
		BlockNumber uint64 `json:"blockNumber"`
	}
	if err := json.Unmarshal(content, &checkpoints); err != nil {
		t.Fatal(err)
	}
	if len(checkpoints) == 0 {
		t.Fatal("exported checkpoint list is empty")
	}
	for _, cp := range checkpoints {
		if cp.BlockNumber > finalBlock {
			t.Fatalf("checkpoint block %d is above finalized block %d", cp.BlockNumber, finalBlock)
		}
	}
	fm.Stop()
	ts.fm = nil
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
		targetView:     &ChainView{headNumber: 12},
		indexedRange: filterMapsRange{
			maps: common.NewRange[uint32](0, 4),
		},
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

	// A target head below the finalized block must not consume the attempt.
	f.targetView = &ChainView{headNumber: 7}
	f.tryExportCheckpoints()
	if f.lastFinal != 0 || f.lastFinalEpoch != 0 {
		t.Fatalf("attempt was consumed before target covered finality: final=%d epoch=%d", f.lastFinal, f.lastFinalEpoch)
	}
	f.targetView = &ChainView{headNumber: 12}

	// The first export fails because the destination directory is missing.
	f.tryExportCheckpoints()
	if f.lastFinal != f.finalBlock || f.lastFinalEpoch != 0 {
		t.Fatalf("failed export state mismatch: final=%d epoch=%d", f.lastFinal, f.lastFinalEpoch)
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
	f.indexedRange.maps = common.NewRange[uint32](0, 5)
	retryPath := filepath.Join(t.TempDir(), "missing", "checkpoints.json")
	f.exportFileName = retryPath
	f.targetView = &ChainView{headNumber: 16}
	f.finalBlock = 16
	f.tryExportCheckpoints()
	if f.lastFinal != 16 || f.lastFinalEpoch != 4 {
		t.Fatalf("failed revisit attempt state mismatch: final=%d epoch=%d", f.lastFinal, f.lastFinalEpoch)
	}
	f.finalBlock = 12
	f.tryExportCheckpoints()
	if f.lastFinal != 12 || f.lastFinalEpoch != 4 {
		t.Fatalf("return to previous target state mismatch: final=%d epoch=%d", f.lastFinal, f.lastFinalEpoch)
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

type countingKeyValueStore struct {
	ethdb.KeyValueStore
	gets *int
}

func (db *countingKeyValueStore) Get(key []byte) ([]byte, error) {
	*db.gets++
	return db.KeyValueStore.Get(key)
}

func TestExportCheckpointsUnchangedEpochSkipsReload(t *testing.T) {
	mem := rawdb.NewMemoryDatabase()
	defer mem.Close()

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
	path := filepath.Join(t.TempDir(), "checkpoints.json")
	f := &FilterMaps{
		Params:         params,
		db:             mem,
		lastBlockCache: lru.NewCache[uint32, lastBlockOfMap](16),
		lvPointerCache: lru.NewCache[uint64, uint64](16),
		exportFileName: path,
		finalBlock:     12,
		targetView:     &ChainView{headNumber: 13},
		indexedRange: filterMapsRange{
			maps: common.NewRange[uint32](0, 4),
		},
	}
	rawdb.WriteBlockLvPointer(mem, 9, 8)
	rawdb.WriteBlockLvPointer(mem, 13, 16)
	rawdb.WriteBlockLvPointer(mem, 4, 0)
	rawdb.WriteBlockLvPointer(mem, 8, 4)
	rawdb.WriteBlockLvPointer(mem, 10, 8)
	rawdb.WriteBlockLvPointer(mem, 12, 10)
	rawdb.WriteFilterMapLastBlock(mem, 0, 4, common.HexToHash("0x04"))
	rawdb.WriteFilterMapLastBlock(mem, 1, 8, common.HexToHash("0x08"))
	rawdb.WriteFilterMapLastBlock(mem, 2, 10, common.HexToHash("0x0a"))
	rawdb.WriteFilterMapLastBlock(mem, 3, 12, common.HexToHash("0x0c"))
	f.tryExportCheckpoints()
	if f.lastFinalEpoch != 4 {
		t.Fatalf("initial export state: lastFinalEpoch=%d", f.lastFinalEpoch)
	}

	// Advance the finalized block inside the same completed epoch. Only the
	// last exported boundary and the next boundary may be read from the DB,
	// and the previously written file must stay untouched.
	if err := os.WriteFile(path, []byte("unchanged"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.lastBlockCache.Purge()
	f.lvPointerCache.Purge()
	gets := 0
	f.db = &countingKeyValueStore{KeyValueStore: mem, gets: &gets}
	f.finalBlock = 13
	f.tryExportCheckpoints()
	if gets > 4 {
		t.Fatalf("unchanged finalized epoch loaded %d entries, want at most 4", gets)
	}
	if f.lastFinal != 13 || f.lastFinalEpoch != 4 {
		t.Fatalf("unchanged epoch state: final=%d epoch=%d", f.lastFinal, f.lastFinalEpoch)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "unchanged" {
		t.Fatalf("unchanged epoch rewrote the checkpoint file: %q", content)
	}
}

func TestExportCheckpointsRevisitHeightAfterFailedExport(t *testing.T) {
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
	path := filepath.Join(t.TempDir(), "checkpoints.json")
	f := &FilterMaps{
		Params:         params,
		db:             db,
		lastBlockCache: lru.NewCache[uint32, lastBlockOfMap](16),
		lvPointerCache: lru.NewCache[uint64, uint64](16),
		exportFileName: path,
		targetView:     &ChainView{headNumber: 16},
		indexedRange: filterMapsRange{
			maps: common.NewRange[uint32](0, 4),
		},
	}
	rawdb.WriteBlockLvPointer(db, 9, 8)
	rawdb.WriteBlockLvPointer(db, 13, 16) // finalBlock 12 -> 4 epochs
	rawdb.WriteBlockLvPointer(db, 4, 0)
	rawdb.WriteBlockLvPointer(db, 8, 4)
	rawdb.WriteBlockLvPointer(db, 10, 8)
	rawdb.WriteBlockLvPointer(db, 12, 10)
	rawdb.WriteFilterMapLastBlock(db, 0, 4, common.HexToHash("0x04"))
	rawdb.WriteFilterMapLastBlock(db, 1, 8, common.HexToHash("0x08"))
	rawdb.WriteFilterMapLastBlock(db, 2, 10, common.HexToHash("0x0a"))
	rawdb.WriteFilterMapLastBlock(db, 3, 12, common.HexToHash("0x0c"))

	f.finalBlock = 12
	f.tryExportCheckpoints()
	if f.lastFinal != 12 || f.lastFinalEpoch != 4 {
		t.Fatalf("initial export did not complete: final=%d epoch=%d", f.lastFinal, f.lastFinalEpoch)
	}

	// An export at a later finalized block with no additional completed epoch
	// leaves the previously exported checkpoints intact.
	f.finalBlock = 16
	f.tryExportCheckpoints()
	if f.lastFinal != 16 || f.lastFinalEpoch != 4 {
		t.Fatalf("unchanged export state mismatch: final=%d epoch=%d", f.lastFinal, f.lastFinalEpoch)
	}

	// Returning to the previously exported height on a different chain view
	// must re-evaluate the checkpoint epoch count instead of skipping it.
	rawdb.WriteFilterMapLastBlock(db, 3, 16, common.HexToHash("0x0c"))
	f.lastBlockCache.Remove(3)
	f.finalBlock = 12
	f.tryExportCheckpoints()
	if f.lastFinalEpoch != 3 || f.lastFinal != 12 {
		t.Fatalf("revisited height was not re-evaluated: epoch=%d final=%d", f.lastFinalEpoch, f.lastFinal)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var checkpoints []json.RawMessage
	if err := json.Unmarshal(content, &checkpoints); err != nil {
		t.Fatal(err)
	}
	if len(checkpoints) != 3 {
		t.Fatalf("wrong number of exported checkpoints: got %d, want 3", len(checkpoints))
	}
}

func TestExportDueDetectsReplacedFinalizedBlock(t *testing.T) {
	f := &FilterMaps{
		targetView:    &ChainView{headNumber: 12},
		finalBlock:    12,
		lastFinal:     12,
		finalHash:     common.HexToHash("0x02"),
		lastFinalHash: common.HexToHash("0x01"),
	}
	if !f.exportDue() {
		t.Fatal("replaced finalized block at the same height was not due for export")
	}
	f.finalHash = f.lastFinalHash
	if f.exportDue() {
		t.Fatal("unchanged finalized block was due for export")
	}
}

func TestSetTargetDoesNotLookupFinalizedHash(t *testing.T) {
	view := &ChainView{headNumber: 10}
	view.lock.Lock()
	defer view.lock.Unlock()

	f := &FilterMaps{targetCh: make(chan targetUpdate, 1)}
	hash := common.HexToHash("0x01")
	done := make(chan struct{})
	go func() {
		f.SetTarget(view, 0, 5, hash)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("SetTarget blocked looking up the finalized hash")
	}
	select {
	case update := <-f.targetCh:
		if update.finalBlock != 5 || update.finalHash != hash {
			t.Fatalf("unexpected target update: final=%d hash=%x", update.finalBlock, update.finalHash)
		}
	default:
		t.Fatal("SetTarget did not queue a target update")
	}
}

func TestSetTargetFinalizedHashMarksMetadataChanged(t *testing.T) {
	view := &ChainView{headNumber: 10}
	hash := common.HexToHash("0x01")
	f := &FilterMaps{
		finalBlock: 5,
		finalHash:  hash,
		targetView: &ChainView{headNumber: 9},
	}
	f.setTarget(targetUpdate{targetView: view, finalBlock: 5, finalHash: common.HexToHash("0x02")})
	if !f.targetMetadataChanged || f.finalHash != common.HexToHash("0x02") {
		t.Fatalf("finalized hash change left metadata unchanged: changed=%v hash=%x", f.targetMetadataChanged, f.finalHash)
	}
	f.targetMetadataChanged = false
	f.setTarget(targetUpdate{targetView: view, finalBlock: 5, finalHash: common.HexToHash("0x02")})
	if f.targetMetadataChanged {
		t.Fatal("unchanged finalized target marked metadata changed")
	}
}

func TestExportCheckpointsRewritesReplacedBoundary(t *testing.T) {
	db := rawdb.NewMemoryDatabase()
	defer db.Close()

	params := Params{
		logMapHeight:       4,
		logMapWidth:        24,
		logMapsPerEpoch:    0,
		logValuesPerMap:    2,
		baseRowGroupSize:   1,
		baseRowLengthRatio: 16,
		logLayerDiff:       4,
	}
	if err := params.sanitize(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "checkpoints.json")
	f := &FilterMaps{
		Params:         params,
		db:             db,
		lastBlockCache: lru.NewCache[uint32, lastBlockOfMap](16),
		lvPointerCache: lru.NewCache[uint64, uint64](16),
		exportFileName: path,
		finalBlock:     12,
		targetView:     &ChainView{headNumber: 13},
		indexedRange: filterMapsRange{
			maps: common.NewRange[uint32](0, 4),
		},
	}
	rawdb.WriteBlockLvPointer(db, 4, 0)
	rawdb.WriteBlockLvPointer(db, 8, 4)
	rawdb.WriteBlockLvPointer(db, 10, 8)
	rawdb.WriteBlockLvPointer(db, 12, 10)
	rawdb.WriteFilterMapLastBlock(db, 0, 4, common.HexToHash("0x04"))
	rawdb.WriteFilterMapLastBlock(db, 1, 8, common.HexToHash("0x08"))
	rawdb.WriteFilterMapLastBlock(db, 2, 10, common.HexToHash("0x0a"))
	rawdb.WriteFilterMapLastBlock(db, 3, 12, common.HexToHash("0x0c"))
	f.tryExportCheckpoints()
	if f.lastFinalEpoch != 4 || f.lastExportedHash != common.HexToHash("0x0c") {
		t.Fatalf("initial export state: epoch=%d boundary=%x", f.lastFinalEpoch, f.lastExportedHash)
	}

	replaced := common.HexToHash("0x1c")
	rawdb.WriteFilterMapLastBlock(db, 3, 12, replaced)
	f.lastBlockCache.Remove(3)
	f.finalBlock = 13
	f.tryExportCheckpoints()
	if f.lastFinalEpoch != 4 || f.lastExportedHash != replaced {
		t.Fatalf("replaced boundary state: epoch=%d boundary=%x", f.lastFinalEpoch, f.lastExportedHash)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var checkpoints []struct {
		BlockNumber uint64 `json:"blockNumber"`
		BlockID     string `json:"blockId"`
	}
	if err := json.Unmarshal(content, &checkpoints); err != nil {
		t.Fatal(err)
	}
	if len(checkpoints) != 4 || checkpoints[3].BlockNumber != 12 || checkpoints[3].BlockID != replaced.Hex() {
		t.Fatalf("checkpoint file kept the replaced boundary hash: %s", content)
	}
}

func TestWaitForNewHeadBlocksDuringBlockProcessing(t *testing.T) {
	headHash := common.Hash{1}
	targetView := &ChainView{headNumber: 1, headId: headHash, hashes: []common.Hash{headHash}}
	indexedView := &ChainView{headNumber: 1, headId: headHash, hashes: []common.Hash{headHash}}
	f := &FilterMaps{
		targetView:        targetView,
		indexedView:       indexedView,
		indexedRange:      filterMapsRange{headIndexed: true},
		finalBlock:        1,
		blockProcessing:   true,
		blockProcessingCh: make(chan bool, 1),
		targetCh:          make(chan targetUpdate, 1),
		waitIdleCh:        make(chan chan bool),
		closeCh:           make(chan struct{}),
	}
	done := make(chan struct{})
	go func() {
		f.waitForNewHead()
		close(done)
	}()
	select {
	case <-done:
		t.Fatal("waitForNewHead returned while block processing was active")
	case <-time.After(50 * time.Millisecond):
	}
	close(f.closeCh)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("waitForNewHead did not exit after close")
	}
}
