// Copyright 2014 The go-ethereum Authors
// This file is part of go-ethereum.
//
// go-ethereum is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// go-ethereum is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with go-ethereum. If not, see <http://www.gnu.org/licenses/>.

// Package utils contains internal helper functions for go-ethereum commands.
package utils

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/consensus"
	"github.com/XinFinOrg/XDPoSChain/core"
	"github.com/XinFinOrg/XDPoSChain/core/rawdb"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/crypto"
	"github.com/XinFinOrg/XDPoSChain/ethdb"
	"github.com/XinFinOrg/XDPoSChain/internal/debug"
	"github.com/XinFinOrg/XDPoSChain/log"
	"github.com/XinFinOrg/XDPoSChain/node"
	"github.com/XinFinOrg/XDPoSChain/params"
	"github.com/XinFinOrg/XDPoSChain/rlp"
)

const (
	importBatchSize = 2500

	ChainConfigMismatchPolicyExitHint = "Hint: Use --chain-config-mismatch-policy to recover; Or restart with a matching XDC binary and the same network/genesis settings."

	// XDPoSScheduleRecoveryHint is appended verbatim under the fatal message by
	// FormatChainConfigError, so its line breaks are part of what an operator reads.
	XDPoSScheduleRecoveryHint = "Hint: The chain config must satisfy 1 <= Gap < Epoch. " +
		"Correct XDPoS.Epoch and XDPoS.Gap in the genesis, then pick the path that matches the data directory.\n" +
		"  - No imported blocks: re-run init on the corrected genesis, which writes the corrected config.\n" +
		"  - Imported blocks: init refuses the corrected schedule as a historical change and writes nothing; " +
		"open the chain once in writable mode with the corrected config and --chain-config-mismatch-policy=update-config-only instead, " +
		"which rewrites the stored config without moving the head.\n" +
		"  No policy rescues an uncorrected config, because a rejected schedule produces no compatibility error to act on. " +
		"A corrected schedule changes what the imported blocks were produced under, " +
		"so resynchronise the directory from the corrected genesis when the schedule has to hold for that history."
)

// Fatalf formats a message to standard error and exits the program.
// The message is also printed to standard output if standard error
// is redirected to a different file.
func Fatalf(format string, args ...interface{}) {
	w := io.MultiWriter(os.Stdout, os.Stderr)
	if runtime.GOOS == "windows" {
		// The SameFile check below doesn't work on Windows.
		// stdout is unlikely to get redirected though, so just print there.
		w = os.Stdout
	} else {
		outf, _ := os.Stdout.Stat()
		errf, _ := os.Stderr.Stat()
		if outf != nil && errf != nil && os.SameFile(outf, errf) {
			w = os.Stderr
		}
	}
	fmt.Fprintf(w, "Fatal: "+format+"\n", args...)
	os.Exit(1)
}

// FormatChainConfigError appends an operator-facing migration hint when strict
// XDC fork-config validation rejects a legacy sparse config.
func FormatChainConfigError(err error) string {
	if err == nil {
		return ""
	}
	message := err.Error()
	if errors.Is(err, core.ErrConfigMismatchPolicyExit) {
		exitText := core.ErrConfigMismatchPolicyExit.Error()
		guidance := ChainConfigMismatchPolicyExitHint
		prefix := exitText + ": "
		if after, ok := strings.CutPrefix(message, prefix); ok {
			details := strings.TrimSpace(after)
			if details == "" {
				return guidance
			}
			return details + ".\n" + guidance
		}
		if message == exitText {
			return guidance
		}
		return message + ". " + ChainConfigMismatchPolicyExitHint
	}
	if errors.Is(err, core.ErrInvalidEpochGap) {
		return message + ".\n" + XDPoSScheduleRecoveryHint
	}
	if !errors.Is(err, params.ErrMissingForkSwitch) {
		return message
	}
	// A burn-fork rejection must not reach the migration hint below: the hint
	// advises the legacy backfill the rejection exists to prevent, and the
	// params sentinel keeps the guard valid when the wording changes.
	if errors.Is(err, params.ErrBaseFeeBurnScheduled) {
		return message
	}
	for _, field := range []string{
		"TIPTRC21FeeBlock",
		"Gas50xBlock",
		"TRC21IssuerSMC",
		"XDCXListingSMC",
		"RelayerRegistrationSMC",
		"LendingRegistrationSMC",
	} {
		if strings.Contains(message, field) {
			return message + ". Migration hint: ensure the persisted chain config or external genesis JSON includes TIPTRC21FeeBlock, Gas50xBlock, TRC21IssuerSMC, XDCXListingSMC, RelayerRegistrationSMC, and LendingRegistrationSMC. Older sparse custom XDPoS genesis files are auto-hydrated only when these keys are omitted."
		}
	}
	return message
}

func StartNode(stack *node.Node, isConsole bool) {
	if err := stack.Start(); err != nil {
		Fatalf("Error starting protocol stack: %v", err)
	}
	go func() {
		sigc := make(chan os.Signal, 1)
		signal.Notify(sigc, syscall.SIGINT, syscall.SIGTERM)
		defer signal.Stop(sigc)

		shutdown := func() {
			log.Info("Got interrupt, shutting down...")
			go stack.Close()
			for i := 10; i > 0; i-- {
				<-sigc
				if i > 1 {
					log.Warn("Already shutting down, interrupt more to panic.", "times", i-1)
				}
			}
			debug.Exit() // ensure trace and CPU profile data is flushed.
			debug.LoudPanic("boom")
		}

		if isConsole {
			// In JS console mode, SIGINT is ignored because it's handled by the console.
			// However, SIGTERM still shuts down the node.
			for {
				sig := <-sigc
				if sig == syscall.SIGTERM {
					shutdown()
					return
				}
			}
		} else {
			<-sigc
			shutdown()
		}
	}()
}

func ImportChain(chain *core.BlockChain, fn string) error {
	// Watch for Ctrl-C while the import is running.
	// If a signal is received, the import will stop at the next batch.
	interrupt := make(chan os.Signal, 1)
	stop := make(chan struct{})
	signal.Notify(interrupt, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(interrupt)
	defer close(interrupt)
	go func() {
		if _, ok := <-interrupt; ok {
			log.Info("Interrupted during import, stopping at next batch")
		}
		close(stop)
	}()
	checkInterrupt := func() bool {
		select {
		case <-stop:
			return true
		default:
			return false
		}
	}

	log.Info("Importing blockchain", "file", fn)

	// Open the file handle and potentially unwrap the gzip stream
	fh, err := os.Open(fn)
	if err != nil {
		return err
	}
	defer fh.Close()

	var reader io.Reader = fh
	if strings.HasSuffix(fn, ".gz") {
		if reader, err = gzip.NewReader(reader); err != nil {
			return err
		}
	}
	stream := rlp.NewStream(reader, 0)

	// Run actual the import.
	blocks := make(types.Blocks, importBatchSize)
	n := 0
	for batch := 0; ; batch++ {
		// Load a batch of RLP blocks.
		if checkInterrupt() {
			return errors.New("interrupted")
		}
		i := 0
		for ; i < importBatchSize; i++ {
			var b types.Block
			if err := stream.Decode(&b); err == io.EOF {
				break
			} else if err != nil {
				return fmt.Errorf("at block %d: %v", n, err)
			}
			// Count before the genesis skip: n is the block's position in the input
			// stream, as eth/api_admin.go counts its batch.
			n++
			// don't import first block
			if b.NumberU64() == 0 {
				i--
				continue
			}
			blocks[i] = &b
		}
		if i == 0 {
			break
		}
		// Import the batch.
		if checkInterrupt() {
			return errors.New("interrupted")
		}
		missing := missingBlocks(chain, blocks[:i])
		if len(missing) == 0 {
			log.Info("Skipping batch as all blocks present", "batch", batch, "first", blocks[0].Hash(), "last", blocks[i-1].Hash())
			continue
		}
		// A batch can end on a block this node already has, but only in the one shape
		// insertChain hands the sentinel out from (a future tail stopping on an executed
		// block). Reaching that tail takes a block dated ahead of this node's clock, which the
		// file importers replaying historical blocks do not meet, so the branch is defensive; a
		// batch that does land there reports "already imported" below, not an invalid block.
		for len(missing) > 0 {
			failindex, err := chain.InsertChain(missing)
			if err == nil {
				break
			}
			// A subnet batch spanning both a gap block and its epoch switch stops
			// locally at the epoch switch after committing the gap block and its
			// snapshot; advance past the committed prefix and continue. A batch
			// consumed to its end failed to rebuild its stored ancestors instead,
			// and has to be reported.
			if failindex > 0 && failindex < len(missing) && chain.Config().IsSubnet() && errors.Is(err, consensus.ErrGapSnapshotUnavailable) {
				missing = missing[failindex:]
				continue
			}
			// A local condition says nothing about the blocks in the file: blaming them would
			// report this node's own state as a corrupt import. core owns the classification,
			// so this importer and eth/api_admin cannot drift apart.
			if reason, ok := core.DescribeLocalInsertFailure(err); ok {
				return fmt.Errorf("%s: %v", reason, err)
			}
			// Name the block the insert stopped on, not the batch end: InsertChain hands
			// back the failing block's index (upstream go-ethereum #27213), which is a chain
			// height, not the file position n names. The contiguity pre-check and the
			// sidechain rebuild answer a block that is not the failure, as upstream does.
			failnumber := missing[0].NumberU64()
			if failindex > 0 && failindex < len(missing) {
				failnumber = missing[failindex].NumberU64()
			}
			return fmt.Errorf("invalid block %d: %v", failnumber, err)
		}
	}
	return nil
}

// missingBlocks returns the suffix of the file that still has to be run, starting at the first
// block this node cannot answer for. That line lives in core (see
// BlockChain.FirstMissingImportedBlock, which eth/api_admin.missingBlocks asks as well, and which
// carries the reasoning), so the two importers cannot drift apart.
//
// The suffix is what this command runs, not where the head ends up: a block this node executed
// at or above a head that stops below it answers as imported, so re-delivering that range is
// skipped. That shape is recovered by the paths that do not come through here.
func missingBlocks(chain *core.BlockChain, blocks []*types.Block) []*types.Block {
	if first := chain.FirstMissingImportedBlock(blocks); first >= 0 {
		return blocks[first:]
	}
	return nil
}

// ExportChain exports a blockchain into the specified file, truncating any data
// already present in the file.
func ExportChain(blockchain *core.BlockChain, fn string) error {
	log.Info("Exporting blockchain", "file", fn)

	// Open the file handle and potentially wrap with a gzip stream
	fh, err := os.OpenFile(fn, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.ModePerm)
	if err != nil {
		return err
	}
	defer fh.Close()

	var writer io.Writer = fh
	if strings.HasSuffix(fn, ".gz") {
		writer = gzip.NewWriter(writer)
		defer writer.(*gzip.Writer).Close()
	}
	// Iterate over the blocks and export them
	if err := blockchain.Export(writer); err != nil {
		return err
	}
	log.Info("Exported blockchain", "file", fn)

	return nil
}

// ExportAppendChain exports a blockchain into the specified file, appending to
// the file if data already exists in it.
func ExportAppendChain(blockchain *core.BlockChain, fn string, first uint64, last uint64) error {
	log.Info("Exporting blockchain", "file", fn)

	// Open the file handle and potentially wrap with a gzip stream
	fh, err := os.OpenFile(fn, os.O_CREATE|os.O_APPEND|os.O_WRONLY, os.ModePerm)
	if err != nil {
		return err
	}
	defer fh.Close()

	var writer io.Writer = fh
	if strings.HasSuffix(fn, ".gz") {
		writer = gzip.NewWriter(writer)
		defer writer.(*gzip.Writer).Close()
	}
	// Iterate over the blocks and export them
	if err := blockchain.ExportN(writer, first, last); err != nil {
		return err
	}
	log.Info("Exported blockchain to", "file", fn)
	return nil
}

// ImportPreimages imports a batch of exported hash preimages into the database.
func ImportPreimages(db ethdb.Database, fn string) error {
	log.Info("Importing preimages", "file", fn)

	// Open the file handle and potentially unwrap the gzip stream
	fh, err := os.Open(fn)
	if err != nil {
		return err
	}
	defer fh.Close()

	var reader io.Reader = fh
	if strings.HasSuffix(fn, ".gz") {
		if reader, err = gzip.NewReader(reader); err != nil {
			return err
		}
	}
	stream := rlp.NewStream(reader, 0)

	// Import the preimages in batches to prevent disk trashing
	preimages := make(map[common.Hash][]byte)

	for {
		// Read the next entry and ensure it's not junk
		var blob []byte

		if err := stream.Decode(&blob); err != nil {
			if err == io.EOF {
				break
			}
			return err
		}
		// Accumulate the preimages and flush when enough ws gathered
		preimages[crypto.Keccak256Hash(blob)] = common.CopyBytes(blob)
		if len(preimages) > 1024 {
			rawdb.WritePreimages(db, preimages)
			preimages = make(map[common.Hash][]byte)
		}
	}
	// Flush the last batch preimage data
	if len(preimages) > 0 {
		rawdb.WritePreimages(db, preimages)
	}
	return nil
}

// ExportPreimages exports all known hash preimages into the specified file,
// truncating any data already present in the file.
func ExportPreimages(db ethdb.Database, fn string) error {
	log.Info("Exporting preimages", "file", fn)

	// Open the file handle and potentially wrap with a gzip stream
	fh, err := os.OpenFile(fn, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.ModePerm)
	if err != nil {
		return err
	}
	defer fh.Close()

	var writer io.Writer = fh
	if strings.HasSuffix(fn, ".gz") {
		writer = gzip.NewWriter(writer)
		defer writer.(*gzip.Writer).Close()
	}
	// Iterate over the preimages and export them
	it := db.NewIterator([]byte("secure-key-"), nil)
	defer it.Release()

	for it.Next() {
		if err := rlp.Encode(writer, it.Value()); err != nil {
			return err
		}
	}
	log.Info("Exported preimages", "file", fn)
	return nil
}
