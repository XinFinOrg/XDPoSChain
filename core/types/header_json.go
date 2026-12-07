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

package types

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/common/hexutil"
)

// headerAddressField decodes a header address field that is either a legacy
// packed hex string ("0x...") on non-subnet chains or a JSON address array
// (["0x..."] / []) on subnet chains.
type headerAddressField struct {
	packed []byte
	isList bool
}

func (f *headerAddressField) UnmarshalJSON(input []byte) error {
	trimmed := bytes.TrimSpace(input)
	if len(trimmed) == 0 {
		return errors.New("empty JSON value for header address field")
	}
	switch trimmed[0] {
	case '[':
		var addrs []common.Address
		if err := json.Unmarshal(trimmed, &addrs); err != nil {
			return err
		}
		f.packed = PackAddresses(addrs)
		f.isList = true
		return nil
	case '"':
		var raw hexutil.Bytes
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return err
		}
		f.packed = []byte(raw)
		f.isList = false
		return nil
	default:
		return errors.New("header address field must be a hex string or JSON address array")
	}
}

func nonNilAddresses(addrs []common.Address) []common.Address {
	if addrs == nil {
		return []common.Address{}
	}
	return addrs
}

// MarshalJSON marshals Header as JSON. Legacy headers preserve the packed
// hexutil.Bytes encoding for validators and penalties; subnet headers marshal
// validators, nextValidators, and penalties as JSON address arrays (matching
// RPCMarshalHeader and Nethermind/XDC-Subnet) so newHeads subscriptions and
// ethclient round-trips preserve Header.Subnet and compute the subnet Hash().
func (h Header) MarshalJSON() ([]byte, error) {
	if h.Subnet {
		if h.BaseFee != nil {
			return nil, errSubnetHeaderBaseFee
		}
		validators, err := unpackAddresses(h.Validators)
		if err != nil {
			return nil, fmt.Errorf("validators: %w", err)
		}
		nextValidators, err := unpackAddresses(h.NextValidators)
		if err != nil {
			return nil, fmt.Errorf("nextValidators: %w", err)
		}
		penalties, err := unpackAddresses(h.Penalties)
		if err != nil {
			return nil, fmt.Errorf("penalties: %w", err)
		}
		type subnetHeaderJSON struct {
			ParentHash     common.Hash      `json:"parentHash"`
			UncleHash      common.Hash      `json:"sha3Uncles"`
			Coinbase       common.Address   `json:"miner"`
			Root           common.Hash      `json:"stateRoot"`
			TxHash         common.Hash      `json:"transactionsRoot"`
			ReceiptHash    common.Hash      `json:"receiptsRoot"`
			Bloom          Bloom            `json:"logsBloom"`
			Difficulty     *hexutil.Big     `json:"difficulty"`
			Number         *hexutil.Big     `json:"number"`
			GasLimit       hexutil.Uint64   `json:"gasLimit"`
			GasUsed        hexutil.Uint64   `json:"gasUsed"`
			Time           hexutil.Uint64   `json:"timestamp"`
			Extra          hexutil.Bytes    `json:"extraData"`
			MixDigest      common.Hash      `json:"mixHash"`
			Nonce          BlockNonce       `json:"nonce"`
			Validators     []common.Address `json:"validators"`
			Validator      hexutil.Bytes    `json:"validator"`
			Penalties      []common.Address `json:"penalties"`
			NextValidators []common.Address `json:"nextValidators"`
			Hash           common.Hash      `json:"hash"`
		}
		enc := subnetHeaderJSON{
			ParentHash:     h.ParentHash,
			UncleHash:      h.UncleHash,
			Coinbase:       h.Coinbase,
			Root:           h.Root,
			TxHash:         h.TxHash,
			ReceiptHash:    h.ReceiptHash,
			Bloom:          h.Bloom,
			Difficulty:     (*hexutil.Big)(h.Difficulty),
			Number:         (*hexutil.Big)(h.Number),
			GasLimit:       hexutil.Uint64(h.GasLimit),
			GasUsed:        hexutil.Uint64(h.GasUsed),
			Time:           hexutil.Uint64(h.Time),
			Extra:          h.Extra,
			MixDigest:      h.MixDigest,
			Nonce:          h.Nonce,
			Validators:     nonNilAddresses(validators),
			Validator:      h.Validator,
			Penalties:      nonNilAddresses(penalties),
			NextValidators: nonNilAddresses(nextValidators),
			Hash:           h.Hash(),
		}
		return json.Marshal(&enc)
	}

	type legacyHeaderJSON struct {
		ParentHash     common.Hash    `json:"parentHash"`
		UncleHash      common.Hash    `json:"sha3Uncles"`
		Coinbase       common.Address `json:"miner"`
		Root           common.Hash    `json:"stateRoot"`
		TxHash         common.Hash    `json:"transactionsRoot"`
		ReceiptHash    common.Hash    `json:"receiptsRoot"`
		Bloom          Bloom          `json:"logsBloom"`
		Difficulty     *hexutil.Big   `json:"difficulty"`
		Number         *hexutil.Big   `json:"number"`
		GasLimit       hexutil.Uint64 `json:"gasLimit"`
		GasUsed        hexutil.Uint64 `json:"gasUsed"`
		Time           hexutil.Uint64 `json:"timestamp"`
		Extra          hexutil.Bytes  `json:"extraData"`
		MixDigest      common.Hash    `json:"mixHash"`
		Nonce          BlockNonce     `json:"nonce"`
		Validators     hexutil.Bytes  `json:"validators"`
		Validator      hexutil.Bytes  `json:"validator"`
		Penalties      hexutil.Bytes  `json:"penalties"`
		NextValidators hexutil.Bytes  `json:"nextValidators,omitempty"`
		BaseFee        *hexutil.Big   `json:"baseFeePerGas"`
		Hash           common.Hash    `json:"hash"`
	}
	enc := legacyHeaderJSON{
		ParentHash:     h.ParentHash,
		UncleHash:      h.UncleHash,
		Coinbase:       h.Coinbase,
		Root:           h.Root,
		TxHash:         h.TxHash,
		ReceiptHash:    h.ReceiptHash,
		Bloom:          h.Bloom,
		Difficulty:     (*hexutil.Big)(h.Difficulty),
		Number:         (*hexutil.Big)(h.Number),
		GasLimit:       hexutil.Uint64(h.GasLimit),
		GasUsed:        hexutil.Uint64(h.GasUsed),
		Time:           hexutil.Uint64(h.Time),
		Extra:          h.Extra,
		MixDigest:      h.MixDigest,
		Nonce:          h.Nonce,
		Validators:     h.Validators,
		Validator:      h.Validator,
		Penalties:      h.Penalties,
		NextValidators: h.NextValidators,
		BaseFee:        (*hexutil.Big)(h.BaseFee),
		Hash:           h.Hash(),
	}
	return json.Marshal(&enc)
}

// UnmarshalJSON unmarshals Header from JSON. Address arrays for validators,
// penalties, and nextValidators unambiguously identify a subnet header and
// restore Header.Subnet = true before any Hash() call; packed hex strings keep
// the legacy layout with Header.Subnet = false.
func (h *Header) UnmarshalJSON(input []byte) error {
	type headerJSON struct {
		ParentHash     *common.Hash        `json:"parentHash"`
		UncleHash      *common.Hash        `json:"sha3Uncles"`
		Coinbase       *common.Address     `json:"miner"`
		Root           *common.Hash        `json:"stateRoot"`
		TxHash         *common.Hash        `json:"transactionsRoot"`
		ReceiptHash    *common.Hash        `json:"receiptsRoot"`
		Bloom          *Bloom              `json:"logsBloom"`
		Difficulty     *hexutil.Big        `json:"difficulty"`
		Number         *hexutil.Big        `json:"number"`
		GasLimit       *hexutil.Uint64     `json:"gasLimit"`
		GasUsed        *hexutil.Uint64     `json:"gasUsed"`
		Time           *hexutil.Uint64     `json:"timestamp"`
		Extra          *hexutil.Bytes      `json:"extraData"`
		MixDigest      *common.Hash        `json:"mixHash"`
		Nonce          *BlockNonce         `json:"nonce"`
		Validators     *headerAddressField `json:"validators"`
		Validator      *hexutil.Bytes      `json:"validator"`
		Penalties      *headerAddressField `json:"penalties"`
		NextValidators *headerAddressField `json:"nextValidators,omitempty"`
		BaseFee        *hexutil.Big        `json:"baseFeePerGas"`
	}
	var dec headerJSON
	if err := json.Unmarshal(input, &dec); err != nil {
		return err
	}
	if dec.ParentHash == nil {
		return errors.New("missing required field 'parentHash' for Header")
	}
	if dec.UncleHash == nil {
		return errors.New("missing required field 'sha3Uncles' for Header")
	}
	if dec.Coinbase == nil {
		return errors.New("missing required field 'miner' for Header")
	}
	if dec.Root == nil {
		return errors.New("missing required field 'stateRoot' for Header")
	}
	if dec.TxHash == nil {
		return errors.New("missing required field 'transactionsRoot' for Header")
	}
	if dec.ReceiptHash == nil {
		return errors.New("missing required field 'receiptsRoot' for Header")
	}
	if dec.Bloom == nil {
		return errors.New("missing required field 'logsBloom' for Header")
	}
	if dec.Difficulty == nil {
		return errors.New("missing required field 'difficulty' for Header")
	}
	if dec.Number == nil {
		return errors.New("missing required field 'number' for Header")
	}
	if dec.GasLimit == nil {
		return errors.New("missing required field 'gasLimit' for Header")
	}
	if dec.GasUsed == nil {
		return errors.New("missing required field 'gasUsed' for Header")
	}
	if dec.Time == nil {
		return errors.New("missing required field 'timestamp' for Header")
	}
	if dec.Extra == nil {
		return errors.New("missing required field 'extraData' for Header")
	}
	if dec.MixDigest == nil {
		return errors.New("missing required field 'mixHash' for Header")
	}
	if dec.Nonce == nil {
		return errors.New("missing required field 'nonce' for Header")
	}
	if dec.Validators == nil {
		return errors.New("missing required field 'validators' for Header")
	}
	if dec.Validator == nil {
		return errors.New("missing required field 'validator' for Header")
	}
	if dec.Penalties == nil {
		return errors.New("missing required field 'penalties' for Header")
	}

	isSubnet := dec.Validators.isList || dec.Penalties.isList || (dec.NextValidators != nil && dec.NextValidators.isList)
	if isSubnet {
		if !dec.Validators.isList || !dec.Penalties.isList || (dec.NextValidators != nil && !dec.NextValidators.isList) {
			return errors.New("mixed hex string and address array fields in header JSON")
		}
		if dec.BaseFee != nil {
			return errSubnetHeaderBaseFee
		}
	}

	h.ParentHash = *dec.ParentHash
	h.UncleHash = *dec.UncleHash
	h.Coinbase = *dec.Coinbase
	h.Root = *dec.Root
	h.TxHash = *dec.TxHash
	h.ReceiptHash = *dec.ReceiptHash
	h.Bloom = *dec.Bloom
	h.Difficulty = (*big.Int)(dec.Difficulty)
	h.Number = (*big.Int)(dec.Number)
	h.GasLimit = uint64(*dec.GasLimit)
	h.GasUsed = uint64(*dec.GasUsed)
	h.Time = uint64(*dec.Time)
	h.Extra = *dec.Extra
	h.MixDigest = *dec.MixDigest
	h.Nonce = *dec.Nonce
	h.Validators = dec.Validators.packed
	h.Validator = *dec.Validator
	h.Penalties = dec.Penalties.packed
	if dec.NextValidators != nil {
		h.NextValidators = dec.NextValidators.packed
	} else {
		h.NextValidators = nil
	}
	h.Subnet = isSubnet
	if dec.BaseFee != nil {
		h.BaseFee = (*big.Int)(dec.BaseFee)
	} else {
		h.BaseFee = nil
	}
	return nil
}
