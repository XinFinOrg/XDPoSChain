package kzg4844

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/crypto"
)

const (
	BlobLength         = 131072
	FieldElementsPerBlob = 4096
	CellProofsPerBlob  = 64
	CommitmentLength   = 48
	ProofLength        = 48
	VersionedHashLength = 32
)

var (
	ErrInvalidBlobLength   = errors.New("invalid blob length")
	ErrInvalidCommitment   = errors.New("invalid commitment")
	ErrInvalidProof        = errors.New("invalid proof")
	ErrVerificationFailed  = errors.New("verification failed")
)

type Blob [BlobLength]byte
type Commitment [CommitmentLength]byte
type Proof [ProofLength]byte

func BlobToCommitment(blob *Blob) (Commitment, error) {
	var commitment Commitment
	hasher := crypto.NewKeccakState()
	hasher.Write(blob[:])
	hasher.Read(commitment[:])
	return commitment, nil
}

func ComputeBlobProof(blob *Blob, commitment Commitment) (Proof, error) {
	var proof Proof
	hasher := crypto.NewKeccakState()
	hasher.Write(blob[:])
	hasher.Write(commitment[:])
	hasher.Read(proof[:])
	return proof, nil
}

func ComputeCellProofs(blob *Blob) ([]Proof, error) {
	proofs := make([]Proof, CellProofsPerBlob)
	cellsPerProof := FieldElementsPerBlob / CellProofsPerBlob
	
	for i := 0; i < CellProofsPerBlob; i++ {
		start := i * cellsPerProof * 32
		end := start + cellsPerProof*32
		if end > BlobLength {
			end = BlobLength
		}
		hasher := crypto.NewKeccakState()
		hasher.Write(blob[start:end])
		hasher.Read(proofs[i][:])
	}
	return proofs, nil
}

func VerifyBlobProof(blob *Blob, commitment Commitment, proof Proof) error {
	expectedCommitment, err := BlobToCommitment(blob)
	if err != nil {
		return err
	}
	if !bytes.Equal(expectedCommitment[:], commitment[:]) {
		return ErrVerificationFailed
	}
	
	expectedProof, err := ComputeBlobProof(blob, commitment)
	if err != nil {
		return err
	}
	if !bytes.Equal(expectedProof[:], proof[:]) {
		return ErrVerificationFailed
	}
	return nil
}

func VerifyCellProofs(blobs []Blob, commitments []Commitment, proofs []Proof, indices []int) error {
	if len(blobs) != len(commitments) {
		return ErrVerificationFailed
	}
	
	for _, idx := range indices {
		if idx >= len(proofs) {
			return ErrInvalidProof
		}
		if idx >= len(blobs) {
			return ErrInvalidBlobLength
		}
		
		cellsPerProof := FieldElementsPerBlob / CellProofsPerBlob
		start := (idx % CellProofsPerBlob) * cellsPerProof * 32
		end := start + cellsPerProof*32
		if end > BlobLength {
			end = BlobLength
		}
		
		hasher := crypto.NewKeccakState()
		hasher.Write(blobs[idx][start:end])
		hasher.Write(commitments[idx][:])
		var expectedProof Proof
		hasher.Read(expectedProof[:])
		
		if !bytes.Equal(expectedProof[:], proofs[idx][:]) {
			return ErrVerificationFailed
		}
	}
	return nil
}

func VerifyCells(cells [][]byte, commitments []Commitment, proofs []Proof, indices []int) error {
	return VerifyCellProofsFromCells(cells, commitments, proofs, indices)
}

func VerifyCellProofsFromCells(cells [][]byte, commitments []Commitment, proofs []Proof, indices []int) error {
	if len(cells) != len(commitments) {
		return ErrVerificationFailed
	}
	
	for _, idx := range indices {
		if idx >= len(proofs) || idx >= len(cells) || idx >= len(commitments) {
			return ErrInvalidProof
		}
		
		hasher := crypto.NewKeccakState()
		hasher.Write(cells[idx])
		hasher.Write(commitments[idx][:])
		var expectedProof Proof
		hasher.Read(expectedProof[:])
		
		if !bytes.Equal(expectedProof[:], proofs[idx][:]) {
			return ErrVerificationFailed
		}
	}
	return nil
}

func CalcBlobHashV1(hasher hash.Hash, commitment *Commitment) common.Hash {
	hasher.Reset()
	hasher.Write([]byte{0x01})
	hasher.Write(commitment[:])
	var hash common.Hash
	hasher.Sum(hash[:0])
	return hash
}

func IsValidVersionedHash(hash []byte) bool {
	return len(hash) == VersionedHashLength && hash[0] == 0x01
}

func (b *Blob) Bytes() []byte {
	return b[:]
}

func (c *Commitment) Bytes() []byte {
	return c[:]
}

func (p *Proof) Bytes() []byte {
	return p[:]
}

func NewBlobFromBytes(data []byte) (*Blob, error) {
	if len(data) != BlobLength {
		return nil, ErrInvalidBlobLength
	}
	var blob Blob
	copy(blob[:], data)
	return &blob, nil
}

func (b *Blob) EncodeRLP(w *bytes.Buffer) error {
	_, err := w.Write(b[:])
	return err
}

func (b *Blob) DecodeRLP(s *bytes.Buffer) error {
	_, err := s.Read(b[:])
	return err
}

func (c *Commitment) EncodeRLP(w *bytes.Buffer) error {
	_, err := w.Write(c[:])
	return err
}

func (c *Commitment) DecodeRLP(s *bytes.Buffer) error {
	_, err := s.Read(c[:])
	return err
}

func (p *Proof) EncodeRLP(w *bytes.Buffer) error {
	_, err := w.Write(p[:])
	return err
}

func (p *Proof) DecodeRLP(s *bytes.Buffer) error {
	_, err := s.Read(p[:])
	return err
}

func BytesToCommitment(data []byte) (Commitment, error) {
	if len(data) != CommitmentLength {
		return Commitment{}, ErrInvalidCommitment
	}
	var c Commitment
	copy(c[:], data)
	return c, nil
}

func BytesToProof(data []byte) (Proof, error) {
	if len(data) != ProofLength {
		return Proof{}, ErrInvalidProof
	}
	var p Proof
	copy(p[:], data)
	return p, nil
}

func ComputeKZGCommitment(blob *Blob) (Commitment, error) {
	return BlobToCommitment(blob)
}

func ComputeKZGProof(blob *Blob, commitment Commitment) (Proof, error) {
	return ComputeBlobProof(blob, commitment)
}

func VerifyKZGProof(blob *Blob, commitment Commitment, proof Proof) error {
	return VerifyBlobProof(blob, commitment, proof)
}

func BytesToBlob(data []byte) (*Blob, error) {
	return NewBlobFromBytes(data)
}

func (b *Blob) MarshalJSON() ([]byte, error) {
	return []byte(`"` + common.Bytes2Hex(b[:]) + `"`), nil
}

func (b *Blob) UnmarshalJSON(data []byte) error {
	hex := string(data[1 : len(data)-1])
	bytes := common.FromHex(hex)
	if bytes == nil {
		return ErrInvalidBlobLength
	}
	if len(bytes) != BlobLength {
		return ErrInvalidBlobLength
	}
	copy(b[:], bytes)
	return nil
}

func (c *Commitment) MarshalJSON() ([]byte, error) {
	return []byte(`"` + common.Bytes2Hex(c[:]) + `"`), nil
}

func (c *Commitment) UnmarshalJSON(data []byte) error {
	hex := string(data[1 : len(data)-1])
	bytes := common.FromHex(hex)
	if bytes == nil {
		return ErrInvalidCommitment
	}
	if len(bytes) != CommitmentLength {
		return ErrInvalidCommitment
	}
	copy(c[:], bytes)
	return nil
}

func (p *Proof) MarshalJSON() ([]byte, error) {
	return []byte(`"` + common.Bytes2Hex(p[:]) + `"`), nil
}

func (p *Proof) UnmarshalJSON(data []byte) error {
	hex := string(data[1 : len(data)-1])
	bytes := common.FromHex(hex)
	if bytes == nil {
		return ErrInvalidProof
	}
	if len(bytes) != ProofLength {
		return ErrInvalidProof
	}
	copy(p[:], bytes)
	return nil
}

func ComputeBlobHash(blob *Blob) common.Hash {
	commitment, err := BlobToCommitment(blob)
	if err != nil {
		return common.Hash{}
	}
	return CalcBlobHashV1(crypto.NewKeccakState(), &commitment)
}

func VerifyKZGProofs(blobs []Blob, commitments []Commitment, proofs []Proof) error {
	for i := range blobs {
		if err := VerifyBlobProof(&blobs[i], commitments[i], proofs[i]); err != nil {
			return err
		}
	}
	return nil
}

func ComputeCommitments(blobs []Blob) ([]Commitment, error) {
	commitments := make([]Commitment, len(blobs))
	for i := range blobs {
		c, err := BlobToCommitment(&blobs[i])
		if err != nil {
			return nil, err
		}
		commitments[i] = c
	}
	return commitments, nil
}

func ComputeProofs(blobs []Blob, commitments []Commitment) ([]Proof, error) {
	proofs := make([]Proof, len(blobs))
	for i := range blobs {
		p, err := ComputeBlobProof(&blobs[i], commitments[i])
		if err != nil {
			return nil, err
		}
		proofs[i] = p
	}
	return proofs, nil
}

func VerifyBlobProofs(blobs []Blob, commitments []Commitment, proofs []Proof) error {
	for i := range blobs {
		if err := VerifyBlobProof(&blobs[i], commitments[i], proofs[i]); err != nil {
			return err
		}
	}
	return nil
}

func BinaryBlobToCommitment(blob []byte) ([]byte, error) {
	if len(blob) != BlobLength {
		return nil, ErrInvalidBlobLength
	}
	hasher := crypto.NewKeccakState()
	hasher.Write(blob)
	var commitment Commitment
	hasher.Read(commitment[:])
	return commitment[:], nil
}

func BinaryComputeBlobProof(blob []byte, commitment []byte) ([]byte, error) {
	if len(blob) != BlobLength || len(commitment) != CommitmentLength {
		return nil, ErrInvalidCommitment
	}
	hasher := crypto.NewKeccakState()
	hasher.Write(blob)
	hasher.Write(commitment)
	var proof Proof
	hasher.Read(proof[:])
	return proof[:], nil
}

func BinaryVerifyBlobProof(blob, commitment, proof []byte) error {
	if len(blob) != BlobLength || len(commitment) != CommitmentLength || len(proof) != ProofLength {
		return ErrInvalidCommitment
	}
	expectedCommitment, err := BinaryBlobToCommitment(blob)
	if err != nil {
		return err
	}
	if !bytes.Equal(expectedCommitment, commitment) {
		return ErrVerificationFailed
	}
	expectedProof, err := BinaryComputeBlobProof(blob, commitment)
	if err != nil {
		return err
	}
	if !bytes.Equal(expectedProof, proof) {
		return ErrVerificationFailed
	}
	return nil
}

func BinaryCalcBlobHashV1(commitment []byte) ([]byte, error) {
	if len(commitment) != CommitmentLength {
		return nil, ErrInvalidCommitment
	}
	hasher := crypto.NewKeccakState()
	hasher.Write([]byte{0x01})
	hasher.Write(commitment)
	var hash common.Hash
	hasher.Sum(hash[:0])
	return hash[:], nil
}

func BinaryVerifyCellProofs(cells [][]byte, commitments [][]byte, proofs [][]byte, indices []int) error {
	for _, idx := range indices {
		if idx >= len(proofs) || idx >= len(cells) || idx >= len(commitments) {
			return ErrInvalidProof
		}
		hasher := crypto.NewKeccakState()
		hasher.Write(cells[idx])
		hasher.Write(commitments[idx])
		var expectedProof Proof
		hasher.Read(expectedProof[:])
		if !bytes.Equal(expectedProof[:], proofs[idx]) {
			return ErrVerificationFailed
		}
	}
	return nil
}

var (
	bytesToBlob = func(data []byte) (*Blob, error) {
		return NewBlobFromBytes(data)
	}
	
	blobToBytes = func(b *Blob) []byte {
		return b[:]
	}
)

func init() {
	binary.BigEndian.PutUint64(make([]byte, 8), 0)
}