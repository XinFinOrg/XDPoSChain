package eip4844

import (
	"math/big"

	"github.com/XinFinOrg/XDPoSChain/params"
)

const (
	BlobGasPerBlob       = 131072
	MinBlobBaseFee       = 1
	BlobBaseFeeUpdateFraction = 3338477
)

func CalcBlobFee(config *params.ChainConfig, header *Header) *big.Int {
	if config == nil || !config.IsCancun(header.Number) {
		return big.NewInt(0)
	}
	if header.ExcessBlobGas == nil {
		return big.NewInt(MinBlobBaseFee)
	}
	return calcBlobBaseFee(*header.ExcessBlobGas)
}

func calcBlobBaseFee(excessBlobGas uint64) *big.Int {
	if excessBlobGas == 0 {
		return big.NewInt(MinBlobBaseFee)
	}
	
	excess := new(big.Int).SetUint64(excessBlobGas)
	numerator := new(big.Int).Mul(excess, big.NewInt(BlobBaseFeeUpdateFraction))
	denominator := new(big.Int).SetUint64(BlobGasPerBlob)
	
	fee := new(big.Int).Div(numerator, denominator)
	fee.Add(fee, big.NewInt(MinBlobBaseFee))
	
	return fee
}

type Header struct {
	Number       *big.Int
	Time         uint64
	ExcessBlobGas *uint64
}