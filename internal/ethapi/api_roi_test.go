package ethapi

import (
	"math"
	"math/big"
	"testing"

	"github.com/XinFinOrg/XDPoSChain/common"
	"github.com/XinFinOrg/XDPoSChain/core/types"
	"github.com/XinFinOrg/XDPoSChain/params"
)

const (
	roiProbeEpoch  = 900
	roiProbeReward = 5000
)

// roiBackendMock feeds the two ROI lookups and records the checkpoints they
// ask for.
type roiBackendMock struct {
	*backendMock
	number     uint64
	duration   *big.Int
	masters    map[common.Address]*big.Int
	mastersAsk []uint64
	votersCap  map[common.Address]*big.Int
	votersRw   map[common.Address]*big.Int
	capAsk     []*big.Int
}

func newROIBackendMock() *roiBackendMock {
	mock := newBackendMock()
	mock.config.XDPoS = &params.XDPoSConfig{Epoch: roiProbeEpoch, Reward: roiProbeReward}
	return &roiBackendMock{
		backendMock: mock,
		number:      uint64(2 * roiProbeEpoch),
		duration:    big.NewInt(-1800), // EthAPIBackend reports secondToLast - last
	}
}

func (b *roiBackendMock) CurrentBlock() *types.Header {
	return &types.Header{Number: new(big.Int).SetUint64(b.number)}
}

func (b *roiBackendMock) GetMasternodesCap(checkpoint uint64) map[common.Address]*big.Int {
	b.mastersAsk = append(b.mastersAsk, checkpoint)
	return b.masters
}

func (b *roiBackendMock) GetEpochDuration() *big.Int { return b.duration }

func (b *roiBackendMock) GetVotersCap(checkpoint *big.Int, _ common.Address, _ []common.Address) map[common.Address]*big.Int {
	b.capAsk = append(b.capAsk, new(big.Int).Set(checkpoint))
	return b.votersCap
}

func (b *roiBackendMock) GetVotersRewards(common.Address) map[common.Address]*big.Int {
	return b.votersRw
}

// roiProbeYearlyReward is the voter reward of one year under the fixture
// configuration: half of the masternode reward times the epochs per year.
func roiProbeYearlyReward() *big.Int {
	masternodeReward := new(big.Int).Mul(big.NewInt(roiProbeReward), new(big.Int).SetUint64(params.Ether))
	holderReward := new(big.Int).Rsh(masternodeReward, 1)
	return new(big.Int).Mul(holderReward, big.NewInt(365*86400/1800))
}

func TestStakerROI(t *testing.T) {
	t.Parallel()

	year := big.NewInt(1_000_000)
	tests := []struct {
		name   string
		reward *big.Int
		cap    *big.Int
		want   float64
	}{
		{"stake above the yearly reward", year, new(big.Int).Add(year, new(big.Int).Rsh(year, 1)), 200.0 / 3},
		{"stake below the yearly reward", year, new(big.Int).Rsh(year, 1), 200},
		{"stake equal to the yearly reward", year, new(big.Int).Set(year), 100},
		{"no stake", year, new(big.Int), 0},
		{"no reward", new(big.Int), year, 0},
		{"fractional percentage is not truncated", big.NewInt(37), big.NewInt(1000), 3.7},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := stakerROI(tt.reward, tt.cap); math.Abs(got-tt.want) > 1e-9 {
				t.Fatalf("stakerROI(%v, %v) = %v, want %v", tt.reward, tt.cap, got, tt.want)
			}
		})
	}
}

func TestEpochsPerYear(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		duration *big.Int
		want     uint64
	}{
		{"negative duration uses the magnitude", big.NewInt(-1800), 17520},
		{"positive duration", big.NewInt(1800), 17520},
		{"zero duration", new(big.Int), 0},
		{"nil duration", nil, 0},
		{"exactly one year", big.NewInt(365 * 86400), 1},
		{"longer than one year", big.NewInt(365*86400 + 1), 0},
		{"wider than uint64", new(big.Int).Lsh(big.NewInt(1), 65), 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := epochsPerYear(tt.duration); got != tt.want {
				t.Fatalf("epochsPerYear(%v) = %d, want %d", tt.duration, got, tt.want)
			}
		})
	}
}

func TestGetStakerROI(t *testing.T) {
	t.Parallel()

	addr := common.Address{0xaa}
	year := roiProbeYearlyReward()
	oneAndHalf := new(big.Int).Add(year, new(big.Int).Rsh(year, 1))

	t.Run("annualised percentage", func(t *testing.T) {
		t.Parallel()
		backend := newROIBackendMock()
		backend.masters = map[common.Address]*big.Int{addr: oneAndHalf}

		got, err := NewBlockChainAPI(backend, nil).GetStakerROI()
		if err != nil {
			t.Fatalf("GetStakerROI: %v", err)
		}
		if want := 200.0 / 3; math.Abs(got-want) > 1e-9 {
			t.Fatalf("GetStakerROI = %v, want %v", got, want)
		}
		if len(backend.mastersAsk) != 1 || backend.mastersAsk[0] != roiProbeEpoch {
			t.Fatalf("checkpoint lookback = %v, want [%d]", backend.mastersAsk, roiProbeEpoch)
		}
	})

	t.Run("stake below the yearly reward stays finite", func(t *testing.T) {
		t.Parallel()
		backend := newROIBackendMock()
		backend.masters = map[common.Address]*big.Int{addr: new(big.Int).Rsh(year, 1)}

		got, err := NewBlockChainAPI(backend, nil).GetStakerROI()
		if err != nil {
			t.Fatalf("GetStakerROI: %v", err)
		}
		if math.IsInf(got, 0) || math.IsNaN(got) || got <= 0 {
			t.Fatalf("GetStakerROI = %v, want a finite positive value", got)
		}
	})

	unusable := []struct {
		name    string
		mutate  func(*roiBackendMock)
		lookups int
	}{
		{"empty candidate set", func(b *roiBackendMock) {
			b.masters = map[common.Address]*big.Int{}
		}, 1},
		{"zero total cap", func(b *roiBackendMock) {
			b.masters = map[common.Address]*big.Int{addr: new(big.Int)}
		}, 1},
		{"zero reward config", func(b *roiBackendMock) {
			b.backendMock.config.XDPoS.Reward = 0
			b.masters = map[common.Address]*big.Int{addr: big.NewInt(1)}
		}, 1},
		{"zero epoch duration", func(b *roiBackendMock) {
			b.duration = new(big.Int)
			b.masters = map[common.Address]*big.Int{addr: big.NewInt(1)}
		}, 1},
		{"epoch longer than a year", func(b *roiBackendMock) {
			b.duration = big.NewInt(365*86400 + 1)
			b.masters = map[common.Address]*big.Int{addr: big.NewInt(1)}
		}, 1},
		{"zero epoch length", func(b *roiBackendMock) {
			b.backendMock.config.XDPoS.Epoch = 0
		}, 0},
		{"below one epoch", func(b *roiBackendMock) {
			b.number = roiProbeEpoch - 1
		}, 0},
	}
	for _, tt := range unusable {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			backend := newROIBackendMock()
			tt.mutate(backend)

			got, err := NewBlockChainAPI(backend, nil).GetStakerROI()
			if err != nil {
				t.Fatalf("GetStakerROI: %v", err)
			}
			if got != 0 {
				t.Fatalf("GetStakerROI = %v, want 0", got)
			}
			if len(backend.mastersAsk) != tt.lookups {
				t.Fatalf("checkpoint lookups = %v, want %d", backend.mastersAsk, tt.lookups)
			}
		})
	}
}

func TestGetStakerROIMasternode(t *testing.T) {
	t.Parallel()

	masternode := common.Address{0xbb}
	voter := common.Address{0xcc}
	year := roiProbeYearlyReward()
	oneAndHalf := new(big.Int).Add(year, new(big.Int).Rsh(year, 1))
	masternodeReward := new(big.Int).Mul(big.NewInt(roiProbeReward), new(big.Int).SetUint64(params.Ether))

	t.Run("annualised percentage", func(t *testing.T) {
		t.Parallel()
		backend := newROIBackendMock()
		backend.votersRw = map[common.Address]*big.Int{voter: masternodeReward}
		backend.votersCap = map[common.Address]*big.Int{voter: oneAndHalf}

		got, err := NewBlockChainAPI(backend, nil).GetStakerROIMasternode(masternode)
		if err != nil {
			t.Fatalf("GetStakerROIMasternode: %v", err)
		}
		if want := 200.0 / 3; math.Abs(got-want) > 1e-9 {
			t.Fatalf("GetStakerROIMasternode = %v, want %v", got, want)
		}
		if len(backend.capAsk) != 1 || backend.capAsk[0].Uint64() != uint64(2*roiProbeEpoch) {
			t.Fatalf("voters cap checkpoint = %v, want [%d]", backend.capAsk, 2*roiProbeEpoch)
		}
	})

	unusable := []struct {
		name    string
		mutate  func(*roiBackendMock)
		lookups int
	}{
		{"no voters rewards", func(b *roiBackendMock) {
			b.votersRw = nil
		}, 0},
		{"zero voters rewards", func(b *roiBackendMock) {
			b.votersRw = map[common.Address]*big.Int{voter: new(big.Int)}
			b.votersCap = map[common.Address]*big.Int{voter: big.NewInt(1)}
		}, 1},
		{"empty voters cap", func(b *roiBackendMock) {
			b.votersRw = map[common.Address]*big.Int{voter: masternodeReward}
			b.votersCap = map[common.Address]*big.Int{}
		}, 1},
		{"zero epoch length", func(b *roiBackendMock) {
			b.backendMock.config.XDPoS.Epoch = 0
			b.votersRw = map[common.Address]*big.Int{voter: masternodeReward}
		}, 0},
		{"below one epoch", func(b *roiBackendMock) {
			b.number = roiProbeEpoch - 1
			b.votersRw = map[common.Address]*big.Int{voter: masternodeReward}
		}, 0},
	}
	for _, tt := range unusable {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			backend := newROIBackendMock()
			tt.mutate(backend)

			got, err := NewBlockChainAPI(backend, nil).GetStakerROIMasternode(masternode)
			if err != nil {
				t.Fatalf("GetStakerROIMasternode: %v", err)
			}
			if got != 0 {
				t.Fatalf("GetStakerROIMasternode = %v, want 0", got)
			}
			if len(backend.capAsk) != tt.lookups {
				t.Fatalf("voters cap lookups = %v, want %d", backend.capAsk, tt.lookups)
			}
		})
	}
}
