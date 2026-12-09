package smart

import (
	"bytes"
	"encoding/json"
	"hash/fnv"
	"math"
	"sort"
)

// bulkRateHalfLife fades a measured rate, so a peak that is no longer seen stops counting.
const bulkRateHalfLife = 48 * 3600

// BulkRate is the download rate a node reached for a target, in KB/s. It holds the peak
// of the samples: a capped stream only ever measures below the line, never above it.
type BulkRate struct {
	Rate    float64 `json:"bulk_download_rate"`
	Samples int64   `json:"bulk_samples"`
	Updated int64   `json:"bulk_updated"`
}

// Known needs two samples; a record without a time predates the peak and is not trusted.
func (r BulkRate) Known() bool { return r.Samples >= 2 && r.Updated > 0 }

// At is the rate faded to now.
func (r BulkRate) At(now int64) float64 {
	age := now - r.Updated
	if age <= 0 {
		return r.Rate
	}
	return r.Rate * math.Exp2(-float64(age)/bulkRateHalfLife)
}

// Add folds one sample in: the faded peak is kept unless the sample is above it.
func (r BulkRate) Add(rateKBs float64, now int64) BulkRate {
	if r.Updated > 0 {
		rateKBs = math.Max(rateKBs, r.At(now))
	}
	return BulkRate{Rate: rateKBs, Samples: r.Samples + 1, Updated: now}
}

var bulkSamplesField = []byte(`"bulk_samples"`)

// ScanBulkRates returns the known rates per target and node, and per node the best
// of its targets (with cross-target accumulated sample counts), used for a target the
// node has no samples for yet.
func (s *Store) ScanBulkRates(group, config string, now int64) (map[string]map[string]BulkRate, map[string]BulkRate) {
	allStats, err := s.GetAllStats(group, config)
	if err != nil {
		return nil, nil
	}
	return scanBulkRatesFrom(allStats, now)
}

func scanBulkRatesFrom(allStats map[string]map[string][]byte, now int64) (map[string]map[string]BulkRate, map[string]BulkRate) {
	targets := make(map[string]map[string]BulkRate)
	priors := make(map[string]BulkRate)
	for target, nodes := range allStats {
		for node, data := range nodes {
			// most records never moved a bulk download, skip them before decoding
			if !bytes.Contains(data, bulkSamplesField) {
				continue
			}
			var rate BulkRate
			if json.Unmarshal(data, &rate) != nil || rate.Samples <= 0 || rate.Updated <= 0 {
				continue
			}
			if rate.Known() {
				if targets[target] == nil {
					targets[target] = make(map[string]BulkRate)
				}
				targets[target][node] = rate
			}
			if prior, ok := priors[node]; !ok {
				priors[node] = rate
			} else {
				totalSamples := prior.Samples + rate.Samples
				if rate.At(now) > prior.At(now) {
					prior = rate
				}
				prior.Samples = totalSamples
				priors[node] = prior
			}
		}
	}
	return targets, priors
}

// SlowNodes returns the nodes whose known rate is below the configured minimum, or with
// relative set, below 30% of the best known rate among them.
func SlowNodes(rates map[string]float64, minKBs float64, relative bool) map[string]bool {
	floor := minKBs
	if relative {
		var best float64
		for _, rate := range rates {
			best = math.Max(best, rate)
		}
		floor = math.Max(floor, 0.3*best)
	}
	if floor <= 0 {
		return nil
	}
	slow := make(map[string]bool)
	for node, rate := range rates {
		if rate < floor {
			slow[node] = true
		}
	}
	return slow
}

// DelayWeight maps a test delay (ms) relative to the tier's minimum delay to a descending
// score in [0, 1] for cold-start spreading. When minDelay is 0xffff (no node has been tested
// yet), every node scores 1.0 so targets spread across all usable nodes; when some nodes are
// tested, untested (0xffff) nodes score 0 so they stay behind tested ones.
func DelayWeight(delay, minDelay uint16) float64 {
	const untestedDelay uint16 = 0xffff
	if minDelay == untestedDelay {
		return 1.0
	}
	if delay == untestedDelay {
		return 0
	}
	if delay <= minDelay {
		return 1.0
	}
	return math.Exp(-float64(delay-minDelay) / 1000.0)
}

// SpreadCandidates reorders, in place, the nodes within the tolerance of the top weight by
// rendezvous hashing: a target keeps landing on the same node, targets spread over the tier.
// candidates must be in descending weight order; nodes below AllowedWeight never join the tier.
func SpreadCandidates(target string, candidates []NodeWithWeight, tolerance int) {
	if tolerance <= 0 || len(candidates) < 2 || candidates[0].Weight < AllowedWeight {
		return
	}
	tierFloor := math.Max((1-float64(tolerance)/100)*candidates[0].Weight, AllowedWeight)
	tierEnd := 0
	for tierEnd < len(candidates) && candidates[tierEnd].Weight >= tierFloor {
		tierEnd++
	}
	tier := candidates[:tierEnd]
	scores := make(map[string]uint64, len(tier))
	for _, candidate := range tier {
		h := fnv.New64a()
		_, _ = h.Write([]byte(target))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(candidate.Node))
		scores[candidate.Node] = fmix64(h.Sum64())
	}
	sort.SliceStable(tier, func(i, j int) bool {
		return scores[tier[i].Node] > scores[tier[j].Node]
	})
}

// fmix64 is the murmur3 finalizer: node names differ in their last bytes, which plain
// FNV leaves in the low bits only.
func fmix64(x uint64) uint64 {
	x ^= x >> 33
	x *= 0xff51afd7ed558ccd
	x ^= x >> 33
	x *= 0xc4ceb9fe1a85ec53
	x ^= x >> 33
	return x
}
