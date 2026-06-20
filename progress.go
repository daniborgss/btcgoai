package main

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"sort"
)

// Interval is a closed [Start, End] range of private keys, stored as 64-char hex.
type Interval struct {
	Start string `json:"start"`
	End   string `json:"end"`
}

// ProgressData tracks which key intervals have already been searched for a wallet.
type ProgressData struct {
	Wallet   int        `json:"wallet"`
	Searched []Interval `json:"searched"`
}

func progressFilePath(walletNum int) string {
	return fmt.Sprintf("data/progress_%d.json", walletNum)
}

func loadProgress(walletNum int) *ProgressData {
	data, err := os.ReadFile(progressFilePath(walletNum))
	if err != nil {
		return &ProgressData{Wallet: walletNum}
	}
	var p ProgressData
	if err := json.Unmarshal(data, &p); err != nil {
		return &ProgressData{Wallet: walletNum}
	}
	return &p
}

func saveProgress(p *ProgressData) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(progressFilePath(p.Wallet), data, 0644)
}

// appendAndMerge adds newOnes to existing, sorts, and merges overlapping intervals.
func appendAndMerge(existing, newOnes []Interval) []Interval {
	all := toBigIvs(append(existing, newOnes...))
	merged := mergeIntervals(all)
	result := make([]Interval, len(merged))
	for i, iv := range merged {
		result[i] = toInterval(iv.s, iv.e)
	}
	return result
}

// bigIv is an interval with arbitrary-precision endpoints.
type bigIv struct {
	s, e *big.Int
}

func parseBigIv(iv Interval) bigIv {
	s, ok1 := new(big.Int).SetString(iv.Start, 16)
	e, ok2 := new(big.Int).SetString(iv.End, 16)
	if !ok1 {
		s = new(big.Int)
	}
	if !ok2 {
		e = new(big.Int)
	}
	return bigIv{s, e}
}

func toBigIvs(ivs []Interval) []bigIv {
	result := make([]bigIv, len(ivs))
	for i, iv := range ivs {
		result[i] = parseBigIv(iv)
	}
	return result
}

func toInterval(s, e *big.Int) Interval {
	return Interval{
		Start: fmt.Sprintf("%064x", s),
		End:   fmt.Sprintf("%064x", e),
	}
}

// mergeIntervals sorts and merges overlapping/adjacent intervals.
func mergeIntervals(ivs []bigIv) []bigIv {
	if len(ivs) == 0 {
		return nil
	}
	sort.Slice(ivs, func(i, j int) bool {
		return ivs[i].s.Cmp(ivs[j].s) < 0
	})
	m := []bigIv{{new(big.Int).Set(ivs[0].s), new(big.Int).Set(ivs[0].e)}}
	for _, iv := range ivs[1:] {
		last := &m[len(m)-1]
		ep1 := new(big.Int).Add(last.e, big.NewInt(1))
		if iv.s.Cmp(ep1) <= 0 {
			if iv.e.Cmp(last.e) > 0 {
				last.e.Set(iv.e)
			}
		} else {
			m = append(m, bigIv{new(big.Int).Set(iv.s), new(big.Int).Set(iv.e)})
		}
	}
	return m
}

// freeIntervals returns the sub-intervals of [min, max] not covered by merged.
func freeIntervals(merged []bigIv, min, max *big.Int) []bigIv {
	var free []bigIv
	cur := new(big.Int).Set(min)
	for _, iv := range merged {
		if iv.e.Cmp(min) < 0 {
			continue
		}
		if iv.s.Cmp(max) > 0 {
			break
		}
		if iv.s.Cmp(cur) > 0 {
			free = append(free, bigIv{new(big.Int).Set(cur), new(big.Int).Sub(iv.s, big.NewInt(1))})
		}
		next := new(big.Int).Add(iv.e, big.NewInt(1))
		if next.Cmp(cur) > 0 {
			cur.Set(next)
		}
	}
	if cur.Cmp(max) <= 0 {
		free = append(free, bigIv{new(big.Int).Set(cur), new(big.Int).Set(max)})
	}
	return free
}

// randomKeyFromFree picks a uniformly random key from the union of free intervals.
// Returns nil if free is empty.
func randomKeyFromFree(free []bigIv) *big.Int {
	if len(free) == 0 {
		return nil
	}
	total := new(big.Int)
	sizes := make([]*big.Int, len(free))
	for i, iv := range free {
		sz := new(big.Int).Sub(iv.e, iv.s)
		sz.Add(sz, big.NewInt(1))
		sizes[i] = sz
		total.Add(total, sz)
	}
	off, err := rand.Int(rand.Reader, total)
	if err != nil {
		return nil
	}
	for i, sz := range sizes {
		if off.Cmp(sz) < 0 {
			return new(big.Int).Add(free[i].s, off)
		}
		off.Sub(off, sz)
	}
	return nil
}
