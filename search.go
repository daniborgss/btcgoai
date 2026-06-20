package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash"
	"math/big"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"golang.org/x/crypto/ripemd160"
)

// lanesPerWorker is how many independent keys each worker advances in lockstep.
// A larger batch amortizes the single (expensive) field inversion over more
// keys via Montgomery's trick, at the cost of more memory per worker.
const lanesPerWorker = 1024

// generatorPoint returns the secp256k1 generator G as an affine (Z=1) point.
func generatorPoint() btcec.JacobianPoint {
	var one btcec.ModNScalar
	one.SetInt(1)
	var g btcec.JacobianPoint
	btcec.ScalarBaseMultNonConst(&one, &g)
	g.ToAffine()
	return g
}

// hash160er computes RIPEMD160(SHA256(compressedPubKey)) while reusing its
// hashers and buffers so the hot loop performs no per-key allocations.
type hash160er struct {
	sha    hash.Hash
	rmd    hash.Hash
	pubkey [33]byte
	shaSum [32]byte
	out    [20]byte
}

func newHash160er() *hash160er {
	return &hash160er{sha: sha256.New(), rmd: ripemd160.New()}
}

// compute returns the hash160 of the compressed public key (0x02/0x03 || x).
// x must be normalized. The returned slice is backed by the receiver and is
// only valid until the next call.
func (h *hash160er) compute(oddY bool, x *btcec.FieldVal) []byte {
	if oddY {
		h.pubkey[0] = 0x03
	} else {
		h.pubkey[0] = 0x02
	}
	x.PutBytesUnchecked(h.pubkey[1:])

	h.sha.Reset()
	h.sha.Write(h.pubkey[:])
	s := h.sha.Sum(h.shaSum[:0])

	h.rmd.Reset()
	h.rmd.Write(s)
	return h.rmd.Sum(h.out[:0])
}

// laneSet holds a batch of curve points kept in affine coordinates and advanced
// together. Each advance() step adds G to every point using affine point
// addition, batching the one expensive modular inversion across the whole set
// (Montgomery's trick) so the per-key cost is just a few field multiplications.
// Because points are already affine, forEachHash() needs no field math at all.
type laneSet struct {
	xs     []btcec.FieldVal // affine X, normalized
	ys     []btcec.FieldVal // affine Y, normalized
	den    []btcec.FieldVal // scratch: X_i - gx, then consumed by the inversion
	inv    []btcec.FieldVal // scratch: 1 / den_i
	prefix []btcec.FieldVal // scratch: running products for batch inversion
}

// newLaneSet seeds one point per base key with a full scalar multiplication,
// stored in affine coordinates. This is the only place full scalar mults
// happen; everything after is incremental affine addition.
func newLaneSet(baseKeys []*big.Int) *laneSet {
	n := len(baseKeys)
	ls := &laneSet{
		xs:     make([]btcec.FieldVal, n),
		ys:     make([]btcec.FieldVal, n),
		den:    make([]btcec.FieldVal, n),
		inv:    make([]btcec.FieldVal, n),
		prefix: make([]btcec.FieldVal, n),
	}
	var k btcec.ModNScalar
	var p btcec.JacobianPoint
	for j, key := range baseKeys {
		k.SetByteSlice(padPrivateKey(key.Bytes(), 32))
		btcec.ScalarBaseMultNonConst(&k, &p)
		p.ToAffine()
		ls.xs[j].Set(&p.X)
		ls.xs[j].Normalize()
		ls.ys[j].Set(&p.Y)
		ls.ys[j].Normalize()
	}
	return ls
}

// newConsecutiveLaneSet seeds n points at base, base+1, ..., base+n-1.
// After tick advance() steps every key in [base, base+n-1+tick] is covered,
// so the worker's progress can be recorded as a single contiguous interval.
func newConsecutiveLaneSet(base *big.Int, n int) *laneSet {
	keys := make([]*big.Int, n)
	for i := range keys {
		keys[i] = new(big.Int).Add(base, big.NewInt(int64(i)))
	}
	return newLaneSet(keys)
}

// forEachHash invokes fn with each lane's hash160. The points are already in
// affine coordinates, so this only hashes — no field arithmetic. It stops early
// and returns true if fn returns true.
func (ls *laneSet) forEachHash(h *hash160er, fn func(lane int, h160 []byte) bool) bool {
	for j := range ls.xs {
		if fn(j, h.compute(ls.ys[j].IsOdd(), &ls.xs[j])) {
			return true
		}
	}
	return false
}

// advance adds the (affine) generator g to every point in the batch. It uses
// the affine addition formula, whose only expensive step — inverting the
// x-difference denominator — is amortized over the whole batch with a single
// field inversion via Montgomery's trick.
func (ls *laneSet) advance(g *btcec.JacobianPoint) {
	n := len(ls.xs)

	var gx, gy, neggx, neggy btcec.FieldVal
	gx.Set(&g.X)
	gx.Normalize()
	gy.Set(&g.Y)
	gy.Normalize()
	neggx.NegateVal(&gx, 1)
	neggy.NegateVal(&gy, 1)

	// Forward pass: den[j] = X_j - gx; prefix[j] = product of den[0..j-1];
	// acc accumulates the product of all (non-zero) denominators. A zero
	// denominator means this lane sits exactly on ±G (probability ~2^-256);
	// it's skipped here and handled by the slow path below.
	var acc btcec.FieldVal
	acc.SetInt(1)
	for j := 0; j < n; j++ {
		ls.den[j].Add2(&ls.xs[j], &neggx)
		ls.den[j].Normalize()
		ls.prefix[j].Set(&acc)
		if ls.den[j].IsZero() {
			continue
		}
		acc.Mul(&ls.den[j])
	}

	// One inversion for the whole batch: acc = 1 / product(den).
	acc.Inverse()

	// Backward pass: recover each individual inv[j] = 1 / den[j].
	for j := n - 1; j >= 0; j-- {
		if ls.den[j].IsZero() {
			continue
		}
		ls.inv[j].Mul2(&acc, &ls.prefix[j])
		acc.Mul(&ls.den[j])
	}

	// Per lane: (x', y') = P_j + G via the affine slope formula.
	//   lambda = (y_j - gy) / (x_j - gx)
	//   x'     = lambda^2 - x_j - gx
	//   y'     = lambda*(x_j - x') - y_j
	var num, lambda, lambda2, t, negx, newx, newy btcec.FieldVal
	for j := 0; j < n; j++ {
		if ls.den[j].IsZero() {
			ls.advanceDegenerate(j, g)
			continue
		}

		num.Add2(&ls.ys[j], &neggy)       // y_j - gy
		lambda.Mul2(&num, &ls.inv[j])     // lambda
		lambda2.SquareVal(&lambda)        // lambda^2

		negx.NegateVal(&ls.xs[j], 1)      // -x_j
		newx.Set(&lambda2)
		newx.Add(&negx).Add(&neggx)       // lambda^2 - x_j - gx
		newx.Normalize()

		t.NegateVal(&newx, 1)             // -x'
		t.Add(&ls.xs[j])                  // x_j - x'
		newy.Mul2(&lambda, &t)            // lambda*(x_j - x')
		t.NegateVal(&ls.ys[j], 1)         // -y_j
		newy.Add(&t)                      // - y_j
		newy.Normalize()

		ls.xs[j].Set(&newx)
		ls.ys[j].Set(&newy)
	}
}

// advanceDegenerate handles the astronomically unlikely lane that lands exactly
// on +G or -G (a zero x-difference, where the affine slope formula divides by
// zero) by falling back to the library's general Jacobian addition.
func (ls *laneSet) advanceDegenerate(j int, g *btcec.JacobianPoint) {
	var p, r btcec.JacobianPoint
	p.X.Set(&ls.xs[j])
	p.Y.Set(&ls.ys[j])
	p.Z.SetInt(1)
	btcec.AddNonConst(&p, g, &r)
	if r.Z.IsZero() {
		// P == -G: the sum is the point at infinity. Reseed this lane to G so
		// it keeps producing valid hashes (continuity is irrelevant at 2^-256).
		ls.xs[j].Set(&g.X)
		ls.xs[j].Normalize()
		ls.ys[j].Set(&g.Y)
		ls.ys[j].Normalize()
		return
	}
	r.ToAffine()
	ls.xs[j].Set(&r.X)
	ls.xs[j].Normalize()
	ls.ys[j].Set(&r.Y)
	ls.ys[j].Normalize()
}

// searchForPrivateKey searches for a private key whose compressed public key
// hashes to targetHash160, within [minKey, maxKey], using one goroutine per CPU
// core. Each worker walks a contiguous slice of the range from a shared random
// offset, advancing a batch of lanes with incremental point addition.
//
// excluded lists intervals already searched in previous runs; new random start
// points are drawn only from the complement. stopCh, when closed, triggers a
// graceful stop so progress can be saved.
//
// Returns the intervals actually searched in this run.
func searchForPrivateKey(minKey, maxKey *big.Int, targetHash160 []byte, excluded []Interval, stopCh <-chan struct{}) []Interval {
	numWorkers := runtime.NumCPU()
	if numWorkers < 1 {
		numWorkers = 1
	}

	// Inclusive count of keys in the range.
	rangeLen := new(big.Int).Sub(maxKey, minKey)
	rangeLen.Add(rangeLen, big.NewInt(1))

	// Shrink the batch (then the worker count) so we never have more lanes than
	// keys in the range (only relevant for tiny puzzle ranges).
	lanes := lanesPerWorker
	totalLanes := func(l, w int) *big.Int {
		return new(big.Int).Mul(big.NewInt(int64(w)), big.NewInt(int64(l)))
	}
	for lanes > 1 && totalLanes(lanes, numWorkers).Cmp(rangeLen) > 0 {
		lanes /= 2
	}
	for numWorkers > 1 && totalLanes(lanes, numWorkers).Cmp(rangeLen) > 0 {
		numWorkers--
	}
	// Compute which sub-intervals of [minKey, maxKey] haven't been searched yet,
	// then draw each worker's base key from those free regions only.
	excBig := toBigIvs(excluded)
	excMerged := mergeIntervals(excBig)
	free := freeIntervals(excMerged, minKey, maxKey)
	if len(free) == 0 {
		fmt.Printf("%sEntire range already searched — ignoring previous progress and searching from scratch.%s\n", ColorYellow, ColorReset)
		free = []bigIv{{new(big.Int).Set(minKey), new(big.Int).Set(maxKey)}}
	}

	// maxBase ensures the consecutive block [base, base+lanes-1] fits within range.
	maxBase := new(big.Int).Sub(maxKey, big.NewInt(int64(lanes-1)))
	if maxBase.Cmp(minKey) < 0 {
		maxBase.Set(minKey)
	}

	bases := make([]*big.Int, numWorkers)
	for i := range bases {
		key := randomKeyFromFree(free)
		if key == nil {
			off, err := rand.Int(rand.Reader, rangeLen)
			if err != nil {
				off = big.NewInt(0)
			}
			key = new(big.Int).Add(off, minKey)
		}
		if key.Cmp(maxBase) > 0 {
			key.Set(maxBase)
		}
		bases[i] = key
	}

	// maxTickWithinRange reports how many forward steps a lane may take before
	// leaving the range, or -1 when that exceeds int64 (i.e. effectively
	// unbounded for any real run — the normal case for large puzzle ranges).
	maxTickWithinRange := func(base *big.Int) int64 {
		d := new(big.Int).Sub(maxKey, base)
		if d.IsInt64() {
			return d.Int64()
		}
		return -1
	}

	fmt.Printf("%sStarting key search with %d workers x %d lanes...%s\n", ColorBlue, numWorkers, lanes, ColorReset)
	firstLaneBase := bases[0]
	fmt.Printf("%sRandom start point (worker 0, lane 0): %s%s%s\n", ColorCyan, ColorBoldCyan, hex.EncodeToString(firstLaneBase.Bytes()), ColorReset)

	// Coordination state.
	var (
		found    atomic.Bool
		stopFlag atomic.Bool // set when stopCh is closed
		resultMu sync.Mutex
		foundKey []byte
		foundH   []byte
		wg       sync.WaitGroup
		closeOnce sync.Once
		doneCh    = make(chan struct{})
	)
	var totalIter int64

	// workerTicks[w] tracks the last tick reached by worker w, used to record
	// covered intervals when the search stops.
	workerTicks := make([]*atomic.Int64, numWorkers)
	for i := range workerTicks {
		workerTicks[i] = new(atomic.Int64)
	}

	signalDone := func() { closeOnce.Do(func() { close(doneCh) }) }

	// Bridge the external stop signal into stopFlag so workers notice it.
	go func() {
		select {
		case <-stopCh:
			stopFlag.Store(true)
			signalDone()
		case <-doneCh:
		}
	}()

	startTime := time.Now()

	// Progress reporter.
	go func() {
		for !found.Load() && !stopFlag.Load() {
			time.Sleep(10 * time.Second)
			if found.Load() || stopFlag.Load() {
				return
			}
			it := atomic.LoadInt64(&totalIter)
			kps := float64(it) / time.Since(startTime).Seconds()
			lastKey := new(big.Int).Add(firstLaneBase, big.NewInt(workerTicks[0].Load()))
			fmt.Printf("%sChecked %d keys (%.2f keys/sec) - Last key: %s%s\n",
				ColorCyan, it, kps, hex.EncodeToString(lastKey.Bytes()), ColorReset)
		}
	}()

	// Workers.
	for w := 0; w < numWorkers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()

			base := bases[w]
			mt := maxTickWithinRange(base)
			unbounded := mt < 0

			ls := newConsecutiveLaneSet(base, lanes)
			h := newHash160er()
			g := generatorPoint()

			for tick := int64(0); ; tick++ {
				if found.Load() || stopFlag.Load() {
					return
				}

				matched := ls.forEachHash(h, func(lane int, h160 []byte) bool {
					if !bytes.Equal(h160, targetHash160) {
						return false
					}
					keyVal := new(big.Int).Add(base, big.NewInt(int64(lane)+tick))
					if keyVal.Cmp(maxKey) > 0 {
						return false
					}
					resultMu.Lock()
					if !found.Load() {
						found.Store(true)
						foundKey = padPrivateKey(keyVal.Bytes(), 32)
						foundH = append([]byte(nil), h160...)
					}
					resultMu.Unlock()
					signalDone()
					return true
				})

				atomic.AddInt64(&totalIter, int64(lanes))
				workerTicks[w].Store(tick)
				if matched {
					return
				}

				// Stop once all lanes have walked past maxKey. Only reachable for
				// small ranges; large puzzle ranges run until a match is found.
				if !unbounded && tick >= mt {
					return
				}
				ls.advance(&g)
			}
		}(w)
	}

	// Signal completion when all workers exit without a match.
	go func() {
		wg.Wait()
		signalDone()
	}()

	<-doneCh
	wg.Wait() // ensure all workers have stored their final tick before we read them

	// Build the list of key intervals covered in this run (one per worker).
	covered := make([]Interval, 0, numWorkers)
	for w := 0; w < numWorkers; w++ {
		tick := workerTicks[w].Load()
		base := bases[w]
		end := new(big.Int).Add(base, big.NewInt(int64(lanes-1)+tick))
		if end.Cmp(maxKey) > 0 {
			end = new(big.Int).Set(maxKey)
		}
		covered = append(covered, toInterval(base, end))
	}

	// Report results.
	resultMu.Lock()
	defer resultMu.Unlock()
	if found.Load() {
		privateKeyHex := hex.EncodeToString(foundKey)
		hash160Hex := hex.EncodeToString(foundH)
		fmt.Printf("\n%sMATCH FOUND!%s\n", ColorBoldGreen, ColorReset)
		fmt.Printf("%sPrivate Key: %s%s%s\n", ColorGreen, ColorBoldGreen, privateKeyHex, ColorReset)
		fmt.Printf("%sHash160: %s%s%s\n", ColorGreen, ColorBoldGreen, hash160Hex, ColorReset)

		filename := "found_key_" + hash160Hex[:8] + ".txt"
		content := fmt.Sprintf("Private Key: %s\nHash160: %s\nFound at: %s", privateKeyHex, hash160Hex, time.Now().Format(time.RFC3339))
		if err := os.WriteFile(filename, []byte(content), 0600); err != nil {
			fmt.Printf("%sError writing key to file: %s%s\n", ColorRed, err, ColorReset)
		} else {
			fmt.Printf("%sPrivate key saved to file: %s%s%s\n", ColorGreen, ColorBoldGreen, filename, ColorReset)
		}
	} else if stopFlag.Load() {
		fmt.Printf("\n%sSearch interrupted after %d keys.%s\n", ColorYellow, atomic.LoadInt64(&totalIter), ColorReset)
	} else {
		fmt.Printf("\n%sNo match found after checking approximately %d keys.%s\n", ColorYellow, atomic.LoadInt64(&totalIter), ColorReset)
	}

	return covered
}
