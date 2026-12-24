// Package stats holds the small set of robust estimators the probe relies on.
//
// Network latency distributions are heavy-tailed and full of one-off outliers,
// so means are misleading. Everything here is median/MAD based unless noted.
package stats

import "sort"

// Sorted returns a copy of v sorted ascending.
func Sorted(v []float64) []float64 {
	out := make([]float64, len(v))
	copy(out, v)
	sort.Float64s(out)
	return out
}

// Percentile returns the p-th percentile (0..1) of an already-sorted slice.
// It uses linear interpolation between ranks. Returns 0 for empty input.
func Percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	if len(sorted) == 1 {
		return sorted[0]
	}
	if p <= 0 {
		return sorted[0]
	}
	if p >= 1 {
		return sorted[len(sorted)-1]
	}
	pos := p * float64(len(sorted)-1)
	lo := int(pos)
	hi := lo + 1
	if hi >= len(sorted) {
		return sorted[len(sorted)-1]
	}
	frac := pos - float64(lo)
	return sorted[lo] + frac*(sorted[hi]-sorted[lo])
}

// Median returns the median of an unsorted slice, or 0 when empty.
func Median(v []float64) float64 {
	return Percentile(Sorted(v), 0.5)
}

// MAD returns the median absolute deviation from the median. It is a robust
// stand-in for standard deviation that one huge sample cannot distort.
func MAD(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	m := Median(v)
	dev := make([]float64, len(v))
	for i, x := range v {
		d := x - m
		if d < 0 {
			d = -d
		}
		dev[i] = d
	}
	return Median(dev)
}

// Mean returns the arithmetic mean, used only for jitter reporting.
func Mean(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	var sum float64
	for _, x := range v {
		sum += x
	}
	return sum / float64(len(v))
}

// Jitter returns the mean absolute difference between consecutive samples,
// the standard packet-delay-variation measure (RFC 3550 style IPDV).
// Losses (-1) should be excluded by the caller.
func Jitter(consecutive []float64) float64 {
	if len(consecutive) < 2 {
		return 0
	}
	var sum float64
	for i := 1; i < len(consecutive); i++ {
		d := consecutive[i] - consecutive[i-1]
		if d < 0 {
			d = -d
		}
		sum += d
	}
	return sum / float64(len(consecutive)-1)
}
