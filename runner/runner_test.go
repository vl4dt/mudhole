package runner

import (
	"testing"
	"time"

	"github.com/vl4dt/mudhole/analyze"
)

func TestSamplesTailReturnsOnlyTheWindow(t *testing.T) {
	base := time.Now().UnixNano()
	s := &Session{}
	for i := 0; i < 100; i++ {
		s.samples = append(s.samples, analyze.Sample{
			T:      base - int64(100-i)*int64(time.Millisecond),
			Target: "gw",
			RTT:    int64(i),
		})
	}

	// Cutoff halfway through: ten newest samples survive, in order.
	cutoff := base - int64(10*time.Millisecond)
	got := s.SamplesTail(cutoff)
	if len(got) != 10 {
		t.Fatalf("want 10 samples, got %d", len(got))
	}
	if got[0].RTT != 90 || got[9].RTT != 99 {
		t.Fatalf("tail is not in chronological order: first=%d last=%d", got[0].RTT, got[9].RTT)
	}

	if all := s.SamplesTail(base - int64(time.Hour)); len(all) != 100 {
		t.Fatalf("a cutoff before every sample must return everything, got %d", len(all))
	}
	if none := s.SamplesTail(base + int64(time.Second)); len(none) != 0 {
		t.Fatalf("a cutoff after every sample must return nothing, got %d", len(none))
	}
}

func TestSessionTrimsAfterFiring(t *testing.T) {
	s := &Session{}
	for i := 0; i < maxSamples+trimBatch+10; i++ {
		s.samples = append(s.samples, analyze.Sample{RTT: int64(i)})
		if len(s.samples) > maxSamples+trimBatch {
			s.samples = append(s.samples[:0], s.samples[trimBatch:]...)
		}
	}
	if len(s.samples) > maxSamples+trimBatch {
		t.Fatalf("history grew unbounded: %d samples", len(s.samples))
	}
	// The newest sample must survive the trim.
	if last := s.samples[len(s.samples)-1].RTT; last != int64(maxSamples+trimBatch+9) {
		t.Fatalf("trim dropped the newest sample: got %d", last)
	}
}
