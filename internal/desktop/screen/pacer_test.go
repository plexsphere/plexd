package screen

import (
	"errors"
	"testing"
	"time"
)

// fakeProcess is a process that shows frames one after another, with a clock
// and a CPU time of its own.
type fakeProcess struct {
	now time.Time
	cpu time.Duration
	err error
}

func newFakeProcess() *fakeProcess {
	return &fakeProcess{now: time.Unix(1_800_000_000, 0), cpu: 7 * time.Second}
}

func (f *fakeProcess) pacer() *pacer {
	return newPacer(func() time.Time { return f.now }, func() (time.Duration, error) { return f.cpu, f.err })
}

// show lets frames pass for d, each of which costs perFrame, one per interval
// of p. It returns the intervals p went through.
func (f *fakeProcess) show(t *testing.T, p *pacer, d, perFrame time.Duration) []time.Duration {
	t.Helper()
	var seen []time.Duration
	for end := f.now.Add(d); f.now.Before(end); {
		interval := p.update()
		if interval < minInterval || interval > maxInterval {
			t.Fatalf("interval %v is outside %v to %v", interval, minInterval, maxInterval)
		}
		if len(seen) == 0 || seen[len(seen)-1] != interval {
			seen = append(seen, interval)
		}
		f.now = f.now.Add(interval)
		f.cpu += perFrame
	}
	return seen
}

func TestPacer(t *testing.T) {
	t.Run("a cheap screen stays at the shortest interval", func(t *testing.T) {
		f := newFakeProcess()
		if seen := f.show(t, f.pacer(), 20*time.Second, 10*time.Millisecond); len(seen) != 1 || seen[0] != minInterval {
			t.Errorf("intervals = %v, want %v only", seen, minInterval)
		}
	})

	t.Run("lengthens above one core and settles below it", func(t *testing.T) {
		f := newFakeProcess()
		p := f.pacer()
		f.show(t, p, 10*time.Second, 50*time.Millisecond)
		settled := p.interval
		if settled <= minInterval {
			t.Fatalf("interval = %v after 10 s at 1.5 cores, want it longer than %v", settled, minInterval)
		}
		if cores := float64(50*time.Millisecond) / float64(settled); cores > maxCores || cores < minCores {
			t.Errorf("the process settles at %.2f cores with %v, want %.1f to %.1f", cores, settled, minCores, maxCores)
		}
		if seen := f.show(t, p, 20*time.Second, 50*time.Millisecond); len(seen) != 1 {
			t.Errorf("the interval keeps changing on a steady load: %v", seen)
		}
	})

	t.Run("shortens again", func(t *testing.T) {
		f := newFakeProcess()
		p := f.pacer()
		f.show(t, p, 10*time.Second, 50*time.Millisecond)
		f.show(t, p, 10*time.Second, 5*time.Millisecond)
		if p.interval != minInterval {
			t.Errorf("interval = %v after the load is gone, want %v", p.interval, minInterval)
		}
	})

	t.Run("never passes the longest interval", func(t *testing.T) {
		f := newFakeProcess()
		p := f.pacer()
		f.show(t, p, 20*time.Second, time.Second)
		if p.interval != maxInterval {
			t.Errorf("interval = %v with a second of work per frame, want %v", p.interval, maxInterval)
		}
	})

	t.Run("reads the CPU time once in two seconds", func(t *testing.T) {
		f := newFakeProcess()
		reads := 0
		p := newPacer(func() time.Time { return f.now }, func() (time.Duration, error) { reads++; return f.cpu, nil })
		f.cpu += 10 * time.Second
		f.now = f.now.Add(pacerPeriod - time.Millisecond)
		if got := p.update(); got != minInterval || reads != 1 {
			t.Errorf("before the period passed: interval = %v after %d readings, want %v after 1", got, reads, minInterval)
		}
		f.now = f.now.Add(time.Millisecond)
		if got := p.update(); got <= minInterval || reads != 2 {
			t.Errorf("after the period: interval = %v after %d readings, want a longer one after 2", got, reads)
		}
	})

	t.Run("keeps the interval when the CPU time is unknown", func(t *testing.T) {
		f := newFakeProcess()
		p := f.pacer()
		f.show(t, p, 10*time.Second, 50*time.Millisecond)
		before := p.interval
		f.err = errors.New("no such reading")
		if seen := f.show(t, p, 10*time.Second, time.Second); len(seen) != 1 || seen[0] != before {
			t.Errorf("intervals = %v, want %v only", seen, before)
		}
	})
}

func TestProcessReadings(t *testing.T) {
	before, err := processCPU()
	if err != nil {
		t.Fatal(err)
	}
	start := monotonicTime()
	img := noise(320, 240)
	e := newTestEncoder(t)
	for range 10 {
		mustEncode(t, e, img, true)
	}
	if after, err := processCPU(); err != nil || after <= before {
		t.Errorf("CPU time went from %v to %v (%v), want more after some work", before, after, err)
	}
	if end := monotonicTime(); end <= start {
		t.Errorf("the monotonic clock went from %v to %v", start, end)
	}
}
