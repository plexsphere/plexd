package screen

import "time"

const (
	// minInterval and maxInterval bound the time between two frames: about 30
	// a second, and 5.
	minInterval = 33 * time.Millisecond
	maxInterval = 200 * time.Millisecond
	// pacerPeriod is the time between two readings of the CPU time.
	pacerPeriod = 2 * time.Second
	// The agent may use one core. Between minCores and maxCores the interval
	// stays, so it does not swing, and a new one aims at the middle.
	maxCores = 1.0
	minCores = 0.8
	aimCores = (maxCores + minCores) / 2
)

// pacer holds the time between two frames so that the process stays within one
// core. It is asked after each frame and sets no timer, so nothing wakes up
// while the screen does not change.
type pacer struct {
	now func() time.Time
	// cpu returns the CPU time the process used so far.
	cpu func() (time.Duration, error)

	interval time.Duration
	readAt   time.Time
	readCPU  time.Duration
}

func newPacer(now func() time.Time, cpu func() (time.Duration, error)) *pacer {
	p := &pacer{now: now, cpu: cpu, interval: minInterval, readAt: now()}
	p.readCPU, _ = cpu()
	return p
}

// update returns the interval that holds from now on. The cost of a stream is
// mostly a cost per frame, so the interval that brings the process to aimCores
// follows from what it used at the present one. A process whose CPU time cannot
// be read keeps its interval.
func (p *pacer) update() time.Duration {
	now := p.now()
	elapsed := now.Sub(p.readAt)
	if elapsed < pacerPeriod {
		return p.interval
	}
	used, err := p.cpu()
	if err != nil {
		return p.interval
	}
	cores := float64(used-p.readCPU) / float64(elapsed)
	p.readAt, p.readCPU = now, used
	if cores > maxCores || cores < minCores {
		next := time.Duration(float64(p.interval) * cores / aimCores).Round(time.Millisecond)
		p.interval = min(max(next, minInterval), maxInterval)
	}
	return p.interval
}
