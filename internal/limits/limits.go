// Package limits enforces per-session request caps and simple loop
// detection. All decisions are deterministic for a given clock.
package limits

import (
	"fmt"
	"sync"
	"time"
)

// Config holds the limits the prototype enforces.
type Config struct {
	PerMinute     int
	Total         int
	LoopWindow    time.Duration
	LoopThreshold int
	Now           func() time.Time // nil means time.Now
}

// Result explains a limit check. Rule is empty when the request may proceed.
type Result struct {
	OK     bool
	Rule   string
	Reason string
}

// Limiter tracks one session's requests. It is safe for concurrent use.
type Limiter struct {
	cfg    Config
	mu     sync.Mutex
	recent []time.Time            // request times within the last minute
	total  int                    // requests admitted this session
	seen   map[string][]time.Time // loop fingerprint -> times within the window
}

// maxFingerprints bounds loop-detection memory; expired entries are dropped
// once the map grows past it.
const maxFingerprints = 4096

// New returns a Limiter for cfg.
func New(cfg Config) *Limiter {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Limiter{cfg: cfg, seen: map[string][]time.Time{}}
}

// Admit records one request and reports whether it may proceed. fingerprint
// may be empty to skip loop detection (for example for CONNECT tunnels,
// whose contents the prototype cannot see).
//
// Blocked requests do not count toward the per-minute or total caps, so a
// blocked burst cannot keep the session locked out forever. A request that
// trips loop detection keeps its fingerprint blocked until the repeats fall
// out of the window; repeats made while blocked also count, so a tight loop
// stays blocked.
func (l *Limiter) Admit(fingerprint string) Result {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.cfg.Now()

	if l.cfg.Total > 0 && l.total >= l.cfg.Total {
		return Result{Rule: "max_total_requests", Reason: fmt.Sprintf("session reached its cap of %d requests", l.cfg.Total)}
	}

	cutoff := now.Add(-time.Minute)
	keep := l.recent[:0]
	for _, t := range l.recent {
		if t.After(cutoff) {
			keep = append(keep, t)
		}
	}
	l.recent = keep
	if l.cfg.PerMinute > 0 && len(l.recent) >= l.cfg.PerMinute {
		return Result{Rule: "max_requests_per_minute", Reason: fmt.Sprintf("more than %d requests in the last minute", l.cfg.PerMinute)}
	}

	if fingerprint != "" && l.cfg.LoopThreshold > 1 && l.cfg.LoopWindow > 0 {
		wcut := now.Add(-l.cfg.LoopWindow)
		times := l.seen[fingerprint][:0]
		for _, t := range l.seen[fingerprint] {
			if t.After(wcut) {
				times = append(times, t)
			}
		}
		times = append(times, now)
		l.seen[fingerprint] = times
		if len(times) >= l.cfg.LoopThreshold {
			return Result{Rule: "loop_repeat_threshold", Reason: fmt.Sprintf("the same request was repeated %d times within %s", len(times), l.cfg.LoopWindow)}
		}
		if len(l.seen) > maxFingerprints {
			for fp, ts := range l.seen {
				if len(ts) == 0 || !ts[len(ts)-1].After(wcut) {
					delete(l.seen, fp)
				}
			}
		}
	}

	l.recent = append(l.recent, now)
	l.total++
	return Result{OK: true}
}

// Total returns the number of requests admitted so far.
func (l *Limiter) Total() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.total
}
