package limits

import (
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }

func TestPerMinute(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	l := New(Config{PerMinute: 3, Now: c.now})
	for i := 0; i < 3; i++ {
		if r := l.Admit(""); !r.OK {
			t.Fatalf("request %d blocked: %+v", i, r)
		}
	}
	if r := l.Admit(""); r.OK || r.Rule != "max_requests_per_minute" {
		t.Fatalf("4th request in a minute should be blocked: %+v", r)
	}
	c.add(61 * time.Second)
	if r := l.Admit(""); !r.OK {
		t.Fatalf("after a minute the window should reopen: %+v", r)
	}
}

func TestTotal(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	l := New(Config{Total: 2, Now: c.now})
	l.Admit("")
	l.Admit("")
	c.add(time.Hour)
	if r := l.Admit(""); r.OK || r.Rule != "max_total_requests" {
		t.Fatalf("total cap must hold for the whole session: %+v", r)
	}
	if l.Total() != 2 {
		t.Fatalf("Total() = %d, want 2", l.Total())
	}
}

func TestLoopDetection(t *testing.T) {
	c := &clock{t: time.Unix(1_000_000, 0)}
	l := New(Config{LoopWindow: 10 * time.Second, LoopThreshold: 3, Now: c.now})
	if !l.Admit("a").OK || !l.Admit("a").OK {
		t.Fatal("first two repeats should pass")
	}
	if !l.Admit("b").OK {
		t.Fatal("a different request should pass")
	}
	if r := l.Admit("a"); r.OK || r.Rule != "loop_repeat_threshold" {
		t.Fatalf("3rd repeat should trip loop detection: %+v", r)
	}
	// A tight loop stays blocked: blocked repeats still count.
	c.add(5 * time.Second)
	if l.Admit("a").OK {
		t.Fatal("repeat while looping should stay blocked")
	}
	c.add(11 * time.Second)
	if r := l.Admit("a"); !r.OK {
		t.Fatalf("after the window passes the request may go again: %+v", r)
	}
	if l.Total() != 4 {
		t.Fatalf("blocked requests must not count toward the total, got %d", l.Total())
	}
}

func TestEmptyFingerprintSkipsLoopCheck(t *testing.T) {
	l := New(Config{LoopWindow: time.Minute, LoopThreshold: 2})
	for i := 0; i < 10; i++ {
		if !l.Admit("").OK {
			t.Fatal("tunnels (no fingerprint) are not loop-checked")
		}
	}
}
