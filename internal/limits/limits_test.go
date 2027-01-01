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

func FuzzLimiter(f *testing.F) {
	f.Add([]byte{3, 0, 0, 0, 1, 1})
	f.Add([]byte{0, 5, 3, 4, 1, 2})
	f.Add([]byte{1, 2, 0, 4, 1, 1, 1, 1, 2, 2})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		at := func(i int) byte {
			if i < len(data) {
				return data[i]
			}
			return 0
		}
		c := &clock{t: time.Unix(1_000_000, 0)}
		cfg := Config{
			PerMinute:     int(at(0)%4) + 1,
			Total:         int(at(1)%6) + 1,
			LoopThreshold: int(at(2)%4) + 2,
			LoopWindow:    time.Duration(int(at(3)%5)+1) * time.Second,
			Now:           c.now,
		}
		l := New(cfg)
		type model struct {
			total  int
			recent []time.Time
			seen   map[string][]time.Time
		}
		m := model{seen: map[string][]time.Time{}}
		fprints := []string{"", "a", "b", "c"}

		ops := data
		if len(ops) > 4 {
			ops = ops[4:]
		} else {
			ops = nil
		}
		if len(ops) > 64 {
			ops = ops[:64]
		}
		for step, b := range ops {
			c.add(time.Duration((b>>4)%4) * time.Second)
			fp := fprints[b&3]
			now := c.now()

			expectedRule := ""
			if m.total >= cfg.Total {
				expectedRule = "max_total_requests"
			} else {
				cutoff := now.Add(-time.Minute)
				kept := make([]time.Time, 0, len(m.recent))
				for _, ts := range m.recent {
					if ts.After(cutoff) {
						kept = append(kept, ts)
					}
				}
				m.recent = kept
				if len(m.recent) >= cfg.PerMinute {
					expectedRule = "max_requests_per_minute"
				} else if fp != "" && cfg.LoopThreshold > 1 && cfg.LoopWindow > 0 {
					wcut := now.Add(-cfg.LoopWindow)
					kept := make([]time.Time, 0, len(m.seen[fp])+1)
					for _, ts := range m.seen[fp] {
						if ts.After(wcut) {
							kept = append(kept, ts)
						}
					}
					kept = append(kept, now)
					m.seen[fp] = kept
					if len(kept) >= cfg.LoopThreshold {
						expectedRule = "loop_repeat_threshold"
					}
				}
				if expectedRule == "" {
					m.recent = append(m.recent, now)
					m.total++
				}
			}

			r := l.Admit(fp)
			if (r.Rule == "") != r.OK || r.Rule != expectedRule {
				t.Fatalf("step %d Admit(%q) = %+v, want rule %q", step, fp, r, expectedRule)
			}
			if !r.OK && r.Reason == "" {
				t.Fatalf("step %d denial missing reason: %+v", step, r)
			}
			if l.Total() != m.total {
				t.Fatalf("step %d Total() = %d, want %d", step, l.Total(), m.total)
			}
			if l.Total() > cfg.Total {
				t.Fatalf("step %d total %d exceeds cap %d", step, l.Total(), cfg.Total)
			}
			if len(m.recent) > cfg.PerMinute {
				t.Fatalf("step %d recent %d exceeds per-minute cap %d", step, len(m.recent), cfg.PerMinute)
			}
		}

		// A loop on one fingerprint must not block a different fingerprint.
		c2 := &clock{t: time.Unix(2_000_000, 0)}
		l2 := New(Config{
			Total: 10, PerMinute: 10,
			LoopWindow: time.Minute, LoopThreshold: 3, Now: c2.now,
		})
		fa := "a:" + string(data)
		fb := "b:" + string(data)
		if !l2.Admit(fa).OK || !l2.Admit(fa).OK || !l2.Admit(fb).OK {
			t.Fatal("requests below loop threshold were blocked")
		}
		if r := l2.Admit(fa); r.OK || r.Rule != "loop_repeat_threshold" {
			t.Fatalf("looping fingerprint was not blocked: %+v", r)
		}
		if r := l2.Admit(fb); !r.OK {
			t.Fatalf("distinct fingerprint falsely blocked: %+v", r)
		}
	})
}
