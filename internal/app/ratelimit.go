package app

import (
	"math"
	"sync"
	"time"
)

func epochNow() float64 { return float64(nowFunc().UnixNano()) / 1e9 }

// pyRound mirrors Python's round() (banker's rounding) to int.
func pyRound(x float64) int { return int(math.RoundToEven(x)) }

// Verdict mirrors ratelimit.Verdict.
type Verdict struct {
	OK            bool
	Remaining     int
	RetryAfterSec int
}

// SlidingWindow mirrors limits' MovingWindowRateLimiter over MemoryStorage.
type SlidingWindow struct {
	mu     sync.Mutex
	amount int
	expiry float64
	events map[string][]float64 // newest first
}

// NewSlidingWindow mirrors SlidingWindow(window_ms, max_).
func NewSlidingWindow(windowMS int64, max int) *SlidingWindow {
	seconds := pyRound(float64(windowMS) / 1000)
	if seconds < 1 {
		seconds = 1
	}
	return &SlidingWindow{amount: max, expiry: float64(seconds), events: map[string][]float64{}}
}

func (w *SlidingWindow) stats(key string, now float64) (float64, int) {
	acquired := 0
	start := now
	list := w.events[key]
	for _, t := range list {
		if t >= now-w.expiry {
			acquired++
		}
	}
	for i := len(list) - 1; i >= 0; i-- {
		if list[i] >= now-w.expiry {
			start = list[i]
			break
		}
	}
	return start + w.expiry, w.amount - acquired
}

// Take mirrors SlidingWindow.take.
func (w *SlidingWindow) Take(key string) Verdict {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := epochNow()
	list := w.events[key]
	// prune entries far outside the window
	kept := list[:0]
	for _, t := range list {
		if t >= now-w.expiry {
			kept = append(kept, t)
		}
	}
	list = kept
	w.events[key] = list
	allowed := w.amount > 0
	if allowed && len(list) > w.amount-1 && list[w.amount-1] >= now-w.expiry {
		allowed = false
	}
	if allowed {
		w.events[key] = append([]float64{now}, list...)
		_, remaining := w.stats(key, now)
		return Verdict{OK: true, Remaining: remaining}
	}
	reset, _ := w.stats(key, now)
	retry := pyRound(reset - epochNow())
	if retry < 1 {
		retry = 1
	}
	return Verdict{OK: false, RetryAfterSec: retry}
}

// Reset clears all keys.
func (w *SlidingWindow) Reset() {
	w.mu.Lock()
	w.events = map[string][]float64{}
	w.mu.Unlock()
}

type failEntry struct {
	count int
	last  float64
}

// FailureCooldown mirrors ratelimit.FailureCooldown.
type FailureCooldown struct {
	mu       sync.Mutex
	max      int
	cooldown float64
	ttl      float64
	fails    map[string]failEntry
	until    map[string]float64
}

// NewFailureCooldown mirrors FailureCooldown(max_failures, cooldown_seconds).
func NewFailureCooldown(maxFailures, cooldownSeconds int) *FailureCooldown {
	if maxFailures < 1 {
		maxFailures = 1
	}
	if cooldownSeconds < 1 {
		cooldownSeconds = 1
	}
	return &FailureCooldown{max: maxFailures, cooldown: float64(cooldownSeconds), ttl: float64(cooldownSeconds),
		fails: map[string]failEntry{}, until: map[string]float64{}}
}

func (f *FailureCooldown) live(key string, now float64) int {
	e := f.fails[key]
	if e.count > 0 && now-e.last > f.ttl {
		delete(f.fails, key)
		return 0
	}
	return e.count
}

// BlockedFor returns the remaining cooldown seconds (0 when free).
func (f *FailureCooldown) BlockedFor(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	left := f.until[key] - epochNow()
	if left <= 0 {
		delete(f.until, key)
		return 0
	}
	return int(left) + 1
}

// RecordFailure counts one failure and returns the running count.
func (f *FailureCooldown) RecordFailure(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := epochNow()
	count := f.live(key, now) + 1
	if count >= f.max {
		f.until[key] = now + f.cooldown
		delete(f.fails, key)
	} else {
		f.fails[key] = failEntry{count, now}
	}
	return count
}

// Clear forgets a key.
func (f *FailureCooldown) Clear(key string) {
	f.mu.Lock()
	delete(f.fails, key)
	delete(f.until, key)
	f.mu.Unlock()
}

// State returns (live failure count, cooldown-until epoch).
func (f *FailureCooldown) State(key string) (int, float64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.live(key, epochNow()), f.until[key]
}

// Reset clears everything.
func (f *FailureCooldown) Reset() {
	f.mu.Lock()
	f.fails = map[string]failEntry{}
	f.until = map[string]float64{}
	f.mu.Unlock()
}

// Sweep drops stale entries and returns how many were removed.
func (f *FailureCooldown) Sweep() int {
	now := epochNow()
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for k, e := range f.fails {
		if now-e.last > f.ttl {
			delete(f.fails, k)
			n++
		}
	}
	for k, u := range f.until {
		if u <= now {
			delete(f.until, k)
			n++
		}
	}
	return n
}

// Len mirrors __len__.
func (f *FailureCooldown) Len() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.fails) + len(f.until)
}

// ---------------------------------------------------------------- locks

type lockEntry struct {
	mu    sync.Mutex
	users int
}

var (
	lockRegistry sync.Mutex
	lockTable    = map[string]*lockEntry{}
)

// lockFor mirrors locks.lock_for: returns the unlock function.
func lockFor(key string) func() {
	lockRegistry.Lock()
	entry, ok := lockTable[key]
	if !ok {
		entry = &lockEntry{}
		lockTable[key] = entry
	}
	entry.users++
	lockRegistry.Unlock()
	entry.mu.Lock()
	return func() {
		entry.mu.Unlock()
		lockRegistry.Lock()
		entry.users--
		if entry.users <= 0 && lockTable[key] == entry {
			delete(lockTable, key)
		}
		lockRegistry.Unlock()
	}
}

// ActiveLockCount mirrors locks.active_lock_count.
func ActiveLockCount() int {
	lockRegistry.Lock()
	defer lockRegistry.Unlock()
	return len(lockTable)
}

// withLock runs fn while holding lockFor(key).
func withLock[T any](key string, fn func() T) T {
	unlock := lockFor(key)
	defer unlock()
	return fn()
}

var _ = time.Second
