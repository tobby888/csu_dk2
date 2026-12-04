package app

import (
	"sync"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

// Campus-network proxy rotation and cool-down (exits.py).
var (
	exitMu        sync.Mutex
	exitFrozen    = map[string]float64{}
	exitNextIndex = 0
)

func exitList() []string { return append([]string(nil), Cfg.OutboundProxies...) }

func exitHealthy(candidate string, now float64) bool { return exitFrozen[candidate] <= now }

func exitSelect(candidates []string, now float64) (string, error) {
	if len(candidates) == 0 {
		return "", NewAppError("未配置校园网代理，请设置 CSU_DK_PROXIES", 503, true)
	}
	for offset := range candidates {
		index := (exitNextIndex + offset) % len(candidates)
		if exitHealthy(candidates[index], now) {
			exitNextIndex = (index + 1) % len(candidates)
			return candidates[index], nil
		}
	}
	return candidates[0], nil
}

// ExitCurrent mirrors exits.current().
func ExitCurrent() (string, error) {
	exitMu.Lock()
	defer exitMu.Unlock()
	return exitSelect(exitList(), epochNow())
}

// ExitAvailable mirrors exits.available().
func ExitAvailable() bool {
	exitMu.Lock()
	defer exitMu.Unlock()
	now := epochNow()
	for _, c := range exitList() {
		if exitHealthy(c, now) {
			return true
		}
	}
	return false
}

func exitCoolDown(candidate string, now float64) string {
	candidates := exitList()
	found := false
	for _, c := range candidates {
		if c == candidate {
			found = true
		}
	}
	if !found {
		candidate, _ = exitSelect(candidates, now)
	}
	exitFrozen[candidate] = now + float64(Cfg.IPFreezeCooldown)
	return candidate
}

// ExitMarkFrozen mirrors exits.mark_frozen: returns the next healthy exit or "" (None).
func ExitMarkFrozen(frozen, reason string) (string, bool) {
	exitMu.Lock()
	now := epochNow()
	frozen = exitCoolDown(frozen, now)
	candidates := exitList()
	switched, ok := "", false
	for _, c := range candidates {
		if exitHealthy(c, now) {
			ok = true
			break
		}
	}
	if ok {
		switched, _ = exitSelect(candidates, now)
	}
	exitMu.Unlock()
	logWarning("exit.frozen", "exit", frozen, "reason", pyjson.Slice(reason, 120),
		"cooldown_seconds", Cfg.IPFreezeCooldown, "switched_to", switched)
	return switched, ok
}

// ExitMarkUnreachable mirrors exits.mark_unreachable.
func ExitMarkUnreachable(broken string) {
	exitMu.Lock()
	broken = exitCoolDown(broken, epochNow())
	exitMu.Unlock()
	logWarning("exit.unreachable", "exit", broken, "cooldown_seconds", Cfg.IPFreezeCooldown)
}

// ExitReset mirrors exits.reset().
func ExitReset() {
	exitMu.Lock()
	exitFrozen = map[string]float64{}
	exitNextIndex = 0
	exitMu.Unlock()
}

// ExitSummary mirrors exits.summary(): healthy and total counts.
func ExitSummary() (healthy, total int) {
	exitMu.Lock()
	defer exitMu.Unlock()
	now := epochNow()
	candidates := exitList()
	for _, c := range candidates {
		if exitHealthy(c, now) {
			healthy++
		}
	}
	return healthy, len(candidates)
}

// ExitStates lists every exit with its cool-down end (admin panel).
func ExitStates() []struct {
	Exit  string
	Until float64
} {
	exitMu.Lock()
	defer exitMu.Unlock()
	var out []struct {
		Exit  string
		Until float64
	}
	for _, c := range exitList() {
		out = append(out, struct {
			Exit  string
			Until float64
		}{c, exitFrozen[c]})
	}
	return out
}
