package app

import (
	"sync"
	"time"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

var (
	statsMu      sync.Mutex
	statsCached  *pyjson.Object
	statsExpires time.Time
)

var statsCategories = []string{"success", "notDue", "noTask", "failed", "verifying", "pending", "expired"}

func toInt(v any) int64 {
	switch t := v.(type) {
	case int64:
		return t
	case int:
		return int64(t)
	case float64:
		return int64(t)
	}
	return 0
}

func nullableStr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func statsCategory(row *pyjson.Object, hm string) string {
	if toInt(row.Get("success")) != 0 {
		return "success"
	}
	status := nullableStr(row.Get("status"))
	if status == StatusNoTask {
		return "noTask"
	}
	if toInt(row.Get("verifying")) != 0 {
		return "verifying"
	}
	if status == StatusFailed {
		return "failed"
	}
	w := WindowFields{CheckinStart: nullableStr(row.Get("checkin_start")), CheckinEnd: nullableStr(row.Get("checkin_end")),
		NotBefore: nullableStr(row.Get("not_before"))}
	switch AccountWindowState(w, hm, Cfg.CheckinStart) {
	case "before":
		return "notDue"
	case "inside":
		return "pending"
	}
	return "expired"
}

// ResetStatsCache drops the 10 s cache (tests).
func ResetStatsCache() {
	statsMu.Lock()
	statsCached = nil
	statsMu.Unlock()
}

// StatsSnapshot mirrors stats.snapshot (cached 10 seconds).
func StatsSnapshot() *pyjson.Object {
	statsMu.Lock()
	defer statsMu.Unlock()
	now := LocalNow(Cfg.TZ)
	day := now.Format("2006-01-02")
	if statsCached != nil && statsCached.Get("date") == day && time.Now().Before(statsExpires) {
		return deepCopy(statsCached)
	}
	end := now.AddDate(0, 0, 1).Format("2006-01-02")
	rows := DB.Q().Maps(`
            SELECT enabled, checkin_start, checkin_end, not_before,
                   EXISTS (
                       SELECT 1 FROM records r WHERE r.account_id = accounts.id
                       AND r.run_at >= ? AND r.run_at < ? AND r.status IN (?, ?)
                   ) AS success,
                   (SELECT status FROM records r WHERE r.account_id = accounts.id
                    AND r.run_at >= ? AND r.run_at < ? ORDER BY run_at DESC, id DESC LIMIT 1) AS status,
                   EXISTS (SELECT 1 FROM verifications v WHERE v.account_id = accounts.id
                           AND v.run_at >= ? AND v.run_at < ?) AS verifying
            FROM accounts
        `, day, end, StatusSuccess, StatusSkipped, day, end, day, end)
	enabledToday := pyjson.NewObject()
	for _, c := range statsCategories {
		enabledToday.Set(c, int64(0))
	}
	hm := now.Format("15:04")
	var success int64
	for _, row := range rows {
		success += toInt(row.Get("success"))
		if toInt(row.Get("enabled")) != 0 {
			c := statsCategory(row, hm)
			enabledToday.Set(c, toInt(enabledToday.Get(c))+1)
		}
	}
	var enabledTotal int64
	for _, c := range statsCategories {
		enabledTotal += toInt(enabledToday.Get(c))
	}
	statsCached = pyjson.O("date", day, "updatedAt", ToLocalISO(now), "accounts", int64(len(rows)),
		"enabledAccounts", enabledTotal, "todaySuccess", success, "enabledToday", enabledToday)
	statsExpires = time.Now().Add(10 * time.Second)
	return deepCopy(statsCached)
}

func deepCopy(o *pyjson.Object) *pyjson.Object {
	out := pyjson.NewObject()
	for _, k := range o.Keys {
		if inner, ok := o.Get(k).(*pyjson.Object); ok {
			out.Set(k, deepCopy(inner))
		} else {
			out.Set(k, o.Get(k))
		}
	}
	return out
}
