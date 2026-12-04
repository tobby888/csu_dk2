package app

import (
	"fmt"
	"strings"
	"time"
)

// Times are local wall-clock values without zone (Python naive datetimes).
// They are carried as time.Time in UTC whose fields equal the wall clock, so
// arithmetic behaves like naive datetime arithmetic.

const isoLayout = "2006-01-02T15:04:05"

var fallbackOffsets = map[string]int{"Asia/Shanghai": 8, "Asia/Chongqing": 8, "UTC": 0}

// nowFunc is swappable in tests.
var nowFunc = time.Now

// LocalNow mirrors clock.local_now(tz).
func LocalNow(tz string) time.Time {
	now := nowFunc()
	loc, err := time.LoadLocation(tz)
	var wall time.Time
	if err != nil {
		offset, ok := fallbackOffsets[tz]
		if !ok {
			offset = 8
		}
		wall = now.UTC().Add(time.Duration(offset) * time.Hour)
	} else {
		wall = now.In(loc)
	}
	return time.Date(wall.Year(), wall.Month(), wall.Day(), wall.Hour(), wall.Minute(), wall.Second(), 0, time.UTC)
}

// ToLocalISO mirrors clock.to_local_iso.
func ToLocalISO(t time.Time) string { return t.Format(isoLayout) }

// ParseLocal mirrors clock.parse_local (datetime.fromisoformat without zone).
func ParseLocal(iso string) (time.Time, error) {
	text := strings.ReplaceAll(iso, "Z", "")
	for _, layout := range []string{
		"2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05.999999999",
		"2006-01-02T15:04:05", "2006-01-02 15:04:05",
		"2006-01-02T15:04", "2006-01-02 15:04",
		"2006-01-02T15", "2006-01-02",
	} {
		if t, err := time.ParseInLocation(layout, text, time.UTC); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("Invalid isoformat string: %s", pyReprStr(iso))
}

// mustParseLocal parses or returns the zero time (callers only feed values
// this service wrote itself).
func mustParseLocal(iso string) time.Time {
	t, _ := ParseLocal(iso)
	return t
}

func nowISO() string { return ToLocalISO(LocalNow(Cfg.TZ)) }

func startOfDay(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
}
