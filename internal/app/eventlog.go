package app

import (
	"database/sql"
	"strings"
	"sync"
)

// Event log persistence: every structured log line (already redacted) is
// also written to event_logs so the admin panel can browse it.

var eventWriterOnce sync.Once

// StartEventWriter drains the log channel into the database.
func StartEventWriter() {
	eventWriterOnce.Do(func() {
		go func() {
			for entry := range logSink {
				func() {
					defer func() { _ = recover() }()
					DB.Q().exec("INSERT INTO event_logs (t, local_at, level, event, fields) VALUES (?, ?, ?, ?, ?)",
						entry.T, entry.Local, entry.Level, entry.Event, entry.Fields)
				}()
			}
		}()
	})
}

// PurgeEventLogs removes entries older than the cutoff (local time).
func (q *Q) PurgeEventLogs(cutoff string) int64 {
	return affected(q.exec("DELETE FROM event_logs WHERE local_at <> '' AND local_at <= ?", cutoff))
}

// EventLogFilter selects log rows for the admin panel.
type EventLogFilter struct {
	Event     string // prefix match
	Level     string
	Search    string // substring in fields
	AccountID int64
	UserID    int64
	BeforeID  int64
	Limit     int
}

// EventLogRow is one stored log line.
type EventLogRow struct {
	ID     int64
	T      string
	Local  string
	Level  string
	Event  string
	Fields string
}

// EventLogs returns matching rows, newest first.
func (q *Q) EventLogs(f EventLogFilter) []*EventLogRow {
	var where []string
	var args []any
	if f.Event != "" {
		where = append(where, "event LIKE ? ESCAPE '\\'")
		args = append(args, likeEscape(f.Event)+"%")
	}
	if f.Level != "" {
		where = append(where, "level = ?")
		args = append(args, f.Level)
	}
	if f.Search != "" {
		where = append(where, "(fields LIKE ? ESCAPE '\\' OR event LIKE ? ESCAPE '\\')")
		pattern := "%" + likeEscape(f.Search) + "%"
		args = append(args, pattern, pattern)
	}
	if f.AccountID != 0 {
		where = append(where, "json_extract(fields, '$.account_id') = ?")
		args = append(args, f.AccountID)
	}
	if f.UserID != 0 {
		where = append(where, "(json_extract(fields, '$.user_id') = ? OR json_extract(fields, '$.account_id') IN (SELECT id FROM accounts WHERE user_id = ?))")
		args = append(args, f.UserID, f.UserID)
	}
	if f.BeforeID != 0 {
		where = append(where, "id < ?")
		args = append(args, f.BeforeID)
	}
	clause := ""
	if len(where) > 0 {
		clause = "WHERE " + strings.Join(where, " AND ")
	}
	limit := f.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	args = append(args, limit)
	var out []*EventLogRow
	q.rows("SELECT id, t, local_at, level, event, fields FROM event_logs "+clause+" ORDER BY id DESC LIMIT ?", args,
		func(r *sql.Rows) error {
			row := &EventLogRow{}
			err := r.Scan(&row.ID, &row.T, &row.Local, &row.Level, &row.Event, &row.Fields)
			out = append(out, row)
			return err
		})
	return out
}

// EventNames lists distinct event names with counts.
func (q *Q) EventNames() [][2]any {
	var out [][2]any
	q.rows("SELECT event, COUNT(*) FROM event_logs GROUP BY event ORDER BY event", nil, func(r *sql.Rows) error {
		var name string
		var n int64
		err := r.Scan(&name, &n)
		out = append(out, [2]any{name, n})
		return err
	})
	return out
}

func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(s)
}
