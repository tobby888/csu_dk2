package app

import (
	"database/sql"
	"strings"
)

// Read models for the admin panel. They only read (or delete whole rows);
// all business writes still go through the service layer.

// AdminCounts is the overview headline numbers.
type AdminCounts struct {
	Users, Accounts, Enabled, NeedsReauth, Sessions      int64
	RecordsToday, SuccessToday, FailedToday, NoTaskToday int64
	Verifying, CredentialNotices, ScheduleNotices        int64
	CodesActive, CodesTotal, CodeUses                    int64
	EventsToday, WarningsToday, ErrorsToday, EventsTotal int64
	NewUsersToday                                        int64
}

// AdminCounts gathers headline numbers; day is YYYY-MM-DD, now the local ISO time.
func (q *Q) AdminCounts(day, nextDay, now string) AdminCounts {
	c := AdminCounts{}
	c.Users = q.count("SELECT COUNT(*) FROM users")
	c.NewUsersToday = q.count("SELECT COUNT(*) FROM users WHERE created_at >= ? AND created_at < ?", day, nextDay)
	c.Accounts = q.count("SELECT COUNT(*) FROM accounts")
	c.Enabled = q.count("SELECT COUNT(*) FROM accounts WHERE enabled = 1")
	c.NeedsReauth = q.count("SELECT COUNT(*) FROM accounts WHERE auth_error <> ''")
	c.Sessions = q.count("SELECT COUNT(*) FROM sessions WHERE expires_at > ?", now)
	c.RecordsToday = q.count("SELECT COUNT(*) FROM records WHERE run_at >= ? AND run_at < ?", day, nextDay)
	c.SuccessToday = q.count("SELECT COUNT(*) FROM records WHERE run_at >= ? AND run_at < ? AND status IN (?, ?)", day, nextDay, StatusSuccess, StatusSkipped)
	c.FailedToday = q.count("SELECT COUNT(*) FROM records WHERE run_at >= ? AND run_at < ? AND status = ?", day, nextDay, StatusFailed)
	c.NoTaskToday = q.count("SELECT COUNT(*) FROM records WHERE run_at >= ? AND run_at < ? AND status = ?", day, nextDay, StatusNoTask)
	c.Verifying = q.count("SELECT COUNT(*) FROM verifications")
	c.CredentialNotices = q.count("SELECT COUNT(*) FROM credential_notices")
	c.ScheduleNotices = q.count("SELECT COUNT(*) FROM schedule_notices")
	c.CodesTotal = q.count("SELECT COUNT(*) FROM register_codes")
	c.CodesActive = q.count(`SELECT COUNT(*) FROM register_codes WHERE revoked = 0 AND used_count < max_uses
		AND (expires_at IS NULL OR expires_at = '' OR expires_at >= ?)`, now)
	c.CodeUses = q.count("SELECT COUNT(*) FROM register_code_uses")
	c.EventsTotal = q.count("SELECT COUNT(*) FROM event_logs")
	c.EventsToday = q.count("SELECT COUNT(*) FROM event_logs WHERE local_at >= ? AND local_at < ?", day, nextDay)
	c.WarningsToday = q.count("SELECT COUNT(*) FROM event_logs WHERE local_at >= ? AND local_at < ? AND level = 'warning'", day, nextDay)
	c.ErrorsToday = q.count("SELECT COUNT(*) FROM event_logs WHERE local_at >= ? AND local_at < ? AND level IN ('error', 'critical')", day, nextDay)
	return c
}

// DailyRow is one day of the record trend.
type DailyRow struct {
	Day                            string
	Total, Success, Failed, NoTask int64
	Waiting                        int64
}

// DailyRecords aggregates records per day since the given date.
func (q *Q) DailyRecords(since string) []DailyRow {
	var out []DailyRow
	q.rows(`SELECT substr(run_at, 1, 10) AS d, COUNT(*),
		SUM(status IN (?, ?)), SUM(status = ?), SUM(status = ?), SUM(status = ?)
		FROM records WHERE run_at >= ? GROUP BY d ORDER BY d DESC`,
		[]any{StatusSuccess, StatusSkipped, StatusFailed, StatusNoTask, StatusWaiting, since},
		func(r *sql.Rows) error {
			var row DailyRow
			err := r.Scan(&row.Day, &row.Total, &row.Success, &row.Failed, &row.NoTask, &row.Waiting)
			out = append(out, row)
			return err
		})
	return out
}

// LeaseRow is the scheduler lease as stored.
type LeaseRow struct{ Owner, HeartbeatAt string }

// SchedulerLease returns the stored lease, if any.
func (q *Q) SchedulerLease() *LeaseRow {
	row := q.one("SELECT owner, heartbeat_at FROM scheduler_lease WHERE id = 1")
	if row == nil {
		return nil
	}
	return &LeaseRow{Owner: nullableStr(row.Get("owner")), HeartbeatAt: nullableStr(row.Get("heartbeat_at"))}
}

// AdminUserRow is one line of the user list.
type AdminUserRow struct {
	User         *User
	Accounts     int64
	Enabled      int64
	Broken       int64
	Sessions     int64
	RegisterCode string
	LastRunAt    string
	IsAdmin      bool
}

// AdminUsers lists users with aggregates; search filters by email substring.
func (q *Q) AdminUsers(now, search string) []AdminUserRow {
	where := ""
	args := []any{now}
	if search != "" {
		where = "WHERE u.email LIKE ? ESCAPE '\\'"
		args = append(args, "%"+likeEscape(strings.ToLower(search))+"%")
	}
	var out []AdminUserRow
	q.rows(`SELECT u.id, u.email, u.created_at, u.last_login_at,
		(SELECT COUNT(*) FROM accounts a WHERE a.user_id = u.id),
		(SELECT COUNT(*) FROM accounts a WHERE a.user_id = u.id AND a.enabled = 1),
		(SELECT COUNT(*) FROM accounts a WHERE a.user_id = u.id AND a.auth_error <> ''),
		(SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.expires_at > ?),
		coalesce((SELECT c.code FROM register_code_uses x JOIN register_codes c ON c.id = x.code_id
		          WHERE x.user_id = u.id ORDER BY x.id LIMIT 1), ''),
		coalesce((SELECT MAX(a.last_run_at) FROM accounts a WHERE a.user_id = u.id), '')
		FROM users u `+where+` ORDER BY u.id DESC`, args,
		func(r *sql.Rows) error {
			row := AdminUserRow{User: &User{}}
			var last sql.NullString
			err := r.Scan(&row.User.ID, &row.User.Email, &row.User.CreatedAt, &last,
				&row.Accounts, &row.Enabled, &row.Broken, &row.Sessions, &row.RegisterCode, &row.LastRunAt)
			if last.Valid {
				row.User.LastLoginAt = &last.String
			}
			row.IsAdmin = IsAdminEmail(row.User.Email)
			out = append(out, row)
			return err
		})
	return out
}

// UserSessions lists a user's sessions, newest first.
func (q *Q) UserSessions(userID int64) []*Session {
	return q.sessions("WHERE user_id = ? ORDER BY created_at DESC", userID)
}

// RevokeUserSessions deletes every session of the user.
func (q *Q) RevokeUserSessions(userID int64) int64 {
	return affected(q.exec("DELETE FROM sessions WHERE user_id = ?", userID))
}

// UserEmails maps user id to email.
func (q *Q) UserEmails() map[int64]string {
	out := map[int64]string{}
	q.rows("SELECT id, email FROM users", nil, func(r *sql.Rows) error {
		var id int64
		var email string
		err := r.Scan(&id, &email)
		out[id] = email
		return err
	})
	return out
}

// AllVerifications maps account id to its pending verification.
func (q *Q) AllVerifications() map[int64]*Verification {
	out := map[int64]*Verification{}
	for _, v := range q.verifications("SELECT " + verificationCols + " FROM verifications") {
		out[v.AccountID] = v
	}
	return out
}

// AdminRecord is a record joined with its account and owner.
type AdminRecord struct {
	Record
	Username string
	Email    string
	UserID   int64
}

// RecordFilter selects records across all accounts.
type RecordFilter struct {
	Status, Trigger, Username, Day string
	AccountID, BeforeID            int64
	Limit                          int
}

// AdminRecords lists records newest first.
func (q *Q) AdminRecords(f RecordFilter) []*AdminRecord {
	var where []string
	var args []any
	if f.Status != "" {
		where = append(where, "r.status = ?")
		args = append(args, f.Status)
	}
	if f.Trigger != "" {
		where = append(where, "r.trigger = ?")
		args = append(args, f.Trigger)
	}
	if f.Username != "" {
		where = append(where, "a.csu_username LIKE ? ESCAPE '\\'")
		args = append(args, "%"+likeEscape(f.Username)+"%")
	}
	if f.Day != "" {
		where = append(where, "substr(r.run_at, 1, 10) = ?")
		args = append(args, f.Day)
	}
	if f.AccountID != 0 {
		where = append(where, "r.account_id = ?")
		args = append(args, f.AccountID)
	}
	if f.BeforeID != 0 {
		where = append(where, "r.id < ?")
		args = append(args, f.BeforeID)
	}
	clause := ""
	if len(where) > 0 {
		clause = "WHERE " + strings.Join(where, " AND ")
	}
	limit := f.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	args = append(args, limit)
	var out []*AdminRecord
	q.rows(`SELECT r.id, r.account_id, r.run_at, r.trigger, r.status, r.message, r.dksj,
		coalesce(a.csu_username, ''), coalesce(u.email, ''), coalesce(u.id, 0)
		FROM records r LEFT JOIN accounts a ON a.id = r.account_id LEFT JOIN users u ON u.id = a.user_id
		`+clause+` ORDER BY r.id DESC LIMIT ?`, args, func(r *sql.Rows) error {
		rec := &AdminRecord{}
		var msg, dksj sql.NullString
		err := r.Scan(&rec.ID, &rec.AccountID, &rec.RunAt, &rec.Trigger, &rec.Status, &msg, &dksj,
			&rec.Username, &rec.Email, &rec.UserID)
		if msg.Valid {
			rec.Message = ScrubOptional(&msg.String)
		}
		if dksj.Valid {
			rec.Dksj = &dksj.String
		}
		out = append(out, rec)
		return err
	})
	return out
}
