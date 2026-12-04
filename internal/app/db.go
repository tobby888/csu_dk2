package app

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"

	"github.com/tobby888/csu_dk2/internal/pyjson"
	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schemaSQL string

// Tables a pre-existing database may lack; they are created on startup.
var additiveTables = map[string]bool{
	"verifications": true, "credential_notices": true, "schedule_notices": true,
	"register_codes": true, "register_code_uses": true, "event_logs": true,
}

// Columns that may be added automatically, with their DDL.
var additiveColumnDDL = map[string]string{
	"accounts.checkin_start": "TEXT",
	"accounts.checkin_end":   "TEXT",
	"accounts.not_before":    "TEXT",
	"accounts.lx":            "TEXT NOT NULL DEFAULT ''",
	"verifications.dklb":     "TEXT NOT NULL DEFAULT 'PA'",
}

// dbPanic carries a database failure up to the request / job boundary,
// like an uncaught sqlite3 exception in Python.
type dbPanic struct{ err error }

func (p dbPanic) Error() string { return p.err.Error() }

func check(err error) {
	if err != nil {
		panic(dbPanic{err})
	}
}

// Store is the single SQLite connection guarded by a mutex (db._conn + _lock).
type Store struct {
	mu   sync.Mutex
	conn *sql.Conn
	db   *sql.DB
}

// Q executes statements; inside a transaction it already holds the lock.
type Q struct {
	s    *Store
	inTx bool
}

// DB is the process-wide store.
var DB *Store

func openSQLite(path string) (*sql.DB, *sql.Conn, error) {
	dsn := "file:" + url.PathEscape(strings.ReplaceAll(path, `\`, "/")) +
		"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, nil, err
	}
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(context.Background())
	if err != nil {
		db.Close()
		return nil, nil, err
	}
	return db, conn, nil
}

// OpenStore opens the database file and migrates it (db module import).
func OpenStore(path string) (*Store, error) {
	db, conn, err := openSQLite(path)
	if err != nil {
		return nil, err
	}
	s := &Store{conn: conn, db: db}
	if err := s.ensureSchema(); err != nil {
		conn.Close()
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close releases the connection.
func (s *Store) Close() {
	s.conn.Close()
	s.db.Close()
}

// Q returns a non-transactional executor.
func (s *Store) Q() *Q { return &Q{s: s} }

// Tx mirrors db.transaction(): BEGIN IMMEDIATE ... COMMIT, rollback on error
// or panic. Nested calls through q.Tx join the outer transaction.
func (s *Store) Tx(fn func(q *Q) error) (err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ctx := context.Background()
	if _, err := s.conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		panic(dbPanic{err})
	}
	committed := false
	defer func() {
		if !committed {
			_, _ = s.conn.ExecContext(ctx, "ROLLBACK")
		}
	}()
	if err = fn(&Q{s: s, inTx: true}); err != nil {
		return err
	}
	if _, cerr := s.conn.ExecContext(ctx, "COMMIT"); cerr != nil {
		panic(dbPanic{cerr})
	}
	committed = true
	return nil
}

// Tx joins the current transaction or starts one.
func (q *Q) Tx(fn func(q *Q) error) error {
	if q.inTx {
		return fn(q)
	}
	return q.s.Tx(fn)
}

func (q *Q) lock() func() {
	if q.inTx {
		return func() {}
	}
	q.s.mu.Lock()
	return q.s.mu.Unlock
}

func (q *Q) execErr(query string, args ...any) (sql.Result, error) {
	unlock := q.lock()
	defer unlock()
	return q.s.conn.ExecContext(context.Background(), query, args...)
}

func (q *Q) exec(query string, args ...any) sql.Result {
	res, err := q.execErr(query, args...)
	check(err)
	return res
}

func affected(res sql.Result) int64 {
	n, err := res.RowsAffected()
	check(err)
	return n
}

// rows runs a query and hands each row to scan while holding the lock.
func (q *Q) rows(query string, args []any, scan func(*sql.Rows) error) {
	unlock := q.lock()
	defer unlock()
	rs, err := q.s.conn.QueryContext(context.Background(), query, args...)
	check(err)
	defer rs.Close()
	for rs.Next() {
		check(scan(rs))
	}
	check(rs.Err())
}

// Maps returns rows as ordered objects (column order), like dict(row).
func (q *Q) Maps(query string, args ...any) []*pyjson.Object {
	var out []*pyjson.Object
	unlock := q.lock()
	defer unlock()
	rs, err := q.s.conn.QueryContext(context.Background(), query, args...)
	check(err)
	defer rs.Close()
	cols, err := rs.Columns()
	check(err)
	for rs.Next() {
		values := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range values {
			ptrs[i] = &values[i]
		}
		check(rs.Scan(ptrs...))
		obj := pyjson.NewObject()
		for i, c := range cols {
			v := values[i]
			if b, ok := v.([]byte); ok {
				v = string(b)
			}
			obj.Set(c, v)
		}
		out = append(out, obj)
	}
	check(rs.Err())
	return out
}

func (q *Q) one(query string, args ...any) *pyjson.Object {
	rows := q.Maps(query, args...)
	if len(rows) == 0 {
		return nil
	}
	return rows[0]
}

func (q *Q) count(query string, args ...any) int64 {
	var n int64
	q.rows(query, args, func(r *sql.Rows) error { return r.Scan(&n) })
	return n
}

// ---------------------------------------------------------------- schema

func structureOf(conn *sql.Conn) (map[string]map[string]bool, error) {
	ctx := context.Background()
	rs, err := conn.QueryContext(ctx, "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
	if err != nil {
		return nil, err
	}
	var names []string
	for rs.Next() {
		var n string
		if err := rs.Scan(&n); err != nil {
			rs.Close()
			return nil, err
		}
		names = append(names, n)
	}
	rs.Close()
	out := map[string]map[string]bool{}
	for _, name := range names {
		cols := map[string]bool{}
		info, err := conn.QueryContext(ctx, fmt.Sprintf(`PRAGMA table_info("%s")`, name))
		if err != nil {
			return nil, err
		}
		for info.Next() {
			var cid int
			var cname, ctype string
			var notnull, pk int
			var dflt sql.NullString
			if err := info.Scan(&cid, &cname, &ctype, &notnull, &dflt, &pk); err != nil {
				info.Close()
				return nil, err
			}
			cols[cname] = true
		}
		info.Close()
		out[name] = cols
	}
	return out, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// MissingStructure mirrors db.missing_structure.
func MissingStructure(expected, actual map[string]map[string]bool) []string {
	var tables []string
	for t := range expected {
		if _, ok := actual[t]; !ok {
			tables = append(tables, t)
		}
	}
	sort.Strings(tables)
	var columns []string
	for _, t := range sortedMapKeys(expected) {
		if _, ok := actual[t]; !ok {
			continue
		}
		for _, c := range sortedKeys(expected[t]) {
			if !actual[t][c] {
				columns = append(columns, t+"."+c)
			}
		}
	}
	return append(tables, columns...)
}

// UnexpectedStructure mirrors db.unexpected_structure.
func UnexpectedStructure(expected, actual map[string]map[string]bool) []string {
	var out []string
	for _, t := range sortedMapKeys(actual) {
		if _, ok := expected[t]; !ok {
			continue
		}
		for _, c := range sortedKeys(actual[t]) {
			if !expected[t][c] {
				out = append(out, t+"."+c)
			}
		}
	}
	return out
}

func sortedMapKeys(m map[string]map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func execScript(conn *sql.Conn, script string) error {
	_, err := conn.ExecContext(context.Background(), script)
	return err
}

// ReferenceStructure builds the expected structure from the DDL.
func ReferenceStructure() map[string]map[string]bool {
	db, conn, err := openSQLite(":memory:")
	check(err)
	defer db.Close()
	defer conn.Close()
	check(execScript(conn, schemaSQL))
	out, err := structureOf(conn)
	check(err)
	return out
}

// Structure returns the current structure of the store.
func (s *Store) Structure() map[string]map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	out, err := structureOf(s.conn)
	check(err)
	return out
}

func (s *Store) normalizeLx() error {
	ctx := context.Background()
	rs, err := s.conn.QueryContext(ctx, "PRAGMA table_info(accounts)")
	if err != nil {
		return err
	}
	ok := false
	for rs.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt sql.NullString
		if err := rs.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			rs.Close()
			return err
		}
		if name == "lx" {
			ok = ctype == "TEXT" && notnull == 1 && dflt.Valid && dflt.String == "''"
		}
	}
	rs.Close()
	if ok {
		return nil
	}
	steps := []string{
		"SAVEPOINT normalize_lx",
		"CREATE TEMP TABLE saved_lx AS SELECT id, coalesce(lx, '') AS lx FROM accounts",
		"ALTER TABLE accounts DROP COLUMN lx",
		"ALTER TABLE accounts ADD COLUMN lx TEXT NOT NULL DEFAULT ''",
		"UPDATE accounts SET lx = (SELECT lx FROM saved_lx WHERE saved_lx.id = accounts.id)",
		"DROP TABLE saved_lx",
	}
	for i, step := range steps {
		if _, err := s.conn.ExecContext(ctx, step); err != nil {
			if i > 0 {
				_, _ = s.conn.ExecContext(ctx, "ROLLBACK TO normalize_lx")
				_, _ = s.conn.ExecContext(ctx, "RELEASE normalize_lx")
			}
			return err
		}
	}
	_, err = s.conn.ExecContext(ctx, "RELEASE normalize_lx")
	return err
}

func (s *Store) ensureSchema() (err error) {
	defer func() {
		if r := recover(); r != nil {
			if p, ok := r.(dbPanic); ok {
				err = p.err
				return
			}
			panic(r)
		}
	}()
	s.mu.Lock()
	defer s.mu.Unlock()
	existing, err := structureOf(s.conn)
	if err != nil {
		return err
	}
	if len(existing) > 0 {
		expected := ReferenceStructure()
		var missing, additive []string
		for _, item := range MissingStructure(expected, existing) {
			if additiveTables[item] {
				continue
			}
			if _, ok := additiveColumnDDL[item]; ok {
				additive = append(additive, item)
				continue
			}
			missing = append(missing, item)
		}
		unexpected := UnexpectedStructure(expected, existing)
		if len(missing) > 0 || len(unexpected) > 0 {
			var details []string
			if len(missing) > 0 {
				details = append(details, "缺少 "+strings.Join(missing, "、"))
			}
			if len(unexpected) > 0 {
				details = append(details, "多出 "+strings.Join(unexpected, "、"))
			}
			return errors.New("数据库结构与本版本不符（" + strings.Join(details, "；") + "）。请删除旧数据库并重新启动。")
		}
		for _, item := range additive {
			table, column, _ := strings.Cut(item, ".")
			if _, err := s.conn.ExecContext(context.Background(),
				fmt.Sprintf(`ALTER TABLE "%s" ADD COLUMN "%s" %s`, table, column, additiveColumnDDL[item])); err != nil {
				return err
			}
		}
	}
	if err := execScript(s.conn, schemaSQL); err != nil {
		return err
	}
	return s.normalizeLx()
}

// EnsureSchema re-runs the migration (dbtools.init).
func (s *Store) EnsureSchema() error { return s.ensureSchema() }

// ---------------------------------------------------------------- rows

// User mirrors a users row.
type User struct {
	ID          int64
	Email       string
	CreatedAt   string
	LastLoginAt *string
}

// Account mirrors an accounts row; secret columns are decrypted only when
// loaded through the "opened" getters.
type Account struct {
	ID           int64
	UserID       int64
	CsuUsername  string
	PasswordEnc  string
	Enabled      int64
	Jd, Wd       *float64
	Dkdz         string
	Casual       *string
	Token        *string
	Cookies      *string
	TokenAt      *string
	LastRunAt    *string
	LastStatus   *string
	LastMessage  *string
	CreatedAt    string
	UpdatedAt    string
	AuthError    string
	Lx           string
	CheckinStart *string
	CheckinEnd   *string
	NotBefore    *string
}

func sv(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func sp(s string) *string { return &s }

// Window returns the window-related fields.
func (a *Account) Window() WindowFields {
	return WindowFields{CheckinStart: sv(a.CheckinStart), CheckinEnd: sv(a.CheckinEnd), NotBefore: sv(a.NotBefore)}
}

const accountColumns = `id, user_id, csu_username, password_enc, enabled, jd, wd, dkdz, casual, token, cookies,
	token_at, last_run_at, last_status, last_message, created_at, updated_at, auth_error, lx,
	checkin_start, checkin_end, not_before`

func scanAccount(r *sql.Rows) (*Account, error) {
	a := &Account{}
	var jd, wd sql.NullFloat64
	var casual, token, cookies, tokenAt, lastRun, lastStatus, lastMsg, cs, ce, nb sql.NullString
	var dkdz, authErr, lx sql.NullString
	if err := r.Scan(&a.ID, &a.UserID, &a.CsuUsername, &a.PasswordEnc, &a.Enabled, &jd, &wd, &dkdz,
		&casual, &token, &cookies, &tokenAt, &lastRun, &lastStatus, &lastMsg, &a.CreatedAt, &a.UpdatedAt,
		&authErr, &lx, &cs, &ce, &nb); err != nil {
		return nil, err
	}
	if jd.Valid {
		a.Jd = &jd.Float64
	}
	if wd.Valid {
		a.Wd = &wd.Float64
	}
	ns := func(n sql.NullString) *string {
		if !n.Valid {
			return nil
		}
		v := n.String
		return &v
	}
	a.Dkdz, a.AuthError, a.Lx = dkdz.String, authErr.String, lx.String
	a.Casual, a.Token, a.Cookies, a.TokenAt = ns(casual), ns(token), ns(cookies), ns(tokenAt)
	a.LastRunAt, a.LastStatus, a.LastMessage = ns(lastRun), ns(lastStatus), ns(lastMsg)
	a.CheckinStart, a.CheckinEnd, a.NotBefore = ns(cs), ns(ce), ns(nb)
	return a, nil
}

func (q *Q) accounts(where string, args ...any) []*Account {
	var out []*Account
	q.rows("SELECT "+accountColumns+" FROM accounts "+where, args, func(r *sql.Rows) error {
		a, err := scanAccount(r)
		if err == nil {
			out = append(out, a)
		}
		return err
	})
	return out
}

func (q *Q) account(where string, args ...any) *Account {
	list := q.accounts(where, args...)
	if len(list) == 0 {
		return nil
	}
	return list[0]
}

var secretColumns = []string{"token", "casual", "cookies"}

// openAccount mirrors db._open: decrypt secret columns, None on failure.
func openAccount(a *Account) *Account {
	if a == nil {
		return nil
	}
	for _, p := range []**string{&a.Token, &a.Casual, &a.Cookies} {
		if *p != nil && strings.HasPrefix(**p, "v1.") {
			plain, err := DecryptSecret(**p)
			if err != nil {
				*p = nil
			} else {
				*p = &plain
			}
		}
	}
	return a
}

// sealFields mirrors db._seal on an update/insert field map.
func sealFields(fields map[string]any) (map[string]any, error) {
	out := make(map[string]any, len(fields))
	for k, v := range fields {
		out[k] = v
	}
	for _, key := range secretColumns {
		var text string
		switch v := out[key].(type) {
		case string:
			text = v
		case *string:
			if v == nil {
				continue
			}
			text = *v
		default:
			continue
		}
		if text != "" && !strings.HasPrefix(text, "v1.") {
			enc, err := EncryptSecret(text)
			if err != nil {
				return nil, err
			}
			out[key] = enc
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- users

func scanUser(r *sql.Rows) (*User, error) {
	u := &User{}
	var last sql.NullString
	if err := r.Scan(&u.ID, &u.Email, &u.CreatedAt, &last); err != nil {
		return nil, err
	}
	if last.Valid {
		u.LastLoginAt = &last.String
	}
	return u, nil
}

func (q *Q) user(where string, args ...any) *User {
	var out *User
	q.rows("SELECT id, email, created_at, last_login_at FROM users "+where, args, func(r *sql.Rows) error {
		u, err := scanUser(r)
		if err == nil && out == nil {
			out = u
		}
		return err
	})
	return out
}

func (q *Q) FindUserByEmail(email string) *User { return q.user("WHERE email = ?", email) }
func (q *Q) FindUserByID(id int64) *User        { return q.user("WHERE id = ?", id) }

// UpsertUser mirrors db.upsert_user; created reports whether it was inserted.
func (q *Q) UpsertUser(email, createdAt string) (*User, bool) {
	if existing := q.FindUserByEmail(email); existing != nil {
		return existing, false
	}
	q.exec("INSERT INTO users (email, created_at) VALUES (?, ?)", email, createdAt)
	created := q.FindUserByEmail(email)
	if created == nil {
		panic(dbPanic{fmt.Errorf("创建用户失败：%s", email)})
	}
	return created, true
}

func (q *Q) TouchUserLogin(userID int64, moment string) {
	q.exec("UPDATE users SET last_login_at = ? WHERE id = ?", moment, userID)
}

// ---------------------------------------------------------------- login codes

// LoginCode mirrors a login_codes row.
type LoginCode struct {
	ID        int64
	Email     string
	CodeHash  string
	ExpiresAt string
	Used      int64
	Attempts  int64
	CreatedAt string
}

func (q *Q) InsertLoginCode(email, codeHash, expiresAt, createdAt string) int64 {
	res := q.exec("INSERT INTO login_codes (email, code_hash, expires_at, created_at) VALUES (?, ?, ?, ?)",
		email, codeHash, expiresAt, createdAt)
	id, err := res.LastInsertId()
	check(err)
	return id
}

func (q *Q) DeleteLoginCode(id int64) bool {
	return affected(q.exec("DELETE FROM login_codes WHERE id = ?", id)) > 0
}

func (q *Q) PurgeCodesOlderThan(cutoff string) int64 {
	return affected(q.exec("DELETE FROM login_codes WHERE created_at <= ?", cutoff))
}

func (q *Q) CountRecentCodes(email, since string) int64 {
	return q.count("SELECT COUNT(*) AS count FROM login_codes WHERE email = ? AND created_at >= ?", email, since)
}

func (q *Q) LatestLoginCode(email string) *LoginCode {
	var out *LoginCode
	q.rows("SELECT id, email, code_hash, expires_at, used, attempts, created_at FROM login_codes WHERE email = ? AND used = 0 ORDER BY id DESC LIMIT 1",
		[]any{email}, func(r *sql.Rows) error {
			c := &LoginCode{}
			err := r.Scan(&c.ID, &c.Email, &c.CodeHash, &c.ExpiresAt, &c.Used, &c.Attempts, &c.CreatedAt)
			out = c
			return err
		})
	return out
}

// LatestCodeRequest returns created_at of the newest code ("" when none).
func (q *Q) LatestCodeRequest(email string) (string, bool) {
	var out string
	found := false
	q.rows("SELECT created_at FROM login_codes WHERE email = ? ORDER BY id DESC LIMIT 1", []any{email},
		func(r *sql.Rows) error { found = true; return r.Scan(&out) })
	return out, found
}

func (q *Q) BumpCodeAttempts(id int64) {
	q.exec("UPDATE login_codes SET attempts = attempts + 1 WHERE id = ?", id)
}

func (q *Q) ConsumeLoginCode(id int64, maxAttempts int) bool {
	return affected(q.exec("UPDATE login_codes SET used = 1 WHERE id = ? AND used = 0 AND attempts < ?", id, maxAttempts)) == 1
}

// ---------------------------------------------------------------- sessions

// Session mirrors a sessions row.
type Session struct {
	TokenHash string
	UserID    int64
	CreatedAt string
	ExpiresAt string
	UserAgent string
}

func (q *Q) InsertSession(tokenHash string, userID int64, createdAt, expiresAt, userAgent string) {
	q.exec("INSERT INTO sessions (token_hash, user_id, created_at, expires_at, user_agent) VALUES (?, ?, ?, ?, ?)",
		tokenHash, userID, createdAt, expiresAt, userAgent)
}

func (q *Q) sessions(where string, args ...any) []*Session {
	var out []*Session
	q.rows("SELECT token_hash, user_id, created_at, expires_at, coalesce(user_agent, '') FROM sessions "+where, args,
		func(r *sql.Rows) error {
			s := &Session{}
			err := r.Scan(&s.TokenHash, &s.UserID, &s.CreatedAt, &s.ExpiresAt, &s.UserAgent)
			out = append(out, s)
			return err
		})
	return out
}

func (q *Q) FindSession(tokenHash string) *Session {
	list := q.sessions("WHERE token_hash = ?", tokenHash)
	if len(list) == 0 {
		return nil
	}
	return list[0]
}

func (q *Q) DeleteSession(tokenHash string) {
	q.exec("DELETE FROM sessions WHERE token_hash = ?", tokenHash)
}

func (q *Q) PurgeExpiredSessions(now string) int64 {
	return affected(q.exec("DELETE FROM sessions WHERE expires_at <= ?", now))
}

func (q *Q) TrimSessions(userID int64, keep int) int64 {
	return affected(q.exec(`DELETE FROM sessions WHERE user_id = ? AND rowid NOT IN (
             SELECT rowid FROM sessions WHERE user_id = ? ORDER BY rowid DESC LIMIT ?
           )`, userID, userID, keep))
}

// ---------------------------------------------------------------- records

// Record mirrors a records row.
type Record struct {
	ID        int64
	AccountID int64
	RunAt     string
	Trigger   string
	Status    string
	Message   *string
	Dksj      *string
}

// Object renders the row as dict(row) does (column order).
func (r *Record) Object() *pyjson.Object {
	return pyjson.O("id", r.ID, "account_id", r.AccountID, "run_at", r.RunAt, "trigger", r.Trigger,
		"status", r.Status, "message", r.Message, "dksj", r.Dksj)
}

func (q *Q) records(query string, args ...any) []*Record {
	var out []*Record
	q.rows(query, args, func(r *sql.Rows) error {
		rec := &Record{}
		var msg, dksj sql.NullString
		err := r.Scan(&rec.ID, &rec.AccountID, &rec.RunAt, &rec.Trigger, &rec.Status, &msg, &dksj)
		if msg.Valid {
			rec.Message = &msg.String
		}
		if dksj.Valid {
			rec.Dksj = &dksj.String
		}
		out = append(out, rec)
		return err
	})
	return out
}

func (q *Q) PurgeOldRecords(cutoff string) int64 {
	return affected(q.exec("DELETE FROM records WHERE run_at <= ?", cutoff))
}

func (q *Q) AddRecord(accountID int64, runAt, trigger, status, message string, dksj *string) {
	q.exec("INSERT INTO records (account_id, run_at, trigger, status, message, dksj) VALUES (?, ?, ?, ?, ?, ?)",
		accountID, runAt, trigger, status, message, dksj)
}

func (q *Q) ListRecords(accountID int64, limit int) []*Record {
	return q.records("SELECT id, account_id, run_at, trigger, status, message, dksj FROM records WHERE account_id = ? ORDER BY id DESC LIMIT ?", accountID, limit)
}

func (q *Q) ListRecordsInWindow(accountID int64, trigger, start, end string, limit int, excludeWaiting bool) []*Record {
	ex := 0
	if excludeWaiting {
		ex = 1
	}
	return q.records(`SELECT id, account_id, run_at, trigger, status, message, dksj FROM records
                   WHERE account_id = ? AND trigger = ? AND run_at >= ? AND run_at <= ?
                   AND (? = 0 OR status != 'waiting')
                   ORDER BY id DESC LIMIT ?`, accountID, trigger, start, end, ex, limit)
}

// ---------------------------------------------------------------- verifications

// Verification mirrors a verifications row.
type Verification struct {
	AccountID int64
	RunAt     string
	Trigger   string
	NextAt    string
	Rounds    int64
	Dklb      string
	CreatedAt string
}

func (q *Q) verifications(query string, args ...any) []*Verification {
	var out []*Verification
	q.rows(query, args, func(r *sql.Rows) error {
		v := &Verification{}
		err := r.Scan(&v.AccountID, &v.RunAt, &v.Trigger, &v.NextAt, &v.Rounds, &v.Dklb, &v.CreatedAt)
		out = append(out, v)
		return err
	})
	return out
}

const verificationCols = "account_id, run_at, trigger, next_at, rounds, dklb, created_at"

func (q *Q) UpsertVerification(accountID int64, runAt, trigger, nextAt, createdAt, dklb string) {
	q.exec(`INSERT INTO verifications (account_id, run_at, trigger, next_at, rounds, dklb, created_at)
           VALUES (?, ?, ?, ?, 0, ?, ?)
           ON CONFLICT(account_id) DO UPDATE SET
             run_at = excluded.run_at, trigger = excluded.trigger,
             next_at = excluded.next_at, rounds = 0, dklb = excluded.dklb,
             created_at = excluded.created_at`, accountID, runAt, trigger, nextAt, dklb, createdAt)
}

func (q *Q) GetVerification(accountID int64) *Verification {
	list := q.verifications("SELECT "+verificationCols+" FROM verifications WHERE account_id = ?", accountID)
	if len(list) == 0 {
		return nil
	}
	return list[0]
}

func (q *Q) VerifyingAccounts(userID int64) map[int64]bool {
	out := map[int64]bool{}
	q.rows(`SELECT v.account_id FROM verifications v
           JOIN accounts a ON a.id = v.account_id WHERE a.user_id = ?`, []any{userID}, func(r *sql.Rows) error {
		var id int64
		err := r.Scan(&id)
		out[id] = true
		return err
	})
	return out
}

func (q *Q) DueVerifications(now string, limit int) []*Verification {
	return q.verifications("SELECT "+verificationCols+" FROM verifications WHERE next_at <= ? ORDER BY next_at LIMIT ?", now, limit)
}

func (q *Q) BumpVerification(accountID int64, nextAt string) {
	q.exec("UPDATE verifications SET rounds = rounds + 1, next_at = ? WHERE account_id = ?", nextAt, accountID)
}

func (q *Q) DeleteVerification(accountID int64) {
	q.exec("DELETE FROM verifications WHERE account_id = ?", accountID)
}

func (q *Q) PurgeVerifications(cutoff string) int64 {
	return affected(q.exec("DELETE FROM verifications WHERE created_at <= ?", cutoff))
}

func (q *Q) ClearVerifications() int64 { return affected(q.exec("DELETE FROM verifications")) }

// ---------------------------------------------------------------- credential notices

// CredentialNotice mirrors a credential_notices row.
type CredentialNotice struct {
	AccountID int64
	Attempts  int64
	NextAt    string
}

func (q *Q) credentialNotices(query string, args ...any) []*CredentialNotice {
	var out []*CredentialNotice
	q.rows(query, args, func(r *sql.Rows) error {
		n := &CredentialNotice{}
		err := r.Scan(&n.AccountID, &n.Attempts, &n.NextAt)
		out = append(out, n)
		return err
	})
	return out
}

func (q *Q) QueueCredentialNotice(accountID int64, nextAt string) {
	q.exec(`INSERT INTO credential_notices (account_id, next_at) VALUES (?, ?)
             ON CONFLICT(account_id) DO NOTHING`, accountID, nextAt)
}

func (q *Q) GetCredentialNotice(accountID int64) *CredentialNotice {
	list := q.credentialNotices("SELECT account_id, attempts, next_at FROM credential_notices WHERE account_id = ?", accountID)
	if len(list) == 0 {
		return nil
	}
	return list[0]
}

func (q *Q) DueCredentialNotices(now string, maxAttempts, limit int) []*CredentialNotice {
	return q.credentialNotices(`SELECT account_id, attempts, next_at FROM credential_notices WHERE next_at <= ? AND attempts < ?
                   ORDER BY next_at, account_id LIMIT ?`, now, maxAttempts, limit)
}

func (q *Q) AttemptCredentialNotice(accountID int64, nextAt string) {
	q.exec("UPDATE credential_notices SET attempts = attempts + 1, next_at = ? WHERE account_id = ?", nextAt, accountID)
}

func (q *Q) DeleteCredentialNotice(accountID int64) {
	q.exec("DELETE FROM credential_notices WHERE account_id = ?", accountID)
}

// ---------------------------------------------------------------- accounts

func (q *Q) CountAccounts(userID int64) int64 {
	return q.count("SELECT COUNT(*) AS count FROM accounts WHERE user_id = ?", userID)
}

func (q *Q) AccountUsernameTaken(username string) bool {
	return q.count("SELECT COUNT(*) FROM accounts WHERE csu_username = ?", username) > 0
}

// ListAccounts returns raw (still encrypted) rows.
func (q *Q) ListAccounts(userID int64) []*Account {
	return q.accounts("WHERE user_id = ? ORDER BY id", userID)
}

func (q *Q) GetAccount(userID, accountID int64) *Account {
	return openAccount(q.account("WHERE user_id = ? AND id = ?", userID, accountID))
}

func (q *Q) GetAccountByID(accountID int64) *Account {
	return openAccount(q.account("WHERE id = ?", accountID))
}

// NotificationTarget mirrors db.get_account_notification_target.
type NotificationTarget struct {
	CsuUsername string
	AuthError   string
	Enabled     int64
	UserID      int64
	Email       string
}

func (q *Q) GetAccountNotificationTarget(accountID int64) *NotificationTarget {
	var out *NotificationTarget
	q.rows(`SELECT a.csu_username, a.auth_error, a.enabled, a.user_id, u.email
           FROM accounts a JOIN users u ON u.id = a.user_id
           WHERE a.id = ?`, []any{accountID}, func(r *sql.Rows) error {
		t := &NotificationTarget{}
		err := r.Scan(&t.CsuUsername, &t.AuthError, &t.Enabled, &t.UserID, &t.Email)
		out = t
		return err
	})
	return out
}

func (q *Q) GetAccountByUsername(userID int64, username string) *Account {
	return openAccount(q.account("WHERE user_id = ? AND csu_username = ?", userID, username))
}

// AllAccountsRaw does not decrypt (startup checks run before the key may exist).
func (q *Q) AllAccountsRaw() []*Account { return q.accounts("ORDER BY id") }

// SetAuthError mirrors db.set_auth_error.
func (q *Q) SetAuthError(accountID int64, kind string) bool {
	if !validAuthError(kind) {
		panic(dbPanic{fmt.Errorf("%s is not a valid AuthError", pyReprStr(kind))})
	}
	var n int64
	_ = q.Tx(func(tx *Q) error {
		n = affected(tx.exec(`UPDATE accounts SET auth_error = ?, updated_at = ?
                WHERE id = ?`, kind, nowISO(), accountID))
		if kind != AuthBadCredentials {
			tx.DeleteCredentialNotice(accountID)
		}
		return nil
	})
	return n > 0
}

var insertColumns = []string{"user_id", "csu_username", "password_enc", "enabled", "jd", "wd", "dkdz", "token",
	"casual", "cookies", "token_at", "auth_error", "created_at", "updated_at", "checkin_start", "checkin_end",
	"not_before", "lx"}

// InsertAccount mirrors db.insert_account; integrity errors are returned.
func (q *Q) InsertAccount(row map[string]any) (*Account, error) {
	payload := map[string]any{"token": "", "casual": nil, "cookies": nil, "token_at": nil,
		"checkin_start": nil, "checkin_end": nil, "not_before": nil,
		"auth_error": "", "dkdz": "", "jd": nil, "wd": nil, "lx": ""}
	for k, v := range row {
		payload[k] = v
	}
	sealed, err := sealFields(payload)
	if err != nil {
		return nil, err
	}
	args := make([]any, len(insertColumns))
	for i, c := range insertColumns {
		args[i] = sealed[c]
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?, ", len(insertColumns)), ", ")
	if _, err := q.execErr("INSERT INTO accounts ("+strings.Join(insertColumns, ", ")+") VALUES ("+placeholders+")", args...); err != nil {
		return nil, err
	}
	return q.GetAccountByUsername(row["user_id"].(int64), row["csu_username"].(string)), nil
}

var updatable = map[string]bool{
	"password_enc": true, "enabled": true, "jd": true, "wd": true, "dkdz": true,
	"casual": true, "token": true, "cookies": true, "token_at": true,
	"last_run_at": true, "last_status": true, "last_message": true, "auth_error": true, "updated_at": true,
	"checkin_start": true, "checkin_end": true, "not_before": true, "lx": true,
}

// UpdateAccount mirrors db.update_account.
func (q *Q) UpdateAccount(accountID int64, fields map[string]any) {
	var keys []string
	for k := range fields {
		if updatable[k] {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return
	}
	sort.Strings(keys)
	sealed, err := sealFields(fields)
	check(err)
	assignments := make([]string, len(keys))
	args := make([]any, 0, len(keys)+1)
	for i, k := range keys {
		assignments[i] = k + " = ?"
		args = append(args, sealed[k])
	}
	args = append(args, accountID)
	_ = q.Tx(func(tx *Q) error {
		tx.exec("UPDATE accounts SET "+strings.Join(assignments, ", ")+" WHERE id = ?", args...)
		if v, ok := fields["auth_error"]; ok && v != AuthBadCredentials {
			tx.DeleteCredentialNotice(accountID)
		}
		return nil
	})
}

func (q *Q) DeleteAccount(userID, accountID int64) bool {
	return affected(q.exec("DELETE FROM accounts WHERE user_id = ? AND id = ?", userID, accountID)) > 0
}

func (q *Q) AllEnabledAccounts() []*Account {
	list := q.accounts("WHERE enabled = 1 AND auth_error = ''")
	for _, a := range list {
		openAccount(a)
	}
	return list
}

// ---------------------------------------------------------------- scheduler lease

func (q *Q) AcquireSchedulerLease(owner, now, staleBefore string) bool {
	acquired := false
	_ = q.Tx(func(tx *Q) error {
		row := tx.one("SELECT owner, heartbeat_at FROM scheduler_lease WHERE id = 1")
		if row == nil {
			tx.exec("INSERT INTO scheduler_lease (id, owner, heartbeat_at) VALUES (1, ?, ?)", owner, now)
			acquired = true
			return nil
		}
		if row.Get("owner") == owner || row.Get("heartbeat_at").(string) <= staleBefore {
			tx.exec("UPDATE scheduler_lease SET owner = ?, heartbeat_at = ? WHERE id = 1", owner, now)
			acquired = true
		}
		return nil
	})
	return acquired
}

func (q *Q) ReleaseSchedulerLease(owner string) {
	q.exec("DELETE FROM scheduler_lease WHERE owner = ?", owner)
}

func (q *Q) HeartbeatSchedulerLease(owner, now string) bool {
	return affected(q.exec("UPDATE scheduler_lease SET heartbeat_at = ? WHERE id = 1 AND owner = ?", now, owner)) == 1
}

// DeleteUser cascades to accounts, sessions and records (e2e cleanup).
func (q *Q) DeleteUser(email string) {
	q.exec("DELETE FROM users WHERE email = ?", email)
}

// ---------------------------------------------------------------- schedule notices

// ScheduleNotice mirrors a schedule_notices row.
type ScheduleNotice struct {
	AccountID    int64
	NotBefore    string
	CheckinStart string
	CheckinEnd   string
	Attempts     int64
	NextAt       string
}

func (q *Q) scheduleNotices(query string, args ...any) []*ScheduleNotice {
	var out []*ScheduleNotice
	q.rows(query, args, func(r *sql.Rows) error {
		n := &ScheduleNotice{}
		err := r.Scan(&n.AccountID, &n.NotBefore, &n.CheckinStart, &n.CheckinEnd, &n.Attempts, &n.NextAt)
		out = append(out, n)
		return err
	})
	return out
}

const scheduleNoticeCols = "account_id, not_before, checkin_start, checkin_end, attempts, next_at"

func (q *Q) QueueScheduleNotice(accountID int64, notBefore, start, end string) {
	q.exec(`INSERT INTO schedule_notices (account_id, not_before, checkin_start, checkin_end, next_at)
             VALUES (?, ?, ?, ?, ?) ON CONFLICT(account_id) DO UPDATE SET
             not_before=excluded.not_before, checkin_start=excluded.checkin_start,
             checkin_end=excluded.checkin_end, attempts=0, next_at=excluded.next_at`,
		accountID, notBefore, start, end, nowISO())
}

func (q *Q) DueScheduleNotices(now string, maxAttempts, limit int) []*ScheduleNotice {
	return q.scheduleNotices("SELECT "+scheduleNoticeCols+` FROM schedule_notices WHERE next_at <= ? OR attempts >= ?
                   ORDER BY next_at, account_id LIMIT ?`, now, maxAttempts, limit)
}

func (q *Q) GetScheduleNotice(accountID int64) *ScheduleNotice {
	list := q.scheduleNotices("SELECT "+scheduleNoticeCols+" FROM schedule_notices WHERE account_id = ?", accountID)
	if len(list) == 0 {
		return nil
	}
	return list[0]
}

func (q *Q) AttemptScheduleNotice(accountID int64, nextAt string) {
	q.exec("UPDATE schedule_notices SET attempts = attempts + 1, next_at = ? WHERE account_id = ?", nextAt, accountID)
}

func (q *Q) DeleteScheduleNotice(accountID int64) {
	q.exec("DELETE FROM schedule_notices WHERE account_id = ?", accountID)
}
