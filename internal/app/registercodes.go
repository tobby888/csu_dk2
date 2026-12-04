package app

import (
	"database/sql"
	"strings"
	"time"
)

// Register codes gate sign-up: every new user needs one (unless
// CSU_DK_REQUIRE_REGISTER_CODE=false). Admins mint them in the admin panel
// or with `csu-dk register-code`.

const registerCodeChars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

// RegisterCode mirrors a register_codes row.
type RegisterCode struct {
	ID        int64
	Code      string
	Note      string
	MaxUses   int64
	UsedCount int64
	ExpiresAt *string
	Revoked   int64
	CreatedBy string
	CreatedAt string
}

// State describes the code for the admin panel.
func (c *RegisterCode) State(now string) string {
	switch {
	case c.Revoked != 0:
		return "已作废"
	case c.ExpiresAt != nil && *c.ExpiresAt != "" && now > *c.ExpiresAt:
		return "已过期"
	case c.UsedCount >= c.MaxUses:
		return "已用完"
	}
	return "可用"
}

// RegisterCodeUse mirrors a register_code_uses row.
type RegisterCodeUse struct {
	ID       int64
	CodeID   int64
	Code     string
	UserID   *int64
	Username string // stored in the email column
	IP       string
	UsedAt   string
}

// NormalizeRegisterCode trims and upper-cases user input.
func NormalizeRegisterCode(code string) string {
	return strings.ToUpper(strings.ReplaceAll(pyStrip(code), " ", ""))
}

func newRegisterCodeText() string {
	raw := randomFrom(registerCodeChars, 12)
	return raw[:4] + "-" + raw[4:8] + "-" + raw[8:]
}

const registerCodeCols = "id, code, note, max_uses, used_count, expires_at, revoked, created_by, created_at"

func (q *Q) registerCodes(where string, args ...any) []*RegisterCode {
	var out []*RegisterCode
	q.rows("SELECT "+registerCodeCols+" FROM register_codes "+where, args, func(r *sql.Rows) error {
		c := &RegisterCode{}
		var exp sql.NullString
		err := r.Scan(&c.ID, &c.Code, &c.Note, &c.MaxUses, &c.UsedCount, &exp, &c.Revoked, &c.CreatedBy, &c.CreatedAt)
		if exp.Valid {
			c.ExpiresAt = &exp.String
		}
		out = append(out, c)
		return err
	})
	return out
}

// ListRegisterCodes returns all codes, newest first.
func (q *Q) ListRegisterCodes() []*RegisterCode { return q.registerCodes("ORDER BY id DESC") }

// GetRegisterCode returns one code by id.
func (q *Q) GetRegisterCode(id int64) *RegisterCode {
	list := q.registerCodes("WHERE id = ?", id)
	if len(list) == 0 {
		return nil
	}
	return list[0]
}

// CreateRegisterCodes mints count codes.
func (q *Q) CreateRegisterCodes(count, maxUses int, expiresAt *string, note, createdBy string) []*RegisterCode {
	var out []*RegisterCode
	_ = q.Tx(func(tx *Q) error {
		now := nowISO()
		for i := 0; i < count; i++ {
			for {
				code := newRegisterCodeText()
				if _, err := tx.execErr(`INSERT INTO register_codes (code, note, max_uses, expires_at, created_by, created_at)
					VALUES (?, ?, ?, ?, ?, ?)`, code, note, maxUses, expiresAt, createdBy, now); err != nil {
					if strings.Contains(err.Error(), "UNIQUE") {
						continue
					}
					panic(dbPanic{err})
				}
				out = append(out, tx.registerCodes("WHERE code = ?", code)...)
				break
			}
		}
		return nil
	})
	return out
}

// RevokeRegisterCode marks a code unusable.
func (q *Q) RevokeRegisterCode(id int64) bool {
	return affected(q.exec("UPDATE register_codes SET revoked = 1 WHERE id = ? AND revoked = 0", id)) > 0
}

// DeleteRegisterCode removes a code and its use history.
func (q *Q) DeleteRegisterCode(id int64) bool {
	return affected(q.exec("DELETE FROM register_codes WHERE id = ?", id)) > 0
}

// claimRegisterCode validates and consumes one use; returns a reason on failure.
func (q *Q) claimRegisterCode(input, now string) (int64, string) {
	code := NormalizeRegisterCode(input)
	if code == "" {
		return 0, "新用户注册需要填写注册码，请向管理员索取"
	}
	list := q.registerCodes("WHERE code = ?", code)
	if len(list) == 0 {
		return 0, "注册码无效"
	}
	c := list[0]
	if state := c.State(now); state != "可用" {
		return 0, "注册码" + state
	}
	if affected(q.exec("UPDATE register_codes SET used_count = used_count + 1 WHERE id = ? AND used_count < max_uses AND revoked = 0", c.ID)) != 1 {
		return 0, "注册码已用完"
	}
	return c.ID, ""
}

// RecordRegisterCodeUse logs which user consumed a code.
func (q *Q) RecordRegisterCodeUse(codeID, userID int64, username, ip, at string) {
	q.exec("INSERT INTO register_code_uses (code_id, user_id, email, ip, used_at) VALUES (?, ?, ?, ?, ?)",
		codeID, userID, username, ip, at)
}

// RegisterCodeUses lists uses (all when codeID == 0).
func (q *Q) RegisterCodeUses(codeID int64, userID int64) []*RegisterCodeUse {
	where := []string{}
	args := []any{}
	if codeID != 0 {
		where = append(where, "u.code_id = ?")
		args = append(args, codeID)
	}
	if userID != 0 {
		where = append(where, "u.user_id = ?")
		args = append(args, userID)
	}
	clause := ""
	if len(where) > 0 {
		clause = "WHERE " + strings.Join(where, " AND ")
	}
	var out []*RegisterCodeUse
	q.rows(`SELECT u.id, u.code_id, c.code, u.user_id, u.email, u.ip, u.used_at
		FROM register_code_uses u JOIN register_codes c ON c.id = u.code_id `+clause+` ORDER BY u.id DESC`, args,
		func(r *sql.Rows) error {
			u := &RegisterCodeUse{}
			var uid sql.NullInt64
			err := r.Scan(&u.ID, &u.CodeID, &u.Code, &uid, &u.Username, &u.IP, &u.UsedAt)
			if uid.Valid {
				u.UserID = &uid.Int64
			}
			out = append(out, u)
			return err
		})
	return out
}

// MintRegisterCodes is the CLI helper (`register-code`).
func MintRegisterCodes(count, maxUses, days int, note string) []*RegisterCode {
	var expires *string
	if days > 0 {
		e := ToLocalISO(LocalNow(Cfg.TZ).Add(time.Duration(days) * 24 * time.Hour))
		expires = &e
	}
	codes := DB.Q().CreateRegisterCodes(count, maxUses, expires, note, "cli")
	logInfo("admin.register_codes_created", "count", len(codes), "max_uses", maxUses, "by", "cli")
	return codes
}
