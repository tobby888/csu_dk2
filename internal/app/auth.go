package app

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"strings"
	"time"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

const (
	SessionCookie   = "csu_dk_session"
	maxCodeAttempts = 5
)

var (
	emailRE      = regexp.MustCompile(`^[^` + pySpaceChars + `@]+@[^` + pySpaceChars + `@]+\.[^` + pySpaceChars + `@]+$`)
	sixDigits    = regexp.MustCompile(`^[0-9]{6}$`)
	authLimiters struct{ requestIP, verifyIP *SlidingWindow }
)

const pySpaceChars = `\t\n\v\f\r \x{1c}-\x{1f}\x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}`

func initAuth() {
	authLimiters.requestIP = NewSlidingWindow(Cfg.RequestIP().WindowMS, Cfg.RequestIP().Max)
	authLimiters.verifyIP = NewSlidingWindow(Cfg.VerifyIP().WindowMS, Cfg.VerifyIP().Max)
}

func sha256Hex(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// HashLoginCode mirrors auth.hash_login_code (HMAC with the master key).
func HashLoginCode(email, code string) (string, error) {
	keyText, err := ReadMasterKey()
	if err != nil {
		return "", err
	}
	key, err := base64.StdEncoding.DecodeString(keyText)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(email + ":" + code))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

// NormalizeEmail mirrors auth.normalize_email.
func NormalizeEmail(email string) (string, error) {
	value := strings.ToLower(pyStrip(email))
	if !emailRE.MatchString(value) {
		return "", BadRequest("邮箱格式不正确")
	}
	if pyjson.Len(value) > 254 {
		return "", BadRequest("邮箱过长")
	}
	return value, nil
}

func assertEmailAllowed(email string) error {
	if len(Cfg.AllowedEmails) == 0 {
		return nil
	}
	for _, allowed := range Cfg.AllowedEmails {
		if allowed == email {
			return nil
		}
	}
	return Forbidden("该邮箱不在允许名单内，无法登录")
}

// AllowlistEnabled mirrors auth.allowlist_enabled.
func AllowlistEnabled() bool { return len(Cfg.AllowedEmails) > 0 }

// IsAdminEmail reports whether the address may open the admin panel.
func IsAdminEmail(email string) bool {
	for _, admin := range Cfg.AdminEmails {
		if admin == email {
			return true
		}
	}
	return false
}

func enforce(limiter *SlidingWindow, key, message string) error {
	if v := limiter.Take(key); !v.OK {
		return RateLimited(fmt.Sprintf("%s，请 %d 秒后再试", message, v.RetryAfterSec), v.RetryAfterSec)
	}
	return nil
}

func randomCode() string {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		panic(err)
	}
	return fmt.Sprintf("%06d", n.Int64())
}

// RequestLoginCode mirrors auth.request_login_code.
func RequestLoginCode(email, ip string) (MailResult, error) {
	normalized, err := NormalizeEmail(email)
	if err != nil {
		return MailResult{}, err
	}
	if err := assertEmailAllowed(normalized); err != nil {
		return MailResult{}, err
	}
	if err := enforce(authLimiters.requestIP, ip, "请求过于频繁"); err != nil {
		return MailResult{}, err
	}
	code := randomCode()
	codeHash, err := HashLoginCode(normalized, code)
	if err != nil {
		return MailResult{}, err
	}
	var codeID int64
	err = DB.Tx(func(q *Q) error {
		now := LocalNow(Cfg.TZ)
		if previous, ok := q.LatestCodeRequest(normalized); ok {
			prev, perr := ParseLocal(previous)
			if perr == nil {
				elapsed := now.Sub(prev).Seconds()
				if elapsed < float64(Cfg.CodeCooldownSeconds) {
					wait := pyRound(float64(Cfg.CodeCooldownSeconds) - elapsed)
					if wait < 1 {
						wait = 1
					}
					return RateLimited(fmt.Sprintf("请求过于频繁，请 %d 秒后再试", wait), wait)
				}
			}
		}
		dayAgo := ToLocalISO(now.Add(-24 * time.Hour))
		if q.CountRecentCodes(normalized, dayAgo) >= int64(Cfg.LoginCodeDailyMax) {
			return RateLimited(fmt.Sprintf("该邮箱 24 小时内最多请求 %d 次验证码，请稍后再试", Cfg.LoginCodeDailyMax), 3600)
		}
		codeID = q.InsertLoginCode(normalized, codeHash,
			ToLocalISO(now.Add(time.Duration(Cfg.CodeMinutes)*time.Minute)), ToLocalISO(now))
		return nil
	})
	if err != nil {
		return MailResult{}, err
	}
	result, err := SendLoginCode(normalized, code)
	if err != nil {
		DB.Q().DeleteLoginCode(codeID) // 发送失败时撤销验证码。
		return MailResult{}, err
	}
	return result, nil
}

// VerifyResult mirrors auth.VerifyResult.
type VerifyResult struct {
	OK     bool
	User   *User
	Token  string
	Reason string
}

// errVerifyReason aborts the login transaction with a user-facing reason.
type errVerifyReason struct{ reason string }

func (e errVerifyReason) Error() string { return e.reason }

// VerifyLoginCode mirrors auth.verify_login_code; registerCode is the
// Go port's sign-up gate (required for new, non-admin users).
func VerifyLoginCode(email, code, ip, userAgent, registerCode string) (VerifyResult, error) {
	normalized, err := NormalizeEmail(email)
	if err != nil {
		return VerifyResult{}, err
	}
	if err := assertEmailAllowed(normalized); err != nil {
		return VerifyResult{}, err
	}
	if err := enforce(authLimiters.verifyIP, ip, "尝试过于频繁"); err != nil {
		return VerifyResult{}, err
	}
	row := DB.Q().LatestLoginCode(normalized)
	if row == nil {
		return VerifyResult{Reason: "请先获取验证码"}, nil
	}
	nowText := ToLocalISO(LocalNow(Cfg.TZ))
	if nowText > row.ExpiresAt {
		return VerifyResult{Reason: "验证码已过期，请重新获取"}, nil
	}
	if row.Attempts >= maxCodeAttempts {
		return VerifyResult{Reason: "尝试次数过多，请重新获取验证码"}, nil
	}
	provided := pyStrip(code)
	actual := ""
	if sixDigits.MatchString(provided) {
		if actual, err = HashLoginCode(normalized, provided); err != nil {
			return VerifyResult{}, err
		}
	}
	if !hmac.Equal([]byte(actual), []byte(row.CodeHash)) {
		DB.Q().BumpCodeAttempts(row.ID)
		return VerifyResult{Reason: "验证码不正确"}, nil
	}

	now := LocalNow(Cfg.TZ)
	var user *User
	var token string
	// 原子完成验证码消费、注册码核销、用户创建和会话创建
	err = DB.Tx(func(q *Q) error {
		if !q.ConsumeLoginCode(row.ID, maxCodeAttempts) {
			return errVerifyReason{"验证码已被使用，请重新获取"}
		}
		existing := q.FindUserByEmail(normalized)
		var codeID int64
		if existing == nil && Cfg.RequireRegisterCode && !IsAdminEmail(normalized) {
			id, reason := q.claimRegisterCode(registerCode, nowText)
			if reason != "" {
				return errVerifyReason{reason}
			}
			codeID = id
		}
		created := false
		user, created = q.UpsertUser(normalized, nowText)
		if created && codeID != 0 {
			q.RecordRegisterCodeUse(codeID, user.ID, normalized, ip, nowText)
		}
		token = insertSession(q, user.ID, now, userAgent)
		return nil
	})
	var reason errVerifyReason
	if errors.As(err, &reason) {
		return VerifyResult{Reason: reason.reason}, nil
	}
	if err != nil {
		return VerifyResult{}, err
	}
	if user.LastLoginAt == nil {
		logInfo("auth.user_registered", "user_id", user.ID, "email", normalized, "ip", ip)
	}
	return VerifyResult{OK: true, User: user, Token: token}, nil
}

func tokenURLSafe(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(buf)
}

func insertSession(q *Q, userID int64, now time.Time, userAgent string) string {
	token := tokenURLSafe(32)
	q.InsertSession(sha256Hex(token), userID, ToLocalISO(now),
		ToLocalISO(now.Add(time.Duration(Cfg.SessionDays)*24*time.Hour)), pyjson.Slice(userAgent, 200))
	q.TouchUserLogin(userID, ToLocalISO(now))
	q.TrimSessions(userID, Cfg.MaxSessionsPerUser)
	return token
}

// CreateSession mirrors auth.create_session.
func CreateSession(userID int64, userAgent string) string {
	var token string
	_ = DB.Tx(func(q *Q) error {
		token = insertSession(q, userID, LocalNow(Cfg.TZ), userAgent)
		return nil
	})
	return token
}

// ResolveSession mirrors auth.resolve_session.
func ResolveSession(token string) *User {
	if token == "" {
		return nil
	}
	q := DB.Q()
	row := q.FindSession(sha256Hex(token))
	if row == nil {
		return nil
	}
	if ToLocalISO(LocalNow(Cfg.TZ)) > row.ExpiresAt {
		q.DeleteSession(row.TokenHash)
		return nil
	}
	return q.FindUserByID(row.UserID)
}

// DestroySession mirrors auth.destroy_session.
func DestroySession(token string) {
	if token != "" {
		DB.Q().DeleteSession(sha256Hex(token))
	}
}

// sessionCookieHeader renders Starlette's set_cookie output.
func sessionCookieHeader(token string) string {
	h := fmt.Sprintf("%s=%s; HttpOnly; Max-Age=%d; Path=/; SameSite=lax", SessionCookie, token, Cfg.SessionDays*86_400)
	if Cfg.CookieSecure {
		h += "; Secure"
	}
	return h
}

// deleteCookieHeader renders Starlette's delete_cookie output.
func deleteCookieHeader() string {
	expires := time.Now().UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")
	return fmt.Sprintf(`%s=""; expires=%s; Max-Age=0; Path=/; SameSite=lax`, SessionCookie, expires)
}
