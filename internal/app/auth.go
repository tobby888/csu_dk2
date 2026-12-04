package app

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

// Sign-up and sign-in happen on the web page with a username and password;
// there is no email anywhere. New users need a register code from an admin
// (unless CSU_DK_REQUIRE_REGISTER_CODE=false).

const (
	SessionCookie = "csu_dk_session"

	passwordMinLen    = 8
	passwordMaxLen    = 128
	pbkdf2Iterations  = 600_000
	pbkdf2Scheme      = "pbkdf2_sha256"
	badLoginMessage   = "用户名或密码错误"
	noPasswordMessage = "该用户还没有设置密码，请联系管理员重置"
)

var authGuards struct {
	registerIP   *SlidingWindow
	userFailures *FailureCooldown
	ipFailures   *FailureCooldown
}

func initAuth() {
	authGuards.registerIP = NewSlidingWindow(Cfg.RegisterIP().WindowMS, Cfg.RegisterIP().Max)
	authGuards.userFailures = NewFailureCooldown(Cfg.LoginFailMax, Cfg.LoginFailCooldown)
	authGuards.ipFailures = NewFailureCooldown(Cfg.LoginFailMaxIP, Cfg.LoginFailCooldown)
}

// ResetAuthGuards clears login/registration limits (tests, admin).
func ResetAuthGuards() { initAuth() }

func sha256Hex(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// ---------------------------------------------------------------- passwords

// HashPassword returns "pbkdf2_sha256$<iterations>$<salt>$<hash>".
func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iterations, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s$%d$%s$%s", pbkdf2Scheme, pbkdf2Iterations,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// dummyHash keeps the timing of unknown-user logins close to real ones.
var dummyHash = sync.OnceValue(func() string {
	h, _ := HashPassword("not-a-real-password")
	return h
})

// CheckPassword verifies a password against a stored hash.
func CheckPassword(password, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != pbkdf2Scheme {
		return false
	}
	iterations, err := strconv.Atoi(parts[1])
	if err != nil || iterations < 1 || iterations > 10_000_000 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[2])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iterations, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

func validatePassword(password string) error {
	if n := pyjson.Len(password); n < passwordMinLen || n > passwordMaxLen {
		return BadRequest(fmt.Sprintf("密码长度需为 %d-%d 位", passwordMinLen, passwordMaxLen))
	}
	return nil
}

func validateUsername(raw string) (string, error) {
	name := NormalizeUsername(raw)
	if !usernamePattern.MatchString(name) {
		return "", BadRequest("用户名需为 3-32 位小写字母、数字、下划线、点或短横线，且不能以点或短横线开头")
	}
	return name, nil
}

// RandomPassword makes a readable temporary password (admin reset).
func RandomPassword() string {
	raw := randomFrom("abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789", 12)
	return raw[:4] + "-" + raw[4:8] + "-" + raw[8:]
}

// IsAdmin reports whether the username may open the admin panel.
func IsAdmin(username string) bool {
	for _, admin := range Cfg.AdminUsers {
		if admin == username {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- register / login

// AuthResult is the outcome of a register or login attempt.
type AuthResult struct {
	OK     bool
	User   *User
	Token  string
	Reason string
}

// errAuthReason aborts the registration transaction with a user-facing reason.
type errAuthReason struct{ reason string }

func (e errAuthReason) Error() string { return e.reason }

// Register creates a user (consuming a register code when required) and
// signs it in.
func Register(username, password, registerCode, ip, userAgent string) (AuthResult, error) {
	name, err := validateUsername(username)
	if err != nil {
		return AuthResult{}, err
	}
	if err := validatePassword(password); err != nil {
		return AuthResult{}, err
	}
	if v := authGuards.registerIP.Take(ip); !v.OK {
		return AuthResult{}, RateLimited(fmt.Sprintf("注册过于频繁，请 %d 秒后再试", v.RetryAfterSec), v.RetryAfterSec)
	}
	hash, err := HashPassword(password)
	if err != nil {
		return AuthResult{}, err
	}
	now := LocalNow(Cfg.TZ)
	nowText := ToLocalISO(now)
	var user *User
	var token string
	err = DB.Tx(func(q *Q) error {
		if q.FindUserByUsername(name) != nil {
			return errAuthReason{"该用户名已被注册"}
		}
		var codeID int64
		if Cfg.RequireRegisterCode {
			id, reason := q.claimRegisterCode(registerCode, nowText)
			if reason != "" {
				return errAuthReason{reason}
			}
			codeID = id
		}
		if user = q.InsertUser(name, hash, nowText); user == nil {
			return errAuthReason{"该用户名已被注册"}
		}
		if codeID != 0 {
			q.RecordRegisterCodeUse(codeID, user.ID, name, ip, nowText)
		}
		token = insertSession(q, user.ID, now, userAgent)
		return nil
	})
	var reason errAuthReason
	if errors.As(err, &reason) {
		return AuthResult{Reason: reason.reason}, nil
	}
	if err != nil {
		return AuthResult{}, err
	}
	logInfo("auth.user_registered", "user_id", user.ID, "username", name, "ip", ip)
	return AuthResult{OK: true, User: user, Token: token}, nil
}

func loginBlocked(name, ip string) error {
	wait := authGuards.ipFailures.BlockedFor(ip)
	if name != "" {
		wait = max(wait, authGuards.userFailures.BlockedFor(name))
	}
	if wait > 0 {
		return RateLimited(fmt.Sprintf("登录失败次数过多，请 %d 秒后再试", wait), wait)
	}
	return nil
}

// Login checks a username/password pair and creates a session.
func Login(username, password, ip, userAgent string) (AuthResult, error) {
	name := NormalizeUsername(username)
	if name == "" || password == "" {
		return AuthResult{Reason: "请输入用户名和密码"}, nil
	}
	if pyjson.Len(password) > passwordMaxLen || pyjson.Len(name) > 254 {
		return AuthResult{Reason: badLoginMessage}, nil
	}
	if err := loginBlocked(name, ip); err != nil {
		return AuthResult{}, err
	}
	user := DB.Q().FindUserByUsername(name)
	switch {
	case user == nil:
		CheckPassword(password, dummyHash())
	case user.PasswordHash == "":
		CheckPassword(password, dummyHash())
		return AuthResult{Reason: noPasswordMessage}, nil
	case CheckPassword(password, user.PasswordHash):
		authGuards.userFailures.Clear(name)
		token := CreateSession(user.ID, userAgent)
		logInfo("auth.login", "user_id", user.ID, "ip", ip)
		return AuthResult{OK: true, User: user, Token: token}, nil
	}
	count := authGuards.userFailures.RecordFailure(name)
	authGuards.ipFailures.RecordFailure(ip)
	var userID any
	if user != nil {
		userID = user.ID
	}
	logWarning("auth.login_failed", "user_id", userID, "username", name, "ip", ip, "failures", count)
	return AuthResult{Reason: badLoginMessage}, nil
}

// ChangePassword lets a signed-in user replace their password; other
// sessions are signed out.
func ChangePassword(user *User, current, next, keepToken string) error {
	if err := loginBlocked(user.Username, ""); err != nil {
		return err
	}
	fresh := DB.Q().FindUserByID(user.ID)
	if fresh == nil {
		return Unauthorized()
	}
	if fresh.PasswordHash != "" && !CheckPassword(current, fresh.PasswordHash) {
		authGuards.userFailures.RecordFailure(fresh.Username)
		return BadRequest("当前密码不正确")
	}
	if err := validatePassword(next); err != nil {
		return err
	}
	hash, err := HashPassword(next)
	if err != nil {
		return err
	}
	_ = DB.Tx(func(q *Q) error {
		q.SetPasswordHash(fresh.ID, hash)
		q.exec("DELETE FROM sessions WHERE user_id = ? AND token_hash <> ?", fresh.ID, sha256Hex(keepToken))
		return nil
	})
	logInfo("auth.password_changed", "user_id", fresh.ID)
	return nil
}

// ResetPassword sets a new password for a user and signs out all sessions.
func ResetPassword(userID int64, password string) error {
	if err := validatePassword(password); err != nil {
		return err
	}
	hash, err := HashPassword(password)
	if err != nil {
		return err
	}
	var found bool
	_ = DB.Tx(func(q *Q) error {
		found = q.SetPasswordHash(userID, hash)
		q.exec("DELETE FROM sessions WHERE user_id = ?", userID)
		return nil
	})
	if !found {
		return NewAppError("用户不存在", 404, true)
	}
	if u := DB.Q().FindUserByID(userID); u != nil {
		authGuards.userFailures.Clear(u.Username)
	}
	return nil
}

// ---------------------------------------------------------------- sessions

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
