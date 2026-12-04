package app

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

const (
	okCode           = "200"
	noTaskCode       = "331"
	verifyRecheckSec = 30.0
	verifyMaxRounds  = 3
	jitterAttempts   = 2
	EntryCheckin     = "checkin"
	EntryRelogin     = "relogin"
	EntryRefresh     = "refresh"
	EntryCreate      = "create_account"
	EntryUpdate      = "update_account"
)

func businessCode(code string) bool { return code == okCode || code == noTaskCode }
func authCode(code string) bool     { return code == "401" || code == "403" }
func userEntry(entry string) bool   { return entry == EntryCreate || entry == EntryUpdate }

// Login protection state (module globals of checkin.py).
var (
	loginMu            sync.Mutex
	loginPausedUntilTs float64
	casGate            chan struct{}
	credentialFailures *FailureCooldown
	userFailures       *FailureCooldown
	ipFailures         *FailureCooldown
	globalAttempts     *SlidingWindow // nil when disabled
	attemptGap         *SlidingWindow // nil when disabled
	reloginLimiter     *SlidingWindow
)

// initCheckin builds the limiters from configuration.
func initCheckin() {
	casGate = make(chan struct{}, Cfg.CasConcurrency)
	credentialFailures = NewFailureCooldown(Cfg.CredFailMax, Cfg.CredFailCooldown)
	userFailures = NewFailureCooldown(Cfg.CredFailMaxUser, Cfg.CredFailCooldown)
	ipFailures = NewFailureCooldown(Cfg.CredFailMaxIP, Cfg.CredFailCooldown)
	globalAttempts, attemptGap = nil, nil
	if Cfg.CasLoginPerMinute > 0 {
		globalAttempts = NewSlidingWindow(60_000, Cfg.CasLoginPerMinute)
	}
	if Cfg.CasAttemptGapSeconds > 0 {
		attemptGap = NewSlidingWindow(int64(Cfg.CasAttemptGapSeconds)*1000, 1)
	}
	reloginLimiter = NewSlidingWindow(int64(Cfg.ReloginCooldown)*1000, 1)
}

// LoginPauseRemaining mirrors checkin.login_pause_remaining.
func LoginPauseRemaining() int {
	loginMu.Lock()
	defer loginMu.Unlock()
	left := int(loginPausedUntilTs - epochNow())
	if left < 0 {
		return 0
	}
	return left
}

// LoginPausedUntil mirrors checkin.login_paused_until (0 when not paused).
func LoginPausedUntil() float64 {
	if LoginPauseRemaining() > 0 {
		loginMu.Lock()
		defer loginMu.Unlock()
		return loginPausedUntilTs
	}
	return 0
}

func assertLoginAllowed() error {
	if left := LoginPauseRemaining(); left > 0 {
		return LoginPaused(fmt.Sprintf("学校统一身份认证风控暂停中，约 %d 分钟后自动恢复，请稍后再试", left/60+1), left)
	}
	return nil
}

func pauseLogins(reason string) {
	loginMu.Lock()
	loginPausedUntilTs = epochNow() + float64(Cfg.IPFreezeCooldown)
	loginMu.Unlock()
	consolef("[checkin] %s；暂停登录 %d 分钟", reason, pyRound(float64(Cfg.IPFreezeCooldown)/60))
}

// ResetLoginState mirrors checkin.reset_login_state.
func ResetLoginState() {
	loginMu.Lock()
	loginPausedUntilTs = 0
	loginMu.Unlock()
	for _, g := range []*FailureCooldown{credentialFailures, userFailures, ipFailures} {
		g.Reset()
	}
	for _, l := range []*SlidingWindow{globalAttempts, attemptGap} {
		if l != nil {
			l.Reset()
		}
	}
}

// IsVerifying mirrors checkin.is_verifying.
func IsVerifying(accountID int64) bool { return DB.Q().GetVerification(accountID) != nil }

func forgetVerification(accountID int64) { DB.Q().DeleteVerification(accountID) }

func pendingVerifications(limit int) []*Verification {
	return DB.Q().DueVerifications(ToLocalISO(LocalNow(Cfg.TZ)), limit)
}

// SweepLoginState mirrors checkin.sweep_login_state.
func SweepLoginState() int {
	return credentialFailures.Sweep() + userFailures.Sweep() + ipFailures.Sweep()
}

type guardKey struct {
	key   string
	guard *FailureCooldown
}

func guardKeys(username string, userID *int64, ip string) []guardKey {
	keys := []guardKey{{"u:" + username, credentialFailures}}
	if userID != nil {
		keys = append(keys, guardKey{fmt.Sprintf("id:%d", *userID), userFailures})
	}
	if ip != "" {
		keys = append(keys, guardKey{"ip:" + ip, ipFailures})
	}
	return keys
}

func guardBlocked(username string, userID *int64, ip string) int {
	max := 0
	for _, k := range guardKeys(username, userID, ip) {
		if b := k.guard.BlockedFor(k.key); b > max {
			max = b
		}
	}
	return max
}

func guardRecordFailure(username string, userID *int64, ip string) int {
	counts := []int{}
	for _, k := range guardKeys(username, userID, ip) {
		counts = append(counts, k.guard.RecordFailure(k.key))
	}
	return counts[0]
}

func guardClear(username string, userID *int64, ip string) {
	for _, k := range guardKeys(username, userID, ip) {
		k.guard.Clear(k.key)
	}
}

func guardState(username string, userID *int64, ip string) (int, float64) {
	keys := guardKeys(username, userID, ip)
	first := 0
	until := 0.0
	for i, k := range keys {
		count, u := k.guard.State(k.key)
		if i == 0 {
			first = count
		}
		until = math.Max(until, u)
	}
	return first, until
}

func localFromEpoch(epoch float64) string {
	if epoch <= 0 {
		return ""
	}
	delta := time.Duration((epoch - epochNow()) * float64(time.Second))
	return ToLocalISO(LocalNow(Cfg.TZ).Add(delta))
}

func isCredentialRejection(message string) bool { return ClassifyCasError(message) == "badCredentials" }

// loginCtx carries the audit identity of a login attempt.
type loginCtx struct {
	entry     string
	username  string
	userID    *int64
	accountID *int64
	ip        string
}

func optInt(p *int64) any {
	if p == nil {
		return nil
	}
	return *p
}

func (c loginCtx) audit(result string, failCount int) {
	fails, cooldownUntil := guardState(c.username, c.userID, c.ip)
	if failCount == 0 {
		failCount = fails
	}
	tail := ""
	if c.username != "" {
		tail = pyjson.Tail(c.username, 4)
	}
	logInfo("checkin.login", "entry", c.entry, "result", result, "user_id", optInt(c.userID),
		"account_id", optInt(c.accountID), "ip", c.ip, "csu_username_tail", tail,
		"fail_count", failCount, "cooldown_until", localFromEpoch(cooldownUntil),
		"paused_until", localFromEpoch(LoginPausedUntil()))
}

// casLoginFn is swappable in tests (checkin.cas_login).
var casLoginFn = checkinCasLogin

// checkinCasLogin mirrors checkin.cas_login: pause, cool-down and audit.
func checkinCasLogin(client *ZhxgClient, username string, password *string, ctx loginCtx) (string, error) {
	passwordLoginChecked := false
	failoverRetry := false

	beforePasswordLogin := func() error {
		if passwordLoginChecked {
			return nil
		}
		if LoginPauseRemaining() > 0 {
			ctx.audit("global_paused", 0)
			if err := assertLoginAllowed(); err != nil {
				return err
			}
		}
		if blocked := guardBlocked(username, ctx.userID, ctx.ip); blocked > 0 {
			ctx.audit("cred_cooldown", 0)
			return RateLimited(fmt.Sprintf("密码连续输错，请 %d 秒后再试", blocked), blocked)
		}
		if attemptGap != nil && userEntry(ctx.entry) && !failoverRetry {
			if gap := attemptGap.Take(username); !gap.OK {
				ctx.audit("login_too_soon", 0)
				return RateLimited(fmt.Sprintf("刚提交过，请 %d 秒后再试", gap.RetryAfterSec), gap.RetryAfterSec)
			}
		}
		passwordLoginChecked = true
		return nil
	}
	beforePasswordSubmit := func() error {
		if globalAttempts != nil {
			if burst := globalAttempts.Take("cas"); !burst.OK {
				ctx.audit("login_rate_limited", 0)
				return RateLimited(fmt.Sprintf("登录请求太密集，请 %d 秒后再试", burst.RetryAfterSec), burst.RetryAfterSec)
			}
		}
		return nil
	}

	casGate <- struct{}{}
	defer func() { <-casGate }()
	for {
		passwordLoginChecked = false
		var page string
		err := func() error {
			if !client.HasLoginCookie() {
				if err := beforePasswordLogin(); err != nil {
					return err
				}
			}
			var e error
			page, e = client.Login(username, password, casHooks{beforePasswordLogin, beforePasswordSubmit})
			return e
		}()
		if err == nil {
			guardClear(username, ctx.userID, ctx.ip)
			ctx.audit("ok", 0)
			return page, nil
		}
		if IsKind(err, KindLoginPaused) || IsKind(err, KindRateLimit) {
			return "", err
		}
		var frozen *CasIpFrozenError
		if errors.As(err, &frozen) {
			switched, ok := ExitMarkFrozen(client.Exit, frozen.Error())
			if !ok {
				pauseLogins(frozen.Error())
			}
			ctx.audit("ip_frozen", 0)
			if !ok || failoverRetry {
				return "", err
			}
			if serr := client.SwitchExit(&switched); serr != nil {
				return "", serr
			}
			failoverRetry = true
			continue
		}
		if IsKind(err, KindExitUnreachable) {
			ctx.audit("exit_unreachable", 0)
			if !ExitAvailable() || failoverRetry {
				return "", err
			}
			if serr := client.SwitchExit(nil); serr != nil {
				return "", serr
			}
			failoverRetry = true
			continue
		}
		var zerr *ZhxgError
		if !errors.As(err, &zerr) && isCredentialRejection(err.Error()) {
			count := guardRecordFailure(username, ctx.userID, ctx.ip)
			ctx.audit("bad_credentials", count)
		} else {
			result := ClassifyCasError(err.Error())
			if result == "" {
				result = "upstream_error"
			}
			ctx.audit(result, 0)
		}
		return "", err
	}
}

// ProbeResult mirrors verify_login's {"data": ..., "session": {...}}.
type ProbeResult struct {
	Data    *pyjson.Object
	Token   string
	Casual  string
	Cookies string
}

// verifyLoginFn is swappable in tests.
var verifyLoginFn = VerifyLogin

// VerifyLogin mirrors checkin.verify_login.
func VerifyLogin(username, password, entry string, userID, accountID *int64, ip string) (*ProbeResult, error) {
	client, err := NewZhxgClient(nil, nil, nil)
	if err != nil {
		return nil, err
	}
	pw := password
	if _, err := casLoginFn(client, username, &pw, loginCtx{entry, username, userID, accountID, ip}); err != nil {
		return nil, err
	}
	data := pyjson.NewObject()
	response, _, qerr := queryStatus(client, "PA", nil)
	if qerr != nil {
		logWarning("account.status_read_failed", "account_id", optInt(accountID), "detail", ScrubDetail(qerr.Error()))
	} else if pyjson.Str(response.Get("code")) == okCode {
		if d, ok := response.Get("data").(*pyjson.Object); ok {
			data = d
		}
	}
	return &ProbeResult{Data: data, Token: client.Token, Casual: client.Casual, Cookies: client.CookiesJSON()}, nil
}

// buildClientFn is swappable in tests.
var buildClientFn = func(a *Account) (sessionClient, error) {
	c, err := NewZhxgClient(a.Casual, a.Token, a.Cookies)
	if err != nil {
		return nil, err
	}
	return c, nil
}

// sessionClient is a school client that can also log in.
type sessionClient interface {
	schoolClient
	TokenValue() string
	CasualValue() string
	CookiesJSON() string
	real() *ZhxgClient
}

func (c *ZhxgClient) TokenValue() string  { return c.Token }
func (c *ZhxgClient) CasualValue() string { return c.Casual }
func (c *ZhxgClient) real() *ZhxgClient   { return c }

func decryptPassword(a *Account) (string, error) {
	plain, err := DecryptSecret(a.PasswordEnc)
	if err != nil {
		if IsKind(err, KindSecretDecrypt) || IsKind(err, KindMasterKeyMissing) || IsKind(err, KindMasterKeyInvalid) {
			return "", SecretDecrypt("本地保存的密码无法解密（加密密钥不匹配或数据损坏），请在「编辑账号」里重新提交一次密码", err)
		}
		return "", err
	}
	return plain, nil
}

var casFailureKinds = map[string]string{
	"badCredentials": AuthBadCredentials,
	"locked":         AuthLocked,
	"captcha":        AuthOther,
	"inactive":       AuthOther,
}

// failureKind mirrors checkin._failure_kind ("" means None).
func failureKind(err error, message string) string {
	switch err.(type) {
	case *CasIpFrozenError, *ZhxgError:
		return ""
	}
	if IsKind(err, KindSecretDecrypt) || IsKind(err, KindMasterKeyMissing) || IsKind(err, KindMasterKeyInvalid) {
		return AuthOther
	}
	return casFailureKinds[ClassifyCasError(message)]
}

func disableBrokenCredentials(accountID int64, target *NotificationTarget) {
	if target.Enabled == 0 {
		return
	}
	DB.Q().UpdateAccount(accountID, map[string]any{"enabled": 0, "updated_at": ToLocalISO(LocalNow(Cfg.TZ))})
	logAccountEnabledChanged(target.UserID, accountID, target.CsuUsername, false, "auth_failed")
}

// MarkAuthFailure mirrors checkin.mark_auth_failure ("" means None).
func MarkAuthFailure(accountID int64, err error, message string) string {
	kind := failureKind(err, message)
	if kind == "" {
		return ""
	}
	var target *NotificationTarget
	_ = DB.Tx(func(q *Q) error {
		target = q.GetAccountNotificationTarget(accountID)
		q.SetAuthError(accountID, kind)
		if kind == AuthBadCredentials && target != nil && target.AuthError != kind {
			q.QueueCredentialNotice(accountID, ToLocalISO(LocalNow(Cfg.TZ)))
		}
		return nil
	})
	logInfo("checkin.auth_failed", "account_id", accountID, "kind", kind, "detail", ScrubDetail(message))
	if kind == AuthBadCredentials && target != nil {
		disableBrokenCredentials(accountID, target)
		SendCredentialNotice(accountID)
	}
	return kind
}

// HasFreshLogin mirrors checkin.has_fresh_login.
func HasFreshLogin(a *Account) bool {
	if sv(a.Token) == "" || sv(a.TokenAt) == "" {
		return false
	}
	now := LocalNow(Cfg.TZ)
	issued, err := ParseLocal(*a.TokenAt)
	if err != nil {
		return false
	}
	return !issued.After(now) && len(*a.TokenAt) >= 10 && (*a.TokenAt)[:10] == ToLocalISO(now)[:10]
}

func persistState(accountID int64, client sessionClient) {
	casual := client.CasualValue()
	DB.Q().UpdateAccount(accountID, map[string]any{
		"token":      client.TokenValue(),
		"casual":     &casual,
		"cookies":    client.CookiesJSON(),
		"token_at":   ToLocalISO(LocalNow(Cfg.TZ)),
		"auth_error": "",
	})
}

func doLogin(a *Account, entry, ip string) (sessionClient, error) {
	client, err := buildClientFn(a)
	if err != nil {
		return nil, err
	}
	var password *string
	if plain, err := decryptPassword(a); err == nil {
		password = &plain
	} else if !IsKind(err, KindSecretDecrypt) {
		return nil, err
	}
	userID, accountID := a.UserID, a.ID
	if _, err := casLoginFn(client.real(), a.CsuUsername, password, loginCtx{entry, a.CsuUsername, &userID, &accountID, ip}); err != nil {
		return nil, err
	}
	persistState(a.ID, client)
	return client, nil
}

// locked mirrors checkin._locked: re-read the account under its lock.
func locked[T any](a *Account, fn func(fresh *Account) (T, error)) (T, error) {
	unlock := lockFor(fmt.Sprintf("account:%d", a.ID))
	defer unlock()
	var zero T
	fresh := DB.Q().GetAccountByID(a.ID)
	if fresh == nil {
		return zero, NewAppError("账号不存在", 404, true)
	}
	return fn(fresh)
}

// OpResult mirrors {"ok": ..., "message": ..., ["deferred": True]}.
type OpResult struct {
	OK       bool
	Message  string
	Deferred bool
}

// Relogin mirrors checkin.relogin.
func Relogin(a *Account, ip string) (OpResult, error) {
	if v := reloginLimiter.Take(fmt.Sprintf("account:%d", a.ID)); !v.OK {
		return OpResult{}, RateLimited(fmt.Sprintf("刚上过号，请 %d 秒后再试", v.RetryAfterSec), v.RetryAfterSec)
	}
	return locked(a, func(fresh *Account) (OpResult, error) {
		if _, err := doLogin(fresh, EntryRelogin, ip); err != nil {
			if IsKind(err, KindLoginPaused) || IsKind(err, KindRateLimit) {
				return OpResult{}, err
			}
			message := err.Error()
			MarkAuthFailure(fresh.ID, err, message)
			return OpResult{OK: false, Message: ScrubDetail(message)}, nil
		}
		return OpResult{OK: true, Message: "已重新上号，登录态已更新"}, nil
	})
}

// RefreshLogin mirrors checkin.refresh_login.
func RefreshLogin(a *Account) (OpResult, error) {
	return locked(a, func(fresh *Account) (OpResult, error) {
		if _, err := doLogin(fresh, EntryRefresh, ""); err != nil {
			if IsKind(err, KindLoginPaused) || IsKind(err, KindRateLimit) || IsKind(err, KindExitUnreachable) {
				return OpResult{OK: false, Deferred: true, Message: ScrubDetail(err.Error())}, nil
			}
			message := err.Error()
			MarkAuthFailure(fresh.ID, err, message)
			return OpResult{OK: false, Message: ScrubDetail(message)}, nil
		}
		return OpResult{OK: true, Message: "已刷新登录态"}, nil
	})
}

func pausedResult(err error) CheckinResult {
	until := LoginPausedUntil()
	if until == 0 {
		until = epochNow() + float64(Cfg.IPFreezeCooldown)
	}
	return CheckinResult{Status: StatusFailed, Message: ScrubDetail(err.Error()), PausedUntil: until}
}

// RunCheckin mirrors checkin.run_checkin.
func RunCheckin(a *Account, trigger string) (CheckinResult, error) {
	if IsVerifying(a.ID) {
		return verifyingResult(), nil
	}
	return locked(a, func(fresh *Account) (CheckinResult, error) { return runLocked(fresh, trigger) })
}

func coordsFor(a *Account) (Coord, bool) {
	if Cacheable(a.Dkdz) {
		return ResolveBuilding(a.Dkdz)
	}
	if a.Jd == nil || a.Wd == nil {
		return Coord{}, false
	}
	return Coord{*a.Jd, *a.Wd}, true
}

func saveLocation(a *Account, name string, coord *Coord) {
	name = pyStrip(name)
	fields := map[string]any{}
	if name != "" && name != a.Dkdz {
		fields["dkdz"] = name
		a.Dkdz = name
	}
	if coord != nil {
		label := name
		if label == "" {
			label = a.Dkdz
		}
		if Cacheable(label) {
			if a.Jd != nil || a.Wd != nil {
				fields["jd"] = nil
				fields["wd"] = nil
				a.Jd, a.Wd = nil, nil
			}
		} else if a.Jd == nil || a.Wd == nil || *a.Jd != coord.Lon || *a.Wd != coord.Lat {
			fields["jd"] = coord.Lon
			fields["wd"] = coord.Lat
			lon, lat := coord.Lon, coord.Lat
			a.Jd, a.Wd = &lon, &lat
		}
	}
	if len(fields) == 0 {
		return
	}
	fields["updated_at"] = ToLocalISO(LocalNow(Cfg.TZ))
	DB.Q().UpdateAccount(a.ID, fields)
}

func dklbForType(lx string) string {
	if lx == "2" {
		return "LX"
	}
	return "PA"
}

func rememberType(a *Account, data *pyjson.Object) {
	lx := data.Get("lx")
	if lx == nil || pyjson.Str(lx) == "" {
		return
	}
	value := pyjson.Str(lx)
	if a.Lx == value {
		return
	}
	DB.Q().UpdateAccount(a.ID, map[string]any{"lx": value})
	a.Lx = value
}

func baseVerdict(client schoolClient, dklb string) (*pyjson.Object, error) {
	v, err := BuildingVerdict(client, BuildingBase(), dklb)
	if err != nil {
		if IsKind(err, KindExitUnreachable) {
			return nil, err
		}
		return pyjson.NewObject(), nil
	}
	return v, nil
}

func determineLocation(client schoolClient, a *Account, dklb string) (*Coord, *pyjson.Object, string, error) {
	previous := a.Dkdz
	if previous == "" {
		previous = "未测"
	}
	coord, schoolName, found, source, err := ForStudent(client, a.Dkdz, dklb)
	if err != nil {
		if IsKind(err, KindExitUnreachable) {
			return nil, nil, "", err
		}
		logWarning("checkin.locate_failed", "account_id", a.ID, "detail", ScrubDetail(err.Error()))
		v, berr := baseVerdict(client, dklb)
		if berr != nil {
			return nil, nil, "", berr
		}
		return nil, v, "failed", nil
	}
	if !pyjson.Truthy(found.Get("canDk")) {
		return nil, found, source, nil
	}
	if source != "base_accepted" {
		saveLocation(a, schoolName, &coord)
	}
	if source == "located" {
		logWarning("checkin.relocated", "account_id", a.ID, "user_id", a.UserID, "building", schoolName, "previous", previous)
	}
	return &coord, found, source, nil
}

func jitterCoord(client schoolClient, a *Account, coord Coord, dklb string) (Coord, error) {
	radius := Cfg.CheckinJitterMeters
	if radius <= 0 {
		return coord, nil
	}
	for i := 0; i < jitterAttempts; i++ {
		point := Scatter(coord, float64(radius))
		judged, err := BuildingVerdict(client, point, dklb)
		if err != nil {
			if IsKind(err, KindExitUnreachable) {
				return coord, err
			}
			continue
		}
		if pyjson.Truthy(judged.Get("canDk")) {
			return point, nil
		}
	}
	logWarning("checkin.jitter_fallback", "account_id", a.ID, "radius_m", radius)
	return coord, nil
}

func readSubmitResult(client schoolClient, accountID int64, dklb string) (bool, *string) {
	response, err := client.DkStatus(dklb)
	if err != nil {
		logWarning("checkin.verify_read_failed", "account_id", accountID, "detail", ScrubDetail(err.Error()))
		return false, nil
	}
	code := pyjson.StrOr(response.Get("code"), "")
	if code != okCode {
		logWarning("checkin.verify_read_failed", "account_id", accountID, "upstream_status", code,
			"detail", ScrubDetail(pyjson.StrOr(response.Get("message"), "")))
		return false, nil
	}
	data := pyjson.ObjOrEmpty(response.Get("data"))
	if pyjson.Truthy(data.Get("sfydk")) {
		return true, dksjOf(data)
	}
	return false, nil
}

// dksjOf mirrors data.get("dksj") as an optional string.
func dksjOf(data *pyjson.Object) *string {
	v := data.Get("dksj")
	if v == nil {
		return nil
	}
	s := pyjson.Str(v)
	return &s
}

func dksjText(p *string) string {
	if p == nil {
		return "None"
	}
	return *p
}

func otherCoord(a *Account) Coord {
	if c, ok := coordsFor(a); ok {
		return c
	}
	c := BuildingBase()
	DB.Q().UpdateAccount(a.ID, map[string]any{"jd": c.Lon, "wd": c.Lat, "updated_at": ToLocalISO(LocalNow(Cfg.TZ))})
	lon, lat := c.Lon, c.Lat
	a.Jd, a.Wd = &lon, &lat
	return c
}

func recentDz(client schoolClient) string {
	today := ToLocalISO(LocalNow(Cfg.TZ))[:10]
	response, err := client.MonthStats(today, "PA")
	if err != nil || pyjson.Str(response.Get("code")) != okCode {
		return ""
	}
	data := pyjson.ObjOrEmpty(response.Get("data"))
	rows, ok := pyjson.Or(data.Get("bykq"), []any{}).([]any)
	if !ok {
		return ""
	}
	var best *pyjson.Object
	for _, row := range rows {
		o, ok := row.(*pyjson.Object)
		if !ok || !pyjson.Truthy(o.Get("dz")) {
			continue
		}
		rq := pyjson.StrOr(o.Get("rq"), "")
		if !(today[:7]+"-01" <= rq && rq <= today) {
			continue
		}
		if best == nil || pyjson.Str(o.Get("rq")) > pyjson.Str(best.Get("rq")) {
			best = o
		}
	}
	if best == nil {
		return ""
	}
	return pyjson.Str(best.Get("dz"))
}

type outcome struct {
	status  string
	message string
	dksj    *string
}

func submitOther(client schoolClient, a *Account, data *pyjson.Object, dklb string) (*outcome, error) {
	coord := otherCoord(a)
	radius := Cfg.CheckinJitterMeters
	point := coord
	if radius > 0 {
		point = Scatter(coord, float64(radius))
	}
	name := recentDz(client)
	if name == "" {
		name = Cfg.OtherDkdz
	}
	logInfo("checkin.other_type", "account_id", a.ID, "dkdz", name, "radius_m", radius)
	return submitAt(client, a, data, dklb, point, name)
}

func submitAt(client schoolClient, a *Account, data *pyjson.Object, dklb string, coord Coord, name string) (*outcome, error) {
	result, err := client.SubmitDk(coord.Lon, coord.Lat, pyjson.Or(data.Get("dkbc"), ""), name)
	if err != nil {
		var reqErr *RequestError
		if errors.As(err, &reqErr) || IsKind(err, KindExitUnreachable) {
			logWarning("checkin.submit_unknown", "account_id", a.ID, "detail", ScrubDetail(err.Error()))
			return nil, nil
		}
		return nil, err
	}
	if result.Get("code") != okCode {
		msg := pyjson.StrOr(result.Get("message"), "")
		if msg == "" {
			msg = pyjson.Slice(pyjson.Repr(result), 160)
		}
		return nil, RuntimeError("%s", "提交失败："+msg)
	}
	confirmed, dksj := readSubmitResult(client, a.ID, dklb)
	if confirmed {
		return &outcome{StatusSuccess, "打卡成功（" + dksjText(dksj) + "）", dksj}, nil
	}
	return nil, nil
}

func formatDistance(v any) string {
	if v == nil {
		return "?"
	}
	return pyjson.Str(v)
}

func submit(client schoolClient, a *Account, data *pyjson.Object, dklb string) (*outcome, error) {
	if pyjson.Truthy(data.Get("sfydk")) {
		dksj := dksjOf(data)
		shown := "—"
		if pyjson.Truthy(data.Get("dksj")) {
			shown = *dksj
		}
		return &outcome{StatusSkipped, "今日已打卡（" + shown + "）", dksj}, nil
	}
	if !pyjson.Truthy(data.Get("kdk")) {
		reason := pyjson.StrOr(data.Get("bkyy"), "未知原因")
		trimmed := strings.TrimRight(pyStrip(reason), "。！!")
		if trimmed == "您无需打卡" || trimmed == "无需打卡" {
			return &outcome{StatusNoTask, "无需打卡", nil}, nil
		}
		status := StatusFailed
		if outsideCheckinWindow(data) {
			status = StatusWaiting
		}
		return &outcome{status, "当前不可打卡：" + reason, nil}, nil
	}

	lx := pyjson.StrOr(pyjson.Or(data.Get("lx"), a.Lx), "")
	if lx == "3" {
		return submitOther(client, a, data, dklb)
	}

	cached, hasCached := coordsFor(a)
	location := pyjson.NewObject()
	if hasCached {
		resp, err := client.CheckLocation(cached.Lon, cached.Lat, dklb)
		if err != nil {
			return nil, err
		}
		location = pyjson.ObjOrEmpty(resp.Get("data"))
		if d, ok := resp.Get("data").(*pyjson.Object); ok {
			location = d
		}
	}
	var coord *Coord
	if hasCached && pyjson.Truthy(location.Get("canDk")) {
		c := cached
		coord = &c
	}
	saveCoord := coord
	if coord == nil {
		measuredCoord, measured, source, err := determineLocation(client, a, dklb)
		if err != nil {
			return nil, err
		}
		coord = measuredCoord
		if coord != nil || location.Len() == 0 {
			location = measured
		}
		if source == "base_accepted" {
			saveCoord = nil
		} else {
			saveCoord = coord
		}
	}
	saveLocation(a, pyjson.StrOr(location.Get("yxMc"), ""), saveCoord)
	if coord == nil || !pyjson.Truthy(location.Get("canDk")) {
		reason := pyjson.Or(location.Get("msg"), location.Get("reason"))
		message := fmt.Sprintf("位置校验未通过：%s（距 %s %s 米）",
			pyjson.StrOr(reason, "—"), pyjson.StrOr(location.Get("yxMc"), "?"), formatDistance(location.Get("pcMi")))
		if lx == "2" {
			message += "；留校学生外出时请在学校 App 申请外出打卡"
		}
		return &outcome{StatusFailed, message, nil}, nil
	}
	jittered, err := jitterCoord(client, a, *coord, dklb)
	if err != nil {
		return nil, err
	}
	name := pyjson.StrOr(location.Get("yxMc"), a.Dkdz)
	return submitAt(client, a, data, dklb, jittered, name)
}

// queryStatus mirrors checkin._query_status.
func queryStatus(client schoolClient, dklb string, a *Account) (*pyjson.Object, string, error) {
	response, err := client.DkStatus(dklb)
	if err != nil {
		return nil, dklb, err
	}
	code := pyjson.StrOr(response.Get("code"), "")
	if authCode(code) {
		return response, dklb, nil
	}
	data := pyjson.ObjOrEmpty(response.Get("data"))
	lx := pyjson.StrOr(data.Get("lx"), "")
	if lx != "" && a != nil {
		rememberType(a, data)
	}
	expected := dklb
	if lx != "" {
		expected = dklbForType(lx)
	}
	if expected != dklb {
		// 已确认类型变化：必须用新班次，失败也不回退旧班次。
		r, err := client.DkStatus(expected)
		return r, expected, err
	}
	if !businessCode(code) {
		alternate := "PA"
		if dklb == "PA" {
			alternate = "LX"
		}
		fallback, err := client.DkStatus(alternate)
		if err != nil {
			return nil, dklb, err
		}
		fallbackCode := pyjson.StrOr(fallback.Get("code"), "")
		if businessCode(fallbackCode) || authCode(fallbackCode) {
			return fallback, alternate, nil
		}
	}
	return response, dklb, nil
}

func businessStatus(a *Account) (sessionClient, *pyjson.Object, string, string, error) {
	client, err := buildClientFn(a)
	if err != nil {
		return nil, nil, "", "", err
	}
	dklb := dklbForType(a.Lx)
	login := func() (sessionClient, error) {
		c, err := doLogin(a, EntryCheckin, "")
		if err != nil {
			var frozen *CasIpFrozenError
			if IsKind(err, KindLoginPaused) || errors.As(err, &frozen) || IsKind(err, KindRateLimit) || IsKind(err, KindExitUnreachable) {
				return nil, err
			}
			MarkAuthFailure(a.ID, err, err.Error())
			return nil, err
		}
		return c, nil
	}
	if !HasFreshLogin(a) || client.TokenValue() == "" {
		if client, err = login(); err != nil {
			return nil, nil, "", "", err
		}
	}
	var response *pyjson.Object
	for attempt := 0; attempt < 2; attempt++ {
		response, dklb, err = queryStatus(client, dklb, a)
		if err != nil {
			return nil, nil, "", "", err
		}
		code := pyjson.StrOr(response.Get("code"), "")
		if businessCode(code) {
			rememberType(a, pyjson.ObjOrEmpty(response.Get("data")))
			return client, response, code, dklb, nil
		}
		if !authCode(code) || attempt == 1 {
			break
		}
		// 只有登录态失效才重登，普通 500 不消耗登录次数。
		if client, err = login(); err != nil {
			return nil, nil, "", "", err
		}
	}
	return client, response, pyjson.StrOr(response.Get("code"), ""), dklb, nil
}

func settledToday(a *Account, runAt string) bool {
	last := sv(a.LastRunAt)
	return len(last) >= 10 && last[:10] == runAt[:10] && daySettled(sv(a.LastStatus))
}

func record(q *Q, a *Account, runAt, trigger, status, message string, dksj *string) {
	message = ScrubDetail(message)
	q.AddRecord(a.ID, runAt, trigger, status, message, dksj)
	fields := map[string]any{"last_run_at": runAt, "last_status": status, "last_message": message}
	if status == StatusFailed && settledToday(a, runAt) {
		fields = map[string]any{}
	}
	q.UpdateAccount(a.ID, fields)
}

func verifyingResult() CheckinResult {
	return CheckinResult{Status: StatusWaiting, Message: "打卡结果确认中，请稍候", Deferred: true}
}

func recheckAt(after float64) string {
	return ToLocalISO(LocalNow(Cfg.TZ).Add(time.Duration(after * float64(time.Second))))
}

func deferVerification(a *Account, runAt, trigger, dklb string) CheckinResult {
	DB.Q().UpsertVerification(a.ID, runAt, trigger, recheckAt(verifyRecheckSec), runAt, dklb)
	logWarning("checkin.verify_deferred", "account_id", a.ID, "round", 1, "due_in", verifyRecheckSec, "dklb", dklb)
	return CheckinResult{Status: StatusWaiting, Message: "已提交打卡，等待学校确认", Deferred: true}
}

// ResolveVerification mirrors checkin.resolve_verification (nil = None).
func ResolveVerification(a *Account) (*CheckinResult, error) {
	return locked(a, resolveVerificationBody)
}

func resolveVerificationBody(a *Account) (*CheckinResult, error) {
	task := DB.Q().GetVerification(a.ID)
	if task == nil {
		return nil, nil
	}
	runAt := task.RunAt
	today := ToLocalISO(LocalNow(Cfg.TZ))[:10]
	if len(runAt) < 10 || runAt[:10] != today {
		DB.Q().DeleteVerification(a.ID)
		logWarning("checkin.verify_abandoned", "account_id", a.ID, "run_at", runAt)
		return nil, nil
	}
	client, err := buildClientFn(a)
	if err != nil {
		return nil, err
	}
	if client.TokenValue() == "" || !HasFreshLogin(a) {
		forgetVerification(a.ID)
		return nil, nil
	}
	detail := ""
	dklb := task.Dklb
	if dklb == "" {
		dklb = dklbForType(a.Lx)
	}
	response, qerr := client.DkStatus(dklb)
	if qerr != nil {
		response, detail = pyjson.NewObject(), ScrubDetail(qerr.Error())
	}
	code := pyjson.StrOr(response.Get("code"), "")
	if code != "" && code != okCode {
		detail = ScrubDetail(pyjson.StrOr(response.Get("message"), "code="+code))
	}
	data := pyjson.ObjOrEmpty(response.Get("data"))
	rounds := int(task.Rounds) + 1

	var status, message string
	var dksj *string
	switch {
	case code == okCode && pyjson.Truthy(data.Get("sfydk")):
		dksj = dksjOf(data)
		status, message = StatusSuccess, "打卡成功（"+dksjText(dksj)+"）"
	case rounds >= verifyMaxRounds:
		dksj = dksjOf(data)
		status, message = StatusFailed, "提交返回成功但复核未通过，请手动确认"
	default:
		DB.Q().BumpVerification(a.ID, recheckAt(verifyRecheckSec))
		logWarning("checkin.verify_deferred", "account_id", a.ID, "round", rounds+1, "due_in", verifyRecheckSec, "dklb", dklb, "detail", detail)
		return nil, nil
	}
	message = ScrubDetail(message)
	_ = DB.Tx(func(q *Q) error {
		record(q, a, runAt, task.Trigger, status, message, dksj)
		q.DeleteVerification(a.ID)
		return nil
	})
	logInfo("checkin.verify_resolved", "account_id", a.ID, "status", status, "rounds", rounds, "dklb", dklb, "detail", detail)
	return &CheckinResult{Status: status, Message: message, Dksj: dksj}, nil
}

func runLocked(a *Account, trigger string) (CheckinResult, error) {
	if IsVerifying(a.ID) {
		return verifyingResult(), nil
	}
	if trigger == TriggerSchedule && BeforeAccountStart(a.Window(), LocalNow(Cfg.TZ).Format("15:04")) {
		return CheckinResult{Status: StatusWaiting, Message: "未到时间", Deferred: true}, nil
	}
	_, total := ExitSummary()
	for i := 0; i < total; i++ {
		result, err := attempt(a, trigger)
		if err == nil {
			return result, nil
		}
		if !IsKind(err, KindExitUnreachable) {
			return result, err
		}
		logWarning("checkin.exit_retry", "account_id", a.ID, "detail", ScrubDetail(err.Error()))
	}
	runAt := ToLocalISO(LocalNow(Cfg.TZ))
	message := "网络出口重试失败，请稍后重试"
	record(DB.Q(), a, runAt, trigger, StatusFailed, message, nil)
	return CheckinResult{Status: StatusFailed, Message: message}, nil
}

func outsideCheckinWindow(data *pyjson.Object) bool {
	reason := pyjson.StrOr(data.Get("bkyy"), "")
	if pyjson.Truthy(data.Get("kdk")) {
		return false
	}
	for _, text := range []string{"未到", "不在打卡时间", "不在时间段"} {
		if strings.Contains(reason, text) {
			return true
		}
	}
	return false
}

func saveCheckinWindow(a *Account, data *pyjson.Object) {
	if _, _, ok := AccountCheckinWindow(a.Window()); ok && !outsideCheckinWindow(data) {
		return
	}
	start, end, ok := ParseWindow(data.Get("dksjfw"))
	if !ok {
		return
	}
	if sv(a.CheckinStart) == start && sv(a.CheckinEnd) == end && a.CheckinStart != nil && a.CheckinEnd != nil {
		return
	}
	fields := map[string]any{"checkin_start": start, "checkin_end": end}
	var reset bool
	_ = DB.Tx(func(q *Q) error {
		reset = resetNotBefore(q, a, fields)
		q.UpdateAccount(a.ID, fields)
		return nil
	})
	if reset {
		logInfo("account.not_before_reset", "account_id", a.ID, "not_before", a.NotBefore)
	}
	a.CheckinStart, a.CheckinEnd = sp(start), sp(end)
	if _, ok := fields["not_before"]; ok {
		a.NotBefore = nil
	}
}

// attempt mirrors checkin._attempt; only ExitUnreachable is returned as error.
func attempt(a *Account, trigger string) (CheckinResult, error) {
	runAt := ToLocalISO(LocalNow(Cfg.TZ))
	status, message := StatusFailed, ""
	var dksj *string

	err := func() error {
		if trigger != TriggerManual && a.Enabled == 0 {
			return RuntimeError("账号已停用")
		}
		client, response, code, dklb, err := businessStatus(a)
		if err != nil {
			return err
		}
		data := pyjson.ObjOrEmpty(response.Get("data"))
		if code == noTaskCode {
			status, message = StatusNoTask, "无需打卡"
			return nil
		}
		if code != okCode {
			return RuntimeError("%s", "业务接口返回异常："+pyjson.Slice(pyjson.Repr(response), 160))
		}
		saveCheckinWindow(a, data)
		persistState(a.ID, client)
		out, err := submit(client, a, data, dklb)
		if err != nil {
			return err
		}
		if out == nil {
			return errDeferVerification{dklb}
		}
		status, message, dksj = out.status, out.message, out.dksj
		return nil
	}()

	if err != nil {
		var deferred errDeferVerification
		var frozen *CasIpFrozenError
		switch {
		case errors.As(err, &deferred):
			return deferVerification(a, runAt, trigger, deferred.dklb), nil
		case IsKind(err, KindExitUnreachable):
			return CheckinResult{}, err
		case IsKind(err, KindLoginPaused) || errors.As(err, &frozen):
			return pausedResult(err), nil
		case IsKind(err, KindRateLimit):
			if trigger == TriggerSchedule {
				return CheckinResult{Status: StatusWaiting, Message: ScrubDetail(err.Error()), Deferred: true}, nil
			}
			message = err.Error()
		default:
			message = err.Error()
		}
	}
	message = ScrubDetail(message)
	record(DB.Q(), a, runAt, trigger, status, message, dksj)
	return CheckinResult{Status: status, Message: message, Dksj: dksj}, nil
}

type errDeferVerification struct{ dklb string }

func (e errDeferVerification) Error() string { return "deferred" }

// Object renders the result like the Python dict.
func (r CheckinResult) Object() *pyjson.Object {
	o := pyjson.O("status", r.Status, "message", r.Message, "dksj", r.Dksj)
	if r.PausedUntil > 0 {
		o.Set("paused_until", r.PausedUntil)
	}
	if r.Deferred {
		o.Set("deferred", true)
	}
	return o
}
