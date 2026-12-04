package app

import (
	"fmt"
	"strings"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

const (
	usernameBoundMessage = "该学号已绑定至其他用户"
	usernameBoundDBError = "accounts.csu_username already bound"
)

// AccountPayload mirrors AccountBody.model_dump(exclude_unset=True): Has*
// flags record which keys were present.
type AccountPayload struct {
	CsuUsername  string
	HasUsername  bool
	Password     *string
	HasPassword  bool
	Enabled      *bool
	HasEnabled   bool
	RunNow       bool
	HasRunNow    bool
	NotBefore    *string
	HasNotBefore bool
}

func (p AccountPayload) password() *string {
	if p.Password != nil && *p.Password != "" {
		pw := *p.Password
		return &pw
	}
	return nil
}

func (p AccountPayload) enabledSet() bool { return p.HasEnabled && p.Enabled != nil }

// probeFn wraps verify_login for _probe.
func probe(username string, password *string, existing *Account, entry string, userID int64, ip string) (*ProbeResult, error) {
	candidate := ""
	if password != nil {
		candidate = *password
	} else if existing != nil {
		plain, err := DecryptSecret(existing.PasswordEnc)
		if err != nil {
			return nil, err
		}
		candidate = plain
	}
	if candidate == "" {
		return nil, nil
	}
	var accountID *int64
	if existing != nil {
		id := existing.ID
		accountID = &id
	}
	uid := userID
	result, err := verifyLoginFn(username, candidate, entry, &uid, accountID, ip)
	if err != nil {
		if _, ok := err.(*AppError); ok {
			return nil, err
		}
		wrapped := NewAppError("验证失败，未保存："+ScrubDetail(err.Error()), 400, true)
		wrapped.Cause = err
		return nil, wrapped
	}
	return result, nil
}

func recoveringFromBadCredentials(existing *Account, payload AccountPayload) bool {
	return existing != nil && !payload.enabledSet() && existing.AuthError == AuthBadCredentials
}

func sessionFields(p *ProbeResult) map[string]any {
	if p == nil || p.Token == "" {
		return map[string]any{}
	}
	casual := p.Casual
	fields := map[string]any{
		"token":      p.Token,
		"casual":     &casual,
		"cookies":    p.Cookies,
		"token_at":   nowISO(),
		"auth_error": "",
		"lx":         pyjson.StrOr(p.Data.Get("lx"), ""),
	}
	if start, end, ok := ParseWindow(p.Data.Get("dksjfw")); ok {
		fields["checkin_start"] = start
		fields["checkin_end"] = end
	}
	return fields
}

func insertAccountRow(row map[string]any) (*Account, error) {
	created, err := DB.Q().InsertAccount(row)
	if err != nil {
		text := err.Error()
		if strings.Contains(text, usernameBoundDBError) {
			e := NewAppError(usernameBoundMessage, 409, true)
			e.Cause = err
			return nil, e
		}
		if strings.Contains(text, "UNIQUE constraint failed") {
			e := NewAppError("该学号已经添加过了", 409, true)
			e.Cause = err
			return nil, e
		}
		if app, ok := err.(*AppError); ok {
			return nil, app
		}
		panic(dbPanic{err})
	}
	return created, nil
}

// CreateOrUpdateResult mirrors {"account_id": ..., "verify": {"ok": True}}.
type CreateOrUpdateResult struct{ AccountID int64 }

// CreateOrUpdateAccount mirrors accounts.create_or_update.
func CreateOrUpdateAccount(user *User, payload AccountPayload, ip, source string) (CreateOrUpdateResult, error) {
	unlock := lockFor(fmt.Sprintf("add:%d", user.ID))
	defer unlock()
	return createOrUpdateLocked(user, payload, ip, source)
}

func createOrUpdateLocked(user *User, payload AccountPayload, ip, source string) (CreateOrUpdateResult, error) {
	username := pyStrip(payload.CsuUsername)
	if username == "" {
		return CreateOrUpdateResult{}, BadRequest("缺少学号")
	}
	existing := DB.Q().GetAccountByUsername(user.ID, username)
	if existing != nil {
		err := func() error {
			unlock := lockFor(fmt.Sprintf("account:%d", existing.ID))
			defer unlock()
			account, err := mustAccount(user, existing.ID)
			if err != nil {
				return err
			}
			return updateLocked(account, payload, ip, source, true)
		}()
		if err != nil {
			return CreateOrUpdateResult{}, err
		}
		return CreateOrUpdateResult{existing.ID}, nil
	}

	password := payload.password()
	if password == nil {
		return CreateOrUpdateResult{}, BadRequest("请填写密码")
	}
	if DB.Q().CountAccounts(user.ID) >= int64(Cfg.MaxAccountsPerUser) {
		return CreateOrUpdateResult{}, BadRequest(fmt.Sprintf("最多只能托管 %d 个账号，请先删除不用的", Cfg.MaxAccountsPerUser))
	}
	notBefore, err := notBeforeFields(payload)
	if err != nil {
		return CreateOrUpdateResult{}, err
	}
	probed, err := probe(username, password, nil, EntryCreate, user.ID, ip)
	if err != nil {
		return CreateOrUpdateResult{}, err
	}
	if DB.Q().AccountUsernameTaken(username) {
		return CreateOrUpdateResult{}, NewAppError(usernameBoundMessage, 409, true)
	}
	session := sessionFields(probed)
	check := WindowFields{CheckinStart: anyStr(session["checkin_start"]), CheckinEnd: anyStr(session["checkin_end"])}
	if v, ok := notBefore["not_before"]; ok {
		check.NotBefore = anyStr(v)
	}
	if msg := NotBeforeError(check); msg != "" {
		return CreateOrUpdateResult{}, BadRequest(msg)
	}
	encrypted, err := EncryptSecret(*password)
	if err != nil {
		return CreateOrUpdateResult{}, err
	}
	enabled := 1
	if payload.enabledSet() && !*payload.Enabled {
		enabled = 0
	}
	now := nowISO()
	row := map[string]any{"user_id": user.ID, "csu_username": username, "password_enc": encrypted,
		"enabled": enabled, "dkdz": ""}
	for k, v := range session {
		row[k] = v
	}
	for k, v := range notBefore {
		row[k] = v
	}
	row["created_at"], row["updated_at"] = now, now
	created, err := insertAccountRow(row)
	if err != nil {
		return CreateOrUpdateResult{}, err
	}
	var data *pyjson.Object
	if probed != nil {
		data = probed.Data
	}
	if data != nil && pyjson.Truthy(data.Get("sfydk")) {
		dksj := dksjOf(data)
		_ = DB.Tx(func(q *Q) error {
			q.AddRecord(created.ID, now, TriggerManual, StatusSkipped, "今日已打卡", dksj)
			q.UpdateAccount(created.ID, map[string]any{"last_run_at": now, "last_status": StatusSkipped, "last_message": "今日已打卡"})
			return nil
		})
	}
	return CreateOrUpdateResult{created.ID}, nil
}

// UpdateAccount mirrors accounts.update.
func UpdateAccountService(user *User, accountID int64, payload AccountPayload, ip string) error {
	unlock := lockFor(fmt.Sprintf("account:%d", accountID))
	defer unlock()
	account, err := mustAccount(user, accountID)
	if err != nil {
		return err
	}
	return updateLocked(account, payload, ip, "api", false)
}

func mustAccount(user *User, accountID int64) (*Account, error) {
	account := DB.Q().GetAccount(user.ID, accountID)
	if account == nil {
		return nil, NewAppError("账号不存在", 404, true)
	}
	return account, nil
}

func updateLocked(account *Account, payload AccountPayload, ip, source string, verifySavedPassword bool) error {
	fields, err := notBeforeFields(payload)
	if err != nil {
		return err
	}
	if payload.enabledSet() {
		if *payload.Enabled {
			fields["enabled"] = 1
		} else {
			fields["enabled"] = 0
		}
	}
	password := payload.password()
	if password != nil || verifySavedPassword {
		probed, err := probe(account.CsuUsername, password, account, EntryUpdate, account.UserID, ip)
		if err != nil {
			if _, isApp := err.(*AppError); isApp && password == nil {
				cause := causeOf(err)
				MarkAuthFailure(account.ID, cause, cause.Error())
			}
			return err
		}
		if password != nil {
			encrypted, err := EncryptSecret(*password)
			if err != nil {
				return err
			}
			fields["password_enc"] = encrypted
		}
		session := sessionFields(probed)
		if len(session) == 0 {
			session = map[string]any{"auth_error": ""}
		}
		for k, v := range session {
			fields[k] = v
		}
		if probed != nil && recoveringFromBadCredentials(account, payload) {
			fields["enabled"] = 1
		}
	}
	if _, ok := fields["not_before"]; ok {
		merged := account.Window()
		if v, ok := fields["checkin_start"]; ok {
			merged.CheckinStart = anyStr(v)
		}
		if v, ok := fields["checkin_end"]; ok {
			merged.CheckinEnd = anyStr(v)
		}
		merged.NotBefore = anyStr(fields["not_before"])
		if msg := NotBeforeError(merged); msg != "" {
			return BadRequest(msg)
		}
	}
	saveChanges(account, fields, source)
	return nil
}

func notBeforeFields(payload AccountPayload) (map[string]any, error) {
	if !payload.HasNotBefore {
		return map[string]any{}, nil
	}
	value := ""
	if payload.NotBefore != nil {
		value = pyStrip(*payload.NotBefore)
	}
	if value != "" {
		h, m, err := ParseHM(value)
		if err != nil {
			return nil, err
		}
		value = fmt.Sprintf("%02d:%02d", h, m)
	}
	if value == "" {
		return map[string]any{"not_before": nil}, nil
	}
	return map[string]any{"not_before": value}, nil
}

// accountValue returns the current value of a column for change detection.
func accountValue(a *Account, key string) any {
	ptr := func(p *string) any {
		if p == nil {
			return nil
		}
		return *p
	}
	switch key {
	case "password_enc":
		return a.PasswordEnc
	case "enabled":
		return a.Enabled
	case "token":
		return ptr(a.Token)
	case "casual":
		return ptr(a.Casual)
	case "cookies":
		return ptr(a.Cookies)
	case "token_at":
		return ptr(a.TokenAt)
	case "auth_error":
		return a.AuthError
	case "lx":
		return a.Lx
	case "checkin_start":
		return ptr(a.CheckinStart)
	case "checkin_end":
		return ptr(a.CheckinEnd)
	case "not_before":
		return ptr(a.NotBefore)
	case "dkdz":
		return a.Dkdz
	}
	return nil
}

func normalizeValue(v any) any {
	switch t := v.(type) {
	case *string:
		if t == nil {
			return nil
		}
		return *t
	case int:
		return int64(t)
	}
	return v
}

func saveChanges(account *Account, fields map[string]any, source string) {
	changes := map[string]any{}
	for k, v := range fields {
		if normalizeValue(v) != normalizeValue(accountValue(account, k)) {
			changes[k] = v
		}
	}
	if len(changes) == 0 {
		return
	}
	var reset bool
	_ = DB.Tx(func(q *Q) error {
		reset = resetNotBefore(q, account, changes)
		update := map[string]any{"updated_at": nowISO()}
		for k, v := range changes {
			update[k] = v
		}
		q.UpdateAccount(account.ID, update)
		return nil
	})
	if reset {
		logInfo("account.not_before_reset", "account_id", account.ID, "not_before", account.NotBefore)
	}
	if v, ok := changes["enabled"]; ok {
		logAccountEnabledChanged(account.UserID, account.ID, account.CsuUsername, normalizeValue(v) != int64(0), source)
	}
}

// ToggleEnabled mirrors accounts.toggle_enabled.
func ToggleEnabled(user *User, accountID int64, source string) bool {
	unlock := lockFor(fmt.Sprintf("account:%d", accountID))
	defer unlock()
	account := DB.Q().GetAccount(user.ID, accountID)
	if account == nil {
		return false
	}
	value := 1
	if account.Enabled != 0 {
		value = 0
	}
	saveChanges(account, map[string]any{"enabled": value}, source)
	return true
}

// SetEnabled mirrors accounts.set_enabled.
func SetEnabled(user *User, accountID int64, enabled bool, source string) bool {
	unlock := lockFor(fmt.Sprintf("account:%d", accountID))
	defer unlock()
	account := DB.Q().GetAccount(user.ID, accountID)
	if account == nil {
		return false
	}
	value := 0
	if enabled {
		value = 1
	}
	saveChanges(account, map[string]any{"enabled": value}, source)
	return true
}

// DeleteAccountService mirrors accounts.delete.
func DeleteAccountService(user *User, accountID int64) bool {
	unlock := lockFor(fmt.Sprintf("account:%d", accountID))
	defer unlock()
	account := DB.Q().GetAccount(user.ID, accountID)
	if account == nil || !DB.Q().DeleteAccount(user.ID, accountID) {
		return false
	}
	logInfo("account.deleted", "account_id", accountID, "user_id", user.ID, "csu_username_tail", pyjson.Tail(account.CsuUsername, 4))
	return true
}
