package app

import (
	"mime"
	"strings"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

// ---------------------------------------------------------------- body models

// jsonBody mirrors FastAPI's optional pydantic body: nil means "no body"
// (payload is None); an error means 400 bad_request.
func jsonBody(c *reqCtx) (*pyjson.Object, error) {
	if len(c.body) == 0 {
		return nil, nil
	}
	ct := c.r.Header.Get("Content-Type")
	if ct != "" {
		media, _, err := mime.ParseMediaType(ct)
		if err != nil {
			return nil, errValidation
		}
		if media != "application/json" && !(strings.HasPrefix(media, "application/") && strings.HasSuffix(media, "+json")) {
			return nil, errValidation
		}
	}
	value, err := pyjson.Decode(c.body)
	if err != nil {
		return nil, errValidation
	}
	if value == nil {
		return nil, nil
	}
	obj, ok := value.(*pyjson.Object)
	if !ok {
		return nil, errValidation
	}
	return obj, nil
}

func strField(obj *pyjson.Object, key string, nullable bool) (*string, bool, error) {
	if obj == nil || !obj.Has(key) {
		return nil, false, nil
	}
	switch v := obj.Get(key).(type) {
	case nil:
		if nullable {
			return nil, true, nil
		}
	case string:
		return &v, true, nil
	}
	return nil, true, errValidation
}

// pydantic lax bool.
func laxBool(v any) (bool, bool) {
	switch t := v.(type) {
	case bool:
		return t, true
	case pyjson.Number:
		switch string(t) {
		case "0", "0.0":
			return false, true
		case "1", "1.0":
			return true, true
		}
		if t.IsFloat() {
			switch t.Float() {
			case 0:
				return false, true
			case 1:
				return true, true
			}
		}
	case string:
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "0", "off", "f", "false", "n", "no":
			return false, true
		case "1", "on", "t", "true", "y", "yes":
			return true, true
		}
	}
	return false, false
}

func boolField(obj *pyjson.Object, key string, nullable bool) (*bool, bool, error) {
	if obj == nil || !obj.Has(key) {
		return nil, false, nil
	}
	v := obj.Get(key)
	if v == nil {
		if nullable {
			return nil, true, nil
		}
		return nil, true, errValidation
	}
	b, ok := laxBool(v)
	if !ok {
		return nil, true, errValidation
	}
	return &b, true, nil
}

func strDefault(obj *pyjson.Object, key string) (string, error) {
	v, _, err := strField(obj, key, false)
	if err != nil || v == nil {
		return "", err
	}
	return *v, nil
}

func accountPayload(obj *pyjson.Object) (AccountPayload, error) {
	var p AccountPayload
	var err error
	var u *string
	if u, p.HasUsername, err = strField(obj, "csuUsername", false); err != nil {
		return p, err
	}
	if u != nil {
		p.CsuUsername = *u
	}
	if p.Password, p.HasPassword, err = strField(obj, "password", true); err != nil {
		return p, err
	}
	if p.Enabled, p.HasEnabled, err = boolField(obj, "enabled", true); err != nil {
		return p, err
	}
	var run *bool
	if run, p.HasRunNow, err = boolField(obj, "runNow", false); err != nil {
		return p, err
	}
	if run != nil {
		p.RunNow = *run
	}
	if p.NotBefore, p.HasNotBefore, err = strField(obj, "notBefore", true); err != nil {
		return p, err
	}
	return p, nil
}

// ---------------------------------------------------------------- helpers

func ptrValue(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

func currentUser(c *reqCtx) (*User, error) {
	user := ResolveSession(c.cookie(SessionCookie))
	if user == nil {
		return nil, Unauthorized()
	}
	return user, nil
}

func publicAccount(a *Account) *pyjson.Object {
	return pyjson.O(
		"id", a.ID,
		"csuUsername", a.CsuUsername,
		"enabled", a.Enabled != 0,
		"notBefore", ptrValue(a.NotBefore),
		"needsReauth", a.AuthError != "",
		"lx", a.Lx,
		"dkdz", a.Dkdz,
		"online", HasFreshLogin(a),
		"verifying", IsVerifying(a.ID),
		"lastRunAt", ptrValue(a.LastRunAt),
		"lastStatus", ptrValue(a.LastStatus),
		"lastMessage", ptrValue(ScrubOptional(a.LastMessage)),
	)
}

func mustAccountByID(userID, accountID int64) (*Account, error) {
	a := DB.Q().GetAccount(userID, accountID)
	if a == nil {
		return nil, NewAppError("账号不存在", 404, true)
	}
	return a, nil
}

func opObject(r OpResult) *pyjson.Object {
	o := pyjson.O("ok", r.OK)
	if r.Deferred {
		o.Set("deferred", true)
	}
	o.Set("message", r.Message)
	return o
}

// ---------------------------------------------------------------- routes

func registerAPI(rt *router) {
	rt.add("GET", "/api/health", apiHealth)
	rt.add("GET", "/api/stats", func(*reqCtx) (*response, error) { return jsonResp(200, StatsSnapshot()), nil })
	rt.add("POST", "/api/auth/register", apiRegister)
	rt.add("POST", "/api/auth/login", apiLogin)
	rt.add("POST", "/api/auth/password", apiPassword)
	rt.add("POST", "/api/auth/logout", apiLogout)
	rt.add("GET", "/api/auth/me", apiMe)
	rt.add("GET", "/api/accounts", apiListAccounts)
	rt.add("POST", "/api/accounts", apiCreateAccount)
	rt.add("PATCH", "/api/accounts/{account_id}", apiPatchAccount)
	rt.add("DELETE", "/api/accounts/{account_id}", apiDeleteAccount)
	rt.add("POST", "/api/accounts/{account_id}/run", apiRun)
	rt.add("POST", "/api/accounts/{account_id}/relogin", apiRelogin)
	rt.add("GET", "/api/accounts/{account_id}/records", apiRecords)
}

func apiHealth(*reqCtx) (*response, error) {
	healthy, total := ExitSummary()
	return jsonResp(200, pyjson.O(
		"ok", true,
		"time", nowISO(),
		"outboundExits", pyjson.O("healthy", int64(healthy), "total", int64(total)),
		"checkinStart", Cfg.CheckinStart,
	)), nil
}

func authResponse(result AuthResult) *response {
	if !result.OK {
		return jsonResp(400, pyjson.O("error", result.Reason))
	}
	return jsonResp(200, pyjson.O("ok", true, "user", pyjson.O("username", result.User.Username))).
		header("Set-Cookie", sessionCookieHeader(result.Token))
}

func stringFields(c *reqCtx, keys ...string) ([]string, error) {
	body, err := jsonBody(c)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(keys))
	for i, key := range keys {
		if out[i], err = strDefault(body, key); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func apiRegister(c *reqCtx) (*response, error) {
	v, err := stringFields(c, "username", "password", "registerCode")
	if err != nil {
		return nil, err
	}
	result, err := Register(v[0], v[1], v[2], ClientIP(c.r), c.r.Header.Get("User-Agent"))
	if err != nil {
		return nil, err
	}
	return authResponse(result), nil
}

func apiLogin(c *reqCtx) (*response, error) {
	v, err := stringFields(c, "username", "password")
	if err != nil {
		return nil, err
	}
	result, err := Login(v[0], v[1], ClientIP(c.r), c.r.Header.Get("User-Agent"))
	if err != nil {
		return nil, err
	}
	return authResponse(result), nil
}

func apiPassword(c *reqCtx) (*response, error) {
	v, err := stringFields(c, "currentPassword", "newPassword")
	if err != nil {
		return nil, err
	}
	user, err := currentUser(c)
	if err != nil {
		return nil, err
	}
	if err := ChangePassword(user, v[0], v[1], c.cookie(SessionCookie)); err != nil {
		return nil, err
	}
	return jsonResp(200, pyjson.O("ok", true)), nil
}

func apiLogout(c *reqCtx) (*response, error) {
	DestroySession(c.cookie(SessionCookie))
	return jsonResp(200, pyjson.O("ok", true)).header("Set-Cookie", deleteCookieHeader()), nil
}

func apiMe(c *reqCtx) (*response, error) {
	user, err := currentUser(c)
	if err != nil {
		return nil, err
	}
	return jsonResp(200, pyjson.O("user", pyjson.O("username", user.Username, "admin", IsAdmin(user.Username)))), nil
}

func apiListAccounts(c *reqCtx) (*response, error) {
	user, err := currentUser(c)
	if err != nil {
		return nil, err
	}
	list := []any{}
	for _, a := range DB.Q().ListAccounts(user.ID) {
		list = append(list, publicAccount(a))
	}
	return jsonResp(200, pyjson.O("accounts", list)), nil
}

func apiCreateAccount(c *reqCtx) (*response, error) {
	body, err := jsonBody(c)
	if err != nil {
		return nil, err
	}
	payload, err := accountPayload(body)
	if err != nil {
		return nil, err
	}
	user, err := currentUser(c)
	if err != nil {
		return nil, err
	}
	result, err := CreateOrUpdateAccount(user, payload, ClientIP(c.r), "api")
	if err != nil {
		return nil, err
	}
	account, err := mustAccountByID(user.ID, result.AccountID)
	if err != nil {
		return nil, err
	}
	out := pyjson.O("account", publicAccount(account), "verify", pyjson.O("ok", true))
	if payload.RunNow {
		run, err := RunCheckin(account, TriggerManual)
		if err != nil {
			return nil, err
		}
		out.Set("run", run.Object())
		if account, err = mustAccountByID(user.ID, result.AccountID); err != nil {
			return nil, err
		}
		out.Set("account", publicAccount(account))
	}
	return jsonResp(200, out), nil
}

func apiPatchAccount(c *reqCtx) (*response, error) {
	id, err := c.intParam("account_id")
	if err != nil {
		return nil, err
	}
	body, err := jsonBody(c)
	if err != nil {
		return nil, err
	}
	payload, err := accountPayload(body)
	if err != nil {
		return nil, err
	}
	user, err := currentUser(c)
	if err != nil {
		return nil, err
	}
	if err := UpdateAccountService(user, id, payload, ClientIP(c.r)); err != nil {
		return nil, err
	}
	account, err := mustAccountByID(user.ID, id)
	if err != nil {
		return nil, err
	}
	return jsonResp(200, pyjson.O("account", publicAccount(account))), nil
}

func apiDeleteAccount(c *reqCtx) (*response, error) {
	id, err := c.intParam("account_id")
	if err != nil {
		return nil, err
	}
	user, err := currentUser(c)
	if err != nil {
		return nil, err
	}
	if !DeleteAccountService(user, id) {
		return jsonResp(404, pyjson.O("error", "账号不存在")), nil
	}
	return jsonResp(200, pyjson.O("ok", true)), nil
}

func apiRun(c *reqCtx) (*response, error) {
	id, err := c.intParam("account_id")
	if err != nil {
		return nil, err
	}
	user, err := currentUser(c)
	if err != nil {
		return nil, err
	}
	account, err := mustAccountByID(user.ID, id)
	if err != nil {
		return nil, err
	}
	result, err := RunCheckin(account, TriggerManual)
	if err != nil {
		return nil, err
	}
	if account, err = mustAccountByID(user.ID, id); err != nil {
		return nil, err
	}
	return jsonResp(200, pyjson.O("result", result.Object(), "account", publicAccount(account))), nil
}

func apiRelogin(c *reqCtx) (*response, error) {
	id, err := c.intParam("account_id")
	if err != nil {
		return nil, err
	}
	user, err := currentUser(c)
	if err != nil {
		return nil, err
	}
	account, err := mustAccountByID(user.ID, id)
	if err != nil {
		return nil, err
	}
	result, err := Relogin(account, ClientIP(c.r))
	if err != nil {
		return nil, err
	}
	if account, err = mustAccountByID(user.ID, id); err != nil {
		return nil, err
	}
	return jsonResp(200, pyjson.O("result", opObject(result), "account", publicAccount(account))), nil
}

func apiRecords(c *reqCtx) (*response, error) {
	id, err := c.intParam("account_id")
	if err != nil {
		return nil, err
	}
	limit := int64(30)
	if raw, ok := c.r.URL.Query()["limit"]; ok && len(raw) > 0 {
		c.params["limit"] = raw[len(raw)-1]
		if limit, err = c.intParam("limit"); err != nil {
			return nil, err
		}
	}
	user, err := currentUser(c)
	if err != nil {
		return nil, err
	}
	account, err := mustAccountByID(user.ID, id)
	if err != nil {
		return nil, err
	}
	if limit < 1 {
		limit = 1
	}
	if limit > 200 {
		limit = 200
	}
	list := []any{}
	for _, r := range DB.Q().ListRecords(account.ID, int(limit)) {
		o := r.Object()
		o.Set("message", ptrValue(ScrubOptional(r.Message)))
		list = append(list, o)
	}
	return jsonResp(200, pyjson.O("records", list)), nil
}
