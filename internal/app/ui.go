package app

import (
	_ "embed"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

//go:embed data/donors.json
var embeddedDonors []byte

var asciiDigits = regexp.MustCompile(`^[0-9]+$`)

func uiUser(c *reqCtx) *User { return ResolveSession(c.cookie(SessionCookie)) }

// toLogin mirrors ui._to_login.
func toLogin(c *reqCtx) *response {
	if c.hx() {
		return noContent().header("HX-Redirect", "/")
	}
	return redirect("/", 303)
}

func openID(raw string) int64 {
	if !asciiDigits.MatchString(raw) {
		return 0
	}
	v, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0
	}
	return v
}

// uiContext mirrors ui._context (scrubbing included).
func uiContext(user *User, extra map[string]any) map[string]any {
	q := DB.Q()
	verifying := q.VerifyingAccounts(user.ID)
	var rows []AccountRow
	for _, a := range q.ListAccounts(user.ID) {
		rows = append(rows, AccountView(a, verifying[a.ID]))
	}
	ctx := map[string]any{
		"username":     user.Username,
		"rows":         rows,
		"open_id":      int64(0),
		"editing":      (*Account)(nil),
		"messages":     map[int64]UIMessage{},
		"msg":          "",
		"msg_kind":     "",
		"account":      (*Account)(nil),
		"records":      []*Record(nil),
		"is_admin":     IsAdmin(user.Username),
		"has_password": user.PasswordHash != "",
		"pw_msg":       "",
		"pw_kind":      "",
	}
	for k, v := range extra {
		ctx[k] = v
	}
	for _, row := range rows {
		row.Raw.LastMessage = ScrubOptional(row.Raw.LastMessage)
	}
	if a, _ := ctx["account"].(*Account); a != nil {
		a.LastMessage = ScrubOptional(a.LastMessage)
	}
	if recs, _ := ctx["records"].([]*Record); recs != nil {
		for _, r := range recs {
			r.Message = ScrubOptional(r.Message)
		}
	}
	if msgs, _ := ctx["messages"].(map[int64]UIMessage); msgs != nil {
		for k, m := range msgs {
			m.Text = sv(ScrubOptional(&m.Text))
			msgs[k] = m
		}
	}
	if msg, _ := ctx["msg"].(string); msg != "" {
		ctx["msg"] = sv(ScrubOptional(&msg))
	}
	return ctx
}

func renderPartialResp(name string, ctx map[string]any) (*response, error) {
	html, err := renderPartial(name, ctx)
	if err != nil {
		return nil, err
	}
	return htmlResp(html), nil
}

func renderPageResp(name string, ctx map[string]any) (*response, error) {
	html, err := renderPage(name, ctx)
	if err != nil {
		return nil, err
	}
	return htmlResp(html), nil
}

// oob mirrors ui._oob.
func oob(html string) string {
	return strings.Replace(html, ` id="accounts-card"`, ` id="accounts-card" hx-swap-oob="true"`, 1)
}

// Donor is one line of the donation list.
type Donor struct{ Order, Remark, Name, Amount string }

func donorText(v any) string {
	if !pyjson.Truthy(v) {
		return ""
	}
	return pyStrip(pyjson.Str(v))
}

// loadDonors mirrors ui._donors (disk copy first, embedded copy otherwise).
func loadDonors() []Donor {
	data, err := os.ReadFile(filepath.Join(ProjectRoot, "internal", "app", "data", "donors.json"))
	if err != nil {
		data = embeddedDonors
	}
	value, err := pyjson.Decode(data)
	if err != nil {
		return nil
	}
	list, ok := value.([]any)
	if !ok {
		return nil
	}
	var donors []Donor
	for _, item := range list {
		obj, ok := item.(*pyjson.Object)
		if !ok {
			continue
		}
		donors = append(donors, Donor{
			Order:  pyjson.Tail(donorText(obj.Get("order")), 8),
			Remark: donorText(obj.Get("remark")),
			Name:   donorText(obj.Get("name")),
			Amount: donorText(obj.Get("amount")),
		})
	}
	return donors
}

func loginContext(mode, username string) map[string]any {
	if mode != "register" {
		mode = "login"
	}
	return map[string]any{"mode": mode, "username": username, "msg": "", "msg_kind": "",
		"register_code": "", "require_code": Cfg.RequireRegisterCode}
}

func registerUI(rt *router) {
	rt.add("GET", "/donate", func(c *reqCtx) (*response, error) {
		return renderPageResp("donate.html", map[string]any{"donors": loadDonors()})
	})
	rt.add("GET", "/", func(c *reqCtx) (*response, error) {
		if uiUser(c) != nil {
			return redirect("/dashboard", 303), nil
		}
		return renderPageResp("login.html", loginContext(c.query("mode"), ""))
	})
	rt.add("GET", "/dashboard", func(c *reqCtx) (*response, error) {
		user := uiUser(c)
		if user == nil {
			return redirect("/", 303), nil
		}
		return renderPageResp("dashboard.html", uiContext(user, nil))
	})
	rt.add("GET", "/ui/auth", func(c *reqCtx) (*response, error) {
		return renderPartialResp("partials/login_form.html", loginContext(c.query("mode"), ""))
	})
	rt.add("POST", "/ui/login", uiLogin)
	rt.add("POST", "/ui/register", uiRegister)
	rt.add("POST", "/ui/password", uiPassword)
	rt.add("POST", "/ui/logout", func(c *reqCtx) (*response, error) {
		DestroySession(c.cookie(SessionCookie))
		return noContent().header("HX-Redirect", "/").header("Set-Cookie", deleteCookieHeader()), nil
	})
	rt.add("GET", "/ui/accounts", func(c *reqCtx) (*response, error) {
		user := uiUser(c)
		if user == nil {
			return toLogin(c), nil
		}
		return renderPartialResp("partials/accounts.html", uiContext(user, map[string]any{"open_id": openID(c.query("open"))}))
	})
	rt.add("GET", "/ui/form", func(c *reqCtx) (*response, error) {
		user := uiUser(c)
		if user == nil {
			return toLogin(c), nil
		}
		var editing *Account
		if id := openID(c.query("edit")); asciiDigits.MatchString(c.query("edit")) {
			editing = DB.Q().GetAccount(user.ID, id)
		}
		return renderPartialResp("partials/form.html", uiContext(user, map[string]any{"editing": editing}))
	})
	rt.add("POST", "/ui/accounts", uiCreate)
	rt.add("POST", "/ui/accounts/{account_id}/toggle", func(c *reqCtx) (*response, error) {
		id, err := c.intParam("account_id")
		if err != nil {
			return nil, err
		}
		user := uiUser(c)
		if user == nil {
			return toLogin(c), nil
		}
		ToggleEnabled(user, id, "ui")
		return renderPartialResp("partials/accounts.html", uiContext(user, map[string]any{"open_id": openID(c.query("open"))}))
	})
	rt.add("POST", "/ui/accounts/{account_id}/not-before", uiNotBefore)
	rt.add("POST", "/ui/accounts/{account_id}/run", uiRun)
	rt.add("POST", "/ui/accounts/{account_id}/relogin", uiRelogin)
	rt.add("POST", "/ui/accounts/{account_id}/delete", func(c *reqCtx) (*response, error) {
		id, err := c.intParam("account_id")
		if err != nil {
			return nil, err
		}
		user := uiUser(c)
		if user == nil {
			return toLogin(c), nil
		}
		DeleteAccountService(user, id)
		return renderPartialResp("partials/accounts.html", uiContext(user, nil))
	})
	rt.add("GET", "/ui/accounts/{account_id}/records", func(c *reqCtx) (*response, error) {
		id, err := c.intParam("account_id")
		if err != nil {
			return nil, err
		}
		user := uiUser(c)
		if user == nil {
			return toLogin(c), nil
		}
		account := DB.Q().GetAccount(user.ID, id)
		if account == nil {
			return renderPartialResp("partials/records.html", uiContext(user, nil))
		}
		return renderPartialResp("partials/records.html",
			uiContext(user, map[string]any{"account": account, "records": DB.Q().ListRecords(id, 30)}))
	})
	rt.add("GET", "/ui/records/close", func(c *reqCtx) (*response, error) {
		user := uiUser(c)
		if user == nil {
			return toLogin(c), nil
		}
		return renderPartialResp("partials/records.html", uiContext(user, nil))
	})
}

func authFailure(ctx map[string]any, err error) (*response, error) {
	app, ok := err.(*AppError)
	if !ok {
		return nil, err
	}
	ctx["msg"], ctx["msg_kind"] = app.Message, "err"
	return renderPartialResp("partials/login_form.html", ctx)
}

func signedIn(token string) *response {
	return noContent().header("HX-Redirect", "/dashboard").header("Set-Cookie", sessionCookieHeader(token))
}

func uiLogin(c *reqCtx) (*response, error) {
	username := c.formValue("username")
	ctx := loginContext("login", username)
	result, err := Login(username, c.formValue("password"), ClientIP(c.r), c.r.Header.Get("User-Agent"))
	if err != nil {
		return authFailure(ctx, err)
	}
	if !result.OK {
		ctx["msg"], ctx["msg_kind"] = result.Reason, "err"
		return renderPartialResp("partials/login_form.html", ctx)
	}
	return signedIn(result.Token), nil
}

func uiRegister(c *reqCtx) (*response, error) {
	username, registerCode := c.formValue("username"), c.formValue("registerCode")
	ctx := loginContext("register", username)
	ctx["register_code"] = registerCode
	password := c.formValue("password")
	if password != c.formValue("password2") {
		ctx["msg"], ctx["msg_kind"] = "两次输入的密码不一致", "err"
		return renderPartialResp("partials/login_form.html", ctx)
	}
	result, err := Register(username, password, registerCode, ClientIP(c.r), c.r.Header.Get("User-Agent"))
	if err != nil {
		return authFailure(ctx, err)
	}
	if !result.OK {
		ctx["msg"], ctx["msg_kind"] = result.Reason, "err"
		return renderPartialResp("partials/login_form.html", ctx)
	}
	return signedIn(result.Token), nil
}

func uiPassword(c *reqCtx) (*response, error) {
	user := uiUser(c)
	if user == nil {
		return toLogin(c), nil
	}
	next := c.formValue("newPassword")
	var err error
	if next != c.formValue("newPassword2") {
		err = BadRequest("两次输入的新密码不一致")
	} else {
		err = ChangePassword(user, c.formValue("currentPassword"), next, c.cookie(SessionCookie))
	}
	ctx := map[string]any{"has_password": true, "pw_msg": "密码已修改，其他设备已退出登录", "pw_kind": "ok"}
	if err != nil {
		app, ok := err.(*AppError)
		if !ok {
			return nil, err
		}
		ctx["has_password"] = user.PasswordHash != ""
		ctx["pw_msg"], ctx["pw_kind"] = app.Message, "err"
	}
	return renderPartialResp("partials/password.html", ctx)
}

func uiCreate(c *reqCtx) (*response, error) {
	user := uiUser(c)
	if user == nil {
		return toLogin(c), nil
	}
	payload := AccountPayload{CsuUsername: c.formValue("csuUsername"), HasUsername: true}
	if pw := c.formValue("password"); pw != "" {
		payload.Password, payload.HasPassword = &pw, true
	}
	result, err := CreateOrUpdateAccount(user, payload, ClientIP(c.r), "ui")
	if err != nil {
		app, ok := err.(*AppError)
		if !ok {
			return nil, err
		}
		return renderPartialResp("partials/form.html", uiContext(user, map[string]any{"msg": app.Message, "msg_kind": "err"}))
	}
	ctx := uiContext(user, map[string]any{"open_id": result.AccountID, "msg": "验证通过，已保存", "msg_kind": "ok"})
	form, err := renderPartial("partials/form.html", ctx)
	if err != nil {
		return nil, err
	}
	accounts, err := renderPartial("partials/accounts.html", ctx)
	if err != nil {
		return nil, err
	}
	return htmlResp(form + oob(accounts)), nil
}

func uiNotBefore(c *reqCtx) (*response, error) {
	id, err := c.intParam("account_id")
	if err != nil {
		return nil, err
	}
	user := uiUser(c)
	if user == nil {
		return toLogin(c), nil
	}
	value := c.formValue("notBefore")
	message := ""
	if err := UpdateAccountService(user, id, AccountPayload{NotBefore: &value, HasNotBefore: true}, ""); err != nil {
		app, ok := err.(*AppError)
		if !ok {
			return nil, err
		}
		message = app.Message
	}
	resp, err := renderPartialResp("partials/accounts.html", uiContext(user, map[string]any{"open_id": openID(c.query("open"))}))
	if err != nil {
		return nil, err
	}
	if message != "" {
		resp.header("X-Not-Before-Error", pyjson.Dumps(message, pyjson.Default, true))
	}
	return resp, nil
}

func uiRun(c *reqCtx) (*response, error) {
	id, err := c.intParam("account_id")
	if err != nil {
		return nil, err
	}
	user := uiUser(c)
	if user == nil {
		return toLogin(c), nil
	}
	account := DB.Q().GetAccount(user.ID, id)
	if account == nil {
		return renderPartialResp("partials/accounts.html", uiContext(user, nil))
	}
	result, err := RunCheckin(account, TriggerManual)
	if err != nil {
		return nil, err
	}
	kind := ""
	switch result.Status {
	case StatusSuccess, StatusSkipped:
		kind = "ok"
	case StatusFailed:
		kind = "err"
	}
	messages := map[int64]UIMessage{id: {Text: result.Message, Kind: kind}}
	return renderPartialResp("partials/accounts.html", uiContext(user, map[string]any{"open_id": id, "messages": messages}))
}

func uiRelogin(c *reqCtx) (*response, error) {
	id, err := c.intParam("account_id")
	if err != nil {
		return nil, err
	}
	user := uiUser(c)
	if user == nil {
		return toLogin(c), nil
	}
	account := DB.Q().GetAccount(user.ID, id)
	if account == nil {
		return renderPartialResp("partials/accounts.html", uiContext(user, nil))
	}
	result, err := Relogin(account, ClientIP(c.r))
	var messages map[int64]UIMessage
	if err != nil {
		app, ok := err.(*AppError)
		if !ok {
			return nil, err
		}
		messages = map[int64]UIMessage{id: {Text: app.Message, Kind: "err"}}
	} else {
		kind := "err"
		if result.OK {
			kind = "ok"
		}
		messages = map[int64]UIMessage{id: {Text: result.Message, Kind: kind}}
	}
	return renderPartialResp("partials/accounts.html", uiContext(user, map[string]any{"open_id": id, "messages": messages}))
}
