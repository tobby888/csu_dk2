package app

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

const adminName = "admin"

type client struct {
	t      *testing.T
	app    *App
	cookie string
}

func setupApp(t *testing.T) *App {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("CSU_DK_ENV_FILE", dir+"/none.env")
	t.Setenv("CSU_DK_DATA_DIR", dir)
	t.Setenv("CSU_DK_ADMINS", adminName)
	if err := Bootstrap(); err != nil {
		t.Fatal(err)
	}
	if err := OpenDatabase(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { DB.Close() })
	if _, err := EnsureMasterKey(); err != nil {
		t.Fatal(err)
	}
	ResetStatsCache()
	StartEventWriter()
	return NewApp()
}

func (c *client) do(method, path, contentType, body string) *httptest.ResponseRecorder {
	c.t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:5555"
	req.Host = "localhost:8000"
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.cookie != "" {
		req.Header.Set("Cookie", SessionCookie+"="+c.cookie)
	}
	rec := httptest.NewRecorder()
	c.app.ServeHTTP(rec, req)
	return rec
}

func (c *client) json(method, path, body string) (*httptest.ResponseRecorder, *pyjson.Object) {
	c.t.Helper()
	rec := c.do(method, path, "application/json", body)
	value, err := pyjson.Decode(rec.Body.Bytes())
	if err != nil {
		c.t.Fatalf("%s %s: not JSON: %q", method, path, rec.Body.String())
	}
	obj, _ := value.(*pyjson.Object)
	return rec, obj
}

func cookieFrom(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	h := rec.Header().Get("Set-Cookie")
	if !strings.HasPrefix(h, SessionCookie+"=") || !strings.Contains(h, "HttpOnly; Max-Age=") {
		t.Fatalf("unexpected Set-Cookie %q", h)
	}
	return strings.SplitN(strings.TrimPrefix(h, SessionCookie+"="), ";", 2)[0]
}

// register signs up through the JSON API with a fresh register code.
func (c *client) register(username, password string) *httptest.ResponseRecorder {
	c.t.Helper()
	codes := MintRegisterCodes(1, 1, 7, "test")
	rec, _ := c.json("POST", "/api/auth/register",
		`{"username":"`+username+`","password":"`+password+`","registerCode":"`+codes[0].Code+`"}`)
	if rec.Code != 200 {
		c.t.Fatalf("register %s: %d %s", username, rec.Code, rec.Body.String())
	}
	c.cookie = cookieFrom(c.t, rec)
	return rec
}

func form(pairs ...string) string {
	v := url.Values{}
	for i := 0; i+1 < len(pairs); i += 2 {
		v.Set(pairs[i], pairs[i+1])
	}
	return v.Encode()
}

func TestHealthAndErrorsShapes(t *testing.T) {
	c := &client{t: t, app: setupApp(t)}
	rec, body := c.json("GET", "/api/health", "")
	if rec.Code != 200 || body.Get("ok") != true || !strings.HasPrefix(rec.Body.String(), `{"ok":true,"time":"`) {
		t.Fatalf("health: %s", rec.Body.String())
	}
	if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("headers: %v", rec.Header())
	}
	if rec := c.do("GET", "/nope", "", ""); rec.Code != 404 || rec.Body.String() != `{"detail":"Not Found"}` {
		t.Fatalf("404: %d %s", rec.Code, rec.Body.String())
	}
	if rec := c.do("PUT", "/api/health", "", ""); rec.Code != 405 || rec.Body.String() != `{"detail":"Method Not Allowed"}` {
		t.Fatalf("405: %d %s", rec.Code, rec.Body.String())
	}
	if rec := c.do("DELETE", "/api/accounts/abc", "", ""); rec.Code != 400 || rec.Body.String() != `{"error":"请求参数不正确","code":"bad_request"}` {
		t.Fatalf("400: %d %s", rec.Code, rec.Body.String())
	}
	if rec := c.do("GET", "/api/accounts", "", ""); rec.Code != 401 || rec.Body.String() != `{"error":"未登录","code":"unauthorized"}` {
		t.Fatalf("401: %d %s", rec.Code, rec.Body.String())
	}
	if rec := c.do("POST", "/api/auth/login", "text/plain", "x"); rec.Code != 400 {
		t.Fatalf("text body: %d", rec.Code)
	}
	if rec := c.do("POST", "/api/auth/login", "application/json", strings.Repeat("a", 70*1024)); rec.Code != 413 ||
		rec.Body.String() != `{"error":"请求体过大（上限 64KB）","code":"payload_too_large"}` {
		t.Fatalf("413: %d %s", rec.Code, rec.Body.String())
	}
	if rec := c.do("GET", "/static/app.css", "", ""); rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("static: %d", rec.Code)
	}
	if rec := c.do("GET", "/static/missing.css", "", ""); rec.Code != 404 || rec.Body.String() != "Not Found" {
		t.Fatalf("static 404: %d", rec.Code)
	}
}

func TestRegisterAndLogin(t *testing.T) {
	c := &client{t: t, app: setupApp(t)}
	cases := []struct{ body, want string }{
		{`{"username":"alice","password":"password123"}`, "新用户注册需要填写注册码，请向管理员索取"},
		{`{"username":"alice","password":"password123","registerCode":"WRONG"}`, "注册码无效"},
		{`{"username":"a!","password":"password123","registerCode":"X"}`, "用户名需为 3-32 位小写字母、数字、下划线、点或短横线，且不能以点或短横线开头"},
		{`{"username":"alice","password":"short","registerCode":"X"}`, "密码长度需为 8-128 位"},
	}
	for _, tc := range cases {
		rec, body := c.json("POST", "/api/auth/register", tc.body)
		if rec.Code != 400 || body.Get("error") != tc.want {
			t.Fatalf("%s: %d %s", tc.body, rec.Code, rec.Body.String())
		}
	}

	codes := MintRegisterCodes(1, 1, 7, "test")
	rec, _ := c.json("POST", "/api/auth/register",
		`{"username":" Alice ","password":"password123","registerCode":"`+strings.ToLower(codes[0].Code)+`"}`)
	if rec.Code != 200 || rec.Body.String() != `{"ok":true,"user":{"username":"alice"}}` {
		t.Fatalf("signup: %d %s", rec.Code, rec.Body.String())
	}
	c.cookie = cookieFrom(t, rec)
	if rec, _ := c.json("GET", "/api/accounts", ""); rec.Body.String() != `{"accounts":[]}` {
		t.Fatalf("accounts: %s", rec.Body.String())
	}
	if rec, _ := c.json("GET", "/api/auth/me", ""); rec.Body.String() != `{"user":{"username":"alice","admin":false}}` {
		t.Fatalf("me: %s", rec.Body.String())
	}

	other := &client{t: t, app: c.app}
	// Taken names are refused before the code is spent; the spent code is refused for new names.
	fresh := MintRegisterCodes(1, 1, 7, "")
	rec, body := other.json("POST", "/api/auth/register", `{"username":"alice","password":"password123","registerCode":"`+fresh[0].Code+`"}`)
	if rec.Code != 400 || body.Get("error") != "该用户名已被注册" || DB.Q().GetRegisterCode(fresh[0].ID).UsedCount != 0 {
		t.Fatalf("duplicate: %d %s", rec.Code, rec.Body.String())
	}
	rec, body = other.json("POST", "/api/auth/register", `{"username":"bob","password":"password123","registerCode":"`+codes[0].Code+`"}`)
	if rec.Code != 400 || body.Get("error") != "注册码已用完" {
		t.Fatalf("used code: %d %s", rec.Code, rec.Body.String())
	}

	// Login: wrong password, then right one (no register code needed).
	rec, body = other.json("POST", "/api/auth/login", `{"username":"alice","password":"nope-nope"}`)
	if rec.Code != 400 || body.Get("error") != "用户名或密码错误" || rec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("bad login: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = other.json("POST", "/api/auth/login", `{"username":"ALICE","password":"password123"}`)
	if rec.Code != 200 {
		t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
	}
	other.cookie = cookieFrom(t, rec)
	uses := DB.Q().RegisterCodeUses(codes[0].ID, 0)
	if len(uses) != 1 || uses[0].Username != "alice" {
		t.Fatalf("uses: %+v", uses)
	}

	// Change password: wrong current refused; success signs out the other session.
	rec, body = c.json("POST", "/api/auth/password", `{"currentPassword":"wrong-one","newPassword":"newpassword1"}`)
	if rec.Code != 400 || body.Get("error") != "当前密码不正确" {
		t.Fatalf("change pw wrong: %d %s", rec.Code, rec.Body.String())
	}
	rec, _ = c.json("POST", "/api/auth/password", `{"currentPassword":"password123","newPassword":"newpassword1"}`)
	if rec.Code != 200 {
		t.Fatalf("change pw: %d %s", rec.Code, rec.Body.String())
	}
	if rec, _ := other.json("GET", "/api/accounts", ""); rec.Code != 401 {
		t.Fatalf("other session should be revoked: %d", rec.Code)
	}
	if rec, _ := c.json("GET", "/api/accounts", ""); rec.Code != 200 {
		t.Fatalf("own session should survive: %d", rec.Code)
	}
	if rec, _ := other.json("POST", "/api/auth/login", `{"username":"alice","password":"newpassword1"}`); rec.Code != 200 {
		t.Fatalf("login with new password: %d", rec.Code)
	}
}

func TestLoginFailureCooldown(t *testing.T) {
	c := &client{t: t, app: setupApp(t)}
	for i := 0; i < Cfg.LoginFailMax; i++ {
		if rec, _ := c.json("POST", "/api/auth/login", `{"username":"ghost","password":"whatever1"}`); rec.Code != 400 {
			t.Fatalf("attempt %d: %d", i, rec.Code)
		}
	}
	rec, body := c.json("POST", "/api/auth/login", `{"username":"ghost","password":"whatever1"}`)
	if rec.Code != 429 || !strings.HasPrefix(pyjson.Str(body.Get("error")), "登录失败次数过多") {
		t.Fatalf("cooldown: %d %s", rec.Code, rec.Body.String())
	}
}

func TestLegacyUserWithoutPassword(t *testing.T) {
	c := &client{t: t, app: setupApp(t)}
	DB.Q().exec("INSERT INTO users (email, created_at) VALUES ('old@example.com', '2025-01-01T00:00:00+08:00')")
	rec, body := c.json("POST", "/api/auth/login", `{"username":"old@example.com","password":"anything1"}`)
	if rec.Code != 400 || body.Get("error") != "该用户还没有设置密码，请联系管理员重置" {
		t.Fatalf("legacy: %d %s", rec.Code, rec.Body.String())
	}
	user := DB.Q().FindUserByUsername("old@example.com")
	if err := ResetPassword(user.ID, "legacy-pass1"); err != nil {
		t.Fatal(err)
	}
	if rec, _ := c.json("POST", "/api/auth/login", `{"username":"old@example.com","password":"legacy-pass1"}`); rec.Code != 200 {
		t.Fatalf("legacy after reset: %d %s", rec.Code, rec.Body.String())
	}
}

func TestUIPagesRender(t *testing.T) {
	c := &client{t: t, app: setupApp(t)}
	rec := c.do("GET", "/", "", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `id="login-form"`) || strings.Contains(rec.Body.String(), "email") {
		t.Fatalf("login page: %d", rec.Code)
	}
	if rec := c.do("GET", "/?mode=register", "", ""); !strings.Contains(rec.Body.String(), `name="registerCode"`) {
		t.Fatalf("register page lacks register code field")
	}
	if rec := c.do("GET", "/ui/auth?mode=register", "", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `id="register-form"`) {
		t.Fatalf("auth partial: %d", rec.Code)
	}
	if rec := c.do("GET", "/dashboard", "", ""); rec.Code != 303 || rec.Header().Get("Location") != "/" {
		t.Fatalf("dashboard redirect: %d", rec.Code)
	}
	codes := MintRegisterCodes(1, 1, 0, "")
	rec = c.do("POST", "/ui/register", "application/x-www-form-urlencoded",
		form("username", "uiuser", "password", "password123", "password2", "mismatch1", "registerCode", codes[0].Code))
	if !strings.Contains(rec.Body.String(), "两次输入的密码不一致") || !strings.Contains(rec.Body.String(), codes[0].Code) {
		t.Fatalf("mismatch: %s", rec.Body.String())
	}
	rec = c.do("POST", "/ui/register", "application/x-www-form-urlencoded",
		form("username", "uiuser", "password", "password123", "password2", "password123", "registerCode", codes[0].Code))
	if rec.Code != 204 || rec.Header().Get("HX-Redirect") != "/dashboard" {
		t.Fatalf("ui register: %d %s", rec.Code, rec.Body.String())
	}
	c.cookie = cookieFrom(t, rec)
	for _, path := range []string{"/dashboard", "/ui/accounts", "/ui/form", "/ui/records/close", "/donate"} {
		if rec := c.do("GET", path, "", ""); rec.Code != 200 {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
		}
	}
	if body := c.do("GET", "/dashboard", "", "").Body.String(); !strings.Contains(body, "uiuser") || !strings.Contains(body, `id="password-card"`) {
		t.Fatalf("dashboard content")
	}
	rec = c.do("POST", "/ui/password", "application/x-www-form-urlencoded",
		form("currentPassword", "password123", "newPassword", "password456", "newPassword2", "password456"))
	if !strings.Contains(rec.Body.String(), "密码已修改") {
		t.Fatalf("ui password: %s", rec.Body.String())
	}
	anon := &client{t: t, app: c.app}
	rec = anon.do("POST", "/ui/login", "application/x-www-form-urlencoded", form("username", "uiuser", "password", "password123"))
	if !strings.Contains(rec.Body.String(), "用户名或密码错误") {
		t.Fatalf("ui login old password: %s", rec.Body.String())
	}
	rec = anon.do("POST", "/ui/login", "application/x-www-form-urlencoded", form("username", "uiuser", "password", "password456"))
	if rec.Code != 204 || rec.Header().Get("HX-Redirect") != "/dashboard" {
		t.Fatalf("ui login: %d %s", rec.Code, rec.Body.String())
	}
	if rec := c.do("GET", "/admin", "", ""); rec.Code != 403 {
		t.Fatalf("non-admin: %d", rec.Code)
	}
}

func TestAdminPanel(t *testing.T) {
	c := &client{t: t, app: setupApp(t)}
	c.register(adminName, "admin-pass1")
	member := &client{t: t, app: c.app}
	member.register("member", "member-pass1")

	rec := c.do("POST", "/admin/codes", "application/x-www-form-urlencoded", "count=3&max_uses=2&days=0&note=batch")
	if rec.Code != 303 || !strings.HasPrefix(rec.Header().Get("Location"), "/admin/codes?fresh=") {
		t.Fatalf("create codes: %d %v", rec.Code, rec.Header())
	}
	if n := len(DB.Q().ListRegisterCodes()); n != 5 {
		t.Fatalf("codes: %d", n)
	}
	user := DB.Q().FindUserByUsername(adminName)
	target := DB.Q().FindUserByUsername("member")
	time.Sleep(200 * time.Millisecond) // let the event writer persist the log lines
	pages := []string{"/admin", "/admin/users", "/admin/users?q=mem", "/admin/users/" + itoa(user.ID),
		"/admin/users/" + itoa(target.ID), "/admin/accounts", "/admin/accounts?state=broken", "/admin/records",
		"/admin/records?status=failed", "/admin/logs", "/admin/logs?level=info&q=admin", "/admin/codes",
		rec.Header().Get("Location")}
	for _, path := range pages {
		rec := c.do("GET", path, "", "")
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
		}
	}
	body := c.do("GET", "/admin/logs", "", "").Body.String()
	if !strings.Contains(body, "admin.register_codes_created") || !strings.Contains(body, "auth.user_registered") {
		t.Fatalf("event log missing events")
	}
	if body := c.do("GET", "/admin/codes", "", "").Body.String(); !strings.Contains(body, "member") {
		t.Fatalf("code uses should name the user")
	}

	// Reset password: shown once on the page, old sessions and password stop working.
	rec = c.do("POST", "/admin/users/"+itoa(target.ID)+"/reset-password", "", "")
	page := rec.Body.String()
	i := strings.Index(page, "新密码：<strong class=\"mono\">")
	if rec.Code != 200 || i < 0 {
		t.Fatalf("reset: %d", rec.Code)
	}
	rest := page[i+len("新密码：<strong class=\"mono\">"):]
	newPassword := rest[:strings.Index(rest, "<")]
	if rec, _ := member.json("GET", "/api/accounts", ""); rec.Code != 401 {
		t.Fatalf("member session should be revoked: %d", rec.Code)
	}
	if rec, _ := member.json("POST", "/api/auth/login", `{"username":"member","password":"member-pass1"}`); rec.Code != 400 {
		t.Fatalf("old password should fail: %d", rec.Code)
	}
	if rec, _ := member.json("POST", "/api/auth/login", `{"username":"member","password":"`+newPassword+`"}`); rec.Code != 200 {
		t.Fatalf("new password login: %d %s", rec.Code, rec.Body.String())
	}

	list := DB.Q().ListRegisterCodes()
	rec = c.do("POST", "/admin/codes/"+itoa(list[0].ID)+"/revoke", "", "")
	if rec.Code != 303 || DB.Q().GetRegisterCode(list[0].ID).Revoked != 1 {
		t.Fatalf("revoke: %d", rec.Code)
	}
	rec = c.do("POST", "/admin/users/"+itoa(user.ID)+"/delete", "", "")
	if rec.Code != 303 || DB.Q().FindUserByID(user.ID) == nil {
		t.Fatalf("self delete should be refused")
	}
	rec = c.do("POST", "/admin/users/"+itoa(target.ID)+"/delete", "", "")
	if rec.Code != 303 || DB.Q().FindUserByID(target.ID) != nil {
		t.Fatalf("delete member: %d", rec.Code)
	}
}

func itoa(v int64) string { return pyjson.Str(v) }
