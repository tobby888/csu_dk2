package app

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

const adminEmail = "admin@example.com"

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
	t.Setenv("CSU_DK_ADMIN_EMAILS", adminEmail)
	t.Setenv("PLUNK_SECRET_KEY", "")
	t.Setenv("MAIL_FROM", "")
	t.Setenv("CSU_DK_CODE_COOLDOWN", "1")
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

// requestCode asks for a login code and returns the dev code echoed to localhost.
func (c *client) requestCode(email string) string {
	c.t.Helper()
	rec, body := c.json("POST", "/api/auth/request-code", `{"email":"`+email+`"}`)
	if rec.Code != 200 || body.Get("sent") != false {
		c.t.Fatalf("request-code: %d %s", rec.Code, rec.Body.String())
	}
	return pyjson.Str(body.Get("devCode"))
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
	if rec := c.do("POST", "/api/auth/verify", "text/plain", "x"); rec.Code != 400 {
		t.Fatalf("text body: %d", rec.Code)
	}
	if rec := c.do("POST", "/api/auth/verify", "application/json", strings.Repeat("a", 70*1024)); rec.Code != 413 ||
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

func TestSignupRequiresRegisterCode(t *testing.T) {
	c := &client{t: t, app: setupApp(t)}
	code := c.requestCode("new@example.com")

	rec, body := c.json("POST", "/api/auth/verify", `{"email":"new@example.com","code":"`+code+`"}`)
	if rec.Code != 400 || body.Get("error") != "新用户注册需要填写注册码，请向管理员索取" {
		t.Fatalf("missing code: %d %s", rec.Code, rec.Body.String())
	}
	rec, body = c.json("POST", "/api/auth/verify", `{"email":"new@example.com","code":"`+code+`","registerCode":"WRONG"}`)
	if rec.Code != 400 || body.Get("error") != "注册码无效" {
		t.Fatalf("bad code: %d %s", rec.Code, rec.Body.String())
	}

	codes := MintRegisterCodes(1, 1, 7, "test")
	// The login code was not consumed by the failed attempts above.
	rec, body = c.json("POST", "/api/auth/verify",
		`{"email":"new@example.com","code":"`+code+`","registerCode":"`+strings.ToLower(codes[0].Code)+`"}`)
	if rec.Code != 200 || rec.Body.String() != `{"ok":true,"user":{"email":"new@example.com"}}` {
		t.Fatalf("signup: %d %s", rec.Code, rec.Body.String())
	}
	c.cookie = cookieFrom(t, rec)
	rec, _ = c.json("GET", "/api/accounts", "")
	if rec.Body.String() != `{"accounts":[]}` {
		t.Fatalf("accounts: %s", rec.Body.String())
	}

	// The single-use code is now exhausted.
	other := &client{t: t, app: c.app}
	time.Sleep(1100 * time.Millisecond)
	code2 := other.requestCode("second@example.com")
	rec, body = other.json("POST", "/api/auth/verify",
		`{"email":"second@example.com","code":"`+code2+`","registerCode":"`+codes[0].Code+`"}`)
	if rec.Code != 400 || body.Get("error") != "注册码已用完" {
		t.Fatalf("used code: %d %s", rec.Code, rec.Body.String())
	}

	// Existing users log in again without a register code.
	time.Sleep(1100 * time.Millisecond)
	code3 := other.requestCode("new@example.com")
	rec, _ = other.json("POST", "/api/auth/verify", `{"email":"new@example.com","code":"`+code3+`"}`)
	if rec.Code != 200 {
		t.Fatalf("relogin: %d %s", rec.Code, rec.Body.String())
	}
	uses := DB.Q().RegisterCodeUses(codes[0].ID, 0)
	if len(uses) != 1 || uses[0].Email != "new@example.com" {
		t.Fatalf("uses: %+v", uses)
	}
}

func TestUIPagesRender(t *testing.T) {
	c := &client{t: t, app: setupApp(t)}
	rec := c.do("GET", "/", "", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `name="registerCode"`) {
		t.Fatalf("login page: %d", rec.Code)
	}
	if rec := c.do("GET", "/dashboard", "", ""); rec.Code != 303 || rec.Header().Get("Location") != "/" {
		t.Fatalf("dashboard redirect: %d", rec.Code)
	}
	rec = c.do("POST", "/ui/code", "application/x-www-form-urlencoded", "email=ui%40example.com")
	if !strings.Contains(rec.Body.String(), "本地调试模式，验证码：") {
		t.Fatalf("ui code: %s", rec.Body.String())
	}
	code := DevCodeForTest(rec.Body.String())
	codes := MintRegisterCodes(1, 1, 0, "")
	rec = c.do("POST", "/ui/login", "application/x-www-form-urlencoded",
		"email=ui%40example.com&code="+code+"&registerCode="+codes[0].Code)
	if rec.Code != 204 || rec.Header().Get("HX-Redirect") != "/dashboard" {
		t.Fatalf("ui login: %d %s", rec.Code, rec.Body.String())
	}
	c.cookie = cookieFrom(t, rec)
	for _, path := range []string{"/dashboard", "/ui/accounts", "/ui/form", "/ui/records/close", "/donate"} {
		if rec := c.do("GET", path, "", ""); rec.Code != 200 {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
		}
	}
	if rec := c.do("GET", "/admin", "", ""); rec.Code != 403 {
		t.Fatalf("non-admin: %d", rec.Code)
	}
}

func DevCodeForTest(html string) string {
	i := strings.Index(html, "验证码：")
	return html[i+len("验证码：") : i+len("验证码：")+6]
}

func TestAdminPanel(t *testing.T) {
	c := &client{t: t, app: setupApp(t)}
	code := c.requestCode(adminEmail)
	rec, _ := c.json("POST", "/api/auth/verify", `{"email":"`+adminEmail+`","code":"`+code+`"}`)
	if rec.Code != 200 {
		t.Fatalf("admin signup without code: %d %s", rec.Code, rec.Body.String())
	}
	c.cookie = cookieFrom(t, rec)

	rec = c.do("POST", "/admin/codes", "application/x-www-form-urlencoded", "count=3&max_uses=2&days=0&note=batch")
	if rec.Code != 303 || !strings.HasPrefix(rec.Header().Get("Location"), "/admin/codes?fresh=") {
		t.Fatalf("create codes: %d %v", rec.Code, rec.Header())
	}
	if n := len(DB.Q().ListRegisterCodes()); n != 3 {
		t.Fatalf("codes: %d", n)
	}
	user := DB.Q().FindUserByEmail(adminEmail)
	time.Sleep(200 * time.Millisecond) // let the event writer persist the log lines
	pages := []string{"/admin", "/admin/users", "/admin/users/" + itoa(user.ID), "/admin/accounts",
		"/admin/accounts?state=broken", "/admin/records", "/admin/records?status=failed", "/admin/logs",
		"/admin/logs?level=info&q=admin", "/admin/codes", rec.Header().Get("Location")}
	for _, path := range pages {
		rec := c.do("GET", path, "", "")
		if rec.Code != 200 {
			t.Fatalf("%s: %d %s", path, rec.Code, rec.Body.String())
		}
	}
	body := c.do("GET", "/admin/logs", "", "").Body.String()
	if !strings.Contains(body, "admin.register_codes_created") {
		t.Fatalf("event log missing admin event")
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
}

func itoa(v int64) string { return pyjson.Str(v) }
