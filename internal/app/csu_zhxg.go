package app

import (
	"fmt"
	"regexp"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

const (
	zhxgOrigin  = "https://zhxg.csu.edu.cn"
	casCallback = zhxgOrigin + "/fdcwonsun/caslogin_h5.jsp"
	apiSys      = zhxgOrigin + "/znzhxgpt/basesys"
	apiQxj      = zhxgOrigin + "/znzhxgpt/qxj"
	appCode     = "znzhxgpt"
)

// pyTypeName names a decoded JSON value's Python type.
func pyTypeName(v any) string {
	switch v.(type) {
	case nil:
		return "NoneType"
	case bool:
		return "bool"
	case string:
		return "str"
	case pyjson.Number:
		if v.(pyjson.Number).IsFloat() {
			return "float"
		}
		return "int"
	case []any:
		return "list"
	}
	return "dict"
}

// attrError mirrors AttributeError("'X' object has no attribute 'get'").
func attrError(v any) error {
	return RuntimeError("%s", fmt.Sprintf("'%s' object has no attribute 'get'", pyTypeName(v)))
}

// ZhxgClient mirrors csu.zhxg.ZhxgClient.
type ZhxgClient struct {
	session *httpSession
	Exit    string
	Casual  string
	Token   string // "" stands for None
}

// NewZhxgClient mirrors ZhxgClient(casual=..., token=..., cookies=...).
func NewZhxgClient(casual, token, cookies *string) (*ZhxgClient, error) {
	session, err := newSessionFn(nil)
	if err != nil {
		return nil, err
	}
	c := &ZhxgClient{session: session, Exit: session.exit}
	if cookies != nil && *cookies != "" {
		session.jar.load(*cookies)
	}
	if casual != nil && *casual != "" {
		c.Casual = *casual
	} else {
		c.Casual = GenerateCasual(16)
	}
	c.Token = sv(token)
	return c, nil
}

// CookiesJSON mirrors cookies_json().
func (c *ZhxgClient) CookiesJSON() string { return c.session.jar.dump() }

// HasLoginCookie mirrors has_login_cookie().
func (c *ZhxgClient) HasLoginCookie() bool { return c.session.jar.hasName("CASTGC") }

// SwitchExit mirrors switch_exit(proxy): keep cookies, rebuild the session.
func (c *ZhxgClient) SwitchExit(proxy *string) error {
	cookies := c.CookiesJSON()
	session, err := newSessionFn(proxy)
	if err != nil {
		return err
	}
	session.jar.load(cookies)
	c.session = session
	c.Exit = session.exit
	return nil
}

// Login mirrors login(): CAS login then exchange the callback for a token.
func (c *ZhxgClient) Login(username string, password *string, hooks casHooks) (string, error) {
	page, err := casLogin(c.session, username, password, casCallback, hooks)
	if err != nil {
		if isConnectionError(err) {
			return "", c.failExit(err)
		}
		return "", err
	}
	return c.exchangeCallback(page)
}

func (c *ZhxgClient) failExit(cause error) error {
	ExitMarkUnreachable(c.Exit)
	return ExitUnreachable(cause)
}

func (c *ZhxgClient) postRaw(url string, body []byte, hdr header) (*httpResponse, error) {
	resp, err := c.session.post(url, body, hdr)
	if err != nil {
		if isConnectionError(err) {
			return nil, c.failExit(err)
		}
		return nil, err
	}
	return resp, nil
}

var (
	uidSingle = regexp.MustCompile(`var\s+uid\s*=\s*'([^']*)'`)
	uidDouble = regexp.MustCompile(`var\s+uid\s*=\s*"([^"]*)"`)
	lzcSingle = regexp.MustCompile(`var\s+lzc\s*=\s*'([^']*)'`)
	lzcDouble = regexp.MustCompile(`var\s+lzc\s*=\s*"([^"]*)"`)
)

func firstMatch(text string, res ...*regexp.Regexp) (string, bool) {
	for _, re := range res {
		if m := re.FindStringSubmatch(text); m != nil {
			return m[1], true
		}
	}
	return "", false
}

func (c *ZhxgClient) exchangeCallback(page string) (string, error) {
	uid, ok := firstMatch(page, uidSingle, uidDouble)
	lzc, _ := firstMatch(page, lzcSingle, lzcDouble)
	if !ok {
		return "", &ZhxgError{Msg: "CAS 回调页未返回 uid（可能是 service 不匹配）"}
	}
	payload := pyjson.O(
		"tyrzpt", "1",
		"channeld", "1",
		"yhzh", pyQuote(pyQuote(uid, "/"), ""),
		"lzc", pyQuote(pyQuote(lzc, "/"), ""),
		"caasual", c.Casual,
	)
	resp, err := c.postRaw(apiSys+"/rbac-yh/login-other", []byte(pyjson.Dumps(payload, pyjson.Default, true)), header{
		{"user-agent", casUA},
		{"content-type", "application/json; charset=utf-8"},
		{"deviceType", "4"},
	})
	if err != nil {
		return "", err
	}
	data, jerr := resp.JSON()
	if jerr != nil {
		data = pyjson.NewObject()
	}
	obj, ok := data.(*pyjson.Object)
	if !ok {
		return "", attrError(data)
	}
	inner := pyjson.Or(obj.Get("data"), pyjson.NewObject())
	innerObj, ok := inner.(*pyjson.Object)
	if !ok {
		return "", attrError(inner)
	}
	token := innerObj.Get("token")
	if !pyjson.Truthy(token) {
		return "", &ZhxgError{Msg: "换取业务 token 失败：" + pyjson.Slice(pyjson.Dumps(obj, pyjson.Default, false), 200)}
	}
	c.Token = pyjson.Str(token)
	return c.Token, nil
}

func (c *ZhxgClient) headers() header {
	return header{
		{"user-agent", casUA},
		{"content-type", "application/json; charset=utf-8"},
		{"deviceType", "4"},
		{"Authorization", c.Token},
		{"token", c.Token},
		{"AppCode", appCode},
	}
}

// Post mirrors post(path, payload).
func (c *ZhxgClient) Post(path string, payload *pyjson.Object) (*pyjson.Object, error) {
	body, err := DesEncrypt(payload, c.Casual)
	if err != nil {
		return nil, err
	}
	resp, err := c.postRaw(apiQxj+path, []byte(body), c.headers())
	if err != nil {
		return nil, err
	}
	v, jerr := resp.JSON()
	if jerr != nil {
		return pyjson.O("code", fmt.Sprintf("HTTP %d", resp.Status), "message", pyjson.Slice(resp.Text, 200), "data", nil), nil
	}
	obj, ok := v.(*pyjson.Object)
	if !ok {
		return nil, attrError(v)
	}
	return obj, nil
}

// DkStatus mirrors dk_status.
func (c *ZhxgClient) DkStatus(dklb string) (*pyjson.Object, error) {
	return c.Post("/qxj-padkglxx/queryKqDkbc", pyjson.O("paramsData", pyjson.O("dklb", dklb)))
}

// CheckLocation mirrors check_location.
func (c *ZhxgClient) CheckLocation(jd, wd float64, dklb string) (*pyjson.Object, error) {
	return c.Post("/qxj-padkglxx/jcqqwzsjsfndk", pyjson.O("paramsData", pyjson.O("jd", jd, "wd", wd, "dklb", dklb)))
}

// SubmitDk mirrors submit_dk (smsy/smfj empty, sfwcdk 0).
func (c *ZhxgClient) SubmitDk(jd, wd float64, dkbc any, dkdz string) (*pyjson.Object, error) {
	return c.Post("/qxj-padkglxx/xspadk", pyjson.O(
		"jd", jd, "wd", wd, "dkbc", dkbc, "dkdz", dkdz, "smsy", "", "smfj", "", "sfwcdk", 0))
}

// MonthStats mirrors month_stats.
func (c *ZhxgClient) MonthStats(rq, dklb string) (*pyjson.Object, error) {
	return c.Post("/qxj-padkglxx/queryPadkKqAyListByXh", pyjson.O("paramsData", pyjson.O("rq", rq, "dklb", dklb)))
}

// schoolClient is the surface checkin/buildings need (faked in tests).
type schoolClient interface {
	DkStatus(dklb string) (*pyjson.Object, error)
	CheckLocation(jd, wd float64, dklb string) (*pyjson.Object, error)
	SubmitDk(jd, wd float64, dkbc any, dkdz string) (*pyjson.Object, error)
	MonthStats(rq, dklb string) (*pyjson.Object, error)
}
