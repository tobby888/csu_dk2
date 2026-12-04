package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"net/url"
	"path"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

const (
	maxBodyBytes        = 64 * 1024
	bodyTooLargeMessage = "请求体过大（上限 64KB）"
)

var securityHeaders = [][2]string{
	{"X-Content-Type-Options", "nosniff"},
	{"X-Frame-Options", "DENY"},
	{"Referrer-Policy", "same-origin"},
	{"Content-Security-Policy", "default-src 'self'; img-src 'self' data:; " +
		"style-src 'self' 'unsafe-inline' https://fonts.googleapis.cn; " +
		"font-src 'self' https://fonts.gstatic.cn; " +
		"script-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; " +
		"frame-ancestors 'none'"},
}

// CacheControlFor mirrors middleware.cache_control_for.
func CacheControlFor(p string) string {
	if strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/ui/") || strings.HasPrefix(p, "/admin") || p == "/dashboard" {
		return "no-store"
	}
	return "no-cache"
}

// ---------------------------------------------------------------- request / response

// reqCtx is one request as the handlers see it.
type reqCtx struct {
	r      *http.Request
	body   []byte
	params map[string]string
	form   url.Values
}

func (c *reqCtx) hx() bool { return c.r.Header.Get("HX-Request") != "" }

func (c *reqCtx) cookie(name string) string {
	ck, err := c.r.Cookie(name)
	if err != nil {
		return ""
	}
	return ck.Value
}

func (c *reqCtx) query(name string) string { return c.r.URL.Query().Get(name) }

// formValue mirrors Form(""): urlencoded or multipart bodies.
func (c *reqCtx) formValue(name string) string {
	if c.form == nil {
		c.form = url.Values{}
		ct := c.r.Header.Get("Content-Type")
		media, params, _ := mime.ParseMediaType(ct)
		switch media {
		case "application/x-www-form-urlencoded":
			if v, err := url.ParseQuery(string(c.body)); err == nil {
				c.form = v
			}
		case "multipart/form-data":
			req, _ := http.NewRequest(http.MethodPost, "/", bytes.NewReader(c.body))
			req.Header.Set("Content-Type", ct)
			if err := req.ParseMultipartForm(maxBodyBytes); err == nil && req.MultipartForm != nil {
				c.form = req.MultipartForm.Value
			}
			_ = params
		}
	}
	return c.form.Get(name)
}

// intParam mirrors FastAPI int path/query validation.
func (c *reqCtx) intParam(name string) (int64, error) {
	raw := c.params[name]
	v, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0, errValidation
	}
	return v, nil
}

type response struct {
	status  int
	headers [][2]string
	body    []byte
}

func (r *response) header(k, v string) *response {
	r.headers = append(r.headers, [2]string{k, v})
	return r
}

func jsonResp(status int, v any) *response {
	return &response{status: status, headers: [][2]string{{"Content-Type", "application/json"}},
		body: []byte(pyjson.Dumps(v, pyjson.Compact, false))}
}

func htmlResp(text string) *response {
	return &response{status: 200, headers: [][2]string{{"Content-Type", "text/html; charset=utf-8"}}, body: []byte(text)}
}

func redirect(location string, status int) *response {
	return &response{status: status, headers: [][2]string{{"Location", location}}}
}

func noContent() *response { return &response{status: 204} }

var errValidation = errors.New("validation")

type handlerFunc func(c *reqCtx) (*response, error)

// jsonError mirrors main._json_error.
func jsonError(c *reqCtx, message string, status int, code string, extra [][2]string) *response {
	payload := pyjson.O("error", message)
	if code != "" {
		payload.Set("code", code)
	}
	resp := jsonResp(status, payload)
	resp.headers = append(resp.headers, extra...)
	if c.hx() {
		resp.header("HX-Reswap", "none")
	}
	return resp
}

func pyReprError(err error) string {
	switch e := err.(type) {
	case *AppError:
		return "AppError(" + pyjson.ReprString(e.Message) + ")"
	case *RequestError:
		return "ConnectionError(" + pyjson.ReprString(e.Msg) + ")"
	}
	return "RuntimeError(" + pyjson.ReprString(err.Error()) + ")"
}

func errorResponse(c *reqCtx, err error) *response {
	if errors.Is(err, errValidation) {
		return jsonError(c, "请求参数不正确", 400, "bad_request", nil)
	}
	if app, ok := err.(*AppError); ok {
		var extra [][2]string
		if app.Kind == KindRateLimit {
			extra = [][2]string{{"Retry-After", strconv.Itoa(app.RetryAfter)}}
		}
		return jsonError(c, FriendlyMessage(app), app.Status, app.Code, extra)
	}
	logError("http.unexpected_error", "error", ScrubDetail(pyReprError(err)))
	return jsonError(c, "服务端内部错误", 500, "", nil)
}

// ---------------------------------------------------------------- router

type route struct {
	methods  []string
	segments []string
	handler  handlerFunc
}

type router struct{ routes []route }

func (rt *router) add(methods string, pattern string, h handlerFunc) {
	ms := strings.Split(methods, ",")
	for _, m := range ms {
		if m == "GET" {
			ms = append(ms, "HEAD")
			break
		}
	}
	rt.routes = append(rt.routes, route{methods: ms, segments: strings.Split(strings.Trim(pattern, "/"), "/"), handler: h})
}

func matchSegments(pattern []string, p string) (map[string]string, bool) {
	parts := strings.Split(strings.Trim(p, "/"), "/")
	if len(parts) != len(pattern) {
		return nil, false
	}
	params := map[string]string{}
	for i, seg := range pattern {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			if parts[i] == "" {
				return nil, false
			}
			value, err := url.PathUnescape(parts[i])
			if err != nil {
				value = parts[i]
			}
			params[seg[1:len(seg)-1]] = value
			continue
		}
		if seg != parts[i] {
			return nil, false
		}
	}
	return params, true
}

func (rt *router) find(method, p string) (handlerFunc, map[string]string, []string, bool) {
	var partial []string
	for _, r := range rt.routes {
		params, ok := matchSegments(r.segments, p)
		if !ok {
			continue
		}
		for _, m := range r.methods {
			if m == method {
				return r.handler, params, nil, true
			}
		}
		if partial == nil {
			partial = r.methods
		}
	}
	return nil, nil, partial, false
}

// ---------------------------------------------------------------- app

// App is the HTTP application (FastAPI app + middleware).
type App struct {
	rt     router
	static map[string]staticFile
}

type staticFile struct {
	data  []byte
	etag  string
	ctype string
}

// NewApp builds the router with every route of main.py, ui.py and admin.go.
func NewApp() *App {
	a := &App{static: map[string]staticFile{}}
	sub, _ := fs.Sub(staticFS, "web/static")
	_ = fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		data, _ := fs.ReadFile(sub, p)
		sum := sha256.Sum256(data)
		ctype := mime.TypeByExtension(path.Ext(p))
		switch path.Ext(p) {
		case ".js":
			ctype = "text/javascript; charset=utf-8"
		case ".css":
			ctype = "text/css; charset=utf-8"
		case ".svg":
			ctype = "image/svg+xml"
		case ".webp":
			ctype = "image/webp"
		case "":
			ctype = "text/plain; charset=utf-8"
		}
		a.static["/static/"+p] = staticFile{data: data, etag: `"` + hex.EncodeToString(sum[:16]) + `"`, ctype: ctype}
		return nil
	})
	registerAPI(&a.rt)
	registerUI(&a.rt)
	registerAdmin(&a.rt)
	return a
}

func writeResponse(w http.ResponseWriter, p string, resp *response) {
	h := w.Header()
	for _, kv := range resp.headers {
		h.Add(kv[0], kv[1])
	}
	for _, kv := range securityHeaders {
		h.Set(kv[0], kv[1])
	}
	h.Set("Cache-Control", CacheControlFor(p))
	if resp.status != 204 && resp.status != 304 {
		h.Set("Content-Length", strconv.Itoa(len(resp.body)))
	}
	w.WriteHeader(resp.status)
	if len(resp.body) > 0 {
		_, _ = w.Write(resp.body)
	}
}

func (a *App) serveStatic(c *reqCtx, p string) *response {
	if c.r.Method != http.MethodGet && c.r.Method != http.MethodHead {
		return &response{status: 405, headers: [][2]string{{"Content-Type", "text/plain; charset=utf-8"}}, body: []byte("Method Not Allowed")}
	}
	f, ok := a.static[p]
	if !ok {
		return &response{status: 404, headers: [][2]string{{"Content-Type", "text/plain; charset=utf-8"}}, body: []byte("Not Found")}
	}
	if match := c.r.Header.Get("If-None-Match"); match != "" && strings.Contains(match, f.etag) {
		return &response{status: 304, headers: [][2]string{{"ETag", f.etag}}}
	}
	return &response{status: 200, headers: [][2]string{{"Content-Type", f.ctype}, {"ETag", f.etag}}, body: f.data}
}

// ServeHTTP applies proxy headers, security headers, the body limit and routing.
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if proxyTrusted() {
		host, _, err := splitHostPortLoose(r.RemoteAddr)
		if err == nil && ipTrusted(host) {
			if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
				r = r.WithContext(context.WithValue(r.Context(), clientHostKey{}, trustedClientHost(xff)))
			}
		}
	}
	c := &reqCtx{r: r, params: map[string]string{}}
	var resp *response
	defer func() {
		if rec := recover(); rec != nil {
			err, ok := rec.(error)
			if !ok {
				err = fmt.Errorf("%v", rec)
			}
			if p, ok := rec.(dbPanic); ok {
				err = p.err
			}
			consolef("%s\n%s", err, debug.Stack())
			writeResponse(w, p, errorResponse(c, err))
		}
	}()

	if cl := strings.TrimSpace(r.Header.Get("Content-Length")); cl != "" {
		if n, err := strconv.ParseInt(cl, 10, 64); err == nil && n > maxBodyBytes {
			writeResponse(w, p, tooLarge(c))
			return
		}
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		return // 真实断连：正文残缺就不再执行业务
	}
	if len(body) > maxBodyBytes {
		writeResponse(w, p, tooLarge(c))
		return
	}
	c.body = body

	if strings.HasPrefix(p, "/static/") || p == "/static" {
		writeResponse(w, p, a.serveStatic(c, p))
		return
	}
	handler, params, allowed, ok := a.rt.find(r.Method, p)
	if !ok && allowed == nil && p != "/" && strings.HasSuffix(p, "/") {
		trimmed := strings.TrimRight(p, "/")
		if h, _, _, found := a.rt.find(r.Method, trimmed); found && h != nil {
			target := trimmed
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			writeResponse(w, p, redirect(target, 307))
			return
		}
	}
	switch {
	case ok:
		c.params = params
		resp, err = handler(c)
		if err != nil {
			resp = errorResponse(c, err)
		}
	case allowed != nil:
		resp = jsonResp(405, pyjson.O("detail", "Method Not Allowed")).header("Allow", strings.Join(allowed, ", "))
	default:
		resp = jsonResp(404, pyjson.O("detail", "Not Found"))
	}
	writeResponse(w, p, resp)
}

func tooLarge(c *reqCtx) *response {
	resp := jsonResp(413, pyjson.O("error", bodyTooLargeMessage, "code", "payload_too_large"))
	if c.hx() {
		resp.header("HX-Reswap", "none")
	}
	return resp
}

func splitHostPortLoose(addr string) (string, string, error) {
	i := strings.LastIndex(addr, ":")
	if i < 0 {
		return addr, "", nil
	}
	host := strings.Trim(addr[:i], "[]")
	return host, addr[i+1:], nil
}
