package app

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

// ---------------------------------------------------------------- cookie jar

// jarCookie mirrors http.cookiejar.Cookie fields persisted by dump_cookies.
type jarCookie struct {
	Name    string
	Value   string
	Domain  string
	Path    string
	Secure  bool
	Expires *int64
}

type pathBucket struct {
	path  string
	names []string
	items map[string]*jarCookie
}

type domainBucket struct {
	domain string
	paths  []*pathBucket
}

// pyCookieJar reproduces CPython's http.cookiejar default policy for
// Netscape cookies, including iteration order, so the persisted JSON stays
// compatible with the Python service.
type pyCookieJar struct {
	mu      sync.Mutex
	domains []*domainBucket
}

func newPyCookieJar() *pyCookieJar { return &pyCookieJar{} }

func (j *pyCookieJar) bucket(domain, path string, create bool) *pathBucket {
	var db *domainBucket
	for _, d := range j.domains {
		if d.domain == domain {
			db = d
			break
		}
	}
	if db == nil {
		if !create {
			return nil
		}
		db = &domainBucket{domain: domain}
		j.domains = append(j.domains, db)
	}
	for _, p := range db.paths {
		if p.path == path {
			return p
		}
	}
	if !create {
		return nil
	}
	p := &pathBucket{path: path, items: map[string]*jarCookie{}}
	db.paths = append(db.paths, p)
	return p
}

func (j *pyCookieJar) set(c *jarCookie) {
	b := j.bucket(c.Domain, c.Path, true)
	if _, ok := b.items[c.Name]; !ok {
		b.names = append(b.names, c.Name)
	}
	b.items[c.Name] = c
}

func (j *pyCookieJar) clear(domain, path, name string) {
	b := j.bucket(domain, path, false)
	if b == nil {
		return
	}
	if _, ok := b.items[name]; !ok {
		return
	}
	delete(b.items, name)
	for i, n := range b.names {
		if n == name {
			b.names = append(b.names[:i], b.names[i+1:]...)
			break
		}
	}
}

// all returns cookies in deepvalues order (sorted domain, path, name).
func (j *pyCookieJar) all() []*jarCookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	var out []*jarCookie
	domains := append([]*domainBucket(nil), j.domains...)
	sort.Slice(domains, func(a, b int) bool { return domains[a].domain < domains[b].domain })
	for _, d := range domains {
		paths := append([]*pathBucket(nil), d.paths...)
		sort.Slice(paths, func(a, b int) bool { return paths[a].path < paths[b].path })
		for _, p := range paths {
			names := append([]string(nil), p.names...)
			sort.Strings(names)
			for _, n := range names {
				out = append(out, p.items[n])
			}
		}
	}
	return out
}

func effectiveHost(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	if !strings.Contains(host, ".") {
		host += ".local"
	}
	return host
}

func requestPath(u *url.URL) string {
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	return p
}

// SetCookies implements http.CookieJar with cookiejar.extract_cookies rules.
func (j *pyCookieJar) SetCookies(u *url.URL, cookies []*http.Cookie) {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now().Unix()
	erhn := effectiveHost(u)
	for _, hc := range cookies {
		c := &jarCookie{Name: hc.Name, Value: hc.Value, Secure: hc.Secure}
		if hc.Domain != "" {
			domain := strings.ToLower(hc.Domain)
			if !strings.HasPrefix(domain, ".") {
				domain = "." + domain
			}
			undotted := strings.TrimPrefix(domain, ".")
			if !strings.Contains(undotted, ".") && !strings.HasSuffix(erhn, ".local") {
				continue
			}
			if !strings.HasSuffix(erhn, domain) && !strings.HasSuffix("."+erhn, domain) {
				continue
			}
			c.Domain = domain
		} else {
			c.Domain = erhn
		}
		if hc.Path != "" {
			c.Path = hc.Path
		} else {
			p := requestPath(u)
			if i := strings.LastIndex(p, "/"); i != -1 {
				p = p[:i]
			}
			if p == "" {
				p = "/"
			}
			c.Path = p
		}
		switch {
		case hc.MaxAge < 0:
			j.clear(c.Domain, c.Path, c.Name)
			continue
		case hc.MaxAge > 0:
			exp := now + int64(hc.MaxAge)
			c.Expires = &exp
		case !hc.Expires.IsZero():
			exp := hc.Expires.Unix()
			if exp <= now {
				j.clear(c.Domain, c.Path, c.Name)
				continue
			}
			c.Expires = &exp
		}
		j.set(c)
	}
}

// Cookies implements http.CookieJar with cookiejar.add_cookie_header rules.
func (j *pyCookieJar) Cookies(u *url.URL) []*http.Cookie {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now().Unix()
	erhn := effectiveHost(u)
	reqHost := strings.ToLower(u.Hostname())
	reqPath := requestPath(u)
	type hit struct {
		c *jarCookie
	}
	var hits []hit
	for _, d := range j.domains {
		dot := d.domain
		if dot != "" && !strings.HasPrefix(dot, ".") {
			dot = "." + dot
		}
		if !strings.HasSuffix("."+reqHost, dot) && !strings.HasSuffix("."+erhn, dot) {
			continue
		}
		if !strings.HasSuffix("."+erhn, dot) {
			continue
		}
		for _, p := range d.paths {
			if !(reqPath == p.path || (strings.HasPrefix(reqPath, p.path) &&
				(strings.HasSuffix(p.path, "/") || (len(reqPath) > len(p.path) && reqPath[len(p.path)] == '/')))) {
				continue
			}
			for _, n := range p.names {
				c := p.items[n]
				if c.Secure && u.Scheme != "https" {
					continue
				}
				if c.Expires != nil && *c.Expires <= now {
					continue
				}
				hits = append(hits, hit{c})
			}
		}
	}
	sort.SliceStable(hits, func(a, b int) bool { return len(hits[a].c.Path) > len(hits[b].c.Path) })
	out := make([]*http.Cookie, 0, len(hits))
	for _, h := range hits {
		out = append(out, &http.Cookie{Name: h.c.Name, Value: h.c.Value})
	}
	return out
}

// dumpCookies mirrors zhxg.dump_cookies (json.dumps default formatting).
func (j *pyCookieJar) dump() string {
	list := []any{}
	for _, c := range j.all() {
		var exp any
		if c.Expires != nil {
			exp = *c.Expires
		}
		path := c.Path
		if path == "" {
			path = "/"
		}
		list = append(list, pyjson.O("name", c.Name, "value", c.Value, "domain", c.Domain,
			"path", path, "secure", c.Secure, "expires", exp))
	}
	return pyjson.Dumps(list, pyjson.Default, true)
}

// load mirrors zhxg.load_cookies: invalid data is ignored.
func (j *pyCookieJar) load(raw string) {
	if raw == "" {
		return
	}
	v, err := pyjson.Decode([]byte(raw))
	if err != nil {
		return
	}
	items, ok := v.([]any)
	if !ok {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, item := range items {
		o, ok := item.(*pyjson.Object)
		if !ok || !pyjson.Truthy(o.Get("name")) {
			continue
		}
		c := &jarCookie{
			Name:   pyjson.Str(o.Get("name")),
			Value:  pyjson.StrOr(o.Get("value"), ""),
			Domain: pyjson.StrOr(o.Get("domain"), ""),
			Path:   pyjson.StrOr(o.Get("path"), "/"),
			Secure: pyjson.Truthy(o.Get("secure")),
		}
		if n, ok := o.Get("expires").(pyjson.Number); ok {
			e := int64(n.Float())
			c.Expires = &e
		}
		j.set(c)
	}
}

func (j *pyCookieJar) hasName(upper string) bool {
	for _, c := range j.all() {
		if strings.ToUpper(c.Name) == upper {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- session

// httpSession mirrors a requests.Session bound to one campus proxy exit.
type httpSession struct {
	client *http.Client
	jar    *pyCookieJar
	exit   string
}

// header is an ordered header list (requests keeps dict order).
type header [][2]string

type dialError struct{ err error }

func (e *dialError) Error() string { return e.err.Error() }
func (e *dialError) Unwrap() error { return e.err }

// newSessionFn is swappable in tests.
var newSessionFn = newSession

// newSession mirrors zhxg.new_session(proxy): proxy==nil picks exits.current().
func newSession(proxy *string) (*httpSession, error) {
	var chosen string
	if proxy == nil {
		p, err := ExitCurrent()
		if err != nil {
			return nil, err
		}
		chosen = p
	} else {
		chosen = *proxy
	}
	if chosen == "" {
		return nil, ExitUnreachable(nil)
	}
	proxyURL, err := url.Parse(chosen)
	if err != nil {
		return nil, ExitUnreachable(err)
	}
	dialer := &net.Dialer{Timeout: 20 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy: http.ProxyURL(proxyURL),
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := dialer.DialContext(ctx, network, addr)
			if err != nil {
				return nil, &dialError{err}
			}
			return conn, nil
		},
		TLSHandshakeTimeout:   20 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		DisableCompression:    true,
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
		MaxIdleConnsPerHost:   4,
	}
	jar := newPyCookieJar()
	client := &http.Client{
		Transport: transport,
		Jar:       jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 30 {
				return errors.New("Exceeded 30 redirects.")
			}
			return nil
		},
	}
	return &httpSession{client: client, jar: jar, exit: chosen}, nil
}

type httpResponse struct {
	Status int
	URL    string
	Body   []byte
	Text   string
	Header http.Header
}

// OK mirrors response.ok.
func (r *httpResponse) OK() bool { return r.Status < 400 }

// JSON mirrors response.json(); err mirrors ValueError.
func (r *httpResponse) JSON() (any, error) {
	body := bytes.TrimPrefix(r.Body, []byte("\xef\xbb\xbf"))
	return pyjson.Decode(body)
}

func decodeText(body []byte, contentType string) string {
	mediatype, params, _ := mime.ParseMediaType(contentType)
	charset := strings.ToLower(strings.Trim(params["charset"], `"' `))
	if charset == "" && strings.HasPrefix(mediatype, "text/") {
		charset = "iso-8859-1"
	}
	switch charset {
	case "iso-8859-1", "latin-1", "latin1":
		runes := make([]rune, len(body))
		for i, b := range body {
			runes[i] = rune(b)
		}
		return string(runes)
	}
	return strings.ToValidUTF8(string(body), "�")
}

func hostPort(u *url.URL) (string, int, string) {
	scheme := "HTTPSConnectionPool"
	port := 443
	if u.Scheme == "http" {
		scheme, port = "HTTPConnectionPool", 80
	}
	if p := u.Port(); p != "" {
		port, _ = strconv.Atoi(p)
	}
	return u.Hostname(), port, scheme
}

// classifyTransport turns a Go transport error into a requests-like error.
func classifyTransport(u *url.URL, err error) error {
	host, port, pool := hostPort(u)
	var de *dialError
	var ne net.Error
	isDial := errors.As(err, &de) || strings.Contains(err.Error(), "proxyconnect")
	if !isDial && errors.As(err, &ne) && ne.Timeout() {
		return &RequestError{Msg: fmt.Sprintf("%s(host='%s', port=%d): Read timed out. (read timeout=20)", pool, host, port), Cause: err}
	}
	target := u.RequestURI()
	return &RequestError{Msg: fmt.Sprintf("%s(host='%s', port=%d): Max retries exceeded with url: %s (Caused by %s)",
		pool, host, port, target, err.Error()), Connection: true, Cause: err}
}

func (s *httpSession) do(method, rawURL string, body []byte, hdr header) (*httpResponse, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, reader)
	if err != nil {
		return nil, &RequestError{Msg: err.Error(), Cause: err}
	}
	req.Header.Set("User-Agent", "python-requests/2.32.5")
	req.Header.Set("Accept-Encoding", "gzip, deflate")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Connection", "keep-alive")
	for _, kv := range hdr {
		req.Header.Set(kv[0], kv[1])
	}
	resp, err := s.client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			if parsed, perr := url.Parse(ue.URL); perr == nil {
				return nil, classifyTransport(parsed, ue.Err)
			}
		}
		return nil, classifyTransport(req.URL, err)
	}
	defer resp.Body.Close()
	var r io.Reader = resp.Body
	switch strings.ToLower(resp.Header.Get("Content-Encoding")) {
	case "gzip":
		if gz, err := gzip.NewReader(resp.Body); err == nil {
			r = gz
		}
	case "deflate":
		r = flate.NewReader(resp.Body)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, classifyTransport(resp.Request.URL, err)
	}
	return &httpResponse{
		Status: resp.StatusCode,
		URL:    resp.Request.URL.String(),
		Body:   data,
		Text:   decodeText(data, resp.Header.Get("Content-Type")),
		Header: resp.Header,
	}, nil
}

func (s *httpSession) get(rawURL string, hdr header) (*httpResponse, error) {
	return s.do(http.MethodGet, rawURL, nil, hdr)
}

func (s *httpSession) post(rawURL string, body []byte, hdr header) (*httpResponse, error) {
	return s.do(http.MethodPost, rawURL, body, hdr)
}

// isConnectionError mirrors isinstance(error, requests.exceptions.ConnectionError).
func isConnectionError(err error) bool {
	var re *RequestError
	return errors.As(err, &re) && re.Connection
}

// pyQuote mirrors urllib.parse.quote(s, safe=safe).
func pyQuote(s, safe string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '_' || c == '.' || c == '-' || c == '~' || strings.IndexByte(safe, c) >= 0:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// pyQuotePlus mirrors urllib.parse.quote_plus (used by urlencode).
func pyQuotePlus(s string) string {
	return strings.ReplaceAll(pyQuote(s, " "), " ", "+")
}

// urlencode mirrors urllib.parse.urlencode for ordered pairs.
func urlencode(pairs [][2]string) string {
	parts := make([]string, len(pairs))
	for i, kv := range pairs {
		parts[i] = pyQuotePlus(kv[0]) + "=" + pyQuotePlus(kv[1])
	}
	return strings.Join(parts, "&")
}
