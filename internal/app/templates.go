package app

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

//go:embed web/templates
var templateFS embed.FS

//go:embed web/static
var staticFS embed.FS

// UIMessage mirrors the per-account {"text", "kind"} messages.
type UIMessage struct{ Text, Kind string }

var templateFuncs = template.FuncMap{
	"idOrEmpty": func(id int64) string {
		if id == 0 {
			return ""
		}
		return strconv.FormatInt(id, 10)
	},
	"deref": func(p *string) string {
		if p == nil {
			return ""
		}
		return *p
	},
	"msgFor": func(m map[int64]UIMessage, id int64) UIMessage {
		if m == nil {
			return UIMessage{}
		}
		return m[id]
	},
	"fmt":         Fmt,
	"fmtFull":     FmtFull,
	"statusClass": StatusClass,
	"statusLabel": StatusLabel,
	// admin helpers
	"derefF": func(p *float64) string {
		if p == nil {
			return "—"
		}
		return pyjson.FloatRepr(*p)
	},
	"orDash": func(p *string) string {
		if p == nil || *p == "" {
			return "—"
		}
		return *p
	},
	"tail4": func(s string) string { return pyjson.Tail(s, 4) },
	"short": func(s string, n int) string {
		if pyjson.Len(s) <= n {
			return s
		}
		return pyjson.Slice(s, n) + "…"
	},
	"contains":   func(list []string, s string) bool { return slices.Contains(list, s) },
	"add":        func(a, b int) int { return a + b },
	"i64":        func(v int64) int { return int(v) },
	"join":       strings.Join,
	"prettyJSON": prettyFields,
	"levelClass": func(level string) string {
		switch level {
		case "error", "critical":
			return "err"
		case "warning":
			return "warn"
		case "console":
			return "muted"
		}
		return ""
	},
	"authLabel": func(kind string) string {
		v, ok := authStatus[kind]
		if !ok {
			v = authStatus[AuthOther]
		}
		return v[0]
	},
	"yesno": func(b bool) string {
		if b {
			return "是"
		}
		return "否"
	},
}

var (
	templatesOnce sync.Once
	pageTemplates map[string]*template.Template
	templateErr   error
)

func readTemplate(name string) string {
	data, err := fs.ReadFile(templateFS, "web/templates/"+name)
	if err != nil {
		panic(err)
	}
	return string(data)
}

func buildSet(name string, files ...string) (*template.Template, error) {
	t := template.New("set:" + name).Funcs(templateFuncs) // root must not share a file name
	for _, f := range files {
		if _, err := t.New(f).Parse(readTemplate(f)); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
	}
	return t, nil
}

var partials = []string{"partials/accounts.html", "partials/form.html", "partials/login_form.html", "partials/records.html"}

func loadTemplates() {
	templatesOnce.Do(func() {
		pageTemplates = map[string]*template.Template{}
		sets := map[string][]string{
			"login.html":                   append([]string{"base.html", "login.html"}, partials...),
			"dashboard.html":               append([]string{"base.html", "dashboard.html"}, partials...),
			"donate.html":                  {"base.html", "donate.html"},
			"partials":                     partials,
			"mail/login_code.html":         {"mail/base.html", "mail/login_code.html"},
			"mail/credential_invalid.html": {"mail/base.html", "mail/credential_invalid.html"},
			"mail/schedule_reset.html":     {"mail/schedule_reset.html"},
		}
		for _, page := range adminPages {
			sets["admin/"+page] = []string{"admin/layout.html", "admin/" + page}
		}
		for name, files := range sets {
			t, err := buildSet(name, files...)
			if err != nil {
				templateErr = err
				return
			}
			pageTemplates[name] = t
		}
	})
	if templateErr != nil {
		panic(templateErr)
	}
}

// renderPage renders a full page through its layout.
func renderPage(page string, data map[string]any) (string, error) {
	loadTemplates()
	var buf bytes.Buffer
	entry := "base"
	if strings.HasPrefix(page, "admin/") {
		entry = "adminbase"
	}
	if err := pageTemplates[page].ExecuteTemplate(&buf, entry, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// renderPartial renders one partial template.
func renderPartial(name string, data map[string]any) (string, error) {
	loadTemplates()
	var buf bytes.Buffer
	if err := pageTemplates["partials"].ExecuteTemplate(&buf, name, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// renderMail mirrors mailer._render.
func renderMail(name string, data map[string]any) (string, error) {
	loadTemplates()
	var buf bytes.Buffer
	key := "mail/" + name + ".html"
	entry := "mailbase"
	if name == "schedule_reset" {
		entry = "mailstandalone"
	}
	if err := pageTemplates[key].ExecuteTemplate(&buf, entry, data); err != nil {
		return "", err
	}
	return buf.String(), nil
}
