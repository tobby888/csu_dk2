package app

import (
	"net"
	"net/http"
	"strings"
)

var statusText = map[string]string{
	StatusSuccess: "打卡成功", StatusSkipped: "已打过卡", StatusNoTask: "无需打卡",
	StatusWaiting: "未到时间", StatusFailed: "打卡失败",
}

var badgeClass = map[string]string{
	StatusSuccess: "ok", StatusSkipped: "", StatusNoTask: "", StatusWaiting: "", StatusFailed: "err",
}

// StatusLabel mirrors views.status_label.
func StatusLabel(status string) string {
	if t, ok := statusText[status]; ok {
		return t
	}
	return status
}

// StatusClass mirrors the status_class template global.
func StatusClass(status string) string { return badgeClass[status] }

// Fmt mirrors views.fmt.
func Fmt(iso string) string {
	if iso == "" {
		return "—"
	}
	s := strings.ReplaceAll(iso, "T", " ")
	return sliceRange(s, 5, 16)
}

// FmtFull mirrors views.fmt_full.
func FmtFull(iso string) string {
	if iso == "" {
		return "—"
	}
	return sliceRange(strings.ReplaceAll(iso, "T", " "), 0, 16)
}

func sliceRange(s string, from, to int) string {
	r := []rune(s)
	if from > len(r) {
		from = len(r)
	}
	if to > len(r) {
		to = len(r)
	}
	return string(r[from:to])
}

func nowParts() (string, string) {
	iso := ToLocalISO(LocalNow(Cfg.TZ))
	return iso, iso[11:16]
}

// TodayView mirrors views.today_result.
type TodayView struct{ Label, Cls string }

// TodayResult mirrors views.today_result.
func TodayResult(a *Account, verifying bool) TodayView {
	if verifying {
		return TodayView{"等待确认", ""}
	}
	today, hm := nowParts()
	today = today[:10]
	last := sv(a.LastRunAt)
	fresh := sv(a.LastStatus) != "" && len(last) >= 10 && last[:10] == today
	status := sv(a.LastStatus)
	switch {
	case fresh && (status == StatusSuccess || status == StatusSkipped):
		return TodayView{"打卡成功", "ok"}
	case fresh && status == StatusNoTask:
		return TodayView{"无需打卡", ""}
	case fresh && status == StatusFailed:
		return TodayView{"打卡失败", "err"}
	case !fresh && a.Enabled == 0:
		return TodayView{"已暂停", ""}
	}
	switch AccountWindowState(a.Window(), hm, Cfg.CheckinStart) {
	case "after":
		return TodayView{"时段已结束", ""}
	case "inside":
		return TodayView{"排队打卡中", ""}
	}
	return TodayView{"未到时间", ""}
}

var authStatus = map[string][2]string{
	AuthNone:           {"正常", "ok"},
	AuthBadCredentials: {"密码错误", "err"},
	AuthLocked:         {"账号锁定", "err"},
	AuthOther:          {"其他故障", "err"},
}

// AccountStatusView mirrors views.account_status.
func AccountStatusView(a *Account) TodayView {
	v, ok := authStatus[a.AuthError]
	if !ok {
		v = authStatus[AuthOther]
	}
	return TodayView{v[0], v[1]}
}

// AccountWindowText mirrors views.account_window.
func AccountWindowText(a *Account) string {
	if s, e, ok := AccountCheckinWindow(a.Window()); ok {
		return s + "–" + e
	}
	return ""
}

// AccountRow mirrors views.account_view.
type AccountRow struct {
	Raw    *Account
	Status TodayView
	Today  TodayView
	Window string
}

// AccountView mirrors views.account_view.
func AccountView(a *Account, verifying bool) AccountRow {
	return AccountRow{Raw: a, Status: AccountStatusView(a), Today: TodayResult(a, verifying), Window: AccountWindowText(a)}
}

// ---------------------------------------------------------------- netinfo

var (
	loopback   = map[string]bool{"127.0.0.1": true, "::1": true, "::ffff:127.0.0.1": true}
	localHosts = map[string]bool{"127.0.0.1": true, "localhost": true, "::1": true, "::ffff:127.0.0.1": true}
)

type clientHostKey struct{}

// peerHost returns the client host as Uvicorn reports it (after trusted
// proxy header processing done by proxyHeaders).
func peerHost(r *http.Request) string {
	if v, ok := r.Context().Value(clientHostKey{}).(string); ok {
		return v
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ClientIP mirrors netinfo.client_ip.
func ClientIP(r *http.Request) string {
	raw := strings.TrimSpace(peerHost(r))
	if net.ParseIP(raw) == nil {
		return "unknown"
	}
	return raw
}

func hostname(r *http.Request) string {
	raw := strings.ToLower(strings.TrimSpace(r.Host))
	if raw == "" {
		return ""
	}
	if strings.HasPrefix(raw, "[") {
		end := strings.Index(raw, "]")
		if end > 0 {
			return raw[1:end]
		}
		return ""
	}
	return strings.Split(raw, ":")[0]
}

// IsLocalRequest mirrors netinfo.is_local_request.
func IsLocalRequest(r *http.Request) bool {
	if r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("X-Real-Ip") != "" {
		return false
	}
	if !localHosts[hostname(r)] {
		return false
	}
	return loopback[peerHost(r)]
}

// proxyTrusted mirrors proxy_startup_options: XFF is honoured only when
// CSU_DK_TRUST_PROXY is on and trusted proxies are listed.
func proxyTrusted() bool { return Cfg.TrustProxy && len(Cfg.TrustedProxies) > 0 }

func ipTrusted(ip string) bool {
	parsed := net.ParseIP(ip)
	for _, item := range Cfg.TrustedProxies {
		if item == "*" {
			return true
		}
		if strings.Contains(item, "/") {
			if _, network, err := net.ParseCIDR(item); err == nil && parsed != nil && network.Contains(parsed) {
				return true
			}
		} else if item == ip || (parsed != nil && parsed.Equal(net.ParseIP(item))) {
			return true
		}
	}
	return false
}

// trustedClientHost mirrors Uvicorn's ProxyHeadersMiddleware selection:
// the right-most X-Forwarded-For entry that is not a trusted proxy.
func trustedClientHost(xff string) string {
	var hosts []string
	for _, h := range strings.Split(xff, ",") {
		hosts = append(hosts, strings.TrimSpace(h))
	}
	for i := len(hosts) - 1; i >= 0; i-- {
		if !ipTrusted(hosts[i]) {
			return hosts[i]
		}
	}
	return hosts[0]
}
