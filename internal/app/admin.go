package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

// Admin panel: server-rendered pages under /admin, visible only to the
// usernames in CSU_DK_ADMINS. Actions are plain form POSTs that
// redirect back (303) with a flash message in the query string.

var adminPages = []string{"overview.html", "users.html", "user.html", "accounts.html", "records.html",
	"logs.html", "codes.html", "forbidden.html"}

const adminPageSize = 100

func adminGate(c *reqCtx) (*User, *response) {
	user := uiUser(c)
	if user == nil {
		return nil, redirect("/", 303)
	}
	if !IsAdmin(user.Username) {
		resp, err := renderAdmin(c, user, "forbidden.html", "", map[string]any{})
		if err != nil {
			panic(err)
		}
		resp.status = 403
		return nil, resp
	}
	return user, nil
}

func renderAdmin(c *reqCtx, user *User, page, nav string, data map[string]any) (*response, error) {
	data["admin_name"] = user.Username
	data["nav"] = nav
	data["flash"] = c.query("msg")
	data["flash_kind"] = c.query("kind")
	data["now"] = FmtFull(nowISO())
	return renderPageResp("admin/"+page, data)
}

func adminRedirect(target, msg, kind string) *response {
	if !strings.HasPrefix(target, "/admin") || strings.HasPrefix(target, "//") {
		target = "/admin"
	}
	if msg != "" {
		sep := "?"
		if strings.Contains(target, "?") {
			sep = "&"
		}
		target += sep + "msg=" + url.QueryEscape(msg)
		if kind != "" {
			target += "&kind=" + kind
		}
	}
	return redirect(target, 303)
}

func queryInt(c *reqCtx, name string) int64 {
	v, err := strconv.ParseInt(strings.TrimSpace(c.query(name)), 10, 64)
	if err != nil || v < 0 {
		return 0
	}
	return v
}

func formInt(c *reqCtx, name string, def, lo, hi int) int {
	v, err := strconv.Atoi(strings.TrimSpace(c.formValue(name)))
	if err != nil {
		return def
	}
	return min(max(v, lo), hi)
}

// ---------------------------------------------------------------- view models

// KV is one labelled value.
type KV struct {
	Key, Value string
}

// CountItem is a labelled count with a bar width (0-100).
type CountItem struct {
	Key, Label string
	Count      int64
	Pct        int
}

// TrendRow is one day of the trend table.
type TrendRow struct {
	DailyRow
	SuccessPct, FailedPct, NoTaskPct, OtherPct int
}

// ExitView is one outbound exit.
type ExitView struct {
	Exit    string
	Healthy bool
	Until   string
}

// AdminAccountView is an account with everything the panel shows.
type AdminAccountView struct {
	A            *Account
	Owner        string
	View         AccountRow
	Online       bool
	Verification *Verification
	Records      []*Record
}

// LogView is one event log row prepared for display.
type LogView struct {
	*EventLogRow
	Pretty    string
	Summary   string
	AccountID int64
	UserID    int64
}

func pct(part, whole int64) int {
	if whole <= 0 {
		return 0
	}
	return int(part * 100 / whole)
}

var statsLabels = map[string]string{
	"success": "已打卡", "notDue": "未到时间", "noTask": "无需打卡", "failed": "打卡失败",
	"verifying": "等待确认", "pending": "排队中", "expired": "时段已结束",
}

func redactProxy(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	if _, ok := u.User.Password(); ok {
		u.User = url.UserPassword(u.User.Username(), "***")
	}
	return u.String()
}

func prettyFields(fields string) string {
	var buf bytes.Buffer
	if err := json.Indent(&buf, []byte(fields), "", "  "); err != nil {
		return fields
	}
	return buf.String()
}

func logView(row *EventLogRow) LogView {
	v := LogView{EventLogRow: row, Pretty: prettyFields(row.Fields)}
	if obj, ok := mustDecodeObject(row.Fields); ok {
		var parts []string
		for _, k := range obj.Keys {
			switch k {
			case "account_id":
				v.AccountID = toInt(numberValue(obj.Get(k)))
			case "user_id":
				v.UserID = toInt(numberValue(obj.Get(k)))
			}
			parts = append(parts, k+"="+pyjson.Str(obj.Get(k)))
		}
		v.Summary = pyjson.Slice(strings.Join(parts, " "), 220)
	}
	return v
}

func mustDecodeObject(text string) (*pyjson.Object, bool) {
	value, err := pyjson.Decode([]byte(text))
	if err != nil {
		return nil, false
	}
	obj, ok := value.(*pyjson.Object)
	return obj, ok
}

func numberValue(v any) any {
	if n, ok := v.(pyjson.Number); ok {
		if i, err := strconv.ParseInt(string(n), 10, 64); err == nil {
			return i
		}
	}
	return v
}

func adminAccountView(a *Account, owner string, verifications map[int64]*Verification, withRecords bool) AdminAccountView {
	q := DB.Q()
	v := AdminAccountView{A: a, Owner: owner, Online: HasFreshLogin(a), Verification: verifications[a.ID]}
	a.LastMessage = ScrubOptional(a.LastMessage)
	v.View = AccountView(a, v.Verification != nil)
	if withRecords {
		v.Records = q.ListRecords(a.ID, 20)
		for _, r := range v.Records {
			r.Message = ScrubOptional(r.Message)
		}
	}
	return v
}

func configSummary() []KV {
	yes := func(b bool) string {
		if b {
			return "是"
		}
		return "否"
	}
	join := func(items []string) string {
		if len(items) == 0 {
			return "—"
		}
		return strings.Join(items, "、")
	}
	var proxies []string
	for _, p := range Cfg.OutboundProxies {
		proxies = append(proxies, redactProxy(p))
	}
	return []KV{
		{"监听", fmt.Sprintf("%s:%d", Cfg.Host, Cfg.Port)},
		{"时区", Cfg.TZ},
		{"数据目录", DataDir},
		{"每日开始打卡", Cfg.CheckinStart},
		{"调度间隔 / 每轮打卡数", fmt.Sprintf("%d 秒 / %d 个", Cfg.SchedulerInterval, Cfg.CheckinPerTick)},
		{"维护间隔", fmt.Sprintf("%d 秒", Cfg.MaintenanceInterval)},
		{"坐标抖动", fmt.Sprintf("%d 米", Cfg.CheckinJitterMeters)},
		{"验证码识别（OCR）", yes(OCRAvailable())},
		{"注册需要注册码", yes(Cfg.RequireRegisterCode)},
		{"管理员", join(Cfg.AdminUsers)},
		{"每 IP 每日注册上限", fmt.Sprintf("%d 次", Cfg.RegisterDailyMax)},
		{"登录失败上限（用户 / IP）", fmt.Sprintf("%d / %d 次，冷却 %d 秒", Cfg.LoginFailMax, Cfg.LoginFailMaxIP, Cfg.LoginFailCooldown)},
		{"每人最多账号 / 会话", fmt.Sprintf("%d / %d", Cfg.MaxAccountsPerUser, Cfg.MaxSessionsPerUser)},
		{"会话有效期", fmt.Sprintf("%d 天", Cfg.SessionDays)},
		{"记录 / 日志保留", fmt.Sprintf("%d 天 / %d 天", Cfg.RecordRetentionDays, Cfg.EventLogRetentionDays)},
		{"CAS 并发 / 每分钟登录", fmt.Sprintf("%d / %d", Cfg.CasConcurrency, Cfg.CasLoginPerMinute)},
		{"信任反向代理", yes(proxyTrusted())},
		{"出口代理", join(proxies)},
		{"Cookie Secure", yes(Cfg.CookieSecure)},
	}
}

// ---------------------------------------------------------------- routes

func registerAdmin(rt *router) {
	rt.add("GET", "/admin", adminOverview)
	rt.add("GET", "/admin/users", adminUsers)
	rt.add("GET", "/admin/users/{user_id}", adminUser)
	rt.add("POST", "/admin/users/{user_id}/revoke-sessions", adminRevokeSessions)
	rt.add("POST", "/admin/users/{user_id}/delete", adminDeleteUser)
	rt.add("POST", "/admin/users/{user_id}/reset-password", adminResetPassword)
	rt.add("GET", "/admin/accounts", adminAccounts)
	rt.add("POST", "/admin/accounts/{account_id}/toggle", adminToggleAccount)
	rt.add("POST", "/admin/accounts/{account_id}/run", adminRunAccount)
	rt.add("GET", "/admin/records", adminRecords)
	rt.add("GET", "/admin/logs", adminLogs)
	rt.add("GET", "/admin/codes", adminCodes)
	rt.add("POST", "/admin/codes", adminCreateCodes)
	rt.add("POST", "/admin/codes/{code_id}/revoke", adminRevokeCode)
	rt.add("POST", "/admin/codes/{code_id}/delete", adminDeleteCode)
	rt.add("POST", "/admin/maintenance", adminMaintenance)
}

func adminOverview(c *reqCtx) (*response, error) {
	user, deny := adminGate(c)
	if deny != nil {
		return deny, nil
	}
	now := LocalNow(Cfg.TZ)
	day := now.Format("2006-01-02")
	next := now.AddDate(0, 0, 1).Format("2006-01-02")
	q := DB.Q()
	counts := q.AdminCounts(day, next, ToLocalISO(now))

	snapshot := StatsSnapshot()
	enabledToday := pyjson.ObjOrEmpty(snapshot.Get("enabledToday"))
	total := toInt(snapshot.Get("enabledAccounts"))
	var categories []CountItem
	for _, key := range statsCategories {
		n := toInt(enabledToday.Get(key))
		categories = append(categories, CountItem{Key: key, Label: statsLabels[key], Count: n, Pct: pct(n, total)})
	}

	var trend []TrendRow
	var peak int64
	daily := q.DailyRecords(now.AddDate(0, 0, -13).Format("2006-01-02"))
	for _, d := range daily {
		peak = max(peak, d.Total)
	}
	for _, d := range daily {
		other := d.Total - d.Success - d.Failed - d.NoTask
		trend = append(trend, TrendRow{DailyRow: d, SuccessPct: pct(d.Success, peak), FailedPct: pct(d.Failed, peak),
			NoTaskPct: pct(d.NoTask, peak), OtherPct: pct(other, peak)})
	}

	var exitViews []ExitView
	nowEpoch := epochNow()
	for _, e := range ExitStates() {
		v := ExitView{Exit: redactProxy(e.Exit), Healthy: e.Until <= nowEpoch}
		if !v.Healthy {
			v.Until = FmtFull(localFromEpoch(e.Until))
		}
		exitViews = append(exitViews, v)
	}

	var recent []LogView
	for _, row := range q.EventLogs(EventLogFilter{Level: "error", Limit: 8}) {
		recent = append(recent, logView(row))
	}
	var warnings []LogView
	for _, row := range q.EventLogs(EventLogFilter{Level: "warning", Limit: 8}) {
		warnings = append(warnings, logView(row))
	}

	lease := q.SchedulerLease()
	pause := LoginPauseRemaining()
	risk := []KV{
		{"登录暂停", map[bool]string{true: fmt.Sprintf("暂停中，剩余 %d 秒", pause), false: "正常"}[pause > 0]},
		{"学号失败冷却", strconv.Itoa(credentialFailures.Len())},
		{"用户失败冷却", strconv.Itoa(userFailures.Len())},
		{"IP 失败冷却", strconv.Itoa(ipFailures.Len())},
		{"活动锁", strconv.Itoa(ActiveLockCount())},
		{"本进程租约 ID", or(LeaseOwner(), "—（未启动调度）")},
	}
	if lease != nil {
		risk = append(risk, KV{"租约持有者", lease.Owner}, KV{"租约心跳", FmtFull(lease.HeartbeatAt)})
	} else {
		risk = append(risk, KV{"租约持有者", "—"})
	}
	return renderAdmin(c, user, "overview.html", "overview", map[string]any{
		"counts":      counts,
		"categories":  categories,
		"stats_total": total,
		"trend":       trend,
		"exits":       exitViews,
		"errors":      recent,
		"warnings":    warnings,
		"risk":        risk,
		"config":      configSummary(),
	})
}

func or(a, b string) string {
	if a == "" {
		return b
	}
	return a
}

func adminUsers(c *reqCtx) (*response, error) {
	user, deny := adminGate(c)
	if deny != nil {
		return deny, nil
	}
	search := pyStrip(c.query("q"))
	rows := DB.Q().AdminUsers(nowISO(), search)
	return renderAdmin(c, user, "users.html", "users", map[string]any{"rows": rows, "q": search})
}

func adminUser(c *reqCtx) (*response, error) {
	id, err := c.intParam("user_id")
	if err != nil {
		return nil, err
	}
	admin, deny := adminGate(c)
	if deny != nil {
		return deny, nil
	}
	return adminUserPage(c, admin, id, nil)
}

// adminUserPage renders the user detail; extra carries one-off values such as
// a freshly reset password (never put into a URL).
func adminUserPage(c *reqCtx, admin *User, id int64, extra map[string]any) (*response, error) {
	q := DB.Q()
	target := q.FindUserByID(id)
	if target == nil {
		return adminRedirect("/admin/users", "用户不存在", "err"), nil
	}
	verifications := q.AllVerifications()
	var accounts []AdminAccountView
	for _, a := range q.ListAccounts(id) {
		accounts = append(accounts, adminAccountView(a, target.Username, verifications, true))
	}
	nowText := nowISO()
	type sessionView struct {
		Hash, CreatedAt, ExpiresAt, UserAgent string
		Expired                               bool
	}
	var sessions []sessionView
	for _, s := range q.UserSessions(id) {
		sessions = append(sessions, sessionView{Hash: s.TokenHash[:12], CreatedAt: s.CreatedAt, ExpiresAt: s.ExpiresAt,
			UserAgent: s.UserAgent, Expired: nowText > s.ExpiresAt})
	}
	var logs []LogView
	for _, row := range q.EventLogs(EventLogFilter{UserID: id, Limit: 100}) {
		logs = append(logs, logView(row))
	}
	data := map[string]any{
		"target":       target,
		"is_admin":     IsAdmin(target.Username),
		"is_self":      target.ID == admin.ID,
		"has_password": target.PasswordHash != "",
		"accounts":     accounts,
		"sessions":     sessions,
		"code_uses":    q.RegisterCodeUses(0, id),
		"logs":         logs,
		"new_password": "",
	}
	for k, v := range extra {
		data[k] = v
	}
	return renderAdmin(c, admin, "user.html", "users", data)
}

func adminResetPassword(c *reqCtx) (*response, error) {
	id, err := c.intParam("user_id")
	if err != nil {
		return nil, err
	}
	admin, deny := adminGate(c)
	if deny != nil {
		return deny, nil
	}
	password := RandomPassword()
	if err := ResetPassword(id, password); err != nil {
		if app, ok := err.(*AppError); ok {
			return adminRedirect("/admin/users", app.Message, "err"), nil
		}
		return nil, err
	}
	logInfo("admin.password_reset", "user_id", id, "by_user_id", admin.ID)
	return adminUserPage(c, admin, id, map[string]any{"new_password": password})
}

func adminRevokeSessions(c *reqCtx) (*response, error) {
	id, err := c.intParam("user_id")
	if err != nil {
		return nil, err
	}
	admin, deny := adminGate(c)
	if deny != nil {
		return deny, nil
	}
	n := DB.Q().RevokeUserSessions(id)
	logInfo("admin.sessions_revoked", "user_id", id, "count", n, "by_user_id", admin.ID)
	return adminRedirect(fmt.Sprintf("/admin/users/%d", id), fmt.Sprintf("已注销 %d 个会话", n), "ok"), nil
}

func adminDeleteUser(c *reqCtx) (*response, error) {
	id, err := c.intParam("user_id")
	if err != nil {
		return nil, err
	}
	admin, deny := adminGate(c)
	if deny != nil {
		return deny, nil
	}
	q := DB.Q()
	target := q.FindUserByID(id)
	if target == nil {
		return adminRedirect("/admin/users", "用户不存在", "err"), nil
	}
	if target.ID == admin.ID {
		return adminRedirect(fmt.Sprintf("/admin/users/%d", id), "不能删除自己", "err"), nil
	}
	accounts := len(q.ListAccounts(id))
	q.DeleteUser(target.Username)
	logInfo("admin.user_deleted", "user_id", id, "accounts", accounts, "by_user_id", admin.ID)
	return adminRedirect("/admin/users", "已删除用户 "+target.Username, "ok"), nil
}

func adminAccounts(c *reqCtx) (*response, error) {
	user, deny := adminGate(c)
	if deny != nil {
		return deny, nil
	}
	q := DB.Q()
	search := strings.ToLower(pyStrip(c.query("q")))
	state := c.query("state")
	names := q.UserNames()
	verifications := q.AllVerifications()
	var rows []AdminAccountView
	for _, a := range q.AllAccountsRaw() {
		owner := names[a.UserID]
		if search != "" && !strings.Contains(strings.ToLower(a.CsuUsername), search) && !strings.Contains(owner, search) {
			continue
		}
		v := adminAccountView(openAccount(a), owner, verifications, false)
		keep := true
		switch state {
		case "enabled":
			keep = a.Enabled != 0
		case "disabled":
			keep = a.Enabled == 0
		case "broken":
			keep = a.AuthError != ""
		case "verifying":
			keep = v.Verification != nil
		case "offline":
			keep = !v.Online
		}
		if keep {
			rows = append(rows, v)
		}
	}
	return renderAdmin(c, user, "accounts.html", "accounts", map[string]any{"rows": rows, "q": search, "state": state})
}

func adminAccountTarget(c *reqCtx) (*Account, *User, error) {
	id, err := c.intParam("account_id")
	if err != nil {
		return nil, nil, err
	}
	a := DB.Q().GetAccountByID(id)
	if a == nil {
		return nil, nil, nil
	}
	return a, DB.Q().FindUserByID(a.UserID), nil
}

func backTarget(c *reqCtx) string {
	back := c.formValue("back")
	if back == "" {
		back = "/admin/accounts"
	}
	return back
}

func adminToggleAccount(c *reqCtx) (*response, error) {
	a, owner, err := adminAccountTarget(c)
	if err != nil {
		return nil, err
	}
	admin, deny := adminGate(c)
	if deny != nil {
		return deny, nil
	}
	if a == nil || owner == nil {
		return adminRedirect(backTarget(c), "账号不存在", "err"), nil
	}
	enable := a.Enabled == 0
	SetEnabled(owner, a.ID, enable, "admin")
	logInfo("admin.account_toggled", "account_id", a.ID, "user_id", owner.ID, "enabled", enable, "by_user_id", admin.ID)
	msg := "已暂停自动打卡：" + a.CsuUsername
	if enable {
		msg = "已开启自动打卡：" + a.CsuUsername
	}
	return adminRedirect(backTarget(c), msg, "ok"), nil
}

func adminRunAccount(c *reqCtx) (*response, error) {
	a, owner, err := adminAccountTarget(c)
	if err != nil {
		return nil, err
	}
	admin, deny := adminGate(c)
	if deny != nil {
		return deny, nil
	}
	if a == nil || owner == nil {
		return adminRedirect(backTarget(c), "账号不存在", "err"), nil
	}
	logInfo("admin.account_run", "account_id", a.ID, "user_id", owner.ID, "by_user_id", admin.ID)
	result, err := RunCheckin(a, TriggerManual)
	if err != nil {
		if app, ok := err.(*AppError); ok {
			return adminRedirect(backTarget(c), a.CsuUsername+"："+app.Message, "err"), nil
		}
		return nil, err
	}
	kind := ""
	switch result.Status {
	case StatusSuccess, StatusSkipped:
		kind = "ok"
	case StatusFailed:
		kind = "err"
	}
	return adminRedirect(backTarget(c), a.CsuUsername+"："+result.Message, kind), nil
}

func adminRecords(c *reqCtx) (*response, error) {
	user, deny := adminGate(c)
	if deny != nil {
		return deny, nil
	}
	f := RecordFilter{Status: c.query("status"), Trigger: c.query("trigger"), Username: pyStrip(c.query("username")),
		Day: pyStrip(c.query("day")), AccountID: queryInt(c, "account"), BeforeID: queryInt(c, "before"), Limit: adminPageSize}
	rows := DB.Q().AdminRecords(f)
	next := ""
	if len(rows) == adminPageSize {
		v := c.r.URL.Query()
		v.Set("before", strconv.FormatInt(rows[len(rows)-1].ID, 10))
		v.Del("msg")
		next = "/admin/records?" + v.Encode()
	}
	return renderAdmin(c, user, "records.html", "records", map[string]any{
		"rows": rows, "f": f, "next": next,
		"statuses": []string{StatusSuccess, StatusSkipped, StatusNoTask, StatusWaiting, StatusFailed},
	})
}

func adminLogs(c *reqCtx) (*response, error) {
	user, deny := adminGate(c)
	if deny != nil {
		return deny, nil
	}
	f := EventLogFilter{Event: pyStrip(c.query("event")), Level: c.query("level"), Search: pyStrip(c.query("q")),
		AccountID: queryInt(c, "account"), UserID: queryInt(c, "user"), BeforeID: queryInt(c, "before"), Limit: adminPageSize}
	q := DB.Q()
	var rows []LogView
	for _, row := range q.EventLogs(f) {
		rows = append(rows, logView(row))
	}
	next := ""
	if len(rows) == adminPageSize {
		v := c.r.URL.Query()
		v.Set("before", strconv.FormatInt(rows[len(rows)-1].ID, 10))
		next = "/admin/logs?" + v.Encode()
	}
	return renderAdmin(c, user, "logs.html", "logs", map[string]any{
		"rows": rows, "f": f, "next": next, "events": q.EventNames(), "retention": Cfg.EventLogRetentionDays,
		"levels": []string{"info", "warning", "error", "console"},
	})
}

type codeView struct {
	*RegisterCode
	StateLabel string
	Usable     bool
	Uses       []*RegisterCodeUse
}

func adminCodes(c *reqCtx) (*response, error) {
	user, deny := adminGate(c)
	if deny != nil {
		return deny, nil
	}
	q := DB.Q()
	now := nowISO()
	uses := map[int64][]*RegisterCodeUse{}
	for _, u := range q.RegisterCodeUses(0, 0) {
		uses[u.CodeID] = append(uses[u.CodeID], u)
	}
	var rows []codeView
	for _, code := range q.ListRegisterCodes() {
		state := code.State(now)
		rows = append(rows, codeView{RegisterCode: code, StateLabel: state, Usable: state == "可用", Uses: uses[code.ID]})
	}
	return renderAdmin(c, user, "codes.html", "codes", map[string]any{
		"rows": rows, "required": Cfg.RequireRegisterCode, "fresh": strings.Split(c.query("fresh"), ","),
	})
}

func adminCreateCodes(c *reqCtx) (*response, error) {
	admin, deny := adminGate(c)
	if deny != nil {
		return deny, nil
	}
	count := formInt(c, "count", 1, 1, 50)
	maxUses := formInt(c, "max_uses", 1, 1, 1000)
	days := formInt(c, "days", 7, 0, 365)
	note := pyjson.Slice(pyStrip(c.formValue("note")), 100)
	var expires *string
	if days > 0 {
		e := ToLocalISO(LocalNow(Cfg.TZ).Add(time.Duration(days) * 24 * time.Hour))
		expires = &e
	}
	codes := DB.Q().CreateRegisterCodes(count, maxUses, expires, note, admin.Username)
	var texts []string
	for _, code := range codes {
		texts = append(texts, code.Code)
	}
	logInfo("admin.register_codes_created", "count", len(codes), "max_uses", maxUses, "days", days, "by_user_id", admin.ID)
	return redirect("/admin/codes?fresh="+url.QueryEscape(strings.Join(texts, ","))+
		"&msg="+url.QueryEscape(fmt.Sprintf("已生成 %d 个注册码", len(codes)))+"&kind=ok", 303), nil
}

func adminRevokeCode(c *reqCtx) (*response, error) {
	id, err := c.intParam("code_id")
	if err != nil {
		return nil, err
	}
	admin, deny := adminGate(c)
	if deny != nil {
		return deny, nil
	}
	if !DB.Q().RevokeRegisterCode(id) {
		return adminRedirect("/admin/codes", "注册码不存在或已作废", "err"), nil
	}
	logInfo("admin.register_code_revoked", "code_id", id, "by_user_id", admin.ID)
	return adminRedirect("/admin/codes", "已作废注册码", "ok"), nil
}

func adminDeleteCode(c *reqCtx) (*response, error) {
	id, err := c.intParam("code_id")
	if err != nil {
		return nil, err
	}
	admin, deny := adminGate(c)
	if deny != nil {
		return deny, nil
	}
	if !DB.Q().DeleteRegisterCode(id) {
		return adminRedirect("/admin/codes", "注册码不存在", "err"), nil
	}
	logInfo("admin.register_code_deleted", "code_id", id, "by_user_id", admin.ID)
	return adminRedirect("/admin/codes", "已删除注册码及其使用记录", "ok"), nil
}

func adminMaintenance(c *reqCtx) (*response, error) {
	admin, deny := adminGate(c)
	if deny != nil {
		return deny, nil
	}
	ResetStatsCache()
	logInfo("admin.stats_refreshed", "by_user_id", admin.ID)
	return adminRedirect("/admin", "统计缓存已刷新", "ok"), nil
}
