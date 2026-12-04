package app

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

// ---------------------------------------------------------------- sync-buildings

func padRight(s string, width int) string {
	if n := utf8.RuneCountInString(s); n < width {
		return s + strings.Repeat(" ", width-n)
	}
	return s
}

func padLeft(s string, width int) string {
	if n := utf8.RuneCountInString(s); n < width {
		return strings.Repeat(" ", width-n) + s
	}
	return s
}

// indentJSON mirrors json.dumps(value, ensure_ascii=False, indent=2).
func indentJSON(v any, level int) string {
	pad := strings.Repeat("  ", level+1)
	end := strings.Repeat("  ", level)
	switch t := v.(type) {
	case *pyjson.Object:
		if t.Len() == 0 {
			return "{}"
		}
		var parts []string
		for _, k := range t.Keys {
			parts = append(parts, pad+pyjson.Dumps(k, pyjson.Default, false)+": "+indentJSON(t.Get(k), level+1))
		}
		return "{\n" + strings.Join(parts, ",\n") + "\n" + end + "}"
	case []any:
		if len(t) == 0 {
			return "[]"
		}
		var parts []string
		for _, item := range t {
			parts = append(parts, pad+indentJSON(item, level+1))
		}
		return "[\n" + strings.Join(parts, ",\n") + "\n" + end + "]"
	}
	return pyjson.Dumps(v, pyjson.Default, false)
}

// SyncBuildings mirrors tools/sync_buildings.py.
func SyncBuildings(write bool, out io.Writer) int {
	accounts := DB.Q().AllEnabledAccounts()
	groups := map[string]int{}
	for _, a := range accounts {
		name := pyStrip(a.Dkdz)
		if name != "" && Cacheable(name) {
			groups[name]++
		}
	}
	seedDoc, err := seed()
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	seedPoints := pyjson.ObjOrEmpty(seedDoc.Get("points"))
	learnedPoints := learned()

	fmt.Fprintf(out, "账号 %d 个，用到 %d 种楼栋名\n\n", len(accounts), len(groups))
	fmt.Fprintf(out, "%s%s%s  来源\n", padRight("楼栋（学校写法）", 12), padRight("坐标", 26), padLeft("账号", 4))
	fmt.Fprintln(out, strings.Repeat("-", 68))
	names := map[string]bool{}
	for name := range groups {
		names[name] = true
	}
	for _, k := range seedPoints.Keys {
		names[k] = true
	}
	for _, k := range learnedPoints.Keys {
		names[k] = true
	}
	sorted := make([]string, 0, len(names))
	for name := range names {
		sorted = append(sorted, name)
	}
	slices.Sort(sorted)
	for _, name := range sorted {
		coord, ok := coordOf(learnedPoints.Get(name))
		if !ok {
			coord, ok = coordOf(seedPoints.Get(name))
		}
		where := "**缺坐标**"
		if learnedPoints.Has(name) {
			where = "学到"
		} else if seedPoints.Has(name) {
			where = "种子"
		}
		text := ""
		if ok {
			text = fmt.Sprintf("(%.6f, %.6f)", coord.Lon, coord.Lat)
		}
		fmt.Fprintf(out, "%s%s%s  %s\n", padRight(name, 14), padRight(text, 26), padLeft(fmt.Sprint(groups[name]), 4), where)
	}
	var missing []any
	groupNames := make([]string, 0, len(groups))
	for name := range groups {
		groupNames = append(groupNames, name)
	}
	slices.Sort(groupNames)
	for _, name := range groupNames {
		if !seedPoints.Has(name) && !learnedPoints.Has(name) {
			missing = append(missing, name)
		}
	}
	missingText := "无 ✅"
	if len(missing) > 0 {
		missingText = pyjson.Repr(missing)
	}
	fmt.Fprintf(out, "\n还没测过的楼栋：%s（下次有学生用就自动测）\n", missingText)

	if !write {
		fmt.Fprintln(out, "\n（没加 --write，只报告）")
		return 0
	}
	points := seedPoints.Copy()
	for _, k := range learnedPoints.Keys {
		points.Set(k, learnedPoints.Get(k))
	}
	doc := seedDoc.Copy()
	doc.Set("points", points)
	path := filepath.Join(ProjectRoot, filepath.FromSlash(SeedPath))
	if err := os.WriteFile(path, []byte(indentJSON(doc, 0)+"\n"), 0o644); err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	ReloadBuildings()
	fmt.Fprintf(out, "\n已写入 %s（%d 条；种子随二进制内嵌，重新编译后生效）\n", path, points.Len())
	return 0
}

// ---------------------------------------------------------------- e2e

type e2eRunner struct {
	base     string
	email    string
	cookie   string
	failures int
	client   *http.Client
	out      io.Writer
}

func (e *e2eRunner) ok(label string, passed bool, extra string) {
	mark := "✅"
	if !passed {
		e.failures++
		mark = "❌"
	}
	if extra != "" {
		extra = "  " + extra
	}
	fmt.Fprintf(e.out, "%s %s%s\n", mark, label, extra)
}

func (e *e2eRunner) call(path, method string, body *pyjson.Object) (int, any) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader([]byte(pyjson.Dumps(body, pyjson.Default, true)))
	}
	req, err := http.NewRequest(method, e.base+path, reader)
	if err != nil {
		return 0, err.Error()
	}
	req.Header.Set("Content-Type", "application/json")
	if e.cookie != "" {
		req.Header.Set("Cookie", e.cookie)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if e.cookie == "" {
		if h := resp.Header.Get("Set-Cookie"); h != "" {
			e.cookie = strings.SplitN(h, ";", 2)[0]
		}
	}
	if value, err := pyjson.Decode(data); err == nil {
		return resp.StatusCode, value
	}
	return resp.StatusCode, string(data)
}

func short(v any, n int) string { return pyjson.Slice(pyjson.Str(v), n) }

// E2E mirrors tools/e2e.py; the throwaway user also needs a register code.
func E2E(base string, out io.Writer) int {
	if base == "" {
		base = fmt.Sprintf("http://127.0.0.1:%d", Cfg.Port)
	}
	email := os.Getenv("CSU_DK_E2E_EMAIL")
	if email == "" {
		email = "e2e-test@example.com"
	}
	e := &e2eRunner{base: base, email: email, client: &http.Client{Timeout: 120 * time.Second}, out: out}
	status, health := e.call("/api/health", "GET", nil)
	obj, _ := health.(*pyjson.Object)
	healthy := status == 200 && obj != nil && obj.Get("ok") == true
	e.ok("健康检查", healthy, short(health, 80))
	if !healthy {
		return 1
	}
	q := DB.Q()
	if q.FindUserByEmail(email) != nil {
		fmt.Fprintf(out, "❌ 测试邮箱 %s 已有用户，请换一个邮箱；不会删除现有数据\n", email)
		return 1
	}
	code := "424242"
	hash, err := HashLoginCode(email, code)
	if err != nil {
		fmt.Fprintln(out, err)
		return 1
	}
	now := LocalNow(Cfg.TZ)
	codeID := q.InsertLoginCode(email, hash, ToLocalISO(now.Add(time.Duration(Cfg.CodeMinutes)*time.Minute)), ToLocalISO(now))
	registerCodes := q.CreateRegisterCodes(1, 1, nil, "e2e", "e2e")
	defer func() {
		q.DeleteLoginCode(codeID)
		q.DeleteRegisterCode(registerCodes[0].ID)
		q.DeleteUser(email)
	}()
	return e.run(code, registerCodes[0].Code)
}

func (e *e2eRunner) run(code, registerCode string) int {
	status, body := e.call("/api/auth/verify", "POST", pyjson.O("email", e.email, "code", code, "registerCode", registerCode))
	loggedIn := status == 200 && e.cookie != ""
	e.ok("邮箱验证码登录（含注册码）", loggedIn, short(body, 80))
	if !loggedIn {
		return 1
	}
	status, body = e.call("/api/auth/verify", "POST", pyjson.O("email", e.email, "code", "000000"))
	e.ok("错误验证码被拒", status == 400, short(body, 80))
	if status != 400 {
		if status == 429 {
			fmt.Fprintln(e.out, "验证码校验已被限流，请等限流窗口结束后再测")
		}
		return 1
	}
	status, _ = e.call("/api/accounts", "GET", nil)
	e.ok("会话有效", status == 200, "")

	user, pass := os.Getenv("CSU_USERNAME"), os.Getenv("CSU_PASSWORD")
	if user == "" || pass == "" {
		fmt.Fprintln(e.out, "\n⏭  未提供 CSU_USERNAME / CSU_PASSWORD，跳过打卡相关步骤")
		mark := "✅"
		if e.failures > 0 {
			mark = "❌"
		}
		fmt.Fprintf(e.out, "%s 已完成的部分：%d 项失败\n", mark, e.failures)
		if e.failures > 0 {
			return 1
		}
		return 0
	}
	status, body = e.call("/api/accounts", "POST", pyjson.O("csuUsername", user, "password", pass, "runNow", true))
	e.ok("添加账号（提交即验证）", status == 200, short(body, 120))
	if status != 200 {
		fmt.Fprintf(e.out, "\n❌ 添加失败：%s\n", pyjson.Str(body))
		return 1
	}
	result := pyjson.ObjOrEmpty(body)
	account := pyjson.ObjOrEmpty(result.Get("account"))
	accountID := pyjson.Str(account.Get("id"))
	e.ok("添加后即可用（有登录态）", account.Get("online") == true, "")
	verify := pyjson.ObjOrEmpty(result.Get("verify"))
	e.ok("账号验证通过", verify.Len() == 1 && verify.Get("ok") == true, "")
	e.ok("立即打卡已执行", result.Has("run"), short(pyjson.Or(result.Get("run"), pyjson.NewObject()), 120))

	status, body = e.call("/api/accounts/"+accountID, "PATCH", pyjson.O("enabled", false))
	_, listed := e.call("/api/accounts", "GET", nil)
	stopped := false
	if list, ok := pyjson.ObjOrEmpty(listed).Get("accounts").([]any); ok {
		for _, item := range list {
			if o := pyjson.ObjOrEmpty(item); pyjson.Str(o.Get("id")) == accountID {
				stopped = o.Get("enabled") == false
			}
		}
	}
	patched := pyjson.ObjOrEmpty(pyjson.ObjOrEmpty(body).Get("account"))
	e.ok("停用自动打卡", status == 200 && patched.Get("enabled") == false && stopped, "")

	status, body = e.call("/api/accounts/"+accountID, "PATCH", pyjson.O("enabled", true))
	patched = pyjson.ObjOrEmpty(pyjson.ObjOrEmpty(body).Get("account"))
	e.ok("重新启用自动打卡", status == 200 && patched.Get("enabled") == true, "")

	status, body = e.call("/api/accounts/"+accountID+"/records?limit=5", "GET", nil)
	records, isList := pyjson.ObjOrEmpty(body).Get("records").([]any)
	first := []any{}
	if len(records) > 0 {
		first = records[:1]
	}
	e.ok("执行记录可查询", status == 200 && isList, short(first, 120))

	status, _ = e.call("/api/accounts/"+accountID, "DELETE", nil)
	e.ok("删除账号", status == 200, "")

	e.call("/api/auth/logout", "POST", nil)
	status, _ = e.call("/api/accounts", "GET", nil)
	e.ok("登出后会话失效", status == 401, "")

	if e.failures > 0 {
		fmt.Fprintf(e.out, "\n❌ %d 项失败\n", e.failures)
		return 1
	}
	fmt.Fprintln(e.out, "\n✅ 全部通过")
	return 0
}
