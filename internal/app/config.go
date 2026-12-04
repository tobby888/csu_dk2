package app

import (
	"bufio"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

// KeyBytes is the master key length.
const KeyBytes = 32

// Limit mirrors config.Limit.
type Limit struct {
	WindowMS int64
	Max      int
}

// Settings mirrors config.Settings (same env names, ranges and defaults).
type Settings struct {
	DataDir string
	Host    string
	Port    int
	TZ      string

	SessionDays          int
	CodeMinutes          int
	CodeCooldownSeconds  int
	AllowedEmails        []string
	MaxAccountsPerUser   int
	MaxSessionsPerUser   int
	RecordRetentionDays  int
	CasConcurrency       int
	ReloginCooldown      int
	CasLoginPerMinute    int
	CasAttemptGapSeconds int

	SchedulerInterval     int
	CheckinPerTick        int
	MaintenanceInterval   int
	IPFreezeCooldown      int
	CredFailMax           int
	CredFailMaxUser       int
	CredFailMaxIP         int
	CredFailCooldown      int
	CheckinStart          string
	CheckinJitterMeters   int
	OtherDkdz             string
	TrustProxy            bool
	TrustedProxies        []string
	OutboundProxies       []string
	CookieSecure          bool
	LoginCodeDailyMax     int
	LoginCodeVerifyMax    int
	PlunkSecretKey        string
	PlunkAPIURL           string
	MailFrom              string
	OCRCommand            string
	AdminEmails           []string
	RequireRegisterCode   bool
	EventLogRetentionDays int
}

// RequestIP mirrors Settings.request_ip.
func (s *Settings) RequestIP() Limit { return Limit{86_400_000, s.LoginCodeDailyMax} }

// VerifyIP mirrors Settings.verify_ip.
func (s *Settings) VerifyIP() Limit { return Limit{1_800_000, s.LoginCodeVerifyMax} }

var (
	// Cfg is the loaded configuration (config.config).
	Cfg           *Settings
	DataDir       string
	DBPath        string
	MasterKeyPath string
	ProjectRoot   string
)

// envSource merges process env (higher priority) and the .env file, keyed
// case-insensitively like pydantic-settings.
type envSource struct {
	env    map[string]string
	dotenv map[string]string
}

func (s envSource) lookup(names ...string) (string, bool) {
	for _, n := range names {
		if v, ok := s.env[strings.ToLower(n)]; ok {
			return v, true
		}
	}
	for _, n := range names {
		if v, ok := s.dotenv[strings.ToLower(n)]; ok {
			return v, true
		}
	}
	return "", false
}

var dotenvLine = regexp.MustCompile(`^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$`)

// parseDotenv implements the python-dotenv subset this project uses.
func parseDotenv(path string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 1024*1024), 1024*1024)
	first := true
	for scanner.Scan() {
		line := scanner.Text()
		if first {
			line = strings.TrimPrefix(line, "\ufeff")
			first = false
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		m := dotenvLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		value := strings.TrimSpace(m[2])
		switch {
		case strings.HasPrefix(value, `"`):
			if end := strings.LastIndex(value, `"`); end > 0 {
				value = value[1:end]
				value = strings.NewReplacer(`\n`, "\n", `\"`, `"`, `\\`, `\`).Replace(value)
			}
		case strings.HasPrefix(value, `'`):
			if end := strings.LastIndex(value, `'`); end > 0 {
				value = value[1:end]
			}
		default:
			if i := strings.Index(value, " #"); i >= 0 {
				value = value[:i]
			}
			if i := strings.Index(value, "\t#"); i >= 0 {
				value = value[:i]
			}
			value = strings.TrimSpace(value)
		}
		out[strings.ToLower(m[1])] = value
	}
	return out
}

type fieldErrors struct{ items []string }

func (fe *fieldErrors) add(loc, msg, typ, input string, hasInput bool) {
	text := ""
	if loc != "" {
		text = loc + "\n"
	}
	text += "  " + msg + " [type=" + typ
	if hasInput {
		text += ", input_value=" + pyReprStr(input) + ", input_type=str"
	}
	text += "]"
	fe.items = append(fe.items, text)
}

func (fe *fieldErrors) err() error {
	if len(fe.items) == 0 {
		return nil
	}
	head := "1 validation error for Settings"
	if len(fe.items) > 1 {
		head = fmt.Sprintf("%d validation errors for Settings", len(fe.items))
	}
	return errors.New(head + "\n" + strings.Join(fe.items, "\n"))
}

// LoadConfig mirrors constructing Settings(); a non-nil error is the
// ConfigError message ("配置有问题，已拒绝启动：...").
func LoadConfig() (*Settings, error) {
	cwd, _ := os.Getwd()
	ProjectRoot = cwd
	envFile := os.Getenv("CSU_DK_ENV_FILE")
	if envFile == "" {
		envFile = filepath.Join(ProjectRoot, ".env")
	}
	src := envSource{env: map[string]string{}, dotenv: parseDotenv(envFile)}
	for _, kv := range os.Environ() {
		if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
			src.env[strings.ToLower(k)] = v
		}
	}
	s, err := buildSettings(src)
	if err != nil {
		return nil, ConfigErr("配置有问题，已拒绝启动：\n  - " + err.Error())
	}
	return s, nil
}

func buildSettings(src envSource) (*Settings, error) {
	fe := &fieldErrors{}
	s := &Settings{
		DataDir: filepath.Join(ProjectRoot, "data"), Host: "127.0.0.1", Port: 8443, TZ: "Asia/Shanghai",
		SessionDays: 14, CodeMinutes: 10, CodeCooldownSeconds: 60, MaxAccountsPerUser: 5, MaxSessionsPerUser: 5,
		RecordRetentionDays: 10, CasConcurrency: 1, ReloginCooldown: 60, CasLoginPerMinute: 8, CasAttemptGapSeconds: 15,
		SchedulerInterval: 5, CheckinPerTick: 6, MaintenanceInterval: 600, IPFreezeCooldown: 300,
		CredFailMax: 3, CredFailMaxUser: 6, CredFailMaxIP: 10, CredFailCooldown: 900,
		CheckinStart: "18:00", CheckinJitterMeters: 50, OtherDkdz: "中南大学",
		LoginCodeDailyMax: 10, LoginCodeVerifyMax: 5, PlunkAPIURL: "https://next-api.useplunk.com",
		RequireRegisterCode: true, EventLogRetentionDays: 30,
	}

	intField := func(dst *int, loc string, lo, hi int, names ...string) {
		raw, ok := src.lookup(names...)
		if !ok {
			return
		}
		v, err := strconv.Atoi(strings.TrimSpace(raw))
		if err != nil {
			fe.add(loc, "Input should be a valid integer, unable to parse string as an integer", "int_parsing", raw, true)
			return
		}
		if v < lo {
			fe.add(loc, fmt.Sprintf("Input should be greater than or equal to %d", lo), "greater_than_equal", raw, true)
			return
		}
		if v > hi {
			fe.add(loc, fmt.Sprintf("Input should be less than or equal to %d", hi), "less_than_equal", raw, true)
			return
		}
		*dst = v
	}
	boolField := func(dst *bool, loc string, names ...string) {
		raw, ok := src.lookup(names...)
		if !ok {
			return
		}
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "1", "on", "t", "true", "y", "yes":
			*dst = true
		case "0", "off", "f", "false", "n", "no":
			*dst = false
		default:
			fe.add(loc, "Input should be a valid boolean, unable to interpret input", "bool_parsing", raw, true)
		}
	}
	valueErr := func(loc, msg, raw string) { fe.add(loc, "Value error, "+msg, "value_error", raw, true) }

	// Field order matches the Python model so errors list in the same order.
	if raw, ok := src.lookup("CSU_DK_DATA_DIR", "CSU_DK_TEST_DATA_DIR"); ok {
		if pyStrip(raw) == "" {
			valueErr("CSU_DK_DATA_DIR", "数据目录不能为空", raw)
		} else {
			s.DataDir = filepath.Clean(raw)
		}
	}
	if raw, ok := src.lookup("CSU_DK_HOST"); ok {
		s.Host = raw
	}
	intField(&s.Port, "port", 1, 65535, "CSU_DK_PORT")
	if raw, ok := src.lookup("CSU_DK_TZ"); ok {
		if _, err := time.LoadLocation(raw); err != nil || raw == "" || raw == "Local" {
			valueErr("tz", "CSU_DK_TZ 不是合法时区："+raw, raw)
		} else {
			s.TZ = raw
		}
	}
	intField(&s.SessionDays, "session_days", 1, 3650, "CSU_DK_SESSION_DAYS")
	intField(&s.CodeMinutes, "code_minutes", 1, 1440, "CSU_DK_CODE_MINUTES")
	intField(&s.CodeCooldownSeconds, "CSU_DK_CODE_COOLDOWN", 1, 86_400, "CSU_DK_CODE_COOLDOWN")
	if raw, ok := src.lookup("CSU_DK_ALLOWED_EMAILS"); ok {
		list, msg := splitEmails(raw, "CSU_DK_ALLOWED_EMAILS")
		if msg != "" {
			valueErr("allowed_emails", msg, raw)
		} else {
			s.AllowedEmails = list
		}
	}
	intField(&s.MaxAccountsPerUser, "CSU_DK_MAX_ACCOUNTS", 1, 100, "CSU_DK_MAX_ACCOUNTS")
	intField(&s.MaxSessionsPerUser, "CSU_DK_MAX_SESSIONS", 1, 100, "CSU_DK_MAX_SESSIONS")
	intField(&s.RecordRetentionDays, "record_retention_days", 1, 3650, "CSU_DK_RECORD_RETENTION_DAYS")
	intField(&s.CasConcurrency, "cas_concurrency", 1, 8, "CSU_DK_CAS_CONCURRENCY")
	intField(&s.ReloginCooldown, "CSU_DK_RELOGIN_COOLDOWN", 1, 86_400, "CSU_DK_RELOGIN_COOLDOWN")
	intField(&s.CasLoginPerMinute, "CSU_DK_CAS_LOGIN_PER_MINUTE", 0, 600, "CSU_DK_CAS_LOGIN_PER_MINUTE")
	intField(&s.CasAttemptGapSeconds, "CSU_DK_CAS_ATTEMPT_GAP", 0, 3600, "CSU_DK_CAS_ATTEMPT_GAP")
	intField(&s.SchedulerInterval, "CSU_DK_SCHED_INTERVAL", 1, 3600, "CSU_DK_SCHED_INTERVAL")
	intField(&s.CheckinPerTick, "checkin_per_tick", 1, 100, "CSU_DK_CHECKIN_PER_TICK")
	intField(&s.MaintenanceInterval, "maintenance_interval", 1, 86_400, "CSU_DK_MAINTENANCE_INTERVAL")
	intField(&s.IPFreezeCooldown, "CSU_DK_IP_FREEZE_COOLDOWN", 1, 604_800, "CSU_DK_IP_FREEZE_COOLDOWN")
	intField(&s.CredFailMax, "CSU_DK_CRED_FAIL_MAX", 1, 100, "CSU_DK_CRED_FAIL_MAX")
	intField(&s.CredFailMaxUser, "CSU_DK_CRED_FAIL_MAX_USER", 1, 1000, "CSU_DK_CRED_FAIL_MAX_USER")
	intField(&s.CredFailMaxIP, "CSU_DK_CRED_FAIL_MAX_IP", 1, 1000, "CSU_DK_CRED_FAIL_MAX_IP")
	intField(&s.CredFailCooldown, "CSU_DK_CRED_FAIL_COOLDOWN", 1, 86_400, "CSU_DK_CRED_FAIL_COOLDOWN")
	if raw, ok := src.lookup("CSU_DK_CHECKIN_START"); ok {
		// Python raises InvalidTimeError (not a ValueError): it escapes
		// pydantic and becomes the whole ConfigError message.
		if _, _, err := ParseHM(raw); err != nil {
			return nil, err
		}
		s.CheckinStart = raw
	}
	intField(&s.CheckinJitterMeters, "checkin_jitter_meters", 0, 300, "CSU_DK_CHECKIN_JITTER_METERS")
	if raw, ok := src.lookup("CSU_DK_OTHER_DKDZ"); ok {
		s.OtherDkdz = raw
	}
	boolField(&s.TrustProxy, "trust_proxy", "CSU_DK_TRUST_PROXY")
	if raw, ok := src.lookup("CSU_DK_TRUSTED_PROXIES"); ok {
		list, msg := splitTrustedProxies(raw)
		if msg != "" {
			valueErr("CSU_DK_TRUSTED_PROXIES", msg, raw)
		} else {
			s.TrustedProxies = list
		}
	}
	if raw, ok := src.lookup("CSU_DK_PROXIES"); ok {
		list, msg := splitProxies(raw)
		if msg != "" {
			valueErr("CSU_DK_PROXIES", msg, raw)
		} else {
			s.OutboundProxies = list
		}
	}
	boolField(&s.CookieSecure, "cookie_secure", "CSU_DK_COOKIE_SECURE")
	intField(&s.LoginCodeDailyMax, "login_code_daily_max", 1, 1000, "CSU_DK_LOGIN_CODE_DAILY_MAX")
	intField(&s.LoginCodeVerifyMax, "login_code_verify_max", 1, 1000, "CSU_DK_LOGIN_CODE_VERIFY_MAX")
	if raw, ok := src.lookup("PLUNK_SECRET_KEY"); ok {
		s.PlunkSecretKey = strings.TrimSpace(raw)
	}
	if raw, ok := src.lookup("PLUNK_API_URL"); ok && raw != "" {
		value := strings.TrimRight(pyStrip(raw), "/")
		u, err := url.Parse(value)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil {
			valueErr("PLUNK_API_URL", "PLUNK_API_URL 不是合法的 http(s) 地址："+value, raw)
		} else {
			s.PlunkAPIURL = value
		}
	}
	if raw, ok := src.lookup("MAIL_FROM"); ok {
		value := pyStrip(raw)
		if value != "" {
			if _, _, err := ParseMailFrom(value); err != nil {
				valueErr("MAIL_FROM", err.Error(), raw)
			}
		}
		s.MailFrom = value
	}

	// Additions of the Go port (not in the Python model).
	if raw, ok := src.lookup("CSU_DK_OCR_CMD"); ok {
		s.OCRCommand = strings.TrimSpace(raw)
	}
	if raw, ok := src.lookup("CSU_DK_ADMIN_EMAILS"); ok {
		list, msg := splitEmails(raw, "CSU_DK_ADMIN_EMAILS")
		if msg != "" {
			valueErr("CSU_DK_ADMIN_EMAILS", msg, raw)
		} else {
			s.AdminEmails = list
		}
	}
	boolField(&s.RequireRegisterCode, "CSU_DK_REQUIRE_REGISTER_CODE", "CSU_DK_REQUIRE_REGISTER_CODE")
	intField(&s.EventLogRetentionDays, "CSU_DK_EVENT_LOG_RETENTION_DAYS", 1, 3650, "CSU_DK_EVENT_LOG_RETENTION_DAYS")

	if err := fe.err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(s.Host) == "" {
		fe.items = append(fe.items, "  Value error, CSU_DK_HOST 不能为空 [type=value_error, input_type=dict]")
		return nil, fe.err()
	}
	return s, nil
}

func splitItems(raw string) []string {
	var out []string
	for _, item := range strings.Split(raw, ",") {
		out = append(out, pyStrip(item))
	}
	return out
}

func splitEmails(raw, name string) ([]string, string) {
	out := []string{}
	for _, item := range splitItems(raw) {
		if item == "" {
			continue
		}
		normalized, err := ValidateEmail(item)
		if err != nil {
			return nil, fmt.Sprintf("%s 里有非法邮箱：%s（%s）", name, item, err.Error())
		}
		out = append(out, strings.ToLower(normalized))
	}
	return out, ""
}

func dedupe(items []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, item := range items {
		if !seen[item] {
			seen[item] = true
			out = append(out, item)
		}
	}
	return out
}

func splitProxies(raw string) ([]string, string) {
	var items []string
	for _, item := range splitItems(raw) {
		if item != "" {
			items = append(items, item)
		}
	}
	proxies := dedupe(items)
	for _, proxy := range proxies {
		u, err := url.Parse(proxy)
		if err != nil {
			return nil, "CSU_DK_PROXIES 里有非法代理地址：" + proxy
		}
		port := u.Port()
		if port != "" {
			if n, err := strconv.Atoi(port); err != nil || n < 0 || n > 65535 {
				return nil, "CSU_DK_PROXIES 里有非法代理地址：" + proxy
			}
		}
		if strings.ToLower(u.Scheme) != "http" || u.Hostname() == "" || port == "" {
			return nil, "CSU_DK_PROXIES 里有非法代理地址：" + proxy + "；仅支持带端口的 http:// 代理（socks5 需要额外的 PySocks 依赖，本项目不带）"
		}
	}
	return proxies, ""
}

func splitTrustedProxies(raw string) ([]string, string) {
	var cleaned []string
	for _, item := range splitItems(raw) {
		if item == "" {
			continue
		}
		if item == "*" {
			return nil, "CSU_DK_TRUSTED_PROXIES 不支持 *：信任代理必须写明确的 IP 或 CIDR"
		}
		if _, _, err := net.ParseCIDR(item); err != nil && net.ParseIP(item) == nil {
			return nil, "CSU_DK_TRUSTED_PROXIES 里有非法 IP/CIDR：" + item
		}
		cleaned = append(cleaned, item)
	}
	return dedupe(cleaned), ""
}

var namedFrom = regexp.MustCompile(`^(.*?)\s*<([^<>\s]+)>\s*$`)

// ParseMailFrom mirrors config.parse_mail_from: returns (name, email).
func ParseMailFrom(value string) (string, string, error) {
	raw := pyStrip(value)
	email := raw
	m := namedFrom.FindStringSubmatch(raw)
	if m != nil {
		email = m[2]
	}
	normalized, err := ValidateEmail(email)
	if err != nil {
		return "", "", fmt.Errorf("MAIL_FROM 不是合法发件人：%s", value)
	}
	name := ""
	if m != nil {
		name = strings.Trim(pyStrip(m[1]), `"`)
	}
	return name, normalized, nil
}

var (
	localAtom  = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+/=?^_`{|}~\u0080-\U0010FFFF-]+(\\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~\u0080-\U0010FFFF-]+)*$")
	domainPart = regexp.MustCompile(`^(?i)([a-z0-9\x{80}-\x{10FFFF}]([a-z0-9\x{80}-\x{10FFFF}-]*[a-z0-9\x{80}-\x{10FFFF}])?\.)+[a-z\x{80}-\x{10FFFF}][a-z0-9\x{80}-\x{10FFFF}-]*[a-z0-9\x{80}-\x{10FFFF}]$`)
)

// ValidateEmail approximates email_validator.validate_email(check_deliverability=False):
// returns the normalized address (domain lowercased).
func ValidateEmail(email string) (string, error) {
	if strings.Count(email, "@") != 1 {
		return "", errors.New("The email address is not valid. It must have exactly one @-sign.")
	}
	local, domain, _ := strings.Cut(email, "@")
	if local == "" {
		return "", errors.New("There must be something before the @-sign.")
	}
	if domain == "" {
		return "", errors.New("There must be something after the @-sign.")
	}
	if pyjson.Len(local) > 64 {
		return "", errors.New("The email address is too long before the @-sign.")
	}
	if !localAtom.MatchString(local) {
		return "", errors.New("The email address contains invalid characters before the @-sign.")
	}
	domain = strings.ToLower(domain)
	if !strings.Contains(domain, ".") {
		return "", errors.New("The part after the @-sign is not valid. It should have a period.")
	}
	if !domainPart.MatchString(domain) {
		return "", errors.New("The part after the @-sign is not valid.")
	}
	full := local + "@" + domain
	if pyjson.Len(full) > 254 {
		return "", errors.New("The email address is too long.")
	}
	return full, nil
}

// ValidateKey mirrors config.validate_key.
func ValidateKey(text string) (bool, string) {
	raw := pyStrip(text)
	if raw == "" {
		return false, "文件为空"
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil {
		return false, "不是合法的 base64"
	}
	if len(decoded) != KeyBytes {
		return false, fmt.Sprintf("应为 %d 字节（base64 44 字符），实际解出 %d 字节", KeyBytes, len(decoded))
	}
	return true, ""
}

// MasterKeyInfo mirrors config.MasterKeyInfo.
type MasterKeyInfo struct {
	Exists bool
	Valid  bool
	Detail string
	Key    string
}

// InspectMasterKey mirrors config.inspect_master_key.
func InspectMasterKey() MasterKeyInfo {
	if _, err := os.Stat(MasterKeyPath); err != nil {
		return MasterKeyInfo{false, false, "文件不存在", ""}
	}
	hardenFile(MasterKeyPath, 0o600)
	data, err := os.ReadFile(MasterKeyPath)
	if err != nil {
		return MasterKeyInfo{true, false, err.Error(), ""}
	}
	raw := pyStrip(string(data))
	valid, detail := ValidateKey(raw)
	info := MasterKeyInfo{Exists: true, Valid: valid, Detail: detail}
	if valid {
		info.Key = raw
	}
	return info
}

var (
	keyMu     sync.Mutex
	cachedKey string
)

// ReadMasterKey mirrors config.read_master_key.
func ReadMasterKey() (string, error) {
	keyMu.Lock()
	defer keyMu.Unlock()
	if cachedKey != "" {
		return cachedKey, nil
	}
	info := InspectMasterKey()
	if !info.Exists {
		return "", MasterKeyMissing(MasterKeyPath)
	}
	if !info.Valid || info.Key == "" {
		return "", MasterKeyInvalid(MasterKeyPath, info.Detail)
	}
	cachedKey = info.Key
	return cachedKey, nil
}

// EnsureMasterKey mirrors config.ensure_master_key: returns whether a key was created.
func EnsureMasterKey() (bool, error) {
	keyMu.Lock()
	defer keyMu.Unlock()
	info := InspectMasterKey()
	if info.Exists && info.Valid && info.Key != "" {
		cachedKey = info.Key
		return false, nil
	}
	if info.Exists {
		return false, MasterKeyInvalid(MasterKeyPath, info.Detail)
	}
	buf := make([]byte, KeyBytes)
	if _, err := rand.Read(buf); err != nil {
		return false, err
	}
	key := base64.StdEncoding.EncodeToString(buf)
	if err := os.WriteFile(MasterKeyPath, []byte(key), 0o600); err != nil {
		return false, err
	}
	hardenFile(MasterKeyPath, 0o600)
	cachedKey = key
	return true, nil
}

// ResetMasterKeyCache mirrors config.reset_master_key_cache.
func ResetMasterKeyCache() {
	keyMu.Lock()
	cachedKey = ""
	keyMu.Unlock()
}

// InitConfig loads settings and prepares the data directory (module import
// side effects of app.config).
func InitConfig() error {
	s, err := LoadConfig()
	if err != nil {
		return err
	}
	ApplyConfig(s)
	return nil
}

// ApplyConfig installs settings and derived paths.
func ApplyConfig(s *Settings) {
	Cfg = s
	DataDir = s.DataDir
	DBPath = filepath.Join(DataDir, "csu_dk.db")
	MasterKeyPath = filepath.Join(DataDir, "master.key")
	hardenDir(DataDir, 0o700)
	ResetMasterKeyCache()
}
