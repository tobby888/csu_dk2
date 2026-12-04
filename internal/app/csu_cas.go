package app

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/tobby888/csu_dk2/internal/pyjson"
	"golang.org/x/net/html"
)

const (
	casBase            = "https://ca.csu.edu.cn/authserver"
	casUA              = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
	aesChars           = "ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678"
	casualChars        = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	maxCaptchaAttempts = 2
	captchaURL         = casBase + "/getCaptcha.htl"
)

var imageMagic = [][]byte{[]byte("\x89PNG"), []byte("\xff\xd8\xff"), []byte("GIF8"), []byte("BM"), []byte("RIFF"), []byte("II*\x00"), []byte("MM\x00*")}

func randomFrom(chars string, length int) string {
	b := make([]byte, length)
	max := big.NewInt(int64(len(chars)))
	for i := range b {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			panic(err)
		}
		b[i] = chars[n.Int64()]
	}
	return string(b)
}

func pkcs7(data []byte, block int) []byte {
	pad := block - len(data)%block
	return append(data, bytes.Repeat([]byte{byte(pad)}, pad)...)
}

// EncryptPassword mirrors cas.encrypt_password.
func EncryptPassword(password, salt string) (string, error) {
	key := []byte(salt)
	if len(key) != 16 && len(key) != 24 && len(key) != 32 {
		return "", fmt.Errorf("pwdEncryptSalt 长度异常：%d", len(key))
	}
	plain := pkcs7([]byte(randomFrom(aesChars, 64)+password), aes.BlockSize)
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	out := make([]byte, len(plain))
	cipher.NewCBCEncrypter(block, []byte(randomFrom(aesChars, 16))).CryptBlocks(out, plain)
	return base64.StdEncoding.EncodeToString(out), nil
}

// DesEncrypt mirrors des.des_encrypt: hex(DES-ECB(json, key[:8])).
func DesEncrypt(payload any, key string) (string, error) {
	body := []byte(pyjson.Dumps(payload, pyjson.Compact, false))
	k := []byte(key)
	if len(k) > 8 {
		k = k[:8]
	}
	block, err := des.NewCipher(k)
	if err != nil {
		return "", errors.New("Key must be 8 bytes long, not " + strconv.Itoa(len(k)))
	}
	padded := pkcs7(body, des.BlockSize)
	out := make([]byte, len(padded))
	for i := 0; i < len(padded); i += des.BlockSize {
		block.Encrypt(out[i:i+des.BlockSize], padded[i:i+des.BlockSize])
	}
	return hex.EncodeToString(out), nil
}

// GenerateCasual mirrors des.generate_casual.
func GenerateCasual(length int) string { return randomFrom(casualChars, length) }

// ---------------------------------------------------------------- html helpers

func parseHTML(text string) *html.Node {
	doc, err := html.Parse(strings.NewReader(text))
	if err != nil {
		return &html.Node{Type: html.DocumentNode}
	}
	return doc
}

func attr(n *html.Node, key string) (string, bool) {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val, true
		}
	}
	return "", false
}

func findFirst(n *html.Node, match func(*html.Node) bool) *html.Node {
	if match(n) {
		return n
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if found := findFirst(c, match); found != nil {
			return found
		}
	}
	return nil
}

func findAll(n *html.Node, match func(*html.Node) bool, out *[]*html.Node) {
	if match(n) {
		*out = append(*out, n)
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		findAll(c, match, out)
	}
}

// InputValue mirrors cas.input_value; ok=false means None.
func InputValue(text, fieldID string) (string, bool) {
	node := findFirst(parseHTML(text), func(n *html.Node) bool {
		if n.Type != html.ElementNode || n.Data != "input" {
			return false
		}
		id, ok := attr(n, "id")
		return ok && id == fieldID
	})
	if node == nil {
		return "", false
	}
	return attr(node, "value")
}

func collectText(n *html.Node, out *[]string) {
	if n.Type == html.TextNode {
		if s := pyStrip(n.Data); s != "" {
			*out = append(*out, s)
		}
		return
	}
	if n.Type == html.CommentNode {
		return
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		collectText(c, out)
	}
}

// ErrorTip mirrors cas.error_tip.
func ErrorTip(text string) (string, bool) {
	node := findFirst(parseHTML(text), func(n *html.Node) bool {
		if n.Type != html.ElementNode {
			return false
		}
		id, ok := attr(n, "id")
		return ok && id == "showErrorTip"
	})
	if node == nil {
		return "", false
	}
	var parts []string
	collectText(node, &parts)
	joined := strings.Join(strings.FieldsFunc(strings.Join(parts, " "), isPySpace), " ")
	if joined == "" {
		return "", false
	}
	return joined, true
}

var frozenDetail = regexp.MustCompile(`您的IP[（(]([^）)]+)[）)]`)

// DetectIPFrozen mirrors cas.detect_ip_frozen.
func DetectIPFrozen(text string) *CasIpFrozenError {
	if strings.Contains(text, "IP冻结") || strings.Contains(text, "已被冻结") {
		suffix := ""
		if m := frozenDetail.FindStringSubmatch(text); m != nil {
			suffix = "（" + m[1] + "）"
		}
		return &CasIpFrozenError{Msg: "学校统一身份认证已冻结本机 IP" + suffix + "：多次无效登录会触发风控，请稍后再试"}
	}
	return nil
}

var casErrors = []struct {
	kind     string
	patterns []string
}{
	{"badCredentials", []string{"密码错误", "密码有误", "用户名或密码错"}},
	{"inactive", []string{"未激活"}},
	{"locked", []string{"锁定"}},
	{"captcha", []string{"验证码"}},
	{"sessionExpired", []string{"会话已失效", "会话失效"}},
}

// ClassifyCasError mirrors cas.classify_error ("" means None).
func ClassifyCasError(text string) string {
	for _, e := range casErrors {
		for _, p := range e.patterns {
			if strings.Contains(text, p) {
				return e.kind
			}
		}
	}
	return ""
}

func isCasHost(u string) bool {
	return strings.HasPrefix(u, casBase) || strings.HasPrefix(u, "https://ca.csu.edu.cn/")
}

// casHooks are the before_password_login / before_password_submit callbacks.
type casHooks struct {
	beforePasswordLogin  func() error
	beforePasswordSubmit func() error
}

// casLogin mirrors cas.cas_login; password nil means "cannot decrypt".
func casLogin(s *httpSession, username string, password *string, service string, hooks casHooks) (string, error) {
	loginURL := casBase + "/login?service=" + pyQuote(service, "")
	first, err := s.get(loginURL, header{{"user-agent", casUA}})
	if err != nil {
		return "", err
	}
	if frozen := DetectIPFrozen(first.Text); frozen != nil {
		return "", frozen
	}
	if !isCasHost(first.URL) {
		return first.Text, nil
	}
	exec, _ := InputValue(first.Text, "execution")
	salt, _ := InputValue(first.Text, "pwdEncryptSalt")
	if exec == "" || salt == "" {
		return "", RuntimeError("未找到 CAS 登录表单（页面结构可能变了）")
	}
	if password == nil {
		return "", SecretDecrypt("CAS 会话已失效，而本地保存的密码又无法解密，请在「编辑账号」里重新提交一次密码", nil)
	}
	if hooks.beforePasswordLogin != nil {
		if err := hooks.beforePasswordLogin(); err != nil {
			return "", err
		}
	}
	if needsCaptcha(s, username) {
		return loginWithCaptcha(s, loginURL, username, *password, hooks)
	}
	return submitLogin(s, loginURL, first.Text, username, *password, "", hooks)
}

func needsCaptcha(s *httpSession, username string) bool {
	q := urlencode([][2]string{{"username", username}, {"_", strconv.FormatInt(time.Now().UnixMilli(), 10)}})
	resp, err := s.get(casBase+"/checkNeedCaptcha.htl?"+q, header{{"user-agent", casUA}})
	if err != nil {
		return false
	}
	if !resp.OK() {
		return false
	}
	v, err := resp.JSON()
	if err != nil {
		return false
	}
	o, ok := v.(*pyjson.Object)
	if !ok {
		return false
	}
	return pyjson.Truthy(o.Get("isNeed"))
}

func looksLikeImage(data []byte) bool {
	for _, m := range imageMagic {
		if bytes.HasPrefix(data, m) {
			return true
		}
	}
	return false
}

func captchaImage(s *httpSession, page, loginURL string) ([]byte, string, string) {
	var imgs []*html.Node
	findAll(parseHTML(page), func(n *html.Node) bool { return n.Type == html.ElementNode && n.Data == "img" }, &imgs)
	src := ""
	for _, img := range imgs {
		candidate, _ := attr(img, "src")
		if strings.Contains(strings.ToLower(candidate), "captcha") {
			base, err := url.Parse(loginURL)
			ref, err2 := url.Parse(candidate)
			if err == nil && err2 == nil {
				src = base.ResolveReference(ref).String()
			} else {
				src = candidate
			}
			break
		}
	}
	source := "fallback"
	if src != "" {
		source = "page"
	}
	target := src
	if target == "" {
		target = captchaURL + "?" + strconv.FormatInt(time.Now().UnixMilli(), 10)
	}
	resp, err := s.get(target, header{{"user-agent", casUA}, {"referer", loginURL}})
	if err != nil {
		logInfo("checkin.captcha_image_failed", "source", source, "url", target, "error", err.Error())
		return nil, source, target
	}
	if !resp.OK() || !looksLikeImage(resp.Body) {
		logInfo("checkin.captcha_image_failed", "source", source, "url", target, "status", resp.Status, "bytes", len(resp.Body))
		return nil, source, target
	}
	return resp.Body, source, target
}

func keepEvidence(page string, image []byte) {
	dir := filepath.Join(DataDir, "captcha-debug")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		consolef("[cas] 现场证据保存失败（不影响登录）：%s", err)
		return
	}
	hardenDir(dir, 0o700)
	pageFile := filepath.Join(dir, "last-login-page.html")
	if err := os.WriteFile(pageFile, []byte(page), 0o600); err != nil {
		consolef("[cas] 现场证据保存失败（不影响登录）：%s", err)
		return
	}
	hardenFile(pageFile, 0o600)
	if len(image) > 0 {
		imageFile := filepath.Join(dir, "last-captcha.png")
		if err := os.WriteFile(imageFile, image, 0o600); err != nil {
			consolef("[cas] 现场证据保存失败（不影响登录）：%s", err)
			return
		}
		hardenFile(imageFile, 0o600)
	}
}

func loginWithCaptcha(s *httpSession, loginURL, username, password string, hooks casHooks) (string, error) {
	for attempt := 1; attempt <= maxCaptchaAttempts; attempt++ {
		page, err := s.get(loginURL, header{{"user-agent", casUA}})
		if err != nil {
			return "", err
		}
		if frozen := DetectIPFrozen(page.Text); frozen != nil {
			return "", frozen
		}
		image, source, target := captchaImage(s, page.Text, loginURL)
		keepEvidence(page.Text, image)
		code := ""
		if len(image) > 0 {
			code = ocrSolve(image)
		}
		logInfo("checkin.captcha_attempt", "attempt", attempt, "source", source, "url", target,
			"bytes", len(image), "recognized", code != "", "recognized_length", pyjson.Len(code))
		if code == "" {
			return "", RuntimeError("CAS 要求输入验证码，但自动识别不可用（未安装 ddddocr 或识别失败），请先在浏览器登录一次后再试")
		}
		html, err := submitLogin(s, loginURL, page.Text, username, password, code, hooks)
		var rejected *captchaRejected
		if errors.As(err, &rejected) {
			continue
		}
		return html, err
	}
	return "", RuntimeError("%s", fmt.Sprintf("CAS 验证码连续 %d 次未通过，请先在浏览器登录一次后再试", maxCaptchaAttempts))
}

var (
	scriptBlock = regexp.MustCompile(`(?i)<script[\s\S]*?</script>`)
	anyTag      = regexp.MustCompile(`<[^>]*>`)
	spaceRun    = regexp.MustCompile(pySpace + `+`)
)

func submitLogin(s *httpSession, loginURL, page, username, password, captcha string, hooks casHooks) (string, error) {
	execution, _ := InputValue(page, "execution")
	salt, _ := InputValue(page, "pwdEncryptSalt")
	if execution == "" || salt == "" {
		return "", RuntimeError("未找到 CAS 登录表单（页面结构可能变了）")
	}
	encrypted, err := EncryptPassword(password, salt)
	if err != nil {
		return "", err
	}
	if hooks.beforePasswordSubmit != nil {
		if err := hooks.beforePasswordSubmit(); err != nil {
			return "", err
		}
	}
	form := urlencode([][2]string{
		{"username", username}, {"password", encrypted}, {"captcha", captcha}, {"execution", execution},
		{"_eventId", "submit"}, {"cllt", "userNameLogin"}, {"dllt", "generalLogin"}, {"lt", ""},
		{"rememberMe", "true"}, // 延长 CASTGC 有效期
	})
	posted, err := s.post(loginURL, []byte(form), header{{"user-agent", casUA}, {"content-type", "application/x-www-form-urlencoded"}})
	if err != nil {
		return "", err
	}
	if frozen := DetectIPFrozen(posted.Text); frozen != nil {
		return "", frozen
	}
	if tip, ok := ErrorTip(posted.Text); ok {
		switch ClassifyCasError(tip) {
		case "captcha":
			return "", &captchaRejected{Msg: tip}
		case "badCredentials":
			return "", RuntimeError("学号或密码有误。请先前往学校信息门户确认能够正常登录，再回到此页面添加账号")
		case "inactive":
			return "", RuntimeError("账号未激活，请先在统一身份认证平台激活")
		case "locked":
			return "", RuntimeError("账号已被锁定，请联系学校")
		}
		return "", RuntimeError("%s", "CAS 登录失败："+tip)
	}
	if isCasHost(posted.URL) {
		text := scriptBlock.ReplaceAllString(posted.Text, " ")
		snippet := spaceRun.ReplaceAllString(anyTag.ReplaceAllString(text, " "), " ")
		return "", RuntimeError("%s", "CAS 登录未完成（仍停留在登录页）："+pyjson.Slice(pyStrip(snippet), 160))
	}
	return posted.Text, nil
}

// ---------------------------------------------------------------- OCR

var (
	ocrOnce      sync.Once
	ocrAvailable bool
)

// ocrSolve mirrors csu.ocr.solve. The Python service used ddddocr in
// process; the Go port runs CSU_DK_OCR_CMD (image on stdin, text on stdout),
// e.g. tools/ocr_helper.py which wraps ddddocr. Unset means "not installed".
func ocrSolve(image []byte) string {
	ocrOnce.Do(func() {
		if Cfg.OCRCommand == "" {
			consolef("[ocr] ddddocr 不可用（未配置 CSU_DK_OCR_CMD），验证码只能人工处理")
			return
		}
		ocrAvailable = true
	})
	if !ocrAvailable || len(image) == 0 {
		return ""
	}
	fields := strings.Fields(Cfg.OCRCommand)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, fields[0], fields[1:]...)
	cmd.Stdin = bytes.NewReader(image)
	out, err := cmd.Output()
	if err != nil {
		consolef("[ocr] 识别失败：%s", err)
		return ""
	}
	var cleaned strings.Builder
	for _, r := range string(out) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsNumber(r) {
			cleaned.WriteRune(r)
		}
	}
	text := cleaned.String()
	if n := pyjson.Len(text); n < 4 || n > 6 {
		return ""
	}
	return text
}

// OCRAvailable mirrors ocr.available().
func OCRAvailable() bool { return Cfg.OCRCommand != "" }
