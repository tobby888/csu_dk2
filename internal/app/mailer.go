package app

import (
	"bytes"
	"net/http"
	"time"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

const (
	verificationCodeSubject  = "【妙妙道具】登录验证码"
	credentialInvalidSubject = "【妙妙道具】账号登录异常"
	scheduleResetSubject     = "【妙妙道具】打卡时间已调整"
)

// MailResult mirrors the dicts mailer functions return.
type MailResult struct {
	Sent    bool
	ID      string
	DevCode string
}

// MailerEnabled mirrors mailer.mailer_enabled.
func MailerEnabled() bool { return Cfg.PlunkSecretKey != "" && Cfg.MailFrom != "" }

var mailHTTP = &http.Client{
	Timeout:       15 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// mailPost is swappable in tests.
var mailPost = plunkPost

func plunkPost(payload *pyjson.Object) (string, error) {
	fail := Upstream("邮件发送失败，请稍后重试")
	body := pyjson.Dumps(payload, pyjson.Default, true)
	req, err := http.NewRequest(http.MethodPost, Cfg.PlunkAPIURL+"/v1/send", bytes.NewBufferString(body))
	if err != nil {
		return "", fail
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+Cfg.PlunkSecretKey)
	resp, err := mailHTTP.Do(req)
	if err != nil {
		return "", fail
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fail
	}
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(resp.Body); err != nil {
		return "", fail
	}
	v, err := pyjson.Decode(buf.Bytes())
	if err != nil {
		return "", fail
	}
	obj, ok := v.(*pyjson.Object)
	if !ok || obj.Get("success") != true {
		return "", fail
	}
	data, ok := obj.Get("data").(*pyjson.Object)
	if !ok {
		return "", fail
	}
	emails, ok := data.Get("emails").([]any)
	if !ok || len(emails) == 0 {
		return "", fail
	}
	first, ok := emails[0].(*pyjson.Object)
	if !ok {
		return "", fail
	}
	id, ok := first.Get("email").(string)
	if !ok || id == "" {
		return "", fail
	}
	return id, nil
}

func mailSend(email, subject, body string) (MailResult, error) {
	name, addr, err := ParseMailFrom(Cfg.MailFrom)
	if err != nil {
		return MailResult{}, err
	}
	var from any = addr
	if name != "" {
		from = pyjson.O("name", name, "email", addr)
	}
	id, err := mailPost(pyjson.O("to", email, "subject", subject, "body", body, "from", from))
	if err != nil {
		return MailResult{}, err
	}
	return MailResult{Sent: true, ID: id}, nil
}

// SendLoginCode mirrors mailer.send_login_code.
func SendLoginCode(email, code string) (MailResult, error) {
	if !MailerEnabled() {
		logInfo("mail.verification_code_debug", "email", email)
		consolef("[mailer] 本地调试验证码（邮箱已隐藏）：%s", code)
		return MailResult{Sent: false, DevCode: code}, nil
	}
	body, err := renderMail("login_code", map[string]any{"code": code, "minutes": Cfg.CodeMinutes})
	if err != nil {
		return MailResult{}, err
	}
	result, err := mailSend(email, verificationCodeSubject, body)
	if err != nil {
		return result, err
	}
	logInfo("mail.verification_code_sent", "email", email, "message_id", result.ID)
	return result, nil
}

// SendCredentialInvalidNotice mirrors mailer.send_credential_invalid_notice.
func SendCredentialInvalidNotice(email, username string) (MailResult, error) {
	if !MailerEnabled() {
		logInfo("mail.credential_invalid_skipped", "email", email, "reason", "未配置账号异常邮件")
		return MailResult{}, nil
	}
	tail := ""
	if username != "" {
		tail = pyjson.Tail(username, 4)
	}
	body, err := renderMail("credential_invalid", map[string]any{"username_tail": tail})
	if err != nil {
		return MailResult{}, err
	}
	result, err := mailSend(email, credentialInvalidSubject, body)
	if err != nil {
		return result, err
	}
	logInfo("mail.credential_invalid_sent", "email", email, "message_id", result.ID)
	return result, nil
}

// SendScheduleResetNotice mirrors mailer.send_schedule_reset_notice.
func SendScheduleResetNotice(email, username, notBefore, start, end string) (MailResult, error) {
	if !MailerEnabled() {
		return MailResult{}, nil
	}
	tail := ""
	if username != "" {
		tail = pyjson.Tail(username, 4)
	}
	body, err := renderMail("schedule_reset", map[string]any{"username_tail": tail, "not_before": notBefore, "start": start, "end": end})
	if err != nil {
		return MailResult{}, err
	}
	result, err := mailSend(email, scheduleResetSubject, body)
	if err != nil {
		return result, err
	}
	logInfo("mail.schedule_reset_sent", "email", email, "message_id", result.ID)
	return result, nil
}
