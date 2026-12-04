package app

import (
	"errors"
	"fmt"
)

// ErrKind identifies the Python exception class an AppError stands for.
type ErrKind int

const (
	KindApp ErrKind = iota
	KindBadRequest
	KindForbidden
	KindRateLimit
	KindInvalidTime
	KindLoginPaused
	KindExitUnreachable
	KindMasterKeyMissing
	KindMasterKeyInvalid
	KindSecretDecrypt
	KindConfig
	KindUpstream
	KindUnauthorized
)

// AppError mirrors app.errors.AppError and its subclasses: a stable code
// decides what the user may see, never the message text.
type AppError struct {
	Message    string
	Code       string
	Status     int
	Expose     bool
	RetryAfter int
	Kind       ErrKind
	Cause      error // Python's __cause__ (raise ... from cause)
}

func (e *AppError) Error() string { return e.Message }
func (e *AppError) Unwrap() error { return e.Cause }

// NewAppError mirrors AppError(message, status=..., expose=...).
func NewAppError(message string, status int, expose bool) *AppError {
	return &AppError{Message: message, Code: "internal", Status: status, Expose: expose, Kind: KindApp}
}

func BadRequest(message string) *AppError {
	return &AppError{Message: message, Code: "bad_request", Status: 400, Expose: true, Kind: KindBadRequest}
}

func Forbidden(message string) *AppError {
	return &AppError{Message: message, Code: "forbidden", Status: 403, Expose: true, Kind: KindForbidden}
}

func RateLimited(message string, retryAfter int) *AppError {
	return &AppError{Message: message, Code: "rate_limited", Status: 429, Expose: true, RetryAfter: retryAfter, Kind: KindRateLimit}
}

func InvalidTime(message string) *AppError {
	return &AppError{Message: message, Code: "invalid_time", Status: 400, Expose: true, Kind: KindInvalidTime}
}

func LoginPaused(message string, retryAfter int) *AppError {
	return &AppError{Message: message, Code: "login_paused", Status: 503, Expose: true, RetryAfter: retryAfter, Kind: KindLoginPaused}
}

func ExitUnreachable(cause error) *AppError {
	return &AppError{Message: "网络出口暂时不可用，请稍后重试", Code: "exit_unreachable", Status: 502, Expose: false, Kind: KindExitUnreachable, Cause: cause}
}

func MasterKeyMissing(path string) *AppError {
	return &AppError{Message: "加密密钥不存在：" + path, Code: "master_key_missing", Status: 500, Kind: KindMasterKeyMissing}
}

func MasterKeyInvalid(path string, detail string) *AppError {
	return &AppError{Message: fmt.Sprintf("加密密钥内容非法（%s）：%s", detail, path), Code: "master_key_invalid", Status: 500, Kind: KindMasterKeyInvalid}
}

const defaultDecryptMessage = "本地保存的密码无法解密（加密密钥不匹配或数据损坏）"

func SecretDecrypt(message string, cause error) *AppError {
	if message == "" {
		message = defaultDecryptMessage
	}
	return &AppError{Message: message, Code: "secret_decrypt_failed", Status: 500, Expose: true, Kind: KindSecretDecrypt, Cause: cause}
}

func ConfigErr(message string) *AppError {
	return &AppError{Message: message, Code: "config_invalid", Status: 500, Kind: KindConfig}
}

func Upstream(message string) *AppError {
	return &AppError{Message: message, Code: "upstream_failed", Status: 502, Expose: true, Kind: KindUpstream}
}

func Unauthorized() *AppError {
	return &AppError{Message: "未登录", Code: "unauthorized", Status: 401, Expose: true, Kind: KindUnauthorized}
}

var friendly = map[string]string{
	"master_key_missing":    "服务端加密密钥缺失，请按启动日志里的说明恢复 master.key 后重启",
	"master_key_invalid":    "服务端加密密钥内容非法，请查看启动日志",
	"secret_decrypt_failed": "本地保存的密码无法解密，请在「编辑账号」里重新提交一次密码",
	"config_invalid":        "服务端配置有误，请查看启动日志",
}

// FriendlyMessage mirrors errors.friendly_message.
func FriendlyMessage(e *AppError) string {
	if e.Expose {
		return e.Message
	}
	if m, ok := friendly[e.Code]; ok {
		return m
	}
	return "服务端内部错误"
}

// AsApp extracts the outermost *AppError (no unwrapping into causes).
func AsApp(err error) (*AppError, bool) {
	e, ok := err.(*AppError)
	return e, ok
}

// IsKind reports whether err itself is an AppError of the given kind.
func IsKind(err error, kind ErrKind) bool {
	e, ok := err.(*AppError)
	return ok && e.Kind == kind
}

// CasIpFrozenError mirrors csu.cas.CasIpFrozenError (not an AppError).
type CasIpFrozenError struct{ Msg string }

func (e *CasIpFrozenError) Error() string { return e.Msg }

// ZhxgError mirrors csu.zhxg.ZhxgError.
type ZhxgError struct{ Msg string }

func (e *ZhxgError) Error() string { return e.Msg }

// captchaRejected mirrors cas._CaptchaRejected.
type captchaRejected struct{ Msg string }

func (e *captchaRejected) Error() string { return e.Msg }

// RequestError mirrors requests.RequestException; Connection marks
// requests.exceptions.ConnectionError (proxy/connect failures).
type RequestError struct {
	Msg        string
	Connection bool
	Cause      error
}

func (e *RequestError) Error() string { return e.Msg }
func (e *RequestError) Unwrap() error { return e.Cause }

// RuntimeError is a plain failure whose message is shown (Python RuntimeError).
func RuntimeError(format string, args ...any) error {
	if len(args) == 0 {
		return errors.New(format)
	}
	return fmt.Errorf(format, args...)
}

// causeOf mirrors `error.__cause__ or error`.
func causeOf(err error) error {
	if e, ok := err.(*AppError); ok && e.Cause != nil {
		return e.Cause
	}
	return err
}
