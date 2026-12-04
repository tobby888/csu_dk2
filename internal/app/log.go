package app

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

// Keys whose values are kept even if they look sensitive.
var safeKeys = map[string]bool{
	"event": true, "t": true, "level": true, "ms": true, "count": true, "status": true, "reason": true,
	"accounts": true, "flagged": true, "codes": true, "sessions": true, "records": true, "paths": true,
	"key_exists": true, "key_created": true, "account_id": true, "csu_username_tail": true, "message": true,
}

var (
	sensitiveKey   = regexp.MustCompile(`(?i)pass|pwd|secret|token|cookie|castgc|authorization|email|code|casual`)
	sensitiveValue = regexp.MustCompile(`^v1\.|^re_`)
	emailInText    = regexp.MustCompile("[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}")
)

func scrubValue(value any, depth int) any {
	switch t := value.(type) {
	case string:
		if sensitiveValue.MatchString(t) {
			return "***"
		}
		return ScrubDetail(emailInText.ReplaceAllString(t, "***"))
	case *string:
		if t == nil {
			return nil
		}
		return scrubValue(*t, depth)
	case *pyjson.Object:
		if depth > 3 {
			return "[deep]"
		}
		out := pyjson.NewObject()
		for _, k := range t.Keys {
			if !safeKeys[k] && sensitiveKey.MatchString(k) {
				out.Set(k, "***")
			} else {
				out.Set(k, scrubValue(t.M[k], depth+1))
			}
		}
		return out
	case []string:
		list := []any{}
		for i, item := range t {
			if i >= 20 {
				break
			}
			list = append(list, scrubValue(item, depth+1))
		}
		return list
	case []any:
		list := []any{}
		for i, item := range t {
			if i >= 20 {
				break
			}
			list = append(list, scrubValue(item, depth+1))
		}
		return list
	}
	return value
}

// Redact mirrors log.redact.
func Redact(fields *pyjson.Object) *pyjson.Object {
	out := pyjson.NewObject()
	for _, k := range fields.Keys {
		if !safeKeys[k] && sensitiveKey.MatchString(k) {
			out.Set(k, "***")
		} else {
			out.Set(k, scrubValue(fields.M[k], 0))
		}
	}
	return out
}

// EventEntry is one persisted log line (shown in the admin panel).
type EventEntry struct {
	T      string
	Local  string
	Level  string
	Event  string
	Fields string // JSON of the redacted fields
}

var (
	stdoutMu sync.Mutex
	logSink  = make(chan EventEntry, 8192)
)

func writeStdout(line string) {
	stdoutMu.Lock()
	fmt.Fprintln(os.Stdout, line)
	stdoutMu.Unlock()
}

func utcStamp(now time.Time) string {
	now = now.UTC()
	if now.Nanosecond()/1000 == 0 {
		return now.Format("2006-01-02T15:04:05") + "Z"
	}
	return now.Format("2006-01-02T15:04:05.000000") + "Z"
}

func enqueueEvent(entry EventEntry) {
	select {
	case logSink <- entry:
	default: // never block business code on the admin log
	}
}

// LogEvent mirrors log.log_event(event, level=..., **fields); kv are
// alternating key/value pairs in keyword order.
func LogEvent(event, level string, kv ...any) {
	fields := pyjson.NewObject()
	for i := 0; i+1 < len(kv); i += 2 {
		fields.Set(kv[i].(string), kv[i+1])
	}
	redacted := Redact(fields)
	line := redacted.Copy()
	line.Set("event", scrubValue(event, 0))
	line.Set("level", level)
	now := nowFunc()
	line.Set("t", utcStamp(now))
	writeStdout(pyjson.Dumps(line, pyjson.Default, false))
	local := ""
	if Cfg != nil {
		local = ToLocalISO(LocalNow(Cfg.TZ))
	}
	enqueueEvent(EventEntry{T: utcStamp(now), Local: local, Level: level, Event: event,
		Fields: pyjson.Dumps(redacted, pyjson.Compact, false)})
}

func logInfo(event string, kv ...any)    { LogEvent(event, "info", kv...) }
func logWarning(event string, kv ...any) { LogEvent(event, "warning", kv...) }
func logError(event string, kv ...any)   { LogEvent(event, "error", kv...) }

// EnabledChangeSource values: "ui", "api", "auth_failed".
func logAccountEnabledChanged(userID, accountID int64, username string, enabled bool, source string) {
	tail := ""
	if username != "" {
		tail = pyjson.Tail(username, 4)
	}
	logInfo("account.enabled_changed", "account_id", accountID, "user_id", userID,
		"csu_username_tail", tail, "enabled", enabled, "source", source)
}

// consolef mirrors print(..., flush=True) and keeps a copy for the admin log.
func consolef(format string, args ...any) {
	msg := format
	if len(args) > 0 {
		msg = fmt.Sprintf(format, args...)
	}
	writeStdout(msg)
	local := ""
	if Cfg != nil {
		local = ToLocalISO(LocalNow(Cfg.TZ))
	}
	enqueueEvent(EventEntry{T: utcStamp(nowFunc()), Local: local, Level: "console", Event: "console",
		Fields: pyjson.Dumps(pyjson.O("message", secretInText.ReplaceAllString(emailInText.ReplaceAllString(strings.TrimSpace(msg), "***"), "***")), pyjson.Compact, false)})
}

// warnBlock mirrors log.warn_block.
func warnBlock(lines []string) {
	consolef("%s", "\n"+strings.Join(lines, "\n")+"\n")
}
