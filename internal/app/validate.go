package app

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

// pySpace approximates Python's Unicode \s.
const pySpace = `[\t\n\v\f\r \x{1c}-\x{1f}\x{85}\x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}]`

var (
	hmRE     = regexp.MustCompile(`^(\p{Nd}{1,2}):(\p{Nd}{2})$`)
	windowRE = regexp.MustCompile(`^` + pySpace + `*(\p{Nd}{1,2}:\p{Nd}{2})` + pySpace + `*[-–~至]` + pySpace + `*(\p{Nd}{1,2}:\p{Nd}{2})` + pySpace + `*$`)
)

// pyStrip mirrors str.strip() (Unicode whitespace).
func pyStrip(s string) string {
	return strings.TrimFunc(s, isPySpace)
}

func isPySpace(r rune) bool {
	switch {
	case r == ' ' || (r >= '\t' && r <= '\r') || (r >= 0x1c && r <= 0x1f) || r == 0x85:
		return true
	}
	return unicode.Is(unicode.Z, r) && r != 0x200b
}

// pyInt converts a run of Unicode decimal digits like Python int().
func pyInt(s string) int {
	n := 0
	for _, r := range s {
		n = n*10 + digitValue(r)
	}
	return n
}

func digitValue(r rune) int {
	if r >= '0' && r <= '9' {
		return int(r - '0')
	}
	start := r
	for unicode.IsDigit(start - 1) {
		start--
	}
	return int(r-start) % 10
}

func pyReprStr(s string) string { return pyjson.ReprString(s) }

// ParseHM mirrors validate.parse_hm. text is the raw value (repr'd in errors).
func ParseHM(text any) (int, int, error) {
	var raw string
	if pyjson.Truthy(text) {
		raw = pyStrip(pyjson.Str(text))
	}
	m := hmRE.FindStringSubmatch(raw)
	if m == nil {
		return 0, 0, InvalidTime(fmt.Sprintf("时间格式必须是 HH:mm，收到 %s", pyjson.Repr(text)))
	}
	hours, minutes := pyInt(m[1]), pyInt(m[2])
	if hours > 23 {
		return 0, 0, InvalidTime(fmt.Sprintf("小时必须在 00–23 之间，收到 %s", raw))
	}
	if minutes > 59 {
		return 0, 0, InvalidTime(fmt.Sprintf("分钟必须在 00–59 之间，收到 %s", raw))
	}
	return hours, minutes, nil
}

// ToMinutes mirrors validate.to_minutes.
func ToMinutes(text any) (int, error) {
	h, m, err := ParseHM(text)
	if err != nil {
		return 0, err
	}
	return h*60 + m, nil
}

func mustMinutes(text string) int {
	v, _ := ToMinutes(text)
	return v
}

// ParseWindow mirrors validate.parse_window; ok=false means None.
func ParseWindow(text any) (string, string, bool) {
	raw := ""
	if pyjson.Truthy(text) {
		raw = pyjson.Str(text)
	}
	m := windowRE.FindStringSubmatch(raw)
	if m == nil {
		return "", "", false
	}
	sh, sm, err := ParseHM(m[1])
	if err != nil {
		return "", "", false
	}
	eh, em, err := ParseHM(m[2])
	if err != nil {
		return "", "", false
	}
	return fmt.Sprintf("%02d:%02d", sh, sm), fmt.Sprintf("%02d:%02d", eh, em), true
}

// WindowFields is the subset of an account the window helpers look at.
// Empty strings stand for None.
type WindowFields struct {
	CheckinStart string
	CheckinEnd   string
	NotBefore    string
}

// AccountCheckinWindow mirrors validate.account_checkin_window.
func AccountCheckinWindow(a WindowFields) (string, string, bool) {
	if a.CheckinStart == "" || a.CheckinEnd == "" {
		return "", "", false
	}
	return ParseWindow(a.CheckinStart + "-" + a.CheckinEnd)
}

// BeforeAccountStart mirrors validate.before_account_start.
func BeforeAccountStart(a WindowFields, hm string) bool {
	if a.NotBefore == "" {
		return false
	}
	cur, err := ToMinutes(hm)
	if err != nil {
		return false
	}
	nb, err := ToMinutes(a.NotBefore)
	if err != nil {
		return false
	}
	return cur < nb
}

// AccountWindowState mirrors validate.account_window_state.
func AccountWindowState(a WindowFields, hm string, checkinStart string) string {
	current := mustMinutes(hm)
	if s, e, ok := AccountCheckinWindow(a); ok {
		start, end := mustMinutes(s), mustMinutes(e)
		if start <= end {
			if current > end {
				return "after"
			}
			if current < start {
				return "before"
			}
		} else if end < current && current < start {
			return "before"
		}
	}
	if current < mustMinutes(checkinStart) || BeforeAccountStart(a, hm) {
		return "before"
	}
	return "inside"
}

// NotBeforeError mirrors validate.not_before_error.
func NotBeforeError(a WindowFields) string {
	ws, we, ok := AccountCheckinWindow(a)
	if !ok || a.NotBefore == "" {
		return ""
	}
	start, end := mustMinutes(ws), mustMinutes(we)
	t, err := ToMinutes(a.NotBefore)
	if err != nil {
		return "请重新设置打卡时间"
	}
	if (start < end && t < start) || (start > end && end < t && t < start) {
		return "不能早于学校打卡开始时间 " + ws
	}
	if start < end && t > end {
		return "不能晚于学校打卡结束时间 " + we
	}
	return ""
}
