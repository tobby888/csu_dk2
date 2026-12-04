package app

import (
	"strings"
	"testing"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

// Ports of test/test_des.py, test/test_time_and_validate.py and the
// pure-function parts of test/test_scrub.py from the Python project.

const desKey = "AbCdEf12GhIjKl34"

func mustDes(t *testing.T, payload any, key string) string {
	t.Helper()
	out, err := DesEncrypt(payload, key)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDesMatchesSchoolFrontend(t *testing.T) {
	if got := mustDes(t, pyjson.O("paramsData", pyjson.O("dklb", "PA")), desKey); got !=
		"e916c32361d768b4419e6210fb78f37c8ede7a4ae0044cb07885c83c2e235d5e" {
		t.Fatalf("ascii: %s", got)
	}
	payload := pyjson.O("jd", 112.936833, "wd", 28.157238, "dkbc", "校内住宿打卡", "dkdz", "升华8栋")
	want := "b2d338abd6d415e401d7534aafe8d8988ce328368780f0a1fde99a39df036ce1" +
		"9e81bf8953ca23f042b54c447d6a889b747d9e46c8d30a15e2854be503d1981" +
		"070c4300b2f54259ec9324f9a46bc76375bdc6ec152d5c8c6"
	if got := mustDes(t, payload, desKey); got != want {
		t.Fatalf("chinese: %s", got)
	}
	if mustDes(t, pyjson.O("a", int64(1)), "12345678zzzzzzzz") != mustDes(t, pyjson.O("a", int64(1)), "12345678") {
		t.Fatal("key should only use the first 8 bytes")
	}
	if v := GenerateCasual(16); len(v) != 16 || strings.Trim(v, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789") != "" {
		t.Fatalf("casual: %q", v)
	}
}

func TestParseHMStrict(t *testing.T) {
	for text, want := range map[string][2]int{"20:00": {20, 0}, "7:05": {7, 5}} {
		h, m, err := ParseHM(text)
		if err != nil || h != want[0] || m != want[1] {
			t.Fatalf("%s: %d %d %v", text, h, m, err)
		}
	}
	for _, bad := range []string{"99:00", "25:00", "20:60", "24:00", "20", "abc", "", "  ", "20:0"} {
		if _, _, err := ParseHM(bad); !IsKind(err, KindInvalidTime) {
			t.Fatalf("%q should be rejected, got %v", bad, err)
		}
	}
}

func TestParseWindowSchoolFormat(t *testing.T) {
	cases := map[string][2]string{
		"20:00-23:30":    {"20:00", "23:30"},
		" 5:00 ~ 23:30 ": {"05:00", "23:30"},
		"05:00至23:30":    {"05:00", "23:30"},
	}
	for text, want := range cases {
		s, e, ok := ParseWindow(text)
		if !ok || s != want[0] || e != want[1] {
			t.Fatalf("%q: %s %s %v", text, s, e, ok)
		}
	}
	for _, bad := range []any{nil, "", "20:00", "20:00-", "25:00-26:00", "abc", "20:00-23:30,"} {
		if _, _, ok := ParseWindow(bad); ok {
			t.Fatalf("%v should be rejected", bad)
		}
	}
}

func TestRedactHidesCredentialsKeepsCounters(t *testing.T) {
	out := Redact(pyjson.O(
		"password", "p", "code", "123456", "dev_code", "123456", "code_hash", "abc",
		"casual", "AbCdEf12GhIjKl34", "token", "jwt", "cookies", "[{}]", "email", "a@b.c",
		"csu_username_tail", "2034", "codes", int64(3), "sessions", int64(0), "status", "success",
	))
	for _, key := range []string{"password", "code", "dev_code", "code_hash", "casual", "token", "cookies", "email"} {
		if out.Get(key) != "***" {
			t.Fatalf("%s not redacted: %v", key, out.Get(key))
		}
	}
	if out.Get("codes") != int64(3) || out.Get("csu_username_tail") != "2034" || out.Get("status") != "success" {
		t.Fatalf("counters changed: %v", out)
	}
	out = Redact(pyjson.O("note", "v1.aaa.bbb", "key", "re_abcdefgh"))
	if out.Get("note") != "***" || out.Get("key") != "***" {
		t.Fatalf("ciphertext-like values: %v", out)
	}
}

func TestScrubDetailRemovesSecrets(t *testing.T) {
	secret := "token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefgh " +
		"CASTGC=TGT-1234567890-abcdef " +
		"https://ca.csu.edu.cn/authserver/login?ticket=ST-123456-abcdef"
	out := ScrubDetail("提交失败：" + secret)
	for _, leak := range []string{"eyJhbGciOiJIUzI1NiJ9", "TGT-1234567890-abcdef", "ST-123456-abcdef"} {
		if strings.Contains(out, leak) {
			t.Fatalf("leak %q in %q", leak, out)
		}
	}
	if !strings.HasPrefix(out, "提交失败") {
		t.Fatalf("prefix lost: %q", out)
	}
	if got := ScrubDetail(`认证失败 {"pwd": "密码错误"}`); strings.Contains(got, "密码错误") || !strings.Contains(got, "***") {
		t.Fatalf("json secret: %q", got)
	}
}

func TestSecretRoundTrip(t *testing.T) {
	t.Setenv("CSU_DK_ENV_FILE", t.TempDir()+"/none.env")
	t.Setenv("CSU_DK_DATA_DIR", t.TempDir())
	if err := Bootstrap(); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureMasterKey(); err != nil {
		t.Fatal(err)
	}
	enc, err := EncryptSecret("密码 pw")
	if err != nil || !strings.HasPrefix(enc, "v1.") || strings.Count(enc, ".") != 2 {
		t.Fatalf("encrypt: %q %v", enc, err)
	}
	plain, err := DecryptSecret(enc)
	if err != nil || plain != "密码 pw" {
		t.Fatalf("decrypt: %q %v", plain, err)
	}
	if _, err := DecryptSecret(enc[:len(enc)-4] + "AAAA"); !IsKind(err, KindSecretDecrypt) {
		t.Fatalf("tampered ciphertext should fail with SecretDecrypt, got %v", err)
	}
}

func TestPyJSONDumpsMatchesPython(t *testing.T) {
	obj := pyjson.O("a", 1.0, "b", "中文", "c", nil, "d", []any{true, int64(2)}, "e", 1e-7)
	if got := pyjson.Dumps(obj, pyjson.Default, false); got != `{"a": 1.0, "b": "中文", "c": null, "d": [true, 2], "e": 1e-07}` {
		t.Fatalf("default: %s", got)
	}
	if got := pyjson.Dumps(obj, pyjson.Compact, true); got != `{"a":1.0,"b":"\u4e2d\u6587","c":null,"d":[true,2],"e":1e-07}` {
		t.Fatalf("compact ascii: %s", got)
	}
}

func TestSlidingWindowLimits(t *testing.T) {
	w := NewSlidingWindow(60_000, 2)
	if !w.Take("k").OK || !w.Take("k").OK {
		t.Fatal("first two takes should pass")
	}
	v := w.Take("k")
	if v.OK || v.RetryAfterSec < 1 || v.RetryAfterSec > 60 {
		t.Fatalf("third take: %+v", v)
	}
	if !w.Take("other").OK {
		t.Fatal("keys are independent")
	}
}
