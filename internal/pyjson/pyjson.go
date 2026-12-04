// Package pyjson reproduces the parts of Python's json / repr behaviour the
// original service relied on: ordered objects, json.dumps formatting,
// str()/repr() of decoded JSON values and Python truthiness.
package pyjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Object is a JSON object that keeps key insertion order (like a Python dict).
type Object struct {
	Keys []string
	M    map[string]any
}

// NewObject creates an empty ordered object.
func NewObject() *Object { return &Object{M: map[string]any{}} }

// O builds an ordered object from alternating key/value pairs.
func O(kv ...any) *Object {
	o := NewObject()
	for i := 0; i+1 < len(kv); i += 2 {
		o.Set(kv[i].(string), kv[i+1])
	}
	return o
}

// Set inserts or replaces a key (replacement keeps the original position).
func (o *Object) Set(key string, value any) *Object {
	if _, ok := o.M[key]; !ok {
		o.Keys = append(o.Keys, key)
	}
	o.M[key] = value
	return o
}

// SetDefault mirrors dict.setdefault.
func (o *Object) SetDefault(key string, value any) any {
	if v, ok := o.M[key]; ok {
		return v
	}
	o.Set(key, value)
	return value
}

// Get mirrors dict.get (nil when missing).
func (o *Object) Get(key string) any {
	if o == nil {
		return nil
	}
	return o.M[key]
}

// Has reports whether the key exists.
func (o *Object) Has(key string) bool {
	if o == nil {
		return false
	}
	_, ok := o.M[key]
	return ok
}

// Delete removes a key.
func (o *Object) Delete(key string) {
	if o == nil {
		return
	}
	if _, ok := o.M[key]; !ok {
		return
	}
	delete(o.M, key)
	for i, k := range o.Keys {
		if k == key {
			o.Keys = append(o.Keys[:i], o.Keys[i+1:]...)
			break
		}
	}
}

// Len returns the number of keys.
func (o *Object) Len() int {
	if o == nil {
		return 0
	}
	return len(o.Keys)
}

// Copy makes a shallow copy.
func (o *Object) Copy() *Object {
	c := NewObject()
	if o == nil {
		return c
	}
	for _, k := range o.Keys {
		c.Set(k, o.M[k])
	}
	return c
}

// MarshalJSON renders compactly with non-ASCII kept (FastAPI style).
func (o *Object) MarshalJSON() ([]byte, error) {
	return []byte(Dumps(o, Compact, false)), nil
}

// Number keeps the literal text of a JSON number.
type Number string

// IsFloat reports whether Python would decode the literal as float.
func (n Number) IsFloat() bool { return strings.ContainsAny(string(n), ".eE") }

// Float returns the numeric value.
func (n Number) Float() float64 {
	f, _ := strconv.ParseFloat(string(n), 64)
	return f
}

// Decode parses JSON into ordered values: nil, bool, Number, string, []any, *Object.
func Decode(data []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := decodeValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("Extra data")
	}
	return v, nil
}

func decodeValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			o := NewObject()
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := kt.(string)
				if !ok {
					return nil, errors.New("invalid object key")
				}
				v, err := decodeValue(dec)
				if err != nil {
					return nil, err
				}
				o.Set(key, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return o, nil
		case '[':
			list := []any{}
			for dec.More() {
				v, err := decodeValue(dec)
				if err != nil {
					return nil, err
				}
				list = append(list, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return list, nil
		}
		return nil, errors.New("unexpected delimiter")
	case json.Number:
		return Number(t), nil
	default:
		return t, nil
	}
}

// Truthy mirrors Python truthiness for decoded JSON / simple Go values.
func Truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case Number:
		return t.Float() != 0
	case int:
		return t != 0
	case int64:
		return t != 0
	case float64:
		return t != 0
	case []any:
		return len(t) > 0
	case *Object:
		return t != nil && len(t.Keys) > 0
	}
	return true
}

// Or mirrors Python's `a or b`.
func Or(a, b any) any {
	if Truthy(a) {
		return a
	}
	return b
}

// AsObject returns the value as *Object (nil when it is not a dict).
func AsObject(v any) *Object {
	o, _ := v.(*Object)
	return o
}

// ObjOrEmpty mirrors `value or {}` for dict-typed values.
func ObjOrEmpty(v any) *Object {
	if o, ok := v.(*Object); ok && o != nil && o.Len() > 0 {
		return o
	}
	return NewObject()
}

// Str mirrors Python str().
func Str(v any) string {
	switch t := v.(type) {
	case nil:
		return "None"
	case bool:
		if t {
			return "True"
		}
		return "False"
	case string:
		return t
	case Number:
		return numRepr(t)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		return FloatRepr(t)
	}
	return Repr(v)
}

// StrOr mirrors `str(v or default)`.
func StrOr(v any, def string) string {
	if Truthy(v) {
		return Str(v)
	}
	return def
}

// Repr mirrors Python repr() for JSON-like values.
func Repr(v any) string {
	switch t := v.(type) {
	case string:
		return ReprString(t)
	case []any:
		parts := make([]string, len(t))
		for i, item := range t {
			parts[i] = Repr(item)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case *Object:
		if t == nil {
			return "{}"
		}
		parts := make([]string, len(t.Keys))
		for i, k := range t.Keys {
			parts[i] = ReprString(k) + ": " + Repr(t.M[k])
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	return Str(v)
}

// ReprString mirrors Python's repr() of str.
func ReprString(s string) string {
	quote := byte('\'')
	if strings.Contains(s, "'") && !strings.Contains(s, "\"") {
		quote = '"'
	}
	var b strings.Builder
	b.WriteByte(quote)
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == rune(quote):
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r < 0x7f:
			b.WriteRune(r)
		case !unicode.IsPrint(r):
			switch {
			case r <= 0xff:
				fmt.Fprintf(&b, `\x%02x`, r)
			case r <= 0xffff:
				fmt.Fprintf(&b, `\u%04x`, r)
			default:
				fmt.Fprintf(&b, `\U%08x`, r)
			}
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte(quote)
	return b.String()
}

func numRepr(n Number) string {
	if !n.IsFloat() {
		s := string(n)
		if s == "-0" {
			return "0"
		}
		return s
	}
	return FloatRepr(n.Float())
}

// FloatRepr mirrors Python float.__repr__.
func FloatRepr(f float64) string {
	switch {
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	case math.IsNaN(f):
		return "nan"
	}
	e := strconv.FormatFloat(f, 'e', -1, 64) // e.g. -1.2345e+02
	neg := strings.HasPrefix(e, "-")
	if neg {
		e = e[1:]
	}
	mant, expText, _ := strings.Cut(e, "e")
	exp, _ := strconv.Atoi(expText)
	digits := strings.Replace(mant, ".", "", 1)
	var out string
	if exp < -4 || exp >= 16 {
		m := digits[:1]
		if len(digits) > 1 {
			m += "." + digits[1:]
		}
		sign := "+"
		if exp < 0 {
			sign = "-"
			exp = -exp
		}
		out = fmt.Sprintf("%se%s%02d", m, sign, exp)
	} else if exp < 0 {
		out = "0." + strings.Repeat("0", -exp-1) + digits
	} else {
		if len(digits) <= exp+1 {
			out = digits + strings.Repeat("0", exp+1-len(digits)) + ".0"
		} else {
			out = digits[:exp+1] + "." + digits[exp+1:]
		}
	}
	if neg {
		out = "-" + out
	}
	return out
}

// Separator styles for Dumps.
type Style int

const (
	// Default is json.dumps default: ", " and ": ".
	Default Style = iota
	// Compact is separators=(",", ":").
	Compact
)

// Dumps mirrors json.dumps(value, ensure_ascii=ascii, separators=style).
func Dumps(v any, style Style, ascii bool) string {
	var b strings.Builder
	dump(&b, v, style, ascii)
	return b.String()
}

func dump(b *strings.Builder, v any, style Style, ascii bool) {
	item, kv := ", ", ": "
	if style == Compact {
		item, kv = ",", ":"
	}
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		writeString(b, t, ascii)
	case Number:
		b.WriteString(numRepr(t))
	case int:
		b.WriteString(strconv.Itoa(t))
	case int64:
		b.WriteString(strconv.FormatInt(t, 10))
	case float64:
		b.WriteString(FloatRepr(t))
	case *float64:
		if t == nil {
			b.WriteString("null")
		} else {
			b.WriteString(FloatRepr(*t))
		}
	case *string:
		if t == nil {
			b.WriteString("null")
		} else {
			writeString(b, *t, ascii)
		}
	case *int64:
		if t == nil {
			b.WriteString("null")
		} else {
			b.WriteString(strconv.FormatInt(*t, 10))
		}
	case []any:
		b.WriteByte('[')
		for i, x := range t {
			if i > 0 {
				b.WriteString(item)
			}
			dump(b, x, style, ascii)
		}
		b.WriteByte(']')
	case []*Object:
		b.WriteByte('[')
		for i, x := range t {
			if i > 0 {
				b.WriteString(item)
			}
			dump(b, x, style, ascii)
		}
		b.WriteByte(']')
	case []string:
		b.WriteByte('[')
		for i, x := range t {
			if i > 0 {
				b.WriteString(item)
			}
			writeString(b, x, ascii)
		}
		b.WriteByte(']')
	case *Object:
		b.WriteByte('{')
		if t != nil {
			for i, k := range t.Keys {
				if i > 0 {
					b.WriteString(item)
				}
				writeString(b, k, ascii)
				b.WriteString(kv)
				dump(b, t.M[k], style, ascii)
			}
		}
		b.WriteByte('}')
	default:
		raw, err := json.Marshal(t)
		if err != nil {
			writeString(b, fmt.Sprint(t), ascii)
			return
		}
		b.Write(raw)
	}
}

func writeString(b *strings.Builder, s string, ascii bool) {
	b.WriteByte('"')
	for len(s) > 0 {
		r, size := utf8.DecodeRuneInString(s)
		s = s[size:]
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			switch {
			case r < 0x20:
				fmt.Fprintf(b, `\u%04x`, r)
			case ascii && r > 0x7f:
				if r > 0xffff {
					r -= 0x10000
					fmt.Fprintf(b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
				} else {
					fmt.Fprintf(b, `\u%04x`, r)
				}
			default:
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// Slice mirrors Python's s[:n] on str (rune based).
func Slice(s string, n int) string {
	if n <= 0 {
		return ""
	}
	count := 0
	for i := range s {
		if count == n {
			return s[:i]
		}
		count++
	}
	return s
}

// Tail mirrors Python's s[-n:] on str.
func Tail(s string, n int) string {
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[len(runes)-n:])
}

// Len returns the Python len() of a str.
func Len(s string) int { return utf8.RuneCountInString(s) }
