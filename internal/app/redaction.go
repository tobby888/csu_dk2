package app

import (
	"regexp"
	"strings"

	"github.com/tobby888/csu_dk2/internal/pyjson"
)

const (
	secretKeys   = `CASTGC|JSESSIONID|authorization|token|password|passwd|pwd|cookies?|secret|casual`
	quotableKeys = `(?:` + secretKeys + `|set-cookie)`
	detailLimit  = 160
)

// The Python pattern uses a look-behind `(?<=[?&])` for query parameters;
// RE2 has none, so that alternative captures its leading [?&] in group 1 and
// the replacement keeps it.
var secretInText = regexp.MustCompile(`(?i)` +
	`eyJ[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}` +
	`|[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{10,}` +
	`|v1\.[A-Za-z0-9+/=_\-.]{8,}` +
	`|bearer\s+[A-Za-z0-9._\-]+` +
	`|["']?` + quotableKeys + `["']?\s*[=:]\s*"(?:[^"\\]|\\.)*"` +
	`|["']?` + quotableKeys + `["']?\s*[=:]\s*'(?:[^'\\]|\\.)*'` +
	`|["']?(?:set-cookie|castgc|jsessionid|cookies?|authorization)["']?\s*[=:]\s*[^,，。)\n]+` +
	`|["']?(?:` + secretKeys + `)["']?\s*[=:]\s*["']?[^\s"'&,，。;；)\n]+` +
	`|([?&])[A-Za-z0-9_]+=[^\s&,，。;；]+`)

// ScrubDetail mirrors redaction.scrub_detail.
func ScrubDetail(detail string) string {
	out := secretInText.ReplaceAllStringFunc(detail, func(match string) string {
		if (strings.HasPrefix(match, "?") || strings.HasPrefix(match, "&")) && strings.Contains(match, "=") {
			sub := secretInText.FindStringSubmatch(match)
			if sub != nil && sub[1] != "" {
				return match[:1] + "***"
			}
		}
		return "***"
	})
	return pyjson.Slice(out, detailLimit)
}

// ScrubOptional mirrors redaction.scrub_optional (nil and "" pass through).
func ScrubOptional(detail *string) *string {
	if detail == nil || *detail == "" {
		return detail
	}
	s := ScrubDetail(*detail)
	return &s
}
