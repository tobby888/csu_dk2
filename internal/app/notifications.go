package app

// The Python version emailed users when a saved password stopped working or
// when a school window change invalidated their "not before" time. The Go
// port has no email: both situations are visible on the dashboard (account
// status / cleared "不早于") and in the admin event log instead.

// resetNotBefore mirrors notifications.reset_not_before minus the email
// queue; it must run inside the same transaction as the window update.
// fields is modified in place.
func resetNotBefore(q *Q, account *Account, fields map[string]any) bool {
	if _, ok := fields["not_before"]; ok {
		return false
	}
	_, hasStart := fields["checkin_start"]
	_, hasEnd := fields["checkin_end"]
	if !hasStart && !hasEnd {
		return false
	}
	updated := account.Window()
	if v, ok := fields["checkin_start"]; ok {
		updated.CheckinStart = anyStr(v)
	}
	if v, ok := fields["checkin_end"]; ok {
		updated.CheckinEnd = anyStr(v)
	}
	if NotBeforeError(updated) == "" {
		return false
	}
	fields["not_before"] = nil
	return true
}

// anyStr turns a field value into its string ("" for None).
func anyStr(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case *string:
		return sv(t)
	}
	return ""
}
