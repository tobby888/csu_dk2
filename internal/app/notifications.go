package app

import (
	"fmt"
	"time"
)

const (
	maxNoticeAttempts  = 3
	noticeRetrySeconds = 300
)

// SendCredentialNotice mirrors notifications.send_credential_notice.
func SendCredentialNotice(accountID int64) {
	unlock := lockFor(fmt.Sprintf("notice:%d", accountID))
	defer unlock()
	q := DB.Q()
	task := q.GetCredentialNotice(accountID)
	if task == nil {
		return
	}
	target := q.GetAccountNotificationTarget(accountID)
	if target == nil || target.AuthError != AuthBadCredentials {
		q.DeleteCredentialNotice(accountID)
		return
	}
	now := LocalNow(Cfg.TZ)
	if task.Attempts >= maxNoticeAttempts || task.NextAt > ToLocalISO(now) {
		return
	}
	// 先记录尝试，进程重启后也受次数上限约束。
	q.AttemptCredentialNotice(accountID, ToLocalISO(now.Add(noticeRetrySeconds*time.Second)))
	result, err := SendCredentialInvalidNotice(target.Email, target.CsuUsername)
	if err != nil {
		logWarning("account.credential_invalid_notify_failed", "account_id", accountID,
			"attempt", task.Attempts+1, "error", ScrubDetail(err.Error()))
		return
	}
	if result.Sent {
		q.DeleteCredentialNotice(accountID)
	}
	logInfo("account.credential_invalid_notified", "account_id", accountID, "sent", result.Sent, "attempt", task.Attempts+1)
}

// RetryCredentialNotices mirrors notifications.retry_credential_notices.
func RetryCredentialNotices(limit int) {
	now := ToLocalISO(LocalNow(Cfg.TZ))
	for _, task := range DB.Q().DueCredentialNotices(now, maxNoticeAttempts, limit) {
		func() {
			unlock := lockFor(fmt.Sprintf("account:%d", task.AccountID))
			defer unlock()
			SendCredentialNotice(task.AccountID)
		}()
	}
}

// resetNotBefore mirrors notifications.reset_not_before; it must run inside
// the same transaction as the window update. fields is modified in place.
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
	q.QueueScheduleNotice(account.ID, sv(account.NotBefore), updated.CheckinStart, updated.CheckinEnd)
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

// RetryScheduleNotices mirrors notifications.retry_schedule_notices.
func RetryScheduleNotices(limit int) {
	if !MailerEnabled() {
		return
	}
	now := LocalNow(Cfg.TZ)
	for _, pending := range DB.Q().DueScheduleNotices(ToLocalISO(now), maxNoticeAttempts, limit) {
		accountID := pending.AccountID
		func() {
			unlock := lockFor(fmt.Sprintf("account:%d", accountID))
			defer unlock()
			q := DB.Q()
			task := q.GetScheduleNotice(accountID)
			if task == nil {
				return
			}
			if task.Attempts >= maxNoticeAttempts {
				discardScheduleNotice(accountID)
				return
			}
			if task.NextAt > ToLocalISO(now) {
				return
			}
			target := q.GetAccountNotificationTarget(accountID)
			if target == nil {
				q.DeleteScheduleNotice(accountID)
				return
			}
			q.AttemptScheduleNotice(accountID, ToLocalISO(now.Add(noticeRetrySeconds*time.Second)))
			result, err := SendScheduleResetNotice(target.Email, target.CsuUsername, task.NotBefore, task.CheckinStart, task.CheckinEnd)
			if err != nil {
				logWarning("account.schedule_notify_failed", "account_id", accountID,
					"attempt", task.Attempts+1, "error", ScrubDetail(err.Error()))
				if task.Attempts+1 >= maxNoticeAttempts {
					discardScheduleNotice(accountID)
				}
				return
			}
			if result.Sent {
				q.DeleteScheduleNotice(accountID)
			} else if task.Attempts+1 >= maxNoticeAttempts {
				discardScheduleNotice(accountID)
			}
			logInfo("account.schedule_notified", "account_id", accountID, "sent", result.Sent, "attempt", task.Attempts+1)
		}()
	}
}

func discardScheduleNotice(accountID int64) {
	DB.Q().DeleteScheduleNotice(accountID)
	logWarning("account.schedule_notify_abandoned", "account_id", accountID, "attempt", maxNoticeAttempts)
}
