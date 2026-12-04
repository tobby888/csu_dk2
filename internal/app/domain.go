package app

// AuthError values (accounts.auth_error).
const (
	AuthNone           = ""
	AuthBadCredentials = "bad_credentials"
	AuthLocked         = "locked"
	AuthOther          = "other"
)

func validAuthError(kind string) bool {
	switch kind {
	case AuthNone, AuthBadCredentials, AuthLocked, AuthOther:
		return true
	}
	return false
}

// CheckinStatus values.
const (
	StatusSuccess = "success"
	StatusSkipped = "skipped" // 学校回"今日已打卡"
	StatusNoTask  = "no_task"
	StatusWaiting = "waiting"
	StatusFailed  = "failed"
)

// daySettled mirrors domain.DAY_SETTLED.
func daySettled(status string) bool {
	return status == StatusSuccess || status == StatusSkipped || status == StatusNoTask
}

// Trigger values.
const (
	TriggerSchedule = "schedule"
	TriggerManual   = "manual"
)

// CheckinResult mirrors domain.CheckinResult.
type CheckinResult struct {
	Status      string
	Message     string
	Dksj        *string
	HasDksj     bool
	PausedUntil float64
	Deferred    bool
}
