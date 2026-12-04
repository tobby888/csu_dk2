package app

import (
	"fmt"
	"math/rand/v2"
	"os"
	"runtime/debug"
	"sync"
	"time"
)

const (
	maxAttemptsPerDay      = 3
	retryIntervalMinutes   = 10
	refreshAttemptsPerTick = 3
)

var (
	leaseOwner    string
	schedulerStop chan struct{}
	schedulerWG   sync.WaitGroup
)

func leaseStaleSeconds() int {
	if s := Cfg.SchedulerInterval * 3; s > 120 {
		return s
	}
	return 120
}

func doneInWindow(a *Account, start, end time.Time) bool {
	if !daySettled(sv(a.LastStatus)) {
		return false
	}
	if sv(a.LastRunAt) == "" {
		return false
	}
	last := mustParseLocal(*a.LastRunAt)
	return !last.Before(start) && !last.After(end)
}

func dailyBounds(now time.Time) (time.Time, time.Time) {
	start := startOfDay(now).Add(time.Duration(mustMinutes(Cfg.CheckinStart)) * time.Minute)
	end := time.Date(now.Year(), now.Month(), now.Day(), 23, 59, 59, 999999000, time.UTC)
	return start, end
}

func windowBounds(now time.Time, startText, endText string) (time.Time, time.Time) {
	day := startOfDay(now)
	start := day.Add(time.Duration(mustMinutes(startText)) * time.Minute)
	end := day.Add(time.Duration(mustMinutes(endText)) * time.Minute)
	if !end.After(start) {
		end = end.Add(24 * time.Hour)
		if now.Before(start) {
			start = start.Add(-24 * time.Hour)
			end = end.Add(-24 * time.Hour)
		}
	}
	return start, end
}

func accountBounds(a *Account, now time.Time) (time.Time, time.Time) {
	if s, e, ok := AccountCheckinWindow(a.Window()); ok {
		return windowBounds(now, s, e)
	}
	return dailyBounds(now)
}

func checkinStarted(now time.Time) bool {
	return now.Hour()*60+now.Minute() >= mustMinutes(Cfg.CheckinStart)
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func ready(a *Account, now time.Time, force bool) bool {
	if IsVerifying(a.ID) {
		return false
	}
	if force {
		return true
	}
	if !checkinStarted(now) || BeforeAccountStart(a.Window(), now.Format("15:04")) {
		return false
	}
	start, end := dailyBounds(now)
	acctStart, acctEnd := accountBounds(a, now)
	if now.Before(acctStart) || now.After(acctEnd) {
		return false
	}
	if doneInWindow(a, start, end) {
		return false
	}
	start, end = maxTime(start, acctStart), minTime(end, acctEnd)
	q := DB.Q()
	attempts := q.ListRecordsInWindow(a.ID, TriggerSchedule, ToLocalISO(start), ToLocalISO(end), maxAttemptsPerDay, true)
	if len(attempts) >= maxAttemptsPerDay {
		return false
	}
	recent := q.ListRecordsInWindow(a.ID, TriggerSchedule, ToLocalISO(start), ToLocalISO(end), 1, false)
	if len(recent) > 0 && now.Sub(mustParseLocal(recent[0].RunAt)) < retryIntervalMinutes*time.Minute {
		return false
	}
	return LoginPausedUntil() == 0 || HasFreshLogin(a)
}

// BatchResult pairs an account with its result.
type BatchResult struct {
	Account *Account
	Result  CheckinResult
}

func sample[T any](items []T, k int) []T {
	shuffled := append([]T(nil), items...)
	rand.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
	return shuffled[:k]
}

// RunBatch mirrors scheduler.run_batch.
func RunBatch(trigger string, force bool, accounts []*Account) ([]BatchResult, error) {
	now := LocalNow(Cfg.TZ)
	source := accounts
	if source == nil {
		source = DB.Q().AllEnabledAccounts()
	}
	var readyList []*Account
	for _, a := range source {
		if ready(a, now, force) {
			readyList = append(readyList, a)
		}
	}
	take := len(readyList)
	if !force && Cfg.CheckinPerTick < take {
		take = Cfg.CheckinPerTick
	}
	var results []BatchResult
	for _, a := range sample(readyList, take) {
		result, err := RunCheckin(a, trigger)
		if err != nil {
			if app, ok := err.(*AppError); ok && app.Status == 404 {
				continue
			}
			return results, err
		}
		if result.Deferred {
			continue
		}
		results = append(results, BatchResult{a, result})
		if result.PausedUntil > 0 {
			continue
		}
		logInfo("checkin.batch", "account_id", a.ID, "status", result.Status, "message", ScrubDetail(result.Message))
	}
	return results, nil
}

// RunVerifications mirrors scheduler.run_verifications.
func RunVerifications() ([]BatchResult, error) {
	var results []BatchResult
	for _, task := range pendingVerifications(Cfg.CheckinPerTick) {
		a := DB.Q().GetAccountByID(task.AccountID)
		if a == nil {
			forgetVerification(task.AccountID)
			continue
		}
		result, err := ResolveVerification(a)
		if err != nil {
			if app, ok := err.(*AppError); ok && app.Status == 404 {
				continue
			}
			return results, err
		}
		if result != nil {
			results = append(results, BatchResult{a, *result})
		}
	}
	return results, nil
}

func refreshEligible(a *Account) bool {
	return a.Enabled != 0 && a.AuthError == "" && LoginPausedUntil() == 0
}

// RefreshResult pairs an account with a refresh result.
type RefreshResult struct {
	Account *Account
	Result  OpResult
}

// RefreshLogins mirrors scheduler.refresh_logins.
func RefreshLogins(accounts []*Account, limit int) ([]RefreshResult, error) {
	source := accounts
	if source == nil {
		source = DB.Q().AllEnabledAccounts()
	}
	var readyList []*Account
	for _, a := range source {
		if refreshEligible(a) && !HasFreshLogin(a) {
			readyList = append(readyList, a)
		}
	}
	if len(readyList) == 0 {
		return nil, nil
	}
	take := limit
	if len(readyList) < take {
		take = len(readyList)
	}
	var results []RefreshResult
	for _, a := range sample(readyList, take) {
		result, err := RefreshLogin(a)
		if err != nil {
			if app, ok := err.(*AppError); ok && app.Status == 404 {
				continue
			}
			return results, err
		}
		if result.Deferred {
			break
		}
		logInfo("login.refresh", "account_id", a.ID, "ok", result.OK, "message", ScrubDetail(result.Message))
		results = append(results, RefreshResult{a, result})
	}
	return results, nil
}

// Maintenance mirrors scheduler.maintenance (+ event log retention).
func Maintenance() {
	now := LocalNow(Cfg.TZ)
	if leaseOwner != "" && !holdsLease(now, true) {
		return
	}
	defer func() {
		if r := recover(); r != nil {
			consolef("[maintenance] 清理失败：%v", r)
		}
	}()
	q := DB.Q()
	codes := q.PurgeCodesOlderThan(ToLocalISO(now.Add(-24 * time.Hour)))
	sessions := q.PurgeExpiredSessions(ToLocalISO(now))
	records := q.PurgeOldRecords(ToLocalISO(now.Add(-time.Duration(Cfg.RecordRetentionDays) * 24 * time.Hour)))
	verifications := q.PurgeVerifications(ToLocalISO(now.Add(-24 * time.Hour)))
	SweepLoginState()
	q.PurgeEventLogs(ToLocalISO(now.Add(-time.Duration(Cfg.EventLogRetentionDays) * 24 * time.Hour)))
	if codes > 0 || sessions > 0 || records > 0 || verifications > 0 {
		logInfo("maintenance.purged", "codes", codes, "sessions", sessions, "records", records, "verifications", verifications)
	}
}

func holdsLease(now time.Time, announce bool) bool {
	nowText := ToLocalISO(now)
	q := DB.Q()
	if q.HeartbeatSchedulerLease(leaseOwner, nowText) {
		return true
	}
	staleBefore := ToLocalISO(now.Add(-time.Duration(leaseStaleSeconds()) * time.Second))
	if q.AcquireSchedulerLease(leaseOwner, nowText, staleBefore) {
		if announce {
			consolef("[scheduler] 已接管调度租约")
		}
		return true
	}
	return false
}

// Tick mirrors scheduler.tick.
func Tick() error {
	now := LocalNow(Cfg.TZ)
	if leaseOwner != "" && !holdsLease(now, true) {
		return nil
	}
	if _, err := RunVerifications(); err != nil {
		return err
	}
	if checkinStarted(now) {
		if _, err := RunBatch(TriggerSchedule, false, nil); err != nil {
			return err
		}
	} else if _, err := RefreshLogins(nil, refreshAttemptsPerTick); err != nil {
		return err
	}
	RetryCredentialNotices(1)
	RetryScheduleNotices(1)
	return nil
}

// LeaseOwner returns this process's lease id (admin panel).
func LeaseOwner() string { return leaseOwner }

// runJob mirrors APScheduler's job wrapper: errors are logged, the job keeps going.
func runJob(name string, fn func() error) {
	defer func() {
		if r := recover(); r != nil {
			consolef("Job \"%s\" raised an exception: %v\n%s", name, r, debug.Stack())
		}
	}()
	if err := fn(); err != nil {
		consolef("Job \"%s\" raised an exception: %s", name, err)
	}
}

func every(seconds int, name string, fn func() error) {
	schedulerWG.Add(1)
	go func() {
		defer schedulerWG.Done()
		ticker := time.NewTicker(time.Duration(seconds) * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-schedulerStop:
				return
			case <-ticker.C:
				runJob(name, fn) // max_instances=1, coalesce=True
			}
		}
	}()
}

// StartScheduler mirrors scheduler.start_scheduler.
func StartScheduler() {
	host, _ := os.Hostname()
	leaseOwner = fmt.Sprintf("%s:%d", host, os.Getpid())
	if holdsLease(LocalNow(Cfg.TZ), false) {
		consolef("[scheduler] 已获得调度租约（%s）", leaseOwner)
	} else {
		consolef("[scheduler] 已有进程持有调度租约，本进程暂不执行打卡（租约失效后会自动接管）")
	}
	schedulerStop = make(chan struct{})
	every(Cfg.SchedulerInterval, "tick (trigger: interval)", Tick)
	every(Cfg.MaintenanceInterval, "maintenance (trigger: interval)", func() error { Maintenance(); return nil })
}

// StopScheduler mirrors scheduler.stop_scheduler.
func StopScheduler() {
	if leaseOwner != "" {
		DB.Q().ReleaseSchedulerLease(leaseOwner)
		leaseOwner = ""
	}
	if schedulerStop != nil {
		close(schedulerStop)
		schedulerStop = nil
	}
}
