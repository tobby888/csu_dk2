package app

import (
	"fmt"
	"strings"
)

// StartupReport mirrors the dict run_startup_checks returns.
type StartupReport struct {
	Chmod      []string
	KeyCreated bool
	Flagged    []string
	KeyMissing bool
}

func canDecrypt(a *Account) bool {
	_, err := DecryptSecret(a.PasswordEnc)
	return err == nil
}

// RunStartupChecks mirrors startup.run_startup_checks.
func RunStartupChecks() (StartupReport, error) {
	report := StartupReport{}
	if hardenDir(DataDir, 0o700) {
		report.Chmod = append(report.Chmod, DataDir+" → 0700")
	}
	report.Chmod = append(report.Chmod, hardenFiles([]string{DBPath, DBPath + "-wal", DBPath + "-shm", MasterKeyPath}, 0o600)...)

	accounts := DB.Q().AllAccountsRaw()
	key := InspectMasterKey()
	reason := ""
	var affected []*Account
	created := false
	switch {
	case len(accounts) == 0:
		c, err := EnsureMasterKey()
		if err != nil {
			return report, err
		}
		created = c
	case !key.Exists:
		reason = "加密密钥不存在：" + MasterKeyPath
		affected = accounts
	case !key.Valid:
		warnBlock([]string{
			fmt.Sprintf("⚠️  加密密钥内容非法：%s（%s）", MasterKeyPath, key.Detail),
			"    已拒绝启动。放回正确的密钥，或先把它移走再重启。",
		})
		return report, MasterKeyInvalid(MasterKeyPath, key.Detail)
	default:
		for _, a := range accounts {
			if !canDecrypt(a) {
				affected = append(affected, a)
			}
		}
		if len(affected) > 0 {
			reason = fmt.Sprintf("%d/%d 个账号的密文无法解密（密钥不匹配或数据损坏）", len(affected), len(accounts))
		}
	}
	report.KeyMissing = !key.Exists
	report.KeyCreated = created

	if reason != "" {
		for _, a := range affected {
			kind := a.AuthError
			if kind == "" {
				kind = AuthOther
			}
			if DB.Q().SetAuthError(a.ID, kind) {
				report.Flagged = append(report.Flagged, a.CsuUsername)
			}
		}
		flagged := strings.Join(report.Flagged, "、")
		if flagged == "" {
			flagged = "—"
		}
		recovery := "    恢复：放回 master.key 后重启，或到网页重新提交密码"
		if key.Exists {
			recovery = "    恢复：到网页重新提交一次密码"
		}
		warnBlock([]string{
			"⚠️  " + reason,
			"    受影响账号：" + flagged + "（保持暂停，需人工重新提交密码）",
			recovery,
		})
		logInfo("startup.credentials_unavailable", "reason", reason, "flagged", len(report.Flagged),
			"total", len(accounts), "key_exists", key.Exists)
	}

	loopback := Cfg.Host == "127.0.0.1" || Cfg.Host == "localhost" || Cfg.Host == "::1"
	if len(Cfg.AllowedEmails) == 0 && !loopback && !Cfg.RequireRegisterCode {
		warnBlock([]string{
			fmt.Sprintf("⚠️  未设置 CSU_DK_ALLOWED_EMAILS 且监听 %s：任何能收到邮件的人都能注册并触发学校登录", Cfg.Host),
			"    要限制就在 .env 里加：CSU_DK_ALLOWED_EMAILS=你的邮箱",
		})
		logInfo("startup.open_registration", "host", Cfg.Host)
	}
	if len(Cfg.AdminEmails) == 0 {
		warnBlock([]string{
			"ℹ️  未设置 CSU_DK_ADMIN_EMAILS：管理后台（/admin）不可用",
			"    新用户注册需要注册码，可用命令行生成：csu-dk register-code",
		})
	}

	if report.KeyCreated {
		consolef("[startup] 已生成加密密钥 %s", MasterKeyPath)
		logInfo("startup.master_key_created")
	}
	if len(report.Chmod) > 0 {
		consolef("[startup] 已修正权限：%s", strings.Join(report.Chmod, "、"))
		logInfo("startup.permissions_fixed", "paths", len(report.Chmod))
	}
	logInfo("startup.checks_done", "accounts", len(accounts), "key_exists", InspectMasterKey().Exists, "flagged", len(report.Flagged))
	return report, nil
}
