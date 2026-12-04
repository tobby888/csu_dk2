package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Bootstrap loads the configuration (config.py import side effects).
func Bootstrap() error {
	if err := InitConfig(); err != nil {
		return err
	}
	initCheckin()
	initAuth()
	return nil
}

// OpenDatabase mirrors importing app.db (connect + _ensure_schema).
func OpenDatabase() error {
	store, err := OpenStore(DBPath)
	if err != nil {
		return err
	}
	DB = store
	return nil
}

// DBInit mirrors dbtools.init. Like the Python CLI, the schema has already
// been ensured by the time the check runs.
func DBInit() string {
	existed := false
	if _, err := os.Stat(DBPath); err == nil {
		for _, cols := range DB.Structure() {
			if len(cols) > 0 {
				existed = true
				break
			}
		}
	}
	_ = DB.EnsureSchema()
	if existed {
		return "已存在，结构核对通过"
	}
	return "已按最新结构创建"
}

// DBCheck mirrors dbtools.check.
func DBCheck() (bool, []string) {
	expected := ReferenceStructure()
	actual := DB.Structure()
	diff := append(MissingStructure(expected, actual), UnexpectedStructure(expected, actual)...)
	return len(diff) == 0, diff
}

// Banner mirrors __main__._banner.
func Banner() {
	host := Cfg.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	line := strings.Repeat("=", 64)
	fmt.Println("\n" + line)
	fmt.Println("  中南大学妙妙道具服务端（Go）")
	fmt.Println(line)
	fmt.Printf("  数据目录   : %s\n", DataDir)
	fmt.Printf("  数据库     : %s\n", DBPath)
	fmt.Printf("  时区       : %s\n", Cfg.TZ)
	fmt.Printf("  监听地址   : http://%s:%d/\n", host, Cfg.Port)
	fmt.Println(line + "\n")
}

// Serve mirrors __main__._run + the FastAPI lifespan. It blocks until
// SIGINT/SIGTERM and returns the process exit code.
func Serve() int {
	Banner()
	if Cfg.TrustProxy && !proxyTrusted() {
		consolef("[startup] 设置了 CSU_DK_TRUST_PROXY 但没有 CSU_DK_TRUSTED_PROXIES，代理头信任未启用（fail closed）")
	}
	if err := OpenDatabase(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer DB.Close()
	StartEventWriter()

	report, err := RunStartupChecks()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		fmt.Fprintln(os.Stderr, "Application startup failed. Exiting.")
		return 3
	}
	line := fmt.Sprintf("[startup] 打卡账号 %d 个", len(DB.Q().AllAccountsRaw()))
	if len(report.Flagged) > 0 {
		line += fmt.Sprintf("，待处理 %d 个", len(report.Flagged))
	}
	consolef("%s", line)
	StartScheduler()
	defer StopScheduler()

	server := &http.Server{
		Addr:              net.JoinHostPort(Cfg.Host, strconv.Itoa(Cfg.Port)),
		Handler:           NewApp(),
		ReadHeaderTimeout: 30 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() { errCh <- server.ListenAndServe() }()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(os.Stderr, "ERROR:    %s\n", err)
			return 1
		}
	case <-stop:
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = server.Shutdown(ctx)
	}
	return 0
}
