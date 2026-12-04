// Command csu-dk is the Go port of the 妙妙道具 check-in service.
package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/tobby888/csu_dk2/internal/app"
)

const usage = `用法：csu-dk [子命令]

  db-init                 按最新结构建库（已存在则只核对结构）
  db-check                核对当前库结构
  register-code [选项]    生成注册码（-n 数量 -uses 每个可用次数 -days 有效天数 -note 备注）
  -h, --help              显示帮助
  不带子命令                启动服务（HTTP + 调度器同进程）
`

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(argv []string) int {
	if len(argv) == 1 && (argv[0] == "-h" || argv[0] == "--help") {
		fmt.Print(usage + "\n")
		return 0
	}
	command := "all"
	if len(argv) > 0 {
		command = argv[0]
	}
	known := command == "all" || command == "db-init" || command == "db-check" || command == "register-code"
	if !known || (command != "register-code" && len(argv) > 1) {
		fmt.Fprint(os.Stderr, usage+"\n")
		return 2
	}
	if err := app.Bootstrap(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	switch command {
	case "db-init", "db-check":
		return runDB(command)
	case "register-code":
		return registerCode(argv[1:])
	}
	return app.Serve()
}

func runDB(command string) int {
	if err := app.OpenDatabase(); err != nil {
		fmt.Printf("数据库：%s\n", app.DBPath)
		fmt.Printf("  %s\n", err)
		return 1
	}
	defer app.DB.Close()
	if command == "db-init" {
		fmt.Printf("数据库：%s\n", app.DBPath)
		fmt.Printf("  %s\n", app.DBInit())
		return 0
	}
	ok, missing := app.DBCheck()
	fmt.Printf("数据库：%s\n", app.DBPath)
	if ok {
		fmt.Println("  结构核对通过")
		return 0
	}
	fmt.Printf("  结构不符（%s）\n", strings.Join(missing, "、"))
	fmt.Println("  请删除旧数据库并重新启动")
	return 1
}

func registerCode(args []string) int {
	fs := flag.NewFlagSet("register-code", flag.ContinueOnError)
	count := fs.Int("n", 1, "生成数量（1-50）")
	uses := fs.Int("uses", 1, "每个注册码可用次数（1-1000）")
	days := fs.Int("days", 7, "有效天数，0 表示永久")
	note := fs.String("note", "", "备注")
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return 2
	}
	if *count < 1 || *count > 50 || *uses < 1 || *uses > 1000 || *days < 0 || *days > 365 {
		fmt.Fprintln(os.Stderr, "参数超出范围：-n 1-50，-uses 1-1000，-days 0-365")
		return 2
	}
	if err := app.OpenDatabase(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer app.DB.Close()
	for _, code := range app.MintRegisterCodes(*count, *uses, *days, *note) {
		expires := "永久"
		if code.ExpiresAt != nil {
			expires = *code.ExpiresAt
		}
		fmt.Printf("%s  可用 %d 次  过期 %s\n", code.Code, code.MaxUses, expires)
	}
	return 0
}
