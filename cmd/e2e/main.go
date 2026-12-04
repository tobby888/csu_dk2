// Command e2e checks a running service; with CSU_USERNAME / CSU_PASSWORD it
// really logs in to the school and may check in.
//
//	CSU_USERNAME=学号 CSU_PASSWORD=密码 go run ./cmd/e2e [baseUrl]
//
// It creates and removes a throwaway user (and a one-off register code) in
// the current data directory; CSU_DK_E2E_EMAIL overrides the test address.
package main

import (
	"fmt"
	"os"

	"github.com/tobby888/csu_dk2/internal/app"
)

func main() {
	if err := app.Bootstrap(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := app.OpenDatabase(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	base := ""
	if len(os.Args) > 1 {
		base = os.Args[1]
	}
	code := app.E2E(base, os.Stdout)
	app.DB.Close()
	os.Exit(code)
}
