// Command sync-buildings reports the building coordinate cache and, with
// --write, merges learned coordinates into internal/app/data/buildings.json.
package main

import (
	"fmt"
	"os"
	"slices"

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
	code := app.SyncBuildings(slices.Contains(os.Args[1:], "--write"), os.Stdout)
	app.DB.Close()
	os.Exit(code)
}
