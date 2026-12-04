package app

import (
	"fmt"
	"os"
)

// hardenDir mirrors permissions.harden_dir: returns whether the mode changed.
func hardenDir(path string, mode os.FileMode) bool {
	_ = os.MkdirAll(path, mode)
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	if info.Mode().Perm() == mode {
		return false
	}
	_ = os.Chmod(path, mode)
	return true
}

// hardenFile mirrors permissions.harden_file.
func hardenFile(path string, mode os.FileMode) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	if info.Mode().Perm() == mode {
		return false
	}
	if err := os.Chmod(path, mode); err != nil {
		return false
	}
	return true
}

// hardenFiles mirrors permissions.harden_files.
func hardenFiles(paths []string, mode os.FileMode) []string {
	var changed []string
	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if info.Mode().Perm() == mode {
			continue
		}
		if err := os.Chmod(path, mode); err != nil {
			fmt.Printf("[permissions] 无法修正权限 %s：%s\n", path, err)
			continue
		}
		changed = append(changed, path)
	}
	return changed
}

func init() { setUmask() }
