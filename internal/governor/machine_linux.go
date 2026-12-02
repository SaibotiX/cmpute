package governor

import "syscall"

// Local returns the machine this process runs on.
func Local() Machine { return Procfs("/proc") }

func freeBytes(dir string) (int64, bool) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(dir, &stat); err != nil {
		return 0, false
	}
	return int64(stat.Bavail) * int64(stat.Bsize), true // their types differ from system to system
}
