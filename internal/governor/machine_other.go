//go:build !linux

package governor

// Local returns the machine this process runs on. cmpute measures a machine through the proc file
// system only: elsewhere the load and the free disk space stay unknown, and the node gives its
// busy rate and a fixed amount of disk.
func Local() Machine { return Procfs("/proc") }

func freeBytes(string) (int64, bool) { return 0, false }
