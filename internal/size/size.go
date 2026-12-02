// Package size reads and writes amounts of bytes the way people do: 10GiB, 1.5 MiB.
package size

import (
	"fmt"
	"strconv"
	"strings"
)

// units are the units an amount is written in, largest first.
var units = []struct {
	name  string
	bytes int64
}{{"TiB", 1 << 40}, {"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10}}

// Parse reads an amount such as "10GiB", "1.5 MiB" or "0".
func Parse(text string) (int64, error) {
	number, factor := strings.TrimSpace(text), float64(1)
	for _, unit := range units {
		if rest, ok := strings.CutSuffix(number, unit.name); ok {
			number, factor = strings.TrimSpace(rest), float64(unit.bytes)
			break
		}
	}
	count, err := strconv.ParseFloat(number, 64)
	if err != nil || !(count >= 0) || count*factor >= 1<<62 {
		return 0, fmt.Errorf("%q is not a size; write it like 10GiB, 512MiB or 0", text)
	}
	return int64(count * factor), nil
}

// Exact writes an amount in the largest unit that fits, so that Parse reads the same amount back.
func Exact(bytes int64) string {
	for _, unit := range units {
		if bytes >= unit.bytes {
			return strconv.FormatFloat(float64(bytes)/float64(unit.bytes), 'f', -1, 64) + unit.name
		}
	}
	return strconv.FormatInt(bytes, 10)
}

// Round writes an amount for a person: one decimal is enough.
func Round(bytes int64) string {
	for _, unit := range units {
		if bytes >= unit.bytes {
			return strconv.FormatFloat(float64(bytes)/float64(unit.bytes), 'f', 1, 64) + " " + unit.name
		}
	}
	return strconv.FormatInt(bytes, 10) + " bytes"
}
