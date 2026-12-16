package nimolink

import (
	"strings"
	"sync"
	"time"
)

// logBufMax: Diagnostics keeps at most this much (design §7.1).
const logBufMax = 256 * 1024

// logBuf is the recent log in memory, for Diagnostics: whole lines with a
// millisecond time stamp and a level; the oldest go first. Nothing is
// written to disk.
type logBuf struct {
	mu    sync.Mutex
	lines []string
	size  int // bytes, a newline after each line
}

var levelLetter = [...]string{LogDebug: "D", LogInfo: "I", LogWarn: "W", LogError: "E"}

func (b *logBuf) add(level int, line string) {
	l := "?"
	if level >= 0 && level < len(levelLetter) {
		l = levelLetter[level]
	}
	s := time.Now().Format("2006-01-02T15:04:05.000Z07:00") + " " + l + " " + line
	if len(s)+1 > logBufMax {
		s = s[:logBufMax-1]
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lines = append(b.lines, s)
	b.size += len(s) + 1
	drop := 0
	for b.size > logBufMax {
		b.size -= len(b.lines[drop]) + 1
		b.lines[drop] = ""
		drop++
	}
	if drop > 0 {
		b.lines = append(b.lines[:0:0], b.lines[drop:]...)
	}
}

// String is the whole buffer, one line each.
func (b *logBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var sb strings.Builder
	sb.Grow(b.size)
	for _, l := range b.lines {
		sb.WriteString(l)
		sb.WriteByte('\n')
	}
	return sb.String()
}
