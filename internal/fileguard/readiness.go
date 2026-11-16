package fileguard

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const StableFor = 30 * time.Second

type snapshot struct {
	size      int64
	modTime   time.Time
	unchanged time.Time
	observed  time.Time
}

// Tracker remembers file metadata between scans so workers can defer files
// until their size and modification time have remained unchanged long enough.
type Tracker struct {
	mu    sync.Mutex
	files map[string]snapshot
}

func NewTracker() *Tracker {
	return &Tracker{files: make(map[string]snapshot)}
}

func IsTemporary(name string) bool {
	base := strings.ToLower(filepath.Base(name))
	return strings.HasSuffix(base, ".tmp") || strings.HasPrefix(base, ".tmp_")
}

func (t *Tracker) IsStable(path string, stableFor time.Duration) (bool, error) {
	if IsTemporary(path) || IsWriting(path) {
		return false, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, nil
	}
	key, err := filepath.Abs(path)
	if err != nil {
		key = filepath.Clean(path)
	}
	now := time.Now()
	current := snapshot{size: info.Size(), modTime: info.ModTime(), unchanged: info.ModTime(), observed: now}
	t.mu.Lock()
	defer t.mu.Unlock()
	previous, ok := t.files[key]
	if !ok || previous.size != current.size || !previous.modTime.Equal(current.modTime) {
		t.files[key] = current
		return now.Sub(current.modTime) >= stableFor, nil
	}
	previous.observed = now
	t.files[key] = previous
	if len(t.files) > 4096 {
		cutoff := now.Add(-24 * time.Hour)
		for path, file := range t.files {
			if file.observed.Before(cutoff) {
				delete(t.files, path)
			}
		}
	}
	if stableFor <= 0 {
		stableFor = StableFor
	}
	return now.Sub(previous.unchanged) >= stableFor, nil
}

func (t *Tracker) Forget(path string) {
	key, err := filepath.Abs(path)
	if err != nil {
		key = filepath.Clean(path)
	}
	t.mu.Lock()
	delete(t.files, key)
	t.mu.Unlock()
}

var activeWrites = struct {
	sync.Mutex
	paths map[string]int
}{paths: make(map[string]int)}

func BeginWrite(path string) {
	key := normalized(path)
	activeWrites.Lock()
	activeWrites.paths[key]++
	activeWrites.Unlock()
}

func EndWrite(path string) {
	key := normalized(path)
	activeWrites.Lock()
	if activeWrites.paths[key] <= 1 {
		delete(activeWrites.paths, key)
	} else {
		activeWrites.paths[key]--
	}
	activeWrites.Unlock()
}

func IsWriting(path string) bool {
	key := normalized(path)
	activeWrites.Lock()
	defer activeWrites.Unlock()
	return activeWrites.paths[key] > 0
}

func normalized(path string) string {
	key, err := filepath.Abs(path)
	if err != nil {
		key = filepath.Clean(path)
	}
	return strings.ToLower(filepath.Clean(key))
}
