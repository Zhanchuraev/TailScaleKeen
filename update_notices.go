package main

import (
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

type clientFileState [2]struct {
	inode    uint64
	size     int64
	modified int64
	changed  int64
}

func installedClientFiles(bin string) (state clientFileState) {
	for i, path := range []string{bin, filepath.Join(filepath.Dir(bin), "tailscaled")} {
		if info, err := os.Stat(path); err == nil {
			state[i].size = info.Size()
			state[i].modified = info.ModTime().UnixNano()
			state[i].inode = info.Sys().(*syscall.Stat_t).Ino
			state[i].changed = syscall.TimespecToNsec(info.Sys().(*syscall.Stat_t).Ctim)
		}
	}
	return state
}

// Each provider has its own lock. Concurrent requests share a bounded check
// and a failure never replaces a previously verified release.
type releaseCache struct {
	mu        sync.Mutex
	files     clientFileState
	info      M
	lastOK    time.Time
	attempted time.Time
	err       error
}

func (c *releaseCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.info, c.attempted, c.err = nil, time.Time{}, nil
}

func (c *releaseCache) check(files clientFileState, fresh bool, fetch func() (M, error)) (M, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	ttl := 15 * time.Minute
	if c.err != nil {
		ttl = time.Minute
	}
	if fresh {
		ttl = 5 * time.Second
	}
	if c.files != files || time.Since(c.attempted) >= ttl {
		if c.files != files {
			c.files, c.info = files, nil
		}
		info, err := fetch()
		c.attempted, c.err = time.Now(), err
		if err == nil {
			c.info, c.lastOK = info, c.attempted
		}
	}
	if c.err != nil && time.Since(c.lastOK) > 24*time.Hour {
		return nil, c.err
	}
	return c.info, c.err
}

func releaseNotice(info M, err error) M {
	status := "ok"
	if info == nil || gs(info, "current") == "" {
		status = "error"
	} else if err != nil {
		status = "stale"
	}
	checkedAt := info["checked_at"]
	if checkedAt == nil {
		checkedAt = int64(0)
	}
	return M{"status": status, "current": gs(info, "current"), "latest": gs(info, "latest"),
		"official_latest": gs(info, "official_latest"), "official_newer": status == "ok" && gb(info, "official_newer"),
		"channel": gs(info, "channel"), "blocked": status == "ok" && gb(info, "blocked"),
		"available": status == "ok" && gb(info, "available"), "checked_at": checkedAt}
}

func (s *Service) clientInfo(fresh bool) (M, error) {
	return s.clientReleases.check(installedClientFiles(s.ts.bin), fresh, func() (M, error) {
		return clientReleaseInfo(s)
	})
}

func (s *Service) updateNotices(fresh bool) M {
	client := make(chan M, 1)
	go func() {
		notice := releaseNotice(s.clientInfo(fresh))
		if tag := currentAWG(s); tag != "" && (gs(notice, "channel") != "awg" || gs(notice, "current") != tag) {
			notice = M{"channel": "awg", "status": "error", "available": false}
			if tag != awgUnknown {
				notice["current"] = tag
			}
		}
		client <- notice
	}()
	panel := releaseNotice(s.releaseInfo(fresh))
	return M{"client": <-client, "panel": panel}
}
