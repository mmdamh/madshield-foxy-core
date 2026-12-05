package proxy

import (
	"sync"
	"time"
)

// The phone app knows when the device is idle (screen off and almost no
// traffic for a while) and says so through SetKeepAliveIdle. While it is idle
// and a session has carried nothing for keepAliveQuietFor, that session PINGs
// every idle interval instead of every upstreamKeepAliveInterval: a PING
// every 5 seconds keeps a phone's mobile radio from ever reaching its
// low-power state. The idle interval stays below the minute after which some
// networks drop a quiet connection, so the session is not lost meanwhile.
//
// The idle interval is 0 (off) unless SetIdleKeepAliveInterval sets it, so
// the desktop app keeps the 5-second keepalive.
const (
	keepAliveQuietFor = 30 * time.Second
	// keepAliveQuietBytes is how much may pass between two PINGs on a
	// session that still counts as quiet: the PING and its answer, a window
	// update or two, never a client's data.
	keepAliveQuietBytes  = 1 << 10
	minIdleKeepAlive     = 10 * time.Second
	maxIdleKeepAlive     = 25 * time.Second
	DefaultIdleKeepAlive = maxIdleKeepAlive
)

var keepAliveIdle = struct {
	mu       sync.Mutex
	interval time.Duration // 0: the idle interval is off
	idle     bool
	wake     chan struct{} // closed when the device stops being idle
}{wake: make(chan struct{})}

// SetIdleKeepAliveInterval sets the PING interval of a quiet session while
// the device is idle, clamped to 10-25 seconds; 0 turns it off.
func SetIdleKeepAliveInterval(d time.Duration) {
	if d > 0 {
		d = min(max(d, minIdleKeepAlive), maxIdleKeepAlive)
	}
	keepAliveIdle.mu.Lock()
	keepAliveIdle.interval = d
	keepAliveIdle.mu.Unlock()
}

// SetKeepAliveIdle says whether the device is idle. When it stops being idle
// every session PINGs at once, so a connection the network dropped meanwhile
// is replaced before the user's next tap needs it.
func SetKeepAliveIdle(idle bool) {
	keepAliveIdle.mu.Lock()
	defer keepAliveIdle.mu.Unlock()
	if keepAliveIdle.idle == idle {
		return
	}
	keepAliveIdle.idle = idle
	if !idle {
		close(keepAliveIdle.wake)
		keepAliveIdle.wake = make(chan struct{})
	}
}

// KeepAliveIdle reports whether the device was last said to be idle.
func KeepAliveIdle() bool {
	keepAliveIdle.mu.Lock()
	defer keepAliveIdle.mu.Unlock()
	return keepAliveIdle.idle
}

// keepAliveWake is closed when the device next stops being idle.
func keepAliveWake() <-chan struct{} {
	keepAliveIdle.mu.Lock()
	defer keepAliveIdle.mu.Unlock()
	return keepAliveIdle.wake
}

// nextKeepAlive is how long a session waits before its next PING: the idle
// interval while the device is idle and the session has been quiet for
// keepAliveQuietFor, otherwise upstreamKeepAliveInterval.
func nextKeepAlive(quietFor time.Duration) time.Duration {
	keepAliveIdle.mu.Lock()
	interval, idle := keepAliveIdle.interval, keepAliveIdle.idle
	keepAliveIdle.mu.Unlock()
	if interval > 0 && idle && quietFor >= keepAliveQuietFor && interval > upstreamKeepAliveInterval {
		return interval
	}
	return upstreamKeepAliveInterval
}
