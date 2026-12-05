package proxy

import (
	"testing"
	"time"
)

func resetKeepAliveIdle(t *testing.T) {
	t.Helper()
	SetIdleKeepAliveInterval(0)
	SetKeepAliveIdle(false)
	t.Cleanup(func() {
		SetIdleKeepAliveInterval(0)
		SetKeepAliveIdle(false)
	})
}

func TestKeepAliveIdleOffByDefault(t *testing.T) {
	resetKeepAliveIdle(t)
	SetKeepAliveIdle(true)
	if got := nextKeepAlive(time.Hour); got != upstreamKeepAliveInterval {
		t.Fatalf("idle interval off: got %v, want %v", got, upstreamKeepAliveInterval)
	}
}

func TestKeepAliveIdleNeedsIdleAndQuiet(t *testing.T) {
	resetKeepAliveIdle(t)
	SetIdleKeepAliveInterval(25 * time.Second)

	if got := nextKeepAlive(time.Hour); got != upstreamKeepAliveInterval {
		t.Fatalf("device not idle: got %v", got)
	}
	SetKeepAliveIdle(true)
	if got := nextKeepAlive(keepAliveQuietFor - time.Second); got != upstreamKeepAliveInterval {
		t.Fatalf("session not quiet long enough: got %v", got)
	}
	if got := nextKeepAlive(keepAliveQuietFor); got != 25*time.Second {
		t.Fatalf("idle and quiet: got %v, want 25s", got)
	}
}

func TestIdleKeepAliveIntervalClamped(t *testing.T) {
	resetKeepAliveIdle(t)
	SetKeepAliveIdle(true)
	for _, c := range []struct{ in, want time.Duration }{
		{time.Second, minIdleKeepAlive},
		{time.Minute, maxIdleKeepAlive},
		{20 * time.Second, 20 * time.Second},
	} {
		SetIdleKeepAliveInterval(c.in)
		if got := nextKeepAlive(time.Hour); got != c.want {
			t.Fatalf("SetIdleKeepAliveInterval(%v): got %v, want %v", c.in, got, c.want)
		}
	}
}

func TestKeepAliveWakesWhenIdleEnds(t *testing.T) {
	resetKeepAliveIdle(t)
	SetKeepAliveIdle(true)
	wake := keepAliveWake()
	select {
	case <-wake:
		t.Fatal("wake closed while still idle")
	default:
	}
	SetKeepAliveIdle(true) // no change: no wake
	select {
	case <-wake:
		t.Fatal("wake closed by a repeated idle report")
	default:
	}
	SetKeepAliveIdle(false)
	select {
	case <-wake:
	case <-time.After(time.Second):
		t.Fatal("wake not closed when the device stopped being idle")
	}
	if keepAliveWake() == wake {
		t.Fatal("a closed wake channel was kept for the next idle period")
	}
}
