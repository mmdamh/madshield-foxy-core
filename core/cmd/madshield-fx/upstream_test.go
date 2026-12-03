package main

import (
	"testing"

	"github.com/mmdamh/madshield-foxy-core/core/internal/config"
)

func TestConfigureUpstreamProxy(t *testing.T) {
	cfg := config.Config{}
	cfg.Proxy.Listen = "127.0.0.1:1821"
	cfg.Network.UpstreamProxy = "192.0.2.10:1080"
	cfg.Network.UpstreamProxyEnabled = true

	if err := configureUpstreamProxy(&cfg, "127.0.0.1:1820"); err != nil {
		t.Fatalf("configure loopback upstream: %v", err)
	}
	if !cfg.Network.UpstreamProxyEnabled || cfg.Network.UpstreamProxy != "127.0.0.1:1820" {
		t.Fatalf("upstream not enabled correctly: %+v", cfg.Network)
	}
	if cfg.Network.UpstreamProxyUsername != "" || cfg.Network.UpstreamProxyPassword != "" {
		t.Fatal("unexpected persisted upstream credentials")
	}

	if err := configureUpstreamProxy(&cfg, ""); err != nil {
		t.Fatalf("clear upstream: %v", err)
	}
	if cfg.Network.UpstreamProxyEnabled || cfg.Network.UpstreamProxy != "" {
		t.Fatalf("empty upstream did not disable stale config: %+v", cfg.Network)
	}
}

func TestConfigureUpstreamProxyRejectsOwnListener(t *testing.T) {
	cfg := config.Config{}
	cfg.Proxy.Listen = "127.0.0.1:1820"
	if err := configureUpstreamProxy(&cfg, "127.0.0.1:1820"); err == nil {
		t.Fatal("expected loopback self-proxy to be rejected")
	}
}

func TestConfigureUpstreamProxyRejectsMalformedAddress(t *testing.T) {
	cfg := config.Config{}
	cfg.Proxy.Listen = "127.0.0.1:1821"
	if err := configureUpstreamProxy(&cfg, "not-an-endpoint"); err == nil {
		t.Fatal("expected malformed upstream to be rejected")
	}
}
