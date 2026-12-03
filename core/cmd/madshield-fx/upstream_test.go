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
	t.Setenv("MFX_UPSTREAM_PROXY_USERNAME", "local-user")
	t.Setenv("MFX_UPSTREAM_PROXY_PASSWORD", "local-pass")

	if err := configureUpstreamProxy(&cfg, "127.0.0.1:1820"); err != nil {
		t.Fatalf("configure loopback upstream: %v", err)
	}
	if !cfg.Network.UpstreamProxyEnabled || cfg.Network.UpstreamProxy != "127.0.0.1:1820" {
		t.Fatalf("upstream not enabled correctly: %+v", cfg.Network)
	}
	if cfg.Network.UpstreamProxyUsername != "local-user" || cfg.Network.UpstreamProxyPassword != "local-pass" {
		t.Fatal("upstream SOCKS credentials were not configured")
	}

	if err := configureUpstreamProxy(&cfg, ""); err != nil {
		t.Fatalf("clear upstream: %v", err)
	}
	if cfg.Network.UpstreamProxyEnabled || cfg.Network.UpstreamProxy != "" {
		t.Fatalf("empty upstream did not disable stale config: %+v", cfg.Network)
	}
}

func TestConfigureUpstreamProxyRejectsOwnListener(t *testing.T) {
	t.Setenv("MFX_UPSTREAM_PROXY_USERNAME", "")
	t.Setenv("MFX_UPSTREAM_PROXY_PASSWORD", "")
	cfg := config.Config{}
	cfg.Proxy.Listen = "127.0.0.1:1820"
	if err := configureUpstreamProxy(&cfg, "127.0.0.1:1820"); err == nil {
		t.Fatal("expected loopback self-proxy to be rejected")
	}
}

func TestConfigureUpstreamProxyRejectsMalformedAddress(t *testing.T) {
	t.Setenv("MFX_UPSTREAM_PROXY_USERNAME", "")
	t.Setenv("MFX_UPSTREAM_PROXY_PASSWORD", "")
	cfg := config.Config{}
	cfg.Proxy.Listen = "127.0.0.1:1821"
	if err := configureUpstreamProxy(&cfg, "not-an-endpoint"); err == nil {
		t.Fatal("expected malformed upstream to be rejected")
	}
}

func TestConfigureUpstreamProxyRejectsPartialCredentials(t *testing.T) {
	cfg := config.Config{}
	cfg.Proxy.Listen = "127.0.0.1:1821"
	t.Setenv("MFX_UPSTREAM_PROXY_USERNAME", "only-user")
	t.Setenv("MFX_UPSTREAM_PROXY_PASSWORD", "")
	if err := configureUpstreamProxy(&cfg, "127.0.0.1:1820"); err == nil {
		t.Fatal("expected incomplete SOCKS credentials to be rejected")
	}
}
