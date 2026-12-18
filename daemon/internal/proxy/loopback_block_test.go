package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/bus"
)

func startLoopbackBlockingProxy(t *testing.T) (*ProxyServer, string) {
	t.Helper()
	tok := loadTestToken(t)
	b := bus.New(16)
	t.Cleanup(b.Close)

	ps := NewProxyServer(0, b, nil, testProxyEngine(t, "monitor"))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_ = ps.serveListener(ctx, ln)
	}()

	port := ln.Addr().(*net.TCPAddr).Port
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ps.Port() == port {
			c, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
			if err == nil {
				_ = c.Close()
				return ps, tok
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("proxy listener %s never became ready", addr)
	return nil, ""
}

func sendConnect(t *testing.T, proxyAddr, token, target string) int {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy %s: %v", proxyAddr, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\nX-SecureAgent-Proxy-Token: %s\r\n\r\n", target, target, token)
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response for %s: %v", target, err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func TestProxyRefusesLoopbackConnect(t *testing.T) {
	ps, tok := startLoopbackBlockingProxy(t)
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", ps.Port())

	var hits atomic.Int64
	backend, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backend.Close()
	go func() {
		for {
			c, err := backend.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			_ = c.Close()
		}
	}()
	backendPort := backend.Addr().(*net.TCPAddr).Port

	targets := []string{
		fmt.Sprintf("127.0.0.1:%d", backendPort),
		fmt.Sprintf("localhost:%d", backendPort),
		fmt.Sprintf("[::1]:%d", backendPort),
		fmt.Sprintf("0.0.0.0:%d", backendPort),
		fmt.Sprintf("[::ffff:127.0.0.1]:%d", backendPort),
		proxyAddr,
	}
	for _, target := range targets {
		status := sendConnect(t, proxyAddr, tok, target)
		if status != http.StatusForbidden {
			t.Fatalf("CONNECT %s returned status %d, want 403 Forbidden", target, status)
		}
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("backend accepted %d connection(s), want 0", got)
	}
}

func TestProxyRefusesLoopbackPlainHTTP(t *testing.T) {
	ps, tok := startLoopbackBlockingProxy(t)

	var hits atomic.Int64
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer backend.Close()
	u, err := url.Parse(backend.URL)
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}

	proxyURL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", ps.Port()))
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
	}

	cases := []struct {
		method string
		target string
	}{
		{http.MethodPost, fmt.Sprintf("http://127.0.0.1:%s/api/generate", port)},
		{http.MethodGet, fmt.Sprintf("http://localhost:%s/v1/models", port)},
	}
	for _, tc := range cases {
		req, err := http.NewRequest(tc.method, tc.target, strings.NewReader(`{"model":"test"}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-SecureAgent-Proxy-Token", tok)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", tc.method, tc.target, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s returned status %d, want 403 Forbidden", tc.method, tc.target, resp.StatusCode)
		}
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("backend handled %d request(s), want 0", got)
	}
}

func TestProxyDialerControlBlocksLoopbackAndUnspecified(t *testing.T) {
	ps := NewProxyServer(0, bus.New(1), nil, nil)

	blocked := []string{
		"127.0.0.1:11434",
		"127.0.0.2:80",
		"[::1]:11434",
		"0.0.0.0:11434",
		"[::]:11434",
		"[::ffff:127.0.0.1]:11434",
		"[::ffff:0.0.0.0]:11434",
	}
	for _, addr := range blocked {
		err := ps.checkUpstreamAddr("tcp", addr, nil)
		if !errors.Is(err, errForbiddenUpstream) {
			t.Fatalf("checkUpstreamAddr(%q) = %v, want errForbiddenUpstream", addr, err)
		}
	}

	allowed := []string{
		"93.184.216.34:443",
		"[2606:2800:220:1:248:1893:25c8:1946]:443",
	}
	for _, addr := range allowed {
		if err := ps.checkUpstreamAddr("tcp", addr, nil); err != nil {
			t.Fatalf("checkUpstreamAddr(%q) = %v, want nil", addr, err)
		}
	}
}

func TestProxyAllowsDashboardAndConsoleAPIWithLoopbackBlockingEnabled(t *testing.T) {
	ps, _ := startLoopbackBlockingProxy(t)

	prevDash := dashboardHandler
	t.Cleanup(func() { SetDashboardHandler(prevDash) })
	SetDashboardHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok-dashboard"))
	}))

	t.Cleanup(clearConsoleToken)
	cTok := LoadConsoleToken(filepath.Join(t.TempDir(), "console-token"))
	if cTok == "" {
		t.Fatal("failed to load console token")
	}
	ps.SetConsoleAPI(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))

	dashResp, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/dashboard/", ps.Port()))
	if err != nil {
		t.Fatalf("GET /dashboard/: %v", err)
	}
	_ = dashResp.Body.Close()
	if dashResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /dashboard/ status = %d, want 200", dashResp.StatusCode)
	}

	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/status", ps.Port()), nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(consoleTokenHeader, cTok)
	apiResp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatalf("GET /status on console listener: %v", err)
	}
	_ = apiResp.Body.Close()
	if apiResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /status status = %d, want 200", apiResp.StatusCode)
	}
}
