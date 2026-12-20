package proxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/bus"
)

func TestLargeInspectionPreservesBody(t *testing.T) {
	for _, size := range []int{scanCap, scanCap + 100} {
		b := bus.New(8)
		events := b.Subscribe()
		ps := NewProxyServer(0, b, nil, testProxyEngine(t, "block"))
		body := strings.Repeat("x", size)
		r := httptest.NewRequest("POST", "http://unknown.invalid/upload", strings.NewReader(body))
		r.ContentLength = -1 // also cover chunked uploads with no known size
		ps.inspectRequest(r, "unknown.invalid")
		forwarded, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(forwarded, []byte(body)) {
			t.Fatal("body changed")
		}
		select {
		case e := <-events:
			if e.Detail != "proxy-inspection-incomplete:body-window" {
				t.Fatalf("unexpected finding: %s", e.Detail)
			}
		default:
		}
		r.Body.Close()
		b.Close()
	}
}

type failingBody struct{ closed bool }

func (*failingBody) Read([]byte) (int, error) { return 0, errors.New("fixture read failure") }
func (b *failingBody) Close() error           { b.closed = true; return nil }

func TestInspectionReadFailureIsVisibleAndBodyClosePreserved(t *testing.T) {
	b := bus.New(8)
	defer b.Close()
	events := b.Subscribe()
	ps := NewProxyServer(0, b, nil, testProxyEngine(t, "block"))
	r := httptest.NewRequest("POST", "http://unknown.invalid/upload", nil)
	body := &failingBody{}
	r.Body = body
	ps.inspectRequest(r, "unknown.invalid")
	select {
	case e := <-events:
		if e.Detail != "proxy-inspection-incomplete:body-read" {
			t.Fatal(e.Detail)
		}
	default:
		t.Fatal("read error discarded")
	}
	if _, err := io.ReadAll(r.Body); err == nil {
		t.Fatal("forwarding lost original body error")
	}
	r.Body.Close()
	if !body.closed {
		t.Fatal("original body closer lost")
	}
}

func TestTunnelClosesOnShutdown(t *testing.T) {
	tok := loadTestToken(t)
	upstream, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, e := upstream.Accept()
		if e == nil {
			accepted <- c
		}
	}()
	ps := NewProxyServer(0, bus.New(1), nil, nil)
	ps.allowLoopbackForTest = true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ps.Serve(ctx) }()
	deadline := time.Now().Add(time.Second)
	var client net.Conn
	for time.Now().Before(deadline) {
		if ps.Port() != 0 {
			client, err = net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", ps.Port()), 100*time.Millisecond)
			if err == nil {
				break
			}
		}
		time.Sleep(time.Millisecond)
	}
	if client == nil {
		t.Fatal("listener unavailable")
	}
	defer client.Close()
	client.SetDeadline(time.Now().Add(2 * time.Second))
	fmt.Fprintf(client, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nX-SecureAgent-Proxy-Token: %s\r\n\r\n", upstream.Addr(), upstream.Addr(), tok)
	reader := bufio.NewReader(client)
	for {
		line, e := reader.ReadString('\n')
		if e != nil {
			t.Fatal(e)
		}
		if line == "\r\n" {
			break
		}
	}
	var target net.Conn
	select {
	case target = <-accepted:
	case <-time.After(time.Second):
		t.Fatal("not connected")
	}
	defer target.Close()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown hung")
	}
	if _, err := reader.ReadByte(); err == nil {
		t.Fatal("CONNECT survived shutdown")
	} else if e, ok := err.(net.Error); ok && e.Timeout() {
		t.Fatal("CONNECT remained open")
	}
}

func TestIdleConnCloseDoesNotDoubleCloseUnderlyingConn(t *testing.T) {
	ps := NewProxyServer(0, bus.New(1), nil, nil)
	ps.allowLoopbackForTest = true
	c1, c2 := net.Pipe()
	defer c2.Close()
	if !ps.ownConnection(context.Background(), c1) {
		t.Fatal("ownConnection rejected active server")
	}
	ic := &idleConn{Conn: c1, onClose: func() { ps.untrackConnection(c1) }}
	if err := ic.Close(); err != nil {
		t.Fatalf("first idleConn.Close() = %v, want nil", err)
	}
	if err := ic.Close(); err != nil {
		t.Fatalf("second idleConn.Close() = %v, want nil", err)
	}
	ps.connMu.Lock()
	_, stillTracked := ps.connections[c1]
	ps.connMu.Unlock()
	if stillTracked {
		t.Fatal("connection stayed tracked after Close")
	}
}

func TestOwnConnectionRejectsAfterCloseConnections(t *testing.T) {
	ps := NewProxyServer(0, bus.New(1), nil, nil)
	ps.allowLoopbackForTest = true
	ps.closeConnections()
	c1, c2 := net.Pipe()
	defer c2.Close()
	if ps.ownConnection(context.Background(), c1) {
		t.Fatal("ownConnection accepted conn while closing")
	}
	if _, err := c1.Write([]byte("x")); err == nil {
		t.Fatal("rejected conn was not closed")
	}
}

func startRouteProxyWithUpstreamCA(t *testing.T, upstreamCert *x509.Certificate, broker *CredentialBroker) (*ProxyServer, string, *x509.CertPool) {
	t.Helper()
	tok := loadTestToken(t)
	dir := t.TempDir()
	caCert := filepath.Join(dir, "ca.crt")
	caMgr, err := NewCAManager(caCert, filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	ps := NewProxyServer(0, bus.New(16), caMgr, testProxyEngine(t, "monitor"))
	ps.allowLoopbackForTest = true
	ps.SetInspectHosts([]string{"127.0.0.1"})
	ps.SetCredentialBroker(broker)
	upstreamRoots := x509.NewCertPool()
	upstreamRoots.AddCert(upstreamCert)
	ps.upstreamRootCAs = upstreamRoots

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = ps.Serve(ctx) }()
	for i := 0; i < 50 && ps.Port() == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)

	pemBytes, err := os.ReadFile(caCert)
	if err != nil {
		t.Fatal(err)
	}
	proxyRoots := x509.NewCertPool()
	proxyRoots.AppendCertsFromPEM(pemBytes)
	return ps, tok, proxyRoots
}

func TestInspectedConnectReusesUpstreamTLSAndRedialsIdleClose(t *testing.T) {
	var newConns atomic.Int32
	var connsMu sync.Mutex
	var activeConns []net.Conn
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_, _ = w.Write([]byte("ok:" + r.URL.Path))
	}))
	backend.Config.ConnState = func(c net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
			connsMu.Lock()
			activeConns = append(activeConns, c)
			connsMu.Unlock()
		}
	}
	backend.StartTLS()
	defer backend.Close()

	ps, tok, proxyRoots := startRouteProxyWithUpstreamCA(t, backend.Certificate(), nil)
	proxyURL, _ := url.Parse(fmt.Sprintf("http://inspect:%s@127.0.0.1:%d", tok, ps.Port()))
	transport := &http.Transport{Proxy: http.ProxyURL(proxyURL), TLSClientConfig: &tls.Config{RootCAs: proxyRoots}, MaxIdleConnsPerHost: 1}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}

	for _, p := range []string{"/one", "/two"} {
		resp, err := client.Get(backend.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "ok:"+p {
			t.Fatalf("GET %s = %d %q", p, resp.StatusCode, body)
		}
	}
	if got := newConns.Load(); got != 1 {
		t.Fatalf("upstream connections accepted = %d, want 1 reused connection", got)
	}

	// Simulate upstream idle close before the next request on the same tunnel.
	connsMu.Lock()
	for _, c := range activeConns {
		_ = c.Close()
	}
	connsMu.Unlock()

	resp, err := client.Get(backend.URL + "/three")
	if err != nil {
		t.Fatalf("GET /three after idle close: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok:/three" {
		t.Fatalf("GET /three = %d %q", resp.StatusCode, body)
	}
	if got := newConns.Load(); got != 2 {
		t.Fatalf("upstream connections after redial = %d, want 2", got)
	}
}
