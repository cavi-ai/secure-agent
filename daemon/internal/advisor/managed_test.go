package advisor

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestDiscoverServersFindsOpenAICompatible(t *testing.T) {
	// Stub /v1/models on one of the discover ports... we can't bind fixed
	// ports safely in CI, so test probePort against a random-port stub.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			w.WriteHeader(404)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]string{{"id": "qwen3-4b"}, {"id": "llama-3.2-3b"}},
		})
	}))
	defer srv.Close()
	var port int
	fmt.Sscanf(srv.URL[strings.LastIndex(srv.URL, ":")+1:], "%d", &port)

	got := probePort(port)
	if got == nil {
		t.Fatal("expected the stub to be discovered")
	}
	if len(got.Models) != 2 || got.Models[0] != "llama-3.2-3b" { // sorted
		t.Fatalf("models = %v", got.Models)
	}
	if got.Kind != "openai-compatible" && port != 11434 {
		t.Fatalf("kind = %q", got.Kind)
	}
	if got.Endpoint != fmt.Sprintf("http://127.0.0.1:%d", port) {
		t.Fatalf("endpoint = %q", got.Endpoint)
	}
}

func TestProbeEndpointIdentifiesMLXAgentMLXLMAndCustomBuilds(t *testing.T) {
	mlxAgentSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("X-MLX-Agent-Transport", "openai-http")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]string{
				{"id": "mlx-community/Qwen3.5-4B-MLX-4bit", "owned_by": "mlx-agent"},
			},
		})
	}))
	defer mlxAgentSrv.Close()

	mlxLMSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]string{
				{"id": "mlx-community/Qwen3.5-4B-MLX-4bit", "owned_by": "mlx_lm"},
			},
		})
	}))
	defer mlxLMSrv.Close()

	customBuildSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]string{
				{"id": "custom-local-build", "owned_by": "local"},
			},
		})
	}))
	defer customBuildSrv.Close()

	ollamaCustomPortSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []map[string]string{{"id": "llama3.2:3b", "owned_by": "library"}},
			})
		case "/api/tags":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []map[string]any{{"name": "llama3.2:3b", "size": int64(2_019_393_189)}},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ollamaCustomPortSrv.Close()

	if got := probeEndpoint(mlxAgentSrv.URL, ""); got == nil || got.Kind != "mlx-agent" {
		t.Fatalf("mlx-agent probe = %+v, want kind mlx-agent", got)
	}
	if got := probeEndpoint(mlxLMSrv.URL, ""); got == nil || got.Kind != "mlx-lm" {
		t.Fatalf("mlx-lm probe = %+v, want kind mlx-lm", got)
	}
	if got := probeEndpoint(ollamaCustomPortSrv.URL, ""); got == nil || got.Kind != "ollama" || got.Sizes["llama3.2:3b"] != 2_019_393_189 {
		t.Fatalf("custom-port ollama probe = %+v, want kind ollama + size", got)
	}
	ollamaEndpoint := ollamaCustomPortSrv.URL + "/v1"
	if got := probeEndpoint(ollamaEndpoint, ""); got == nil || got.Kind != "ollama" || got.Sizes["llama3.2:3b"] != 2_019_393_189 {
		t.Fatalf("ollama probe at /v1 = %+v, want kind ollama + size", got)
	}

	// Non-loopback endpoints are ignored; valid extra loopback endpoints are discovered.
	found := DiscoverServersWith([]string{"http://192.168.1.10:8080", customBuildSrv.URL, mlxAgentSrv.URL, ollamaEndpoint, ollamaCustomPortSrv.URL})
	kinds := map[string]string{}
	for _, srv := range found {
		kinds[srv.Endpoint] = srv.Kind
	}
	if kinds[customBuildSrv.URL] != "openai-compatible" || kinds[mlxAgentSrv.URL] != "mlx-agent" {
		t.Fatalf("DiscoverServersWith kinds = %+v", kinds)
	}
	if _, remotePresent := kinds["http://192.168.1.10:8080"]; remotePresent {
		t.Fatal("non-loopback endpoint must never be dialed or discovered")
	}
	if kinds[ollamaEndpoint] != "ollama" || kinds[ollamaCustomPortSrv.URL] != "" {
		t.Fatalf("discovery returned multiple endpoints or missed Ollama: %+v", kinds)
	}
}

func TestDiscoverServersIgnoresNonModelServers(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("hello"))
	}))
	defer srv.Close()
	var port int
	fmt.Sscanf(srv.URL[strings.LastIndex(srv.URL, ":")+1:], "%d", &port)
	if got := probePort(port); got != nil {
		t.Fatalf("non-model server must not be discovered: %+v", got)
	}
	if got := probePort(1); got != nil {
		t.Fatal("closed port must not be discovered")
	}
}

// fakeModelServer re-executes this test binary as a model server, so the
// subprocess test does not depend on an installed Python interpreter.
func fakeModelServer(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell script")
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "mlx-agent")
	script := "#!/bin/sh\nexport SECURE_AGENT_TEST_MODEL_SERVER=1\nexec '" +
		strings.ReplaceAll(executable, "'", "'\"'\"'") +
		"' -test.run='^TestManagedModelServerHelper$' -- \"$@\"\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin
}

func TestManagedModelServerHelper(t *testing.T) {
	if os.Getenv("SECURE_AGENT_TEST_MODEL_SERVER") != "1" {
		return
	}
	if len(os.Args) < 4 || os.Args[2] != "--" {
		t.Fatal("missing managed server arguments")
	}
	if len(os.Args) < 6 || os.Args[3] != "serve" || os.Args[4] != "private-worker" {
		t.Fatal("private MLX agent command required")
	}
	args := flag.NewFlagSet("model-server", flag.ContinueOnError)
	model := args.String("model", "", "model ID")
	descriptor := args.Int("socket-fd", 0, "inherited Unix listener")
	describe := args.Bool("describe", false, "protocol")
	if err := args.Parse(os.Args[5:]); err != nil {
		t.Fatal(err)
	}
	if *describe {
		fmt.Print(`{"protocol":"inherited-unix-v1"}`)
		os.Exit(0)
	}
	if *model != "fake-4b" || *descriptor != 3 || args.NArg() != 0 {
		t.Fatalf("invalid managed server arguments: %v", os.Args[3:])
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /_mlx/private", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"protocol":"inherited-unix-v1"}`) })
	mux.HandleFunc("POST /v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"choices":[{"message":{"content":"fixture"}}]}`)
	})
	file := os.NewFile(uintptr(*descriptor), "private-listener")
	listener, err := net.FileListener(file)
	file.Close()
	if err != nil || listener.Addr().Network() != "unix" {
		t.Fatal("model received a non-private listener")
	}
	if err := http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-MLX-Agent-Transport", "inherited-unix-v1")
		mux.ServeHTTP(w, r)
	})); err != nil {
		t.Fatal(err)
	}
}

func TestLaunchManagedSpawnsAndServes(t *testing.T) {
	bin := fakeModelServer(t)
	// Launch the helper even when no external runtime is available on PATH.
	t.Setenv("PATH", "")
	process, err := LaunchManaged(ManagedSpec{Model: "fake-4b", Bin: bin})
	if err != nil {
		t.Fatalf("LaunchManaged: %v", err)
	}
	defer func() {
		_ = process.cmd.Process.Kill()
		_ = process.cmd.Wait()
		process.cleanup()
	}()

	if mode, err := os.Stat(process.directory); err != nil || mode.Mode().Perm() != 0700 {
		t.Fatalf("private directory permissions: %v, %v", mode, err)
	}
	// The full race suite runs every package concurrently; process startup can
	// exceed five seconds on a loaded CI host even though the helper is healthy.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if !process.waitReady(ctx, 15*time.Second) {
		t.Fatal("managed server never became ready")
	}
}

func TestLaunchManagedMissingBinary(t *testing.T) {
	_, err := LaunchManaged(ManagedSpec{Model: "x", Bin: "/nonexistent/mlx-agent"})
	if err == nil {
		t.Fatal("missing binary must error loudly")
	}
}
