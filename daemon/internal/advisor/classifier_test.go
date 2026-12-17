package advisor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClassifierUsesTypedRoutingAndMasksState(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/systemone" {
			t.Error(r.URL.Path)
		}
		var req struct {
			State, Model string
			Questions    map[string]struct {
				Type     string
				Criteria map[string]string
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		if strings.Contains(req.State, "secret-fixture") || !strings.Contains(req.State, "[REDACTED]") || req.Model != "local-kev" || req.Questions["context"].Type != "choice" || len(req.Questions["context"].Criteria) != 4 {
			t.Errorf("invalid classifier request: %+v", req)
		}
		w.Write([]byte(`{"answers":{"context":{"type":"choice","choice":"session","confidence":0.73,"probabilities":{"session":0.8,"operator_history":0.1,"sufficient":0.05,"unknown":0.05}}}}`))
	}))
	defer srv.Close()
	s := New(Config{Enabled: true, Endpoint: srv.URL, ClassifierEndpoint: srv.URL, ClassifierModel: "local-kev", Mask: func(v string) (string, bool) { return strings.ReplaceAll(v, "secret-fixture", "[REDACTED]"), true }}, &memSink{})
	result, err := s.classifyEvidence(context.Background(), "secret-fixture")
	if err != nil || !strings.Contains(result, `"advisory_only":true`) || !strings.Contains(result, `"choice":"session"`) {
		t.Fatalf("result=%s err=%v", result, err)
	}
}

func TestClassifierUnavailableAndInvalidOutputsCannotBecomeAdvice(t *testing.T) {
	for _, response := range []string{`not json`, `{"answers":{"context":{"type":"choice","choice":"allow-secret","probabilities":{}}}}`, `{"answers":{"context":{"type":"choice","choice":"session","probabilities":{"session":0.8,"operator_history":0.8,"sufficient":0.8,"unknown":0.8}}}}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(response)) }))
		s := New(Config{Enabled: true, Endpoint: srv.URL, ClassifierEndpoint: srv.URL}, &memSink{})
		result, err := s.classifyEvidence(context.Background(), "a fixture finding")
		srv.Close()
		if err != nil || !strings.Contains(result, `"available":false`) || s.Health().CircuitOpen {
			t.Fatalf("malformed classifier output affected advisor: %s %v", result, err)
		}
	}
	s := New(Config{Enabled: true, Endpoint: "http://127.0.0.1:1", ClassifierEndpoint: "http://127.0.0.1:1"}, &memSink{})
	ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
	defer cancel()
	result, err := s.classifyEvidence(ctx, "a fixture finding")
	if err != nil || !strings.Contains(result, `"available":false`) {
		t.Fatalf("offline classifier did not fall back: %s %v", result, err)
	}
	if New(Config{Enabled: true, Endpoint: "http://127.0.0.1:1", ClassifierEndpoint: "https://example.com"}, &memSink{}) != nil {
		t.Fatal("remote classifier accepted")
	}
}

func TestClassifierRejectsIncompleteAndInconsistentAnswers(t *testing.T) {
	for _, body := range []string{
		`{"answers":{"context":{"type":"choice","choice":"session","probabilities":{"session":0.8,"operator_history":0.1,"sufficient":0.05,"unknown":0.05}}}}`,
		`{"truncated":true,"answers":{"context":{"type":"choice","choice":"session","confidence":0.73,"probabilities":{"session":0.8,"operator_history":0.1,"sufficient":0.05,"unknown":0.05}}}}`,
		`{"answers":{"context":{"type":"choice","choice":"unknown","confidence":0.73,"probabilities":{"session":0.8,"operator_history":0.1,"sufficient":0.05,"unknown":0.05}}}}`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(body)) }))
		s := New(Config{Enabled: true, Endpoint: srv.URL, ClassifierEndpoint: srv.URL}, &memSink{})
		result, err := s.classifyEvidence(context.Background(), "finding")
		srv.Close()
		if err != nil || !strings.Contains(result, `"available":false`) {
			t.Fatalf("invalid classifier envelope accepted: %s", result)
		}
	}
}

func TestClassifyDiscussionWorktreeAndAnalysis(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/systemone" {
			t.Errorf("path = %q, want /v1/systemone", r.URL.Path)
		}
		var req struct {
			State     string
			Model     string
			Questions map[string]struct {
				Type     string
				Criteria map[string]string
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(req.State, "secret-fixture") {
			t.Fatalf("unmasked secret reached classifier: %q", req.State)
		}
		if _, ok := req.Questions["context"].Criteria["likely_removable"]; ok {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"answers": map[string]any{
					"context": map[string]any{
						"type":       "choice",
						"choice":     "likely_removable",
						"confidence": 0.80,
						"probabilities": map[string]float64{
							"likely_removable": 0.85,
							"needs_review":     0.05,
							"deep_discussion":  0.05,
							"unknown":          0.05,
						},
					},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"answers": map[string]any{
				"context": map[string]any{
					"type":       "choice",
					"choice":     "routine_activity",
					"confidence": 0.76,
					"probabilities": map[string]float64{
						"routine_activity":    0.82,
						"needs_investigation": 0.08,
						"deep_discussion":     0.05,
						"unknown":             0.05,
					},
				},
			},
		})
	}))
	defer srv.Close()

	// Nil and unconfigured subscribers degrade safely without network calls.
	var nilSub *Subscriber
	if got := nilSub.ClassifyDiscussion(context.Background(), "worktree", "wt"); got.Available {
		t.Fatalf("nil subscriber = %+v, want unavailable", got)
	}
	unconfigured := New(Config{Enabled: true, Endpoint: srv.URL}, &memSink{})
	if got := unconfigured.ClassifyDiscussion(context.Background(), "worktree", "wt"); got.Available {
		t.Fatalf("unconfigured classifier = %+v, want unavailable", got)
	}

	s := New(Config{
		Enabled:            true,
		Endpoint:           srv.URL,
		ClassifierEndpoint: srv.URL,
		ClassifierModel:    "local-kev",
		Mask: func(v string) (string, bool) {
			if strings.Contains(v, "FAILMASK") {
				return "", true
			}
			return strings.ReplaceAll(v, "secret-fixture", "[REDACTED]"), true
		},
	}, &memSink{})
	// Real Subscriber.mask propagates errors as unmaskable secrets; install custom failing masker only when testing unmasked error:
	wt := s.ClassifyDiscussion(context.Background(), "worktree", "secret-fixture worktree clean merged")
	if !wt.Available || wt.Choice != "likely_removable" || wt.Confidence < 0.79 || wt.Model != "local-kev" {
		t.Fatalf("worktree decision = %+v", wt)
	}
	an := s.ClassifyDiscussion(context.Background(), "analysis", "routine test fixture read")
	if !an.Available || an.Choice != "routine_activity" || an.Confidence < 0.75 {
		t.Fatalf("analysis decision = %+v", an)
	}
	if got := s.ClassifyDiscussion(context.Background(), "unknown_kind", "x"); got.Available {
		t.Fatalf("unsupported kind = %+v, want unavailable", got)
	}

	// Unmaskable secret fails closed before dialing the classifier server.
	hits := 0
	noHitSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
	}))
	defer noHitSrv.Close()
	failMaskSub := New(Config{
		Enabled:            true,
		Endpoint:           noHitSrv.URL,
		ClassifierEndpoint: noHitSrv.URL,
		Mask:               func(string) (string, bool) { return "", false },
	}, &memSink{})
	if got := failMaskSub.ClassifyDiscussion(context.Background(), "worktree", "raw-secret"); got.Available || hits != 0 {
		t.Fatalf("failed mask = %+v, hits=%d", got, hits)
	}
}
