package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/cavi-ai/secure-agent/daemon/internal/event"
)

// streamTypes reads the comma-separated ?types= values, dropping empties.
func streamTypes(values []string) []string {
	var out []string
	for _, v := range values {
		for _, t := range strings.Split(v, ",") {
			if t = strings.TrimSpace(t); t != "" {
				out = append(out, t)
			}
		}
	}
	return out
}

// handleEventStream is the SSE live feed: one persistent connection per
// console, every bus event pushed as it happens — replaces the 2 s poll.
// Events arrive on the shared bus; this handler only fans them out.
// ?types=flag,posture limits the stream to those delta types.
//
// The API listens on a 0600 unix socket, so the feed inherits that boundary:
// anything that can read it can already read every other endpoint.
func (a *API) handleEventStream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if a.deltaHub == nil {
		http.Error(w, "event stream not enabled", http.StatusServiceUnavailable)
		return
	}

	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	// Subscribe BEFORE the greeting: the greeting line is the client's
	// "stream is live" signal, so it must mean events published from now on
	// actually reach this connection. Subscribing after writing it opened a
	// race window where events published between greeting and subscription
	// were silently dropped (seen as an e2e flake: guard lifecycle events
	// fired into a not-yet-subscribed stream).
	types := streamTypes(r.URL.Query()["types"])
	sub := a.deltaHub.Subscribe(types...)
	defer func() {
		a.deltaHub.Unsubscribe(sub)
	}()

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	if _, err := fmt.Fprint(w, ": secure-agent event stream\n\n"); err != nil {
		return
	}
	if len(types) > 0 {
		// A filtered stream can stay quiet for hours; this frame tells the
		// client it is live, as the first delta does on an unfiltered one.
		if _, err := fmt.Fprint(w, "event: ready\ndata: {}\n\n"); err != nil {
			return
		}
	}
	fl.Flush()

	// Heartbeat keeps proxies/middleboxes from idling the connection out and
	// gives the client a liveness signal.
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case d, ok := <-sub:
			if !ok {
				return
			}
			data, err := json.Marshal(d.Data)
			if err != nil {
				continue
			}
			if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", d.Type, data); err != nil {
				return
			}
			fl.Flush()
		case <-heartbeat.C:
			if _, err := fmt.Fprint(w, ": ping\n\n"); err != nil {
				return
			}
			fl.Flush()
		}
	}
}

// publishGuardEvent emits a guard lifecycle event on the bus (nil-safe).
// Detail carries only rule/agent — never paths, which can be secret-adjacent.
func (a *API) publishGuardEvent(kind event.Kind, detail string) {
	if a.publishEvent == nil {
		return
	}
	a.publishEvent(event.Event{Kind: kind, TS: time.Now().UTC(), Detail: detail})
}
