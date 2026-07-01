package oob_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/user/nuclei-go/pkg/oob"
)

// mockServer simulates the interact.sh API.
type mockServer struct {
	token       string
	callbackURL string
	interactions []interface{}
}

func newMockServer() *httptest.Server {
	state := &mockServer{
		token:       "test-token-abc123",
		callbackURL: "", // set after server starts
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/register", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]string{
			"token":   state.token,
			"aes_key": "test-aes-key",
			"domain":  r.Host + ".oast.me",
			"message": "registered",
		}
		json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("/poll", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Return one fake interaction
		interaction := map[string]interface{}{
			"protocol":       "http",
			"unique-id":      "test-token-abc123",
			"full-id":        "test-token-abc123.oast.me",
			"raw-request":    "GET / HTTP/1.1\r\nHost: test-token-abc123.oast.me\r\n\r\n",
			"raw-response":   "HTTP/1.1 200 OK\r\n\r\n",
			"remote-address": "1.2.3.4",
			"timestamp":      time.Now().Format(time.RFC3339),
		}
		interactionJSON, _ := json.Marshal(interaction)
		resp := map[string]interface{}{
			"data":    []string{string(interactionJSON)},
			"aes_key": "test-aes-key",
		}
		json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("/deregister", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	})

	srv := httptest.NewServer(mux)
	state.callbackURL = "http://" + srv.Listener.Addr().String()
	return srv
}

func TestOOBNewRegisters(t *testing.T) {
	srv := newMockServer()
	defer srv.Close()

	client, err := oob.New(srv.URL)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	if client.Token() == "" {
		t.Error("Token should be non-empty after registration")
	}
	if client.CallbackURL() == "" {
		t.Error("CallbackURL should be non-empty after registration")
	}
	if !strings.HasPrefix(client.CallbackURL(), "http://") {
		t.Errorf("CallbackURL should start with http://, got: %q", client.CallbackURL())
	}
}

func TestOOBPollReceivesInteractions(t *testing.T) {
	srv := newMockServer()
	defer srv.Close()

	client, err := oob.New(srv.URL)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	client.StartPolling(ctx, 50*time.Millisecond)
	time.Sleep(150*time.Millisecond) // allow at least 2 poll cycles

	interactions := client.Interactions("")
	if len(interactions) == 0 {
		t.Error("expected at least one interaction after polling")
	}
}

func TestOOBHasInteractionCorrelation(t *testing.T) {
	srv := newMockServer()
	defer srv.Close()

	client, err := oob.New(srv.URL)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	client.StartPolling(ctx, 50*time.Millisecond)
	time.Sleep(150*time.Millisecond)

	// The mock returns interactions with unique-id "test-token-abc123"
	if !client.HasInteraction("test-token") {
		t.Error("HasInteraction should return true for partial prefix match")
	}
	if client.HasInteraction("nonexistent-prefix-xyz") {
		t.Error("HasInteraction should return false for unmatched prefix")
	}
}

func TestOOBInjectVars(t *testing.T) {
	srv := newMockServer()
	defer srv.Close()

	client, err := oob.New(srv.URL)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	vars := client.InjectVars()
	if _, ok := vars["interactsh-url"]; !ok {
		t.Error("InjectVars should include interactsh-url key")
	}
	if _, ok := vars["interactsh-token"]; !ok {
		t.Error("InjectVars should include interactsh-token key")
	}
	if vars["interactsh-url"] == "" {
		t.Error("interactsh-url should be non-empty")
	}
}

func TestOOBDeregister(t *testing.T) {
	srv := newMockServer()
	defer srv.Close()

	client, err := oob.New(srv.URL)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Should not panic or error
	client.Deregister()
}

func TestOOBNewBadServer(t *testing.T) {
	_, err := oob.New("http://127.0.0.1:19999") // nothing listening
	if err == nil {
		t.Error("expected error connecting to non-existent server")
	}
}
