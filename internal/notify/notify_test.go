package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestDisabledWebhookIsNoOp(t *testing.T) {
	n := New("", nil)
	if n.Enabled() {
		t.Fatal("notifier with empty webhook should be disabled")
	}
	if err := n.Send(context.Background(), EventScanDone, "t", "m"); err != nil {
		t.Fatalf("Send on disabled notifier should be a silent no-op, got %v", err)
	}
}

func TestSendPostsDiscordEmbed(t *testing.T) {
	var hits int32
	var gotTitle, gotDesc string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		body, _ := io.ReadAll(r.Body)
		var payload struct {
			Embeds []struct {
				Title       string `json:"title"`
				Description string `json:"description"`
			} `json:"embeds"`
		}
		if err := json.Unmarshal(body, &payload); err != nil || len(payload.Embeds) != 1 {
			t.Errorf("unexpected payload: %s", body)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		gotTitle = payload.Embeds[0].Title
		gotDesc = payload.Embeds[0].Description
		w.WriteHeader(http.StatusNoContent) // Discord répond 204
	}))
	defer srv.Close()

	n := New(srv.URL, nil) // events vide = tous
	if err := n.Send(context.Background(), EventScanDone, "Scan terminé", "42 hôtes"); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if hits != 1 {
		t.Fatalf("expected 1 POST, got %d", hits)
	}
	if gotTitle != "Scan terminé" || gotDesc != "42 hôtes" {
		t.Errorf("embed = %q / %q, want title+desc transmis", gotTitle, gotDesc)
	}
}

func TestEventFiltering(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	// N'autorise que scan_done : scan_started doit être ignoré.
	n := New(srv.URL, []string{string(EventScanDone)})
	if err := n.Send(context.Background(), EventScanStarted, "x", "y"); err != nil {
		t.Fatalf("filtered Send should be a no-op, got %v", err)
	}
	if hits != 0 {
		t.Fatalf("filtered event should not POST, got %d hits", hits)
	}
	if err := n.Send(context.Background(), EventScanDone, "x", "y"); err != nil {
		t.Fatalf("Send: %v", err)
	}
	if hits != 1 {
		t.Fatalf("allowed event should POST once, got %d", hits)
	}
}
