package unifi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/evilbotnet/netsurvey/internal/discover"
	"github.com/evilbotnet/netsurvey/internal/model"
)

// mockUDR serves canned Integration + legacy responses over TLS, exercising
// the self-signed-cert path the real client uses.
func mockUDR(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/proxy/network/integration/v1/sites", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "test-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"data":[{"id":"site-uuid-1","name":"default"}]}`))
	})
	mux.HandleFunc("/proxy/network/integration/v1/sites/site-uuid-1/clients", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"offset":0,"limit":200,"count":1,"totalCount":1,"data":[
			{"id":"c1","name":"pi5","macAddress":"B8:27:EB:AA:BB:CC","ipAddress":"192.168.1.50","type":"WIRED","connectedAt":"2026-06-01T10:00:00Z"}
		]}`))
	})
	mux.HandleFunc("/proxy/network/api/s/default/rest/user", func(w http.ResponseWriter, r *http.Request) {
		// Includes an offline device not present in the live list.
		w.Write([]byte(`{"data":[
			{"mac":"b8:27:eb:aa:bb:cc","hostname":"raspberrypi","name":"pi5","oui":"Raspberry Pi","first_seen":1700000000,"last_seen":1765000000,"fingerprint":{"os_name":"Linux"}},
			{"mac":"24:62:ab:11:22:33","hostname":"esp-sensor","oui":"Espressif","first_seen":1690000000,"last_seen":1690500000}
		]}`))
	})
	return httptest.NewTLSServer(mux)
}

func TestUniFiCollect(t *testing.T) {
	srv := mockUDR(t)
	defer srv.Close()

	c := New(srv.URL, "test-key", "default")
	obs, err := c.Collect(context.Background(), discover.Target{})
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 2 {
		t.Fatalf("got %d observations, want 2 (live + offline merged by MAC)", len(obs))
	}

	byMAC := map[string]model.Observation{}
	for _, o := range obs {
		byMAC[model.NormalizeMAC(o.MAC)] = o
	}

	pi := byMAC["b8:27:eb:aa:bb:cc"]
	if pi.IP != "192.168.1.50" {
		t.Errorf("pi IP = %q", pi.IP)
	}
	if pi.UniFi == nil || pi.UniFi.Alias != "pi5" || !pi.UniFi.Wired {
		t.Errorf("pi unifi meta = %+v", pi.UniFi)
	}
	if pi.OS != "Linux" {
		t.Errorf("pi OS = %q, want Linux from fingerprint", pi.OS)
	}
	if pi.UniFi.FirstSeen.Unix() != 1700000000 {
		t.Errorf("pi first_seen = %v", pi.UniFi.FirstSeen)
	}

	esp := byMAC["24:62:ab:11:22:33"]
	if esp.Hostname != "esp-sensor" {
		t.Errorf("offline esp not backfilled: %+v", esp)
	}
}

func TestUniFiAuthFailure(t *testing.T) {
	srv := mockUDR(t)
	defer srv.Close()
	c := New(srv.URL, "wrong-key", "default")
	if _, err := c.Sites(context.Background()); err == nil {
		t.Fatal("expected auth error with wrong key")
	}
}
