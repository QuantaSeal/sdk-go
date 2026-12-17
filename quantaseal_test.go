package quantaseal

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func reply(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func envelope(data any) map[string]any {
	return map[string]any{"success": true, "data": data, "meta": map[string]any{}}
}

func TestTheKeyTravelsInXAPIKey(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/proxy/integrations" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		if r.Header.Get("X-API-Key") != "test-key" {
			t.Errorf("the key was not sent in X-API-Key")
		}
		if r.Header.Get("Authorization") != "" {
			t.Errorf("an Authorization header was sent")
		}
		if r.Header.Get("User-Agent") != UserAgent {
			t.Errorf("unexpected user agent: %s", r.Header.Get("User-Agent"))
		}
		if r.URL.Query().Get("page_size") != "5" {
			t.Errorf("page_size missing from %s", r.URL.RawQuery)
		}
		reply(w, 200, envelope(Json{"integrations": []any{}, "total": 0}))
	}))
	defer server.Close()

	got, err := New(server.URL, "test-key").ProxyListIntegrations(context.Background(), &ProxyListIntegrationsOptions{PageSize: 5})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got["total"].(float64) != 0 {
		t.Errorf("unexpected answer: %v", got)
	}
}

func TestEncryptSendsBase64AndReadsTheEnvelope(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &body)
		if body["plaintext"] != "aGVsbG8=" {
			t.Errorf("plaintext was not base64: %v", body["plaintext"])
		}
		reply(w, 200, envelope(Json{"ciphertext": "c", "signature": "s", "envelope": Json{"k": "v"}, "encryption_metadata": Json{}}))
	}))
	defer server.Close()

	got, err := New(server.URL, "test-key").Encrypt(context.Background(), []byte("hello"), nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got.Ciphertext != "c" || got.Envelope["k"] != "v" {
		t.Errorf("unexpected result: %+v", got)
	}
}

func TestVaultSealReturnsTheEntryID(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply(w, 201, envelope(Json{"entry_id": "e-1", "mpc_enabled": false}))
	}))
	defer server.Close()

	id, err := New(server.URL, "test-key").VaultSeal(context.Background(), "n", "api_key", Json{"k": "v"}, &VaultSealOptions{TTLDays: 3})
	if err != nil || id != "e-1" {
		t.Fatalf("got %q, %v", id, err)
	}
}

func TestAnErrorAnswerBecomesAnAPIError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply(w, 409, map[string]any{"success": false, "error": map[string]any{"code": "http_409", "message": "taken"}})
	}))
	defer server.Close()

	_, err := New(server.URL, "test-key").VaultSeal(context.Background(), "n", "api_key", Json{}, nil)
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 409 || apiErr.Message != "taken" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestAnUploadIsMultipart(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			t.Errorf("not multipart: %s", r.Header.Get("Content-Type"))
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Fatalf("bad form: %v", err)
		}
		if r.FormValue("ttl_days") != "3" {
			t.Errorf("ttl_days missing")
		}
		reply(w, 201, envelope(Json{"file_id": "f-1"}))
	}))
	defer server.Close()

	got, err := New(server.URL, "test-key").MFTUpload(context.Background(), "a.txt", []byte("hello"), 3)
	if err != nil || got["file_id"] != "f-1" {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestAReportComesBackAsBytes(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v2/compliance/report/soc2" || r.URL.Query().Get("format") != "pdf" {
			t.Errorf("unexpected request: %s?%s", r.URL.Path, r.URL.RawQuery)
		}
		_, _ = w.Write([]byte("%PDF-1.7"))
	}))
	defer server.Close()

	got, err := New(server.URL, "test-key").ComplianceGenerateReport(context.Background(), "soc2", &ComplianceGenerateReportOptions{Format: "pdf"})
	if err != nil || string(got) != "%PDF-1.7" {
		t.Fatalf("got %q, %v", got, err)
	}
}
