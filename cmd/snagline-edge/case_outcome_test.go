package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/avivsinai/snagline/internal/controlclient"
	"github.com/avivsinai/snagline/internal/edge"
	"github.com/avivsinai/snagline/internal/identity"
	"github.com/avivsinai/snagline/internal/ssp"
)

func TestCaseSavedDuringControlOutageIsReportedAndRetried(t *testing.T) {
	control := &fakeControl{status: http.StatusServiceUnavailable, code: "unavailable"}
	handler := newCaseOutcomeHandler(t, control)

	for _, step := range []struct{ method, path, body, code string }{
		{http.MethodPost, "/v1/cases", openCaseBody("b"), "case_pending"},
		{http.MethodPost, "/v1/cases", openCaseBody("b"), "already_pending"},
		{http.MethodGet, "/v1/cases/case-1", "", "case_pending"},
		{http.MethodPost, "/v1/cases/case-1/retry", "", "case_pending"},
	} {
		if status, reply := serveCase(t, handler, step.method, step.path, step.body); reply.Code != step.code {
			t.Fatalf("%s %s during outage = %d %q, want %q", step.method, step.path, status, reply.Code, step.code)
		}
	}

	control.status = http.StatusOK
	if status, reply := serveCase(t, handler, http.MethodPost, "/v1/cases/case-1/retry", ""); status != http.StatusAccepted {
		t.Fatalf("retry after outage = %d %q, want 202", status, reply.Code)
	}
	if len(control.submitted) != 3 || control.submitted[2] != control.submitted[0] {
		t.Fatal("retry did not resubmit the saved bytes")
	}
	control.status, control.code = http.StatusGone, "gone"
	if status, reply := serveCase(t, handler, http.MethodPost, "/v1/cases/case-1/retry", ""); reply.Code != "already_accepted" {
		t.Fatalf("late retry of an accepted case = %d %q, want already_accepted", status, reply.Code)
	}
	if status, reply := serveCase(t, handler, http.MethodPost, "/v1/cases", openCaseBody("d")); reply.Code != "already_accepted" {
		t.Fatalf("open of an accepted case = %d %q, want already_accepted", status, reply.Code)
	}
}

func TestDefinitelyRejectedCaseCanBeOpenedAgain(t *testing.T) {
	control := &fakeControl{status: http.StatusUnprocessableEntity, code: "unprocessable"}
	handler := newCaseOutcomeHandler(t, control)

	if status, reply := serveCase(t, handler, http.MethodPost, "/v1/cases", openCaseBody("b")); status != http.StatusUnprocessableEntity || reply.Code != "case_rejected" {
		t.Fatalf("open with a stale registry = %d %q, want 422 case_rejected", status, reply.Code)
	}
	control.status = http.StatusOK
	status, reply := serveCase(t, handler, http.MethodPost, "/v1/cases", openCaseBody("d"))
	if status != http.StatusAccepted {
		t.Fatalf("second open with the current registry = %d %q, want 202", status, reply.Code)
	}
	if len(control.submitted) != 2 || !strings.Contains(control.submitted[1], testCommitment("d")) {
		t.Fatalf("second open did not submit the new registry binding: %q", control.submitted)
	}
}

// Control judges a resent envelope before it looks for an earlier commit, so
// "gone" on a retry does not say if the first submission was accepted.
func TestLateRetryRejectsOnlyACaseThatTheAuthorityDoesNotHold(t *testing.T) {
	control := &fakeControl{status: http.StatusServiceUnavailable, code: "unavailable"}
	handler := newCaseOutcomeHandler(t, control)
	const open, retry = "/v1/cases", "/v1/cases/case-1/retry"

	for index, step := range []struct {
		path               string
		status             int
		code               string
		readStatus         int
		readCode, wantCode string
	}{
		{open, http.StatusServiceUnavailable, "unavailable", 0, "", "case_pending"},
		{retry, http.StatusGone, "gone", http.StatusServiceUnavailable, "unavailable", "case_pending"},
		{retry, http.StatusGone, "gone", http.StatusForbidden, "forbidden", "case_pending"},
		{retry, http.StatusGone, "gone", http.StatusGone, "gone", "already_accepted"},
		{open, http.StatusOK, "", 0, "", "already_pending"},
		{retry, http.StatusGone, "gone", http.StatusNotFound, "not_found", "case_rejected"},
		// The next resend has an unknown result, so the case waits again.
		{retry, http.StatusServiceUnavailable, "unavailable", 0, "", "case_pending"},
		{open, http.StatusOK, "", 0, "", "already_pending"},
		{retry, http.StatusGone, "gone", http.StatusNotFound, "not_found", "case_rejected"},
	} {
		control.status, control.code = step.status, step.code
		control.readStatus, control.readCode = step.readStatus, step.readCode
		body := ""
		if step.path == open {
			body = openCaseBody("d")
		}
		if status, reply := serveCase(t, handler, http.MethodPost, step.path, body); reply.Code != step.wantCode {
			t.Fatalf("step %d: %s = %d %q, want %q", index, step.path, status, reply.Code, step.wantCode)
		}
	}
	for _, raw := range control.submitted {
		if raw != control.submitted[0] {
			t.Fatal("a retry did not resubmit the saved bytes")
		}
	}

	control.status = http.StatusOK
	if status, reply := serveCase(t, handler, http.MethodPost, open, openCaseBody("d")); status != http.StatusAccepted {
		t.Fatalf("open after the confirmed rejection = %d %q, want 202", status, reply.Code)
	}
}

// fakeControl answers case submissions with one fixed status and records the
// exact bytes that it received. Reads of a committed case get their own status.
type fakeControl struct {
	status     int
	code       string
	readStatus int
	readCode   string
	submitted  []string
}

func (c *fakeControl) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		w.WriteHeader(c.readStatus)
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "code": c.readCode})
		return
	}
	raw, _ := io.ReadAll(r.Body)
	c.submitted = append(c.submitted, string(raw))
	w.WriteHeader(c.status)
	if c.status != http.StatusOK {
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "code": c.code})
		return
	}
	header, _ := ssp.ReadHeader(raw)
	commitment, _ := ssp.EnvelopeCommitment(raw, time.Now())
	_ = json.NewEncoder(w).Encode(map[string]any{"authority_id": "authority", "revision": 7, "envelope_id": header.ID, "commitment": commitment})
}

func newCaseOutcomeHandler(t *testing.T, control *fakeControl) http.Handler {
	t.Helper()
	server := httptest.NewTLSServer(control)
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := controlclient.New(controlclient.Config{
		Endpoint: server.URL,
		TLS:      &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: server.TLS.Certificates},
		Workload: edge.WorkloadIdentity{PrincipalID: "edge-principal", EdgeID: "edge-a", EdgeGeneration: 2},
	})
	if err != nil {
		t.Fatal(err)
	}
	key, err := identity.NewEd25519SigningKey(ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := edge.NewCaseSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	db := openEdgeRuntimeTestDB(t)
	envelopes := 0
	service, err := edge.NewService(edge.ServiceConfig{EdgeID: "edge-a", EdgeGeneration: 2, PrincipalID: "edge-principal", AuthorKeyID: "edge-key", Signer: signer, Store: db, Gateway: client, EnvelopeTTL: time.Hour, NewID: func() (string, error) {
		envelopes++
		return fmt.Sprintf("envelope-%d", envelopes), nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	return newHandler(edgeLocalAPI{Service: service, db: db})
}

func openCaseBody(registryDigit string) string {
	return fmt.Sprintf(`{"case_id":"case-1","domain":"runtime","summary":"secret","public_summary":"public","context_manifest":%q,"registry":{"routing_epoch":1,"revision":2,"hash":%q}}`, testCommitment("a"), testCommitment(registryDigit))
}

func serveCase(t *testing.T, handler http.Handler, method, path, body string) (int, apiError) {
	t.Helper()
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequestWithContext(context.Background(), method, path, strings.NewReader(body)))
	var reply apiError
	if recorder.Code != http.StatusAccepted {
		if err := json.Unmarshal(recorder.Body.Bytes(), &reply); err != nil {
			t.Fatal(err)
		}
	}
	return recorder.Code, reply
}
