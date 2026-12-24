package controlclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/avivsinai/snagline/internal/authority"
	"github.com/avivsinai/snagline/internal/edge"
	"github.com/avivsinai/snagline/internal/ssp"
)

type controlRoundTripFunc func(*http.Request) (*http.Response, error)

func (function controlRoundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

func TestSubmitUsesMTLSAndForwardsExactBytesWithoutIdentityHeaders(t *testing.T) {
	serverCert, clientCert, roots := testTLS(t)
	raw := testCaseRaw()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.TLS.Version != tls.VersionTLS13 {
			t.Fatal("request did not arrive over verified TLS 1.3")
		}
		if got := r.Header.Get("X-Principal-ID"); got != "" || r.Header.Get("X-Edge-ID") != "" || r.Header.Get("X-Edge-Generation") != "" {
			t.Fatalf("identity headers=%v", r.Header)
		}
		if r.Method != http.MethodPost || r.URL.Path != "/v1/cases" {
			t.Fatalf("request=%s %s", r.Method, r.URL.Path)
		}
		got, err := io.ReadAll(r.Body)
		if err != nil || string(got) != string(raw) {
			t.Fatalf("body=%q err=%v", got, err)
		}
		_, _ = w.Write([]byte(`{"authority_id":"pg-1","revision":7,"envelope_id":"case-1","commitment":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`))
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()

	client, err := New(Config{Endpoint: server.URL, TLS: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "localhost", RootCAs: roots, Certificates: []tls.Certificate{clientCert}}, Workload: edge.WorkloadIdentity{PrincipalID: "edge-principal", EdgeID: "edge-1", EdgeGeneration: 3}})
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := client.Submit(context.Background(), edge.WorkloadIdentity{PrincipalID: "edge-principal", EdgeID: "edge-1", EdgeGeneration: 3}, raw)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.AuthorityID != "pg-1" || receipt.Revision != 7 || receipt.EnvelopeID != "case-1" {
		t.Fatalf("receipt=%+v", receipt)
	}
}

func TestClientRejectsWeakenedTLSOrWorkloadMismatchBeforeRequest(t *testing.T) {
	_, clientCert, roots := testTLS(t)
	for name, config := range map[string]Config{
		"non-https":   {Endpoint: "http://control.invalid", TLS: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{clientCert}}, Workload: edge.WorkloadIdentity{PrincipalID: "edge"}},
		"tls-12":      {Endpoint: "https://control.invalid", TLS: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{clientCert}}, Workload: edge.WorkloadIdentity{PrincipalID: "edge"}},
		"skip-verify": {Endpoint: "https://control.invalid", TLS: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true, RootCAs: roots, Certificates: []tls.Certificate{clientCert}}, Workload: edge.WorkloadIdentity{PrincipalID: "edge"}},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := New(config); err == nil || got != nil {
				t.Fatalf("New() = %v, %v", got, err)
			}
		})
	}
	client, err := New(Config{Endpoint: "https://control.invalid", TLS: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{clientCert}}, Workload: edge.WorkloadIdentity{PrincipalID: "edge", EdgeID: "edge-1", EdgeGeneration: 1}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Submit(context.Background(), edge.WorkloadIdentity{PrincipalID: "other", EdgeID: "edge-1", EdgeGeneration: 1}, testCaseRaw()); err == nil {
		t.Fatal("mismatched workload reached transport")
	}
}

func TestClientRejectsEndpointComponentWidening(t *testing.T) {
	_, clientCert, roots := testTLS(t)
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{clientCert}}
	for name, endpoint := range map[string]string{
		"scheme":       "http://control.invalid",
		"path":         "https://control.invalid/v1",
		"escaped path": "https://control.invalid/%2f",
		"query":        "https://control.invalid?next=elsewhere",
		"empty query":  "https://control.invalid?",
		"fragment":     "https://control.invalid#fragment",
		"userinfo":     "https://user@control.invalid",
		"opaque":       "https:control.invalid",
	} {
		t.Run(name, func(t *testing.T) {
			client, err := New(Config{Endpoint: endpoint, TLS: tlsConfig, Workload: edge.WorkloadIdentity{PrincipalID: "edge"}})
			if err == nil || client != nil {
				t.Fatalf("New accepted widened endpoint %q", endpoint)
			}
		})
	}
}

func TestClientNeverResendsPostAcross307Or308(t *testing.T) {
	_, clientCert, roots := testTLS(t)
	for _, status := range []int{http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			client, err := New(Config{Endpoint: "https://control.invalid", TLS: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{clientCert}}, Workload: edge.WorkloadIdentity{PrincipalID: "edge", EdgeID: "edge-1", EdgeGeneration: 1}})
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			client.http.Transport = controlRoundTripFunc(func(*http.Request) (*http.Response, error) {
				calls++
				return &http.Response{
					StatusCode: status,
					Header:     http.Header{"Location": []string{"https://control.invalid/redirected"}},
					Body:       io.NopCloser(strings.NewReader(`{"code":"redirect_rejected"}`)),
				}, nil
			})
			_, err = client.Submit(context.Background(), edge.WorkloadIdentity{PrincipalID: "edge", EdgeID: "edge-1", EdgeGeneration: 1}, testCaseRaw())
			if !errors.Is(err, ErrRejected) || calls != 1 {
				t.Fatalf("submit error=%v calls=%d", err, calls)
			}
		})
	}
}

func TestClientMapsBoundedAuthorityReads(t *testing.T) {
	serverCert, clientCert, roots := testTLS(t)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/edges/edge-1/generations/2/deliveries" || r.URL.Query().Get("after_sequence") != "3" || r.URL.Query().Get("limit") != "2" {
			t.Fatalf("URL=%s", r.URL.String())
		}
		_, _ = w.Write([]byte(`{"deliveries":[{"sequence":4,"kind":"case","case_id":"case-1","envelope_id":"envelope-1","commitment":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","raw":"eA==","authority_revision":9}],"high_watermark":4,"complete_through":4}`))
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	client, err := New(Config{Endpoint: server.URL, TLS: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "localhost", RootCAs: roots, Certificates: []tls.Certificate{clientCert}}, Workload: edge.WorkloadIdentity{PrincipalID: "edge", EdgeID: "edge-1", EdgeGeneration: 2}})
	if err != nil {
		t.Fatal(err)
	}
	page, err := client.ListEdgeDeliveries(context.Background(), authority.EdgeDeliveryQuery{TenantID: "tenant-a", EdgeID: "edge-1", EdgeGeneration: 2, AfterSequence: 3, Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Deliveries) != 1 || page.Deliveries[0].Sequence != 4 || string(page.Deliveries[0].Raw) != "x" || page.HighWatermark != 4 {
		t.Fatalf("page=%+v", page)
	}
}

func TestListEdgeDeliveriesRecoversBacklogOfMaximumSizeEnvelopes(t *testing.T) {
	const backlog = 100
	serverCert, clientCert, roots := testTLS(t)
	raw := bytes.Repeat([]byte("x"), ssp.MaxEnvelopeBytes)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		after, afterErr := strconv.ParseInt(r.URL.Query().Get("after_sequence"), 10, 64)
		limit, limitErr := strconv.ParseInt(r.URL.Query().Get("limit"), 10, 64)
		if afterErr != nil || limitErr != nil {
			t.Errorf("URL=%s", r.URL)
			return
		}
		page := edgeDeliveriesResponse{HighWatermark: backlog, CompleteThrough: min(after+limit, backlog)}
		for sequence := after + 1; sequence <= page.CompleteThrough; sequence++ {
			page.Deliveries = append(page.Deliveries, deliveryResponse{Sequence: sequence, Kind: "case", CaseID: strings.Repeat("c", 512), EnvelopeID: strings.Repeat("e", 512), Commitment: "sha256:" + strings.Repeat("a", 64), Raw: raw, AuthorityRevision: sequence})
		}
		_ = json.NewEncoder(w).Encode(page)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	client, err := New(Config{Endpoint: server.URL, TLS: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "localhost", RootCAs: roots, Certificates: []tls.Certificate{clientCert}}, Workload: edge.WorkloadIdentity{PrincipalID: "edge", EdgeID: "edge-1", EdgeGeneration: 2}})
	if err != nil {
		t.Fatal(err)
	}
	recovered := int64(0)
	for recovered < backlog {
		page, err := client.ListEdgeDeliveries(context.Background(), authority.EdgeDeliveryQuery{TenantID: "tenant-a", EdgeID: "edge-1", EdgeGeneration: 2, AfterSequence: recovered, Limit: 100})
		if err != nil || page.CompleteThrough == recovered {
			t.Fatalf("recovered %d of %d deliveries: %v", recovered, backlog, err)
		}
		recovered = page.CompleteThrough
	}
}

func TestResolveCaseAllowsExactEdgeCertificateAndExactCommitmentQuery(t *testing.T) {
	serverCert, clientCert, roots := testTLS(t)
	commitment := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/cases/case-1" || r.URL.Query().Get("commitment") != commitment {
			t.Fatalf("URL=%s", r.URL.String())
		}
		if r.Header.Get("X-Principal-ID") != "" {
			t.Fatalf("identity header=%v", r.Header)
		}
		_, _ = w.Write([]byte(`{"tenant_id":"tenant-a","case_id":"case-1","envelope_id":"envelope-1","commitment":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","raw":"eA==","domain":"support","issuer_edge_id":"edge-1","issuer_edge_generation":2,"routing_epoch":7,"registry_revision":12,"registry_hash":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","expires_at":"2026-08-01T00:00:00Z","authority_revision":9}`))
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	client, err := New(Config{Endpoint: server.URL, TLS: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "localhost", RootCAs: roots, Certificates: []tls.Certificate{clientCert}}, Workload: edge.WorkloadIdentity{PrincipalID: "edge", EdgeID: "edge-1", EdgeGeneration: 2}})
	if err != nil {
		t.Fatal(err)
	}
	record, err := client.ResolveCase(context.Background(), "case-1", commitment)
	if err != nil {
		t.Fatal(err)
	}
	if record.CaseID != "case-1" || record.Commitment != commitment || string(record.Raw) != "x" || record.AuthorityRevision != 9 {
		t.Fatalf("record=%+v", record)
	}
}

func TestResolveRegistryUsesExactRevisionAndCommitment(t *testing.T) {
	serverCert, clientCert, roots := testTLS(t)
	commitment := "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/registries/12" || r.URL.Query().Get("commitment") != commitment || r.Header.Get("X-Principal-ID") != "" {
			t.Fatalf("request=%s headers=%v", r.URL, r.Header)
		}
		_, _ = w.Write([]byte(`{"tenant_id":"tenant-a","revision":12,"envelope_id":"registry-12","commitment":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","raw":"eA==","routing_epoch":7,"previous_commitment":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","authority_revision":19}`))
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots}
	server.StartTLS()
	defer server.Close()
	client, err := New(Config{Endpoint: server.URL, TLS: &tls.Config{MinVersion: tls.VersionTLS13, ServerName: "localhost", RootCAs: roots, Certificates: []tls.Certificate{clientCert}}, Workload: edge.WorkloadIdentity{PrincipalID: "edge", EdgeID: "edge-1", EdgeGeneration: 2}})
	if err != nil {
		t.Fatal(err)
	}
	record, err := client.ResolveRegistry(context.Background(), "tenant-a", 12, commitment)
	if err != nil {
		t.Fatal(err)
	}
	if record.Revision != 12 || record.RoutingEpoch != 7 || string(record.Raw) != "x" || record.AuthorityRevision != 19 {
		t.Fatalf("record=%+v", record)
	}
}

func testTLS(t *testing.T) (tls.Certificate, tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey := mustKey(t)
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	makeCert := func(serial int64, dns string, client bool) tls.Certificate {
		key := mustKey(t)
		template := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: dns}, DNSNames: []string{dns}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		if client {
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		} else {
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, ca, key.Public(), caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key}
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	return makeCert(2, "localhost", false), makeCert(3, "edge.test", true), roots
}

func mustKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func testCaseRaw() []byte {
	return []byte(`{"schema":"ssp.case.v1","id":"case-1","case_id":"case-1","emitted_at":"2026-07-31T00:00:00Z","expires_at":"2026-08-01T00:00:00Z","routing_epoch":1,"registry_revision":1,"registry_hash":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","author_key_id":"edge-key","signature_alg":"ed25519","body":{},"signature":"placeholder"}`)
}
