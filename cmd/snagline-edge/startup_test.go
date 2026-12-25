package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/avivsinai/snagline/internal/deliverystream"
	"github.com/avivsinai/snagline/internal/sspedge"
	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"github.com/nats-io/nkeys"
)

func TestEdgeStartsAndReportsWhyLiveDeliveryIsDown(t *testing.T) {
	control := idleControl(t)
	broker := startBroker(t, control, natsserver.Options{Username: "other", Password: "other"})
	plaintext := startBroker(t, nil, natsserver.Options{})
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_ = closed.Close()

	for _, test := range []struct{ name, url, wantLog string }{
		{"broker down", "tls://" + closed.Addr().String(), "JetStream is unavailable"},
		{"credentials refused", broker.ClientURL(), "JetStream refused the TLS or credential configuration"},
		{"broker without TLS", strings.Replace(plaintext.ClientURL(), "nats://", "tls://", 1), "JetStream refused the TLS or credential configuration"},
		// The certificate is for 127.0.0.1, not for this name.
		{"certificate not trusted", strings.Replace(broker.ClientURL(), "127.0.0.1", "localhost", 1), "JetStream refused the TLS or credential configuration"},
	} {
		t.Run(test.name, func(t *testing.T) {
			logged := make(lineWriter, 16)
			log.SetOutput(logged)
			defer log.SetOutput(os.Stderr)
			config := edgeStartupConfig(t, control)
			config.NATSURL = test.url
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			stopped := make(chan error, 1)
			go func() { stopped <- runEdge(ctx, config) }()

			select {
			case err := <-stopped:
				t.Fatalf("edge stopped at startup: %v", err)
			case line := <-logged:
				if !strings.Contains(line, test.wantLog) {
					t.Fatalf("log = %q, want %q", line, test.wantLog)
				}
			}
			if status := socketStatus(t, config.Socket, "/v1/cases/case-1"); status != http.StatusNotFound {
				t.Fatalf("local API read = %d, want 404", status)
			}
			if status := socketStatus(t, config.OpsSocket, "/readyz"); status != http.StatusServiceUnavailable {
				t.Fatalf("readiness without live delivery = %d, want 503", status)
			}
			cancel()
			if err := <-stopped; err != nil {
				t.Fatalf("edge shutdown: %v", err)
			}
		})
	}

	config := edgeStartupConfig(t, control)
	config.NATSURL = "tls://" + closed.Addr().String()
	if err := os.WriteFile(config.NATSCredentialsFile, []byte("not credentials"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runEdge(context.Background(), config); err == nil {
		t.Fatal("edge started with an invalid NATS credentials file")
	}
}

func TestEdgeBecomesReadyWhenJetStreamConnects(t *testing.T) {
	control := idleControl(t)
	broker := startBroker(t, control, natsserver.Options{JetStream: true, StoreDir: t.TempDir()})
	admin, err := nats.Connect(broker.ClientURL(), nats.Secure(&tls.Config{MinVersion: tls.VersionTLS13, RootCAs: control.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs}))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	js, err := jetstream.New(admin)
	if err != nil {
		t.Fatal(err)
	}
	if err := deliverystream.EnsureStream(context.Background(), js, deliverystream.StreamModeSingleNodeTest); err != nil {
		t.Fatal(err)
	}
	config := edgeStartupConfig(t, control)
	config.NATSURL = broker.ClientURL()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stopped := make(chan error, 1)
	go func() { stopped <- runEdge(ctx, config) }()

	deadline := time.Now().Add(4 * time.Second)
	for socketStatus(t, config.OpsSocket, "/readyz") != http.StatusOK {
		if time.Now().After(deadline) {
			t.Fatal("edge did not become ready with a working JetStream")
		}
	}
	cancel()
	if err := <-stopped; err != nil {
		t.Fatalf("edge shutdown: %v", err)
	}
}

func idleControl(t *testing.T) *httptest.Server {
	t.Helper()
	control := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"deliveries":[],"high_watermark":0,"complete_through":0}`)
	}))
	t.Cleanup(control.Close)
	return control
}

// startBroker uses the certificate of control, or no TLS when control is nil.
func startBroker(t *testing.T, control *httptest.Server, options natsserver.Options) *natsserver.Server {
	t.Helper()
	options.Host, options.Port, options.NoLog, options.NoSigs = "127.0.0.1", -1, true, true
	if control != nil {
		options.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: control.TLS.Certificates}
	}
	broker, err := natsserver.NewServer(&options)
	if err != nil {
		t.Fatal(err)
	}
	go broker.Start()
	t.Cleanup(broker.Shutdown)
	if !broker.ReadyForConnections(5 * time.Second) {
		t.Fatal("NATS server did not become ready")
	}
	return broker
}

type lineWriter chan string

func (w lineWriter) Write(line []byte) (int, error) {
	w <- string(line)
	return len(line), nil
}

// socketStatus waits for the socket, because runEdge binds it concurrently.
func socketStatus(t *testing.T, socket, path string) int {
	t.Helper()
	client := &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		for {
			conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
			if err == nil || ctx.Err() != nil {
				return conn, err
			}
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Millisecond):
			}
		}
	}}}
	response, err := client.Get("http://edge" + path)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	return response.StatusCode
}

func edgeStartupConfig(t *testing.T, control *httptest.Server) edgeRuntimeConfig {
	t.Helper()
	// A Unix socket path has a short limit that t.TempDir exceeds on macOS.
	sockets, err := os.MkdirTemp("/tmp", "sledgerun-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockets) })
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name string, content []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	block := func(kind string, der []byte, err error) []byte {
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der})
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signingDER, signingErr := x509.MarshalPKCS8PrivateKey(private)
	rootDER, rootErr := x509.MarshalPKIXPublicKey(public)
	tlsKeyDER, tlsKeyErr := x509.MarshalPKCS8PrivateKey(control.TLS.Certificates[0].PrivateKey)
	certificate := write("tls.pem", block("CERTIFICATE", control.Certificate().Raw, nil))
	databaseKey := make([]byte, sspedge.StoreKeyLength)
	if _, err := rand.Read(databaseKey); err != nil {
		t.Fatal(err)
	}
	user, err := nkeys.CreateUser()
	if err != nil {
		t.Fatal(err)
	}
	seed, err := user.Seed()
	if err != nil {
		t.Fatal(err)
	}
	return edgeRuntimeConfig{
		Socket: filepath.Join(sockets, "edge.sock"), OpsSocket: filepath.Join(sockets, "ops.sock"),
		Tenant: "tenant-a", EdgeID: "edge-a", EdgeGeneration: 1, PrincipalID: "edge-principal", AuthorKeyID: "edge-key",
		SigningKey:      write("signing.pem", block("PRIVATE KEY", signingDER, signingErr)),
		RegistryRootKey: write("root.pem", block("PUBLIC KEY", rootDER, rootErr)), RegistryRootKeyID: "registry-root",
		DBPath: filepath.Join(dir, "edge.db"), DBKey: write("db.key", databaseKey),
		ControlURL: control.URL, TLSCert: certificate, TLSKey: write("tls-key.pem", block("PRIVATE KEY", tlsKeyDER, tlsKeyErr)), ControlCA: certificate,
		NATSCredentialsFile: write("nats.creds", []byte("-----BEGIN NATS USER JWT-----\na.b.c\n------END NATS USER JWT------\n\n-----BEGIN USER NKEY SEED-----\n"+string(seed)+"\n------END USER NKEY SEED------\n")),
		NATSCAFile:          certificate,
		EnvelopeTTL:         time.Hour,
	}
}
