package securetransport

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nkeys"
)

func TestLoadClientTLSSeparatesPublicAndPrivateDeploymentFiles(t *testing.T) {
	certificatePath, privateKeyPath, rootPath := writeTestTLSFiles(t)
	config, err := LoadClientTLS(certificatePath, privateKeyPath, rootPath)
	if err != nil {
		t.Fatal(err)
	}
	if config.MinVersion != 0x0304 || len(config.Certificates) != 1 || config.RootCAs == nil {
		t.Fatalf("TLS config = %#v", config)
	}
	if err := os.Chmod(privateKeyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadClientTLS(certificatePath, privateKeyPath, rootPath); err == nil {
		t.Fatal("accepted group/world-readable TLS private key")
	}
}

func TestLoadServerTLSRequiresVerifiedClientCertificates(t *testing.T) {
	certificatePath, privateKeyPath, clientCAPath := writeTestTLSFiles(t)
	config, err := LoadServerTLS(certificatePath, privateKeyPath, clientCAPath)
	if err != nil {
		t.Fatal(err)
	}
	if config.MinVersion != tls.VersionTLS13 || config.ClientAuth != tls.RequireAndVerifyClientCert || config.ClientCAs == nil {
		t.Fatalf("TLS config = %#v", config)
	}
}

func TestConnectNATSRejectsInsecureURLBeforeReadingCredentials(t *testing.T) {
	_, err := ConnectNATS(NATSConfig{URL: "nats://example.test:4222", CredentialsFile: "/missing", RootCAFile: "/missing"})
	if err == nil {
		t.Fatal("accepted insecure NATS URL")
	}
}

func TestConnectNATSNeverGivesUpReconnecting(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	defer fixture.Close()
	broker, err := natsserver.NewServer(&natsserver.Options{
		Host: "127.0.0.1", Port: -1, NoLog: true, NoSigs: true,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: fixture.TLS.Certificates},
	})
	if err != nil {
		t.Fatal(err)
	}
	go broker.Start()
	defer broker.Shutdown()
	if !broker.ReadyForConnections(5 * time.Second) {
		t.Fatal("NATS server did not become ready")
	}
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: fixture.Certificate().Raw})
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	connection, err := ConnectNATS(NATSConfig{URL: broker.ClientURL(), CredentialsFile: writeTestNATSCredentials(t), RootCAFile: caPath})
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if got := connection.Conn.Opts.MaxReconnect; got >= 0 {
		t.Fatalf("connection closes for good after %d reconnect attempts, want no limit", got)
	}
}

func writeTestNATSCredentials(t *testing.T) string {
	t.Helper()
	keyPair, err := nkeys.CreateUser()
	if err != nil {
		t.Fatal(err)
	}
	defer keyPair.Wipe()
	seed, err := keyPair.Seed()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { clear(seed) }()
	credentials := []byte("-----BEGIN NATS USER JWT-----\na.b.c\n------END NATS USER JWT------\n\n-----BEGIN USER NKEY SEED-----\n" + string(seed) + "\n------END USER NKEY SEED------\n")
	path := filepath.Join(t.TempDir(), "user.creds")
	if err := os.WriteFile(path, credentials, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func writeTestTLSFiles(t *testing.T) (string, string, string) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "snagline-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		IsCA:         true,
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, template, template, publicKey, privateKey)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certificatePath := filepath.Join(dir, "client.pem")
	privateKeyPath := filepath.Join(dir, "client-key.pem")
	rootPath := filepath.Join(dir, "root.pem")
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificateDER})
	if err := os.WriteFile(certificatePath, certificatePEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(privateKeyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rootPath, certificatePEM, 0o644); err != nil {
		t.Fatal(err)
	}
	return certificatePath, privateKeyPath, rootPath
}
