package daemon

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuildHubArgs(t *testing.T) {
	got := buildHubArgs(LocalHubConfig{Cert: "c.pem", Key: "k.pem"})
	want := "hub --http-health --listener-cert c.pem --listener-key k.pem"
	if strings.Join(got, " ") != want {
		t.Fatalf("minimal: got %q want %q", strings.Join(got, " "), want)
	}
	// Defaults for port/address/verbose are omitted; CA only when enabled.
	full := buildHubArgs(LocalHubConfig{
		Cert: "c", Key: "k", CA: "ca", CAEnable: true,
		Port: "9000", Address: "127.0.0.1", Verbose: "debug",
	})
	js := strings.Join(full, " ")
	for _, want := range []string{"--http-health", "--listener-ca ca", "--port 9000", "--address 127.0.0.1", "--verbose debug"} {
		if !strings.Contains(js, want) {
			t.Fatalf("full args missing %q in %q", want, js)
		}
	}
	// CA disabled: no --listener-ca even if CA set.
	if strings.Contains(strings.Join(buildHubArgs(LocalHubConfig{Cert: "c", Key: "k", CA: "ca"}), " "), "--listener-ca") {
		t.Fatal("CA passed while disabled")
	}
	// Default port/address/verbose are not emitted.
	if strings.Contains(strings.Join(buildHubArgs(LocalHubConfig{Cert: "c", Key: "k", Port: "8080", Address: "0.0.0.0", Verbose: "info"}), " "), "--port") {
		t.Fatal("default port emitted")
	}
}

func TestLocalHubMissing(t *testing.T) {
	if m := localHubMissing(LocalHubConfig{Bin: "s", Cert: "c", Key: "k"}); len(m) != 0 {
		t.Fatalf("expected none, got %v", m)
	}
	if m := localHubMissing(LocalHubConfig{}); len(m) != 3 {
		t.Fatalf("expected bin+cert+key missing, got %v", m)
	}
	if m := localHubMissing(LocalHubConfig{Bin: "s", Cert: "c", Key: "k", CAEnable: true}); len(m) != 1 {
		t.Fatalf("expected CA missing when enabled, got %v", m)
	}
}

func TestGenerateCerts(t *testing.T) {
	dir := t.TempDir()
	out, err := GenerateCerts(nil, dir, true) // nil -> defaults to localhost
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(out.Cert) != "localhost.crt" || filepath.Base(out.Key) != "localhost.key" {
		t.Fatalf("unexpected default names: %+v", out)
	}
	for _, p := range []string{out.Cert, out.Key, out.CA, filepath.Join(dir, "ca_key.pem")} {
		if _, sErr := os.Stat(p); sErr != nil {
			t.Fatalf("expected %s to exist: %v", p, sErr)
		}
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCheckHealthURL(t *testing.T) {
	// 1. Success 200 OK with body "OK"
	client := &http.Client{
		Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.Path == "/health" {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("OK")),
				}, nil
			}
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("404"))}, nil
		}),
	}
	if err := checkHealthURL(client, "https://127.0.0.1:8080"); err != nil {
		t.Fatalf("expected success, got: %v", err)
	}

	// 2. HTTP 503 Service Unavailable
	client503 := &http.Client{
		Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusServiceUnavailable,
				Body:       io.NopCloser(strings.NewReader("503")),
			}, nil
		}),
	}
	if err := checkHealthURL(client503, "https://127.0.0.1:8080"); err == nil {
		t.Fatal("expected error on 503, got nil")
	}

	// 3. Dial error (connection refused)
	clientErr := &http.Client{
		Transport: roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("dial tcp 127.0.0.1:8080: connect: connection refused")
		}),
	}
	if err := checkHealthURL(clientErr, "https://127.0.0.1:8080"); err == nil {
		t.Fatal("expected error on connection refused, got nil")
	}
}
