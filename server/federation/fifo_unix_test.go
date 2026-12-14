//go:build unix

package federation

import (
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestJWKSFileFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := New(Config{Audience: dexIssuer, Clients: map[string]Client{clientID: {Credentials: []Credential{
			{Issuer: k8sIssuer, Subject: subject, JWKSFile: path},
		}}}})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("New: %v, want a refusal of a FIFO", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("New blocked opening a FIFO")
	}
}
