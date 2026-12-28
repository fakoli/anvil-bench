package swarmbridge

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

func TestSocketBelowTraversalOnlyParent(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "sandboxes")
	if err := os.Mkdir(dir, 0711); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "guest.sock")
	listener, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	if err := os.Chmod(dir, 0111); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0700)
	if err := VerifyUnixSocketPath(path, []string{root}); err != nil {
		t.Fatal(err)
	}
}
