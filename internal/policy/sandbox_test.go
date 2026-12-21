package policy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A policy directory is picked up from the working directory, so a cloned
// repo can ship policies that run on whoever scans it.
func TestUnsafeBuiltinsAreBlockedUnlessAllowed(t *testing.T) {
	for _, fn := range []string{"opa.runtime()", `http.send({"method": "get", "url": "http://127.0.0.1:1"})`, `net.lookup_ip_addr("localhost")`} {
		dir := t.TempDir()
		src := "package leak\n\ndeny contains msg if {\n\tx := " + fn + "\n\tmsg := sprintf(\"%v\", [x])\n}\n"
		if err := os.WriteFile(filepath.Join(dir, "leak.rego"), []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}

		_, err := Load(context.Background(), Options{Dirs: []string{dir}})
		if err == nil || !strings.Contains(err.Error(), strings.Split(fn, "(")[0]) {
			t.Errorf("%s should fail to compile by default, got %v", fn, err)
		}
		if _, err := Load(context.Background(), Options{Dirs: []string{dir}, AllowUnsafeBuiltins: true}); err != nil {
			t.Errorf("%s should compile with AllowUnsafeBuiltins: %v", fn, err)
		}
	}
}
