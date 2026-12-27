package policy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/bundle"
	digest "github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"helm.sh/helm/v4/pkg/registry"
)

func TestIsOCIRef(t *testing.T) {
	cases := map[string]bool{
		"oci://registry.example.com/policies:latest": true,
		"./policies":    false,
		"/abs/policies": false,
	}
	for ref, want := range cases {
		if got := isOCIRef(ref); got != want {
			t.Errorf("isOCIRef(%q) = %v, want %v", ref, got, want)
		}
	}
}

// buildBundleTarGz builds a minimal, uncompressed-content tar.gz matching
// what `opa build` produces, containing only the given .rego files
// (path -> source). OPA's own test helper for this
// (internal/file/archive.MustWriteTarGz) lives in an `internal` package of
// a different module, so it isn't importable here.
func buildBundleTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for path, content := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name: strings.TrimPrefix(path, "/"),
			Mode: 0o644,
			Size: int64(len(content)),
		}); err != nil {
			t.Fatalf("writing tar header for %s: %v", path, err)
		}
		if _, err := tw.Write([]byte(content)); err != nil {
			t.Fatalf("writing tar content for %s: %v", path, err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("closing tar writer: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("closing gzip writer: %v", err)
	}
	return buf.Bytes()
}

// fakeOCIRegistry serves just enough of the OCI distribution spec for
// client.Generic().PullGeneric to pull a single-layer bundle artifact: HEAD
// and GET on the manifest, and GET on its blobs. OPA's own OCI test
// harness (v1/download/testharness.go) is unexported and not reusable
// outside its module, hence this bespoke fixture.
func fakeOCIRegistry(t *testing.T, repo, tag string, layer []byte) *httptest.Server {
	t.Helper()

	layerDigest := digest.FromBytes(layer)
	config := []byte("{}")
	configDigest := digest.FromBytes(config)

	manifest := ocispec.Manifest{
		MediaType: ocispec.MediaTypeImageManifest,
		Config: ocispec.Descriptor{
			MediaType: "application/vnd.oci.empty.v1+json",
			Digest:    configDigest,
			Size:      int64(len(config)),
		},
		Layers: []ocispec.Descriptor{
			{
				MediaType: bundleLayerMediaType,
				Digest:    layerDigest,
				Size:      int64(len(layer)),
			},
		},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshaling manifest: %v", err)
	}
	manifestDigest := digest.FromBytes(manifestBytes)

	blobs := map[string][]byte{
		configDigest.String(): config,
		layerDigest.String():  layer,
	}

	manifestPath := fmt.Sprintf("/v2/%s/manifests/%s", repo, tag)
	manifestByDigestPath := fmt.Sprintf("/v2/%s/manifests/%s", repo, manifestDigest.String())

	mux := http.NewServeMux()
	serveManifest := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ocispec.MediaTypeImageManifest)
		w.Header().Set("Docker-Content-Digest", manifestDigest.String())
		w.Header().Set("Content-Length", strconv.Itoa(len(manifestBytes)))
		if r.Method == http.MethodHead {
			return
		}
		_, _ = w.Write(manifestBytes)
	}
	mux.HandleFunc(manifestPath, serveManifest)
	mux.HandleFunc(manifestByDigestPath, serveManifest)

	mux.HandleFunc(fmt.Sprintf("/v2/%s/blobs/", repo), func(w http.ResponseWriter, r *http.Request) {
		d := strings.TrimPrefix(r.URL.Path, fmt.Sprintf("/v2/%s/blobs/", repo))
		b, ok := blobs[d]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Docker-Content-Digest", d)
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		if r.Method != http.MethodHead {
			_, _ = w.Write(b)
		}
	})

	return httptest.NewServer(mux)
}

func TestPullOCIBundle(t *testing.T) {
	rego := `package manifesto.oci_example

# METADATA
# title: OCI example
# custom:
#   severity: medium
deny contains msg if {
	msg := "from an OCI bundle"
}
`
	layer := buildBundleTarGz(t, map[string]string{"policy.rego": rego})

	srv := fakeOCIRegistry(t, "policies", "v1", layer)
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	client, err := registry.NewClient(registry.ClientOptPlainHTTP())
	if err != nil {
		t.Fatalf("creating registry client: %v", err)
	}

	b, err := pullOCIBundleWith(client, "oci://"+host+"/policies:v1", VerifyOptions{})
	if err != nil {
		t.Fatalf("pullOCIBundleWith: %v", err)
	}
	if len(b.Modules) != 1 {
		t.Fatalf("got %d modules, want 1", len(b.Modules))
	}
	if got := b.Modules[0].Parsed.Package.Path.String(); got != "data.manifesto.oci_example" {
		t.Errorf("module package = %q", got)
	}
}

func TestLoadModulesOCI(t *testing.T) {
	rego := `package manifesto.oci_example

deny contains msg if {
	msg := "from an OCI bundle"
}
`
	layer := buildBundleTarGz(t, map[string]string{"policy.rego": rego})
	srv := fakeOCIRegistry(t, "policies", "v1", layer)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	client, err := registry.NewClient(registry.ClientOptPlainHTTP())
	if err != nil {
		t.Fatalf("creating registry client: %v", err)
	}

	old := pullBundle
	pullBundle = func(ref string, verify VerifyOptions) (*bundle.Bundle, error) {
		return pullOCIBundleWith(client, ref, verify)
	}
	defer func() { pullBundle = old }()

	ref := "oci://" + host + "/policies:v1"
	modules, builtin, _, err := LoadModules([]string{ref}, true, VerifyOptions{})
	if err != nil {
		t.Fatalf("LoadModules: %v", err)
	}
	var found *ast.Module
	for name, m := range modules {
		if !builtin[name] && m.Package.Path.String() == "data.manifesto.oci_example" {
			found = m
		}
	}
	if found == nil {
		t.Fatalf("oci:// module not merged into LoadModules output: %v", modules)
	}
}

// ecdsaKeyPair returns a fresh ES256 key pair as PEM text: private key as an
// "EC PRIVATE KEY" block (what bundle.SigningConfig.GetPrivateKey expects),
// public key as a "PUBLIC KEY" (PKIX) block (what bundle verification
// expects).
func ecdsaKeyPair(t *testing.T) (privPEM, pubPEM string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	privBytes, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshaling private key: %v", err)
	}
	pubBytes, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshaling public key: %v", err)
	}
	priv := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privBytes})
	pub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubBytes})
	return string(priv), string(pub)
}

// signedBundleTarGz builds a bundle.tar.gz the same way `opa build
// --signing-key priv.pem --signing-alg alg` would, so the verification
// tests below exercise the real OPA signing/verification code path without
// needing the opa CLI.
func signedBundleTarGz(t *testing.T, files map[string]string, privPEM, alg string) []byte {
	t.Helper()
	b := bundle.Bundle{Data: map[string]any{}}
	for path, content := range files {
		b.Modules = append(b.Modules, bundle.ModuleFile{URL: path, Path: path, Raw: []byte(content)})
	}
	// "default" matches the key ID `opa build --signing-key` uses without
	// an explicit --signing-key-id.
	if err := b.GenerateSignature(bundle.NewSigningConfig(privPEM, alg, ""), "default", false); err != nil {
		t.Fatalf("signing bundle: %v", err)
	}
	var buf bytes.Buffer
	if err := bundle.NewWriter(&buf).Write(b); err != nil {
		t.Fatalf("writing signed bundle: %v", err)
	}
	return buf.Bytes()
}

const ociExampleRego = `package manifesto.oci_example

deny contains msg if {
	msg := "from an OCI bundle"
}
`

func TestPullOCIBundleVerifiedSignature(t *testing.T) {
	privPEM, pubPEM := ecdsaKeyPair(t)
	layer := signedBundleTarGz(t, map[string]string{"policy.rego": ociExampleRego}, privPEM, "ES256")

	srv := fakeOCIRegistry(t, "policies", "v1", layer)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	client, err := registry.NewClient(registry.ClientOptPlainHTTP())
	if err != nil {
		t.Fatalf("creating registry client: %v", err)
	}

	b, err := pullOCIBundleWith(client, "oci://"+host+"/policies:v1", VerifyOptions{PublicKey: pubPEM, Algorithm: "ES256"})
	if err != nil {
		t.Fatalf("pullOCIBundleWith with correct key: %v", err)
	}
	if len(b.Modules) != 1 {
		t.Fatalf("got %d modules, want 1", len(b.Modules))
	}
}

func TestPullOCIBundleWrongVerifyKeyIsRejected(t *testing.T) {
	privPEM, _ := ecdsaKeyPair(t)
	_, otherPubPEM := ecdsaKeyPair(t) // a different key pair's public half
	layer := signedBundleTarGz(t, map[string]string{"policy.rego": ociExampleRego}, privPEM, "ES256")

	srv := fakeOCIRegistry(t, "policies", "v1", layer)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	client, err := registry.NewClient(registry.ClientOptPlainHTTP())
	if err != nil {
		t.Fatalf("creating registry client: %v", err)
	}

	_, err = pullOCIBundleWith(client, "oci://"+host+"/policies:v1", VerifyOptions{PublicKey: otherPubPEM, Algorithm: "ES256"})
	if err == nil {
		t.Fatal("expected an error verifying with the wrong public key, got nil")
	}
}

// TestPullOCIBundleSignedWithoutVerifyKeyFailsClosed documents OPA's own
// fail-closed behavior: a signed bundle pulled with no verification key
// configured is refused outright, rather than silently trusted.
func TestPullOCIBundleSignedWithoutVerifyKeyFailsClosed(t *testing.T) {
	privPEM, _ := ecdsaKeyPair(t)
	layer := signedBundleTarGz(t, map[string]string{"policy.rego": ociExampleRego}, privPEM, "ES256")

	srv := fakeOCIRegistry(t, "policies", "v1", layer)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	client, err := registry.NewClient(registry.ClientOptPlainHTTP())
	if err != nil {
		t.Fatalf("creating registry client: %v", err)
	}

	_, err = pullOCIBundleWith(client, "oci://"+host+"/policies:v1", VerifyOptions{})
	if err == nil {
		t.Fatal("expected a signed bundle with no verify key configured to be refused, got nil")
	}
}

func usePlainHTTPRegistry(t *testing.T) {
	t.Helper()
	client, err := registry.NewClient(registry.ClientOptPlainHTTP())
	if err != nil {
		t.Fatalf("creating registry client: %v", err)
	}
	old := pullBundle
	pullBundle = func(ref string, verify VerifyOptions) (*bundle.Bundle, error) {
		return pullOCIBundleWith(client, ref, verify)
	}
	t.Cleanup(func() { pullBundle = old })
}

func serveBundle(t *testing.T, repo string, files map[string]string) string {
	t.Helper()
	srv := fakeOCIRegistry(t, repo, "v1", buildBundleTarGz(t, files))
	t.Cleanup(srv.Close)
	return "oci://" + strings.TrimPrefix(srv.URL, "http://") + "/" + repo + ":v1"
}

func TestOCIBundleDataIsAvailableToPolicies(t *testing.T) {
	usePlainHTTPRegistry(t)
	ref := serveBundle(t, "policies", map[string]string{
		"policy.rego": `package manifesto.allowed_registry

deny contains msg if {
	not allowed
	msg := sprintf("%s is not from an allowed registry", [input.image])
}

allowed if {
	some prefix in data.registries.allowed
	startswith(input.image, prefix)
}
`,
		"registries/data.json": `{"allowed": ["registry.example.com/"]}`,
	})

	e, err := Load(context.Background(), Options{Dirs: []string{ref}, NoBuiltins: true})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	for image, want := range map[string]int{"docker.io/nginx:1": 1, "registry.example.com/app:1": 0} {
		vs, err := e.Eval(context.Background(), "Pod", map[string]any{"kind": "Pod", "image": image})
		if err != nil || len(vs) != want {
			t.Errorf("%s: want %d findings, got %+v, %v", image, want, vs, err)
		}
	}
}

func TestOCIBundleDataConflicts(t *testing.T) {
	usePlainHTTPRegistry(t)
	a := serveBundle(t, "a", map[string]string{"x/data.json": `{"v": 1}`})
	b := serveBundle(t, "b", map[string]string{"x/data.json": `{"v": 2}`})
	if _, _, _, err := LoadModules([]string{a, b}, true, VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "data.x.v") {
		t.Errorf("two bundles setting data.x.v: want a conflict error, got %v", err)
	}
	c := serveBundle(t, "c", map[string]string{"chart/data.json": `{"resources": []}`})
	if _, _, _, err := LoadModules([]string{c}, true, VerifyOptions{}); err == nil || !strings.Contains(err.Error(), "data.chart") {
		t.Errorf("bundle data under data.chart: want an error, got %v", err)
	}
}
