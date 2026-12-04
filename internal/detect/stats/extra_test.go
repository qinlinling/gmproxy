package stats

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadJSONLRejectsBrokenRecords(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "broken.jsonl")
	if err := os.WriteFile(path, []byte("{not json}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadJSONL(path); err == nil {
		t.Fatal("broken JSON accepted")
	}
	if err := os.WriteFile(path, []byte("1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadJSONL(path); err == nil {
		t.Fatal("non-object JSON accepted")
	}
	valid := `{"id":"a","dataset_version":"v","text":"t","expected":"allow","expect_action":"allow","label":"negative","category":"c","type":"c","variant":"base","source":"synthetic","notes":"n","attribution":"a"}
{"id":"a","dataset_version":"v","text":"t","expected":"allow","expect_action":"allow","label":"negative","category":"c","type":"c","variant":"base","source":"synthetic","notes":"n","attribution":"a"}
`
	if err := os.WriteFile(path, []byte(valid), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadJSONL(path); err == nil {
		t.Fatal("duplicate sample id accepted")
	}
}

func TestVerifyManifestRejectsChecksumMismatch(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "positive.jsonl"), []byte("changed"), 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := `{"files":{"positive.jsonl":{"sha256":"0000000000000000000000000000000000000000000000000000000000000000"}}}`
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyManifest(dir); err == nil {
		t.Fatal("checksum mismatch accepted")
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := VerifyManifest(dir); err == nil {
		t.Fatal("broken manifest accepted")
	}
}
