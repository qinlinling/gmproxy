package audit

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestRedactorFilterAndPreview(t *testing.T) {
	redactor := NewRedactor(RedactorOptions{SensitiveValues: []string{"master-kek-test", "session-key-test", "model-output-test"}})
	input := "GM_MASTER_KEK=master-kek-test session_key=session-key-test Authorization: Bearer abc.def output=model-output-test phone=13800138000 id=11010519491231002X"
	filtered := redactor.Filter(input)
	for _, secret := range []string{"master-kek-test", "session-key-test", "model-output-test", "13800138000", "11010519491231002X", "abc.def"} {
		if strings.Contains(filtered, secret) {
			t.Fatalf("filtered log leaked %q: %s", secret, filtered)
		}
	}
	preview := redactor.Preview("完整提示词 secret=master-kek-test 手机13800138000")
	if utf8.RuneCountInString(preview) > 80 {
		t.Fatalf("preview too long: %q", preview)
	}
	if strings.Contains(preview, "master-kek-test") || strings.Contains(preview, "13800138000") {
		t.Fatalf("preview leaked sensitive data: %q", preview)
	}
}

func TestPrepareRecordZeroSensitiveLeakAndShortPromptNotFull(t *testing.T) {
	record := testRecord("trc_privacy")
	record.Prompt = "短提示词"
	record.Output = "model-output-test"
	record.Secret = "master-kek-test"
	redactor := NewRedactor(RedactorOptions{SensitiveValues: []string{record.Output, record.Secret}})
	entry, err := PrepareRecord(record, mockHasher{}, redactor, "test-only-user-salt")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	text := string(encoded)
	for _, secret := range []string{record.Prompt, record.Output, record.Secret} {
		if strings.Contains(text, secret) {
			t.Fatalf("entry leaked %q: %s", secret, text)
		}
	}
	if entry.PromptPreview != "短提示…" {
		t.Fatalf("prompt preview=%q", entry.PromptPreview)
	}
	if utf8.RuneCountInString(entry.PromptPreview) > 80 {
		t.Fatal("prompt preview exceeds schema")
	}
}

func TestAdminActorIsHashedIntoFrozenChain(t *testing.T) {
	record := NewAdminRecord("admin-alice", "policy.update", time.Now(), "trc_admin", 200, "allow", "", []string{"ADMIN_OPERATION"})
	entry, err := PrepareRecord(record, mockHasher{}, NewRedactor(RedactorOptions{}), "test-only-user-salt")
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(entry)
	if strings.Contains(string(encoded), "admin-alice") {
		t.Fatalf("admin actor leaked: %s", encoded)
	}
	if entry.Tenant != "admin" || entry.Upstream != "admin-api" || entry.Model != "policy.update" {
		t.Fatalf("admin mapping changed: %+v", entry)
	}
}
