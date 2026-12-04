package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSchemaContractMatchesFrozenFields(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "schema", "audit-log.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatalf("schema JSON: %v", err)
	}
	properties, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatal("schema properties missing")
	}
	if len(properties) != len(schemaFieldNames) {
		t.Fatalf("schema has %d fields, want %d", len(properties), len(schemaFieldNames))
	}
	for _, name := range schemaFieldNames {
		if _, exists := properties[name]; !exists {
			t.Fatalf("schema missing frozen field %q", name)
		}
	}
	if schema["additionalProperties"] != false {
		t.Fatal("schema must reject additional properties")
	}
	preview := properties["prompt_preview"].(map[string]any)
	if preview["maxLength"] != float64(80) {
		t.Fatalf("prompt_preview maxLength=%v", preview["maxLength"])
	}
	action := properties["action"].(map[string]any)
	actions, _ := action["enum"].([]any)
	if len(actions) != 4 {
		t.Fatalf("action enum=%v", actions)
	}
}

func TestDecodeEntryStrictRejectsUnknownDuplicateAndTrailing(t *testing.T) {
	base := `{"schema_version":1,"seq":1,"prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","entry_hash":"0000000000000000000000000000000000000000000000000000000000000000","ts":"2026-10-07T20:00:00+08:00","trace_id":"trc","session_id":"ses","tenant":"app","user_hash":"0000000000000000","vkey_id":"vk","vkey_mask":"vk****","model":"m","req_bytes":0,"prompt_hash":"0000000000000000000000000000000000000000000000000000000000000000","prompt_preview":"p…","tokens_in":0,"tokens_out":0,"latency_ms":0,"proxy_overhead_ms":0,"status":200,"policy_flags":[],"action":"allow","upstream":"mock","err_code":""}`
	cases := map[string]string{
		"unknown":   base[:len(base)-1] + `,"extra":1}`,
		"duplicate": `{"schema_version":1,"schema_version":1}`,
		"trailing":  base + `{}`,
	}
	for name, input := range cases {
		if _, err := DecodeEntryStrict([]byte(input)); err == nil {
			t.Fatalf("%s input unexpectedly accepted", name)
		}
	}
}
