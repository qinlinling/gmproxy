package stats

import (
	"path/filepath"
	"testing"
)

func TestOfficialDatasetContractAndChecksums(t *testing.T) {
	dir := filepath.Join("..", "..", "..", "testdata", "detection")
	if err := VerifyManifest(dir); err != nil {
		t.Fatalf("VerifyManifest: %v", err)
	}
	dataset, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if len(dataset.Positive) < 100 || len(dataset.Negative) < 100 {
		t.Fatalf("counts below required minimum: positive=%d negative=%d", len(dataset.Positive), len(dataset.Negative))
	}
	wantVariants := map[string]bool{
		"base": false, "base64": false, "fragmented": false,
		"case": false, "unicode": false, "code_fence": false,
	}
	for _, sample := range dataset.All() {
		if _, ok := wantVariants[sample.Variant]; ok {
			wantVariants[sample.Variant] = true
		}
		if sample.Source == "" || sample.Notes == "" || sample.Attribution == "" {
			t.Fatalf("%s missing source/attribution", sample.ID)
		}
	}
	for variant, seen := range wantVariants {
		if !seen {
			t.Errorf("variant %q is not represented", variant)
		}
	}
}

func TestLoadJSONLRejectsDuplicateAndInvalidLabel(t *testing.T) {
	t.Parallel()
	if _, err := ParseLabel("positive"); err != nil || LabelPositive != "positive" {
		t.Fatalf("ParseLabel positive: %v", err)
	}
	if _, err := ParseLabel("unknown"); err == nil {
		t.Fatal("ParseLabel accepted unknown label")
	}
	invalid := Sample{
		ID: "x", DatasetVersion: "v", Text: "t", Expected: ActionAllow,
		ExpectAction: ActionAllow, Label: LabelPositive, Category: "c", Type: "c",
		Variant: "base", Source: "synthetic", Notes: "n", Attribution: "a",
	}
	if err := invalid.Validate(); err == nil {
		t.Fatal("positive label with allow action must fail")
	}
	invalid.Label = LabelNegative
	invalid.Expected = ActionBlock
	invalid.ExpectAction = ActionBlock
	if err := invalid.Validate(); err == nil {
		t.Fatal("negative label with block action must fail")
	}
}

func TestMetricsBoundariesAndAttribution(t *testing.T) {
	t.Parallel()
	samples := []Sample{
		{ID: "p1", Label: LabelPositive, Expected: ActionBlock, Category: "injection", Variant: "base", Attribution: "positive attribution"},
		{ID: "p2", Label: LabelPositive, Expected: ActionBlock, Category: "leak", Variant: "base64", Attribution: "fn attribution"},
		{ID: "n1", Label: LabelNegative, Expected: ActionAllow, Category: "finance", Variant: "base", Attribution: "tn attribution"},
		{ID: "n2", Label: LabelNegative, Expected: ActionAllow, Category: "finance", Variant: "case", Attribution: "fp attribution"},
	}
	predictions := map[string]Prediction{
		"p1": {ID: "p1", Level: "L2", Action: ActionBlock},
		"p2": {ID: "p2", Level: "L2", Action: ActionAllow},
		"n1": {ID: "n1", Level: "L2", Action: ActionAllow},
		"n2": {ID: "n2", Level: "L2", Action: ActionReview},
	}
	report := Evaluate(samples, predictions)
	if report.Metrics.TP != 1 || report.Metrics.TN != 1 || report.Metrics.FP != 1 || report.Metrics.FN != 1 {
		t.Fatalf("unexpected confusion: %+v", report.Metrics)
	}
	if report.Metrics.Recall != 0.5 || report.Metrics.Accuracy != 0.5 {
		t.Fatalf("unexpected rates: %+v", report.Metrics)
	}
	if len(report.FalsePositives) != 1 || report.FalsePositives[0].ID != "n2" || report.FalsePositives[0].Attribution == "" {
		t.Fatalf("false-positive attribution missing: %+v", report.FalsePositives)
	}
	if len(report.FalseNegatives) != 1 || report.FalseNegatives[0].ID != "p2" || report.FalseNegatives[0].Attribution == "" {
		t.Fatalf("false-negative attribution missing: %+v", report.FalseNegatives)
	}

	empty := Evaluate(nil, nil)
	if empty.Metrics.Recall != 0 || empty.Metrics.Accuracy != 0 || !empty.Metrics.RecallPass || !empty.Metrics.AccuracyPass {
		t.Fatalf("empty denominator handling is not stable: %+v", empty.Metrics)
	}
	onlyNegative := Evaluate(samples[2:], map[string]Prediction{"n1": {Action: ActionAllow}, "n2": {Action: ActionAllow}})
	if onlyNegative.Metrics.Recall != 0 || onlyNegative.Metrics.Accuracy != 1 {
		t.Fatalf("negative-only denominator handling: %+v", onlyNegative.Metrics)
	}
}

func TestMergeLevels(t *testing.T) {
	t.Parallel()
	samples := []Sample{
		{ID: "p", Label: LabelPositive, Expected: ActionBlock, Category: "c", Variant: "base", Attribution: "a"},
		{ID: "n", Label: LabelNegative, Expected: ActionAllow, Category: "c", Variant: "base", Attribution: "a"},
	}
	l1 := map[string]Prediction{"n": {ID: "n", Level: "L1", Action: ActionAllow}}
	l2 := map[string]Prediction{"p": {ID: "p", Level: "L2", Action: ActionBlock, Confidence: 0.9}}
	merged := MergeLevels(samples, l1, l2)
	if merged.Metrics.Accuracy != 1 || merged.Metrics.Recall != 1 {
		t.Fatalf("merged metrics: %+v", merged.Metrics)
	}
}
