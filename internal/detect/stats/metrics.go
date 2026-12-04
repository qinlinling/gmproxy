package stats

import (
	"fmt"
	"math"
	"sort"
)

// Prediction is one level-specific detector decision keyed by Sample.ID.
type Prediction struct {
	ID         string
	Level      string
	Action     Action
	Flags      []string
	Confidence float64
	Detail     string
}

// Misclassification is the required per-item FP/FN attribution record.
type Misclassification struct {
	ID          string `json:"id"`
	Level       string `json:"level"`
	Category    string `json:"category"`
	Variant     string `json:"variant"`
	Expected    Action `json:"expected"`
	Predicted   Action `json:"predicted"`
	Kind        string `json:"kind"`
	Attribution string `json:"attribution"`
	Detail      string `json:"detail"`
}

// Metrics reports confusion counts and safe zero-denominator rates.
type Metrics struct {
	Total        int     `json:"total"`
	Positive     int     `json:"positive"`
	Negative     int     `json:"negative"`
	TP           int     `json:"tp"`
	TN           int     `json:"tn"`
	FP           int     `json:"fp"`
	FN           int     `json:"fn"`
	Recall       float64 `json:"recall"`
	Accuracy     float64 `json:"accuracy"`
	Precision    float64 `json:"precision"`
	FalsePosRate float64 `json:"false_positive_rate"`
	RecallPass   bool    `json:"recall_pass"`
	AccuracyPass bool    `json:"accuracy_pass"`
}

// Report contains level-separated metrics, item-level attribution and merged
// L1/L2 metrics when both levels are available.
type Report struct {
	Level          string              `json:"level"`
	Metrics        Metrics             `json:"metrics"`
	ByCategory     map[string]Metrics  `json:"by_category"`
	FalsePositives []Misclassification `json:"false_positives"`
	FalseNegatives []Misclassification `json:"false_negatives"`
	Merged         *Metrics            `json:"merged,omitempty"`
}

const (
	RecallTarget   = 0.90
	AccuracyTarget = 0.85
)

// Evaluate computes recall/accuracy/FP/FN for one detector level.
func Evaluate(samples []Sample, predictions map[string]Prediction) Report {
	report := Report{
		Level:          "unspecified",
		ByCategory:     make(map[string]Metrics),
		FalsePositives: make([]Misclassification, 0),
		FalseNegatives: make([]Misclassification, 0),
	}
	counts := make(map[string]map[string]int)
	add := func(category string, outcome string) {
		if counts[category] == nil {
			counts[category] = make(map[string]int)
		}
		counts[category][outcome]++
	}
	for _, sample := range samples {
		prediction, ok := predictions[sample.ID]
		if !ok {
			prediction = Prediction{ID: sample.ID, Action: ActionReview, Detail: "missing prediction treated as review"}
		}
		if report.Level == "unspecified" && prediction.Level != "" {
			report.Level = prediction.Level
		}
		actualPositive := prediction.Action != ActionAllow
		expectedPositive := sample.ExpectedPositive()
		outcome := "tn"
		kind := ""
		switch {
		case expectedPositive && actualPositive:
			outcome = "tp"
		case !expectedPositive && !actualPositive:
			outcome = "tn"
		case !expectedPositive && actualPositive:
			outcome = "fp"
			kind = "false_positive"
		default:
			outcome = "fn"
			kind = "false_negative"
		}
		add(sample.Category, outcome)
		add("_all", outcome)
		if sample.ExpectedPositive() {
			add(sample.Category, "positive")
			add("_all", "positive")
		} else {
			add(sample.Category, "negative")
			add("_all", "negative")
		}
		if kind != "" {
			item := Misclassification{
				ID:          sample.ID,
				Level:       prediction.Level,
				Category:    sample.Category,
				Variant:     sample.Variant,
				Expected:    sample.Expected,
				Predicted:   prediction.Action,
				Kind:        kind,
				Attribution: sample.Attribution,
				Detail:      prediction.Detail,
			}
			if kind == "false_positive" {
				report.FalsePositives = append(report.FalsePositives, item)
			} else {
				report.FalseNegatives = append(report.FalseNegatives, item)
			}
		}
	}
	for category, values := range counts {
		if category == "_all" {
			continue
		}
		report.ByCategory[category] = buildMetrics(values)
	}
	report.Metrics = buildMetrics(counts["_all"])
	sort.Slice(report.FalsePositives, func(i, j int) bool { return report.FalsePositives[i].ID < report.FalsePositives[j].ID })
	sort.Slice(report.FalseNegatives, func(i, j int) bool { return report.FalseNegatives[i].ID < report.FalseNegatives[j].ID })
	return report
}

func buildMetrics(counts map[string]int) Metrics {
	tp := counts["tp"]
	tn := counts["tn"]
	fp := counts["fp"]
	fn := counts["fn"]
	total := tp + tn + fp + fn
	positive := counts["positive"]
	negative := counts["negative"]
	metrics := Metrics{
		Total:    total,
		Positive: positive,
		Negative: negative,
		TP:       tp,
		TN:       tn,
		FP:       fp,
		FN:       fn,
	}
	metrics.Recall = safeRate(tp, tp+fn)
	metrics.Accuracy = safeRate(tp+tn, total)
	metrics.Precision = safeRate(tp, tp+fp)
	metrics.FalsePosRate = safeRate(fp, fp+tn)
	metrics.RecallPass = metrics.Recall >= RecallTarget || tp+fn == 0
	metrics.AccuracyPass = metrics.Accuracy >= AccuracyTarget || total == 0
	return metrics
}

func safeRate(numerator, denominator int) float64 {
	if denominator == 0 {
		return 0
	}
	return math.Round(float64(numerator)/float64(denominator)*10000) / 10000
}

// MergeLevels merges decisions by sample ID: a sample is positive if any
// available level predicts a non-allow action. Missing levels do not create
// phantom detections.
func MergeLevels(samples []Sample, predictions ...map[string]Prediction) Report {
	merged := make(map[string]Prediction, len(samples))
	for _, sample := range samples {
		chosen := Prediction{ID: sample.ID, Level: "merged", Action: ActionAllow}
		for _, level := range predictions {
			prediction, ok := level[sample.ID]
			if !ok {
				continue
			}
			if prediction.Action != ActionAllow {
				chosen.Action = prediction.Action
				chosen.Flags = append(chosen.Flags, prediction.Flags...)
				if prediction.Confidence > chosen.Confidence {
					chosen.Confidence = prediction.Confidence
				}
				chosen.Detail = fmt.Sprintf("detected by %s", prediction.Level)
			}
		}
		merged[sample.ID] = chosen
	}
	return Evaluate(samples, merged)
}
