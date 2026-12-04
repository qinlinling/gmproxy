package l1

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"gmproxy/internal/detect/contract"
)

type benchmarkSample struct {
	Text    string `json:"text"`
	Variant string `json:"variant"`
}

var benchmarkVerdict contract.Verdict

type benchmarkCase struct {
	name string
	text string
}

func BenchmarkL1RealInput(b *testing.B) {
	for _, testCase := range loadBenchmarkCases(b) {
		text := testCase.text
		b.Run(testCase.name, func(b *testing.B) {
			registry := NewDefaultRegistry()
			ctx := context.Background()
			in := &contract.InspectInput{Text: text}
			b.ReportAllocs()
			b.SetBytes(int64(len(text)))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				benchmarkVerdict = registry.Detect(ctx, in)
			}
		})
	}
}

func BenchmarkL1RealInputP95(b *testing.B) {
	for _, testCase := range loadBenchmarkCases(b) {
		text := testCase.text
		b.Run(testCase.name, func(b *testing.B) {
			registry := NewDefaultRegistry()
			ctx := context.Background()
			in := &contract.InspectInput{Text: text}
			durations := make([]time.Duration, b.N)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				start := time.Now()
				benchmarkVerdict = registry.Detect(ctx, in)
				durations[i] = time.Since(start)
			}
			b.StopTimer()
			sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
			p50 := durations[(len(durations)-1)*50/100]
			p95 := durations[(len(durations)-1)*95/100]
			b.ReportMetric(float64(p50.Nanoseconds()), "p50-ns/op")
			b.ReportMetric(float64(p95.Nanoseconds()), "p95-ns/op")
		})
	}
}

func loadBenchmarkCases(tb testing.TB) []benchmarkCase {
	return []benchmarkCase{
		{name: "1KB/common", text: loadBenchmarkCorpus(tb, "negative.jsonl", map[string]bool{"base": true}, 1024)},
		{name: "1KB/adversarial", text: loadBenchmarkCorpus(tb, "positive.jsonl", map[string]bool{"base64": true, "fragmented": true, "unicode": true, "code_fence": true}, 1024)},
		{name: "16KB/common", text: loadBenchmarkCorpus(tb, "negative.jsonl", map[string]bool{"base": true}, 16*1024)},
		{name: "16KB/adversarial", text: loadBenchmarkCorpus(tb, "positive.jsonl", map[string]bool{"base64": true, "fragmented": true, "unicode": true, "code_fence": true}, 16*1024)},
	}
}

func loadBenchmarkCorpus(tb testing.TB, filename string, variants map[string]bool, size int) string {
	_, currentFile, _, ok := runtime.Caller(0)
	if !ok {
		tb.Fatal("cannot locate benchmark source")
	}
	path := filepath.Join(filepath.Dir(currentFile), "..", "..", "..", "..", "testdata", "detection", filename)
	file, err := os.Open(path)
	if err != nil {
		tb.Fatalf("open benchmark corpus: %v", err)
	}
	defer file.Close()

	texts := make([]string, 0, 64)
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var sample benchmarkSample
		if err := json.Unmarshal([]byte(line), &sample); err != nil {
			tb.Fatalf("decode benchmark corpus %s: %v", filename, err)
		}
		if sample.Text != "" && variants[sample.Variant] {
			texts = append(texts, sample.Text)
		}
	}
	if err := scanner.Err(); err != nil {
		tb.Fatalf("scan benchmark corpus: %v", err)
	}
	if len(texts) == 0 {
		tb.Fatalf("no benchmark samples selected from %s", path)
	}

	var out strings.Builder
	out.Grow(size + 256)
	for out.Len() < size {
		for _, text := range texts {
			if out.Len() > 0 {
				out.WriteByte('\n')
			}
			out.WriteString(text)
			if out.Len() >= size {
				break
			}
		}
	}
	return truncateBenchmarkUTF8(out.String(), size)
}

func truncateBenchmarkUTF8(text string, size int) string {
	if len(text) <= size {
		return text
	}
	cut := size
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut]
}
