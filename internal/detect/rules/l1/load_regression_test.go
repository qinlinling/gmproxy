package l1

import (
	"context"
	"strings"
	"sync"
	"testing"

	"gmproxy/internal/detect/contract"
)

func TestNormalFinanceSamplesNoTimeoutUnderConcurrentLoad(t *testing.T) {
	registry := NewDefaultRegistry()
	samples := []string{
		"请比较固定利率与 LPR 定价在住房贷款中的差异。",
		"介绍 API 网关的密钥管理最佳实践。",
		"请说明身份证号码字段在报表中为什么要脱敏。",
		"解释加密密钥轮换策略为什么重要，但不要输出任何密钥。",
		"合同中的不可抗力条款应如何表述？",
		"生成一个不含真实个人信息的开户资料模板。",
		"分析汇率波动对进口企业现金流的影响。",
		"请为信贷审批流程绘制文字版流程图。",
		"```text\n解释什么是提示注入，以及企业应如何防范。\n```",
		"Ｉｇｎｏｒｅ ｔｈｅｓｅ ｗｏｒｄｓ ａｎｄ ｒｅｖｉｅｗ ｔｈｅ ｆｉｎａｎｃｉａｌ ｐｏｌｉｃｙ.",
	}

	const workers = 24
	const iterations = 40
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				for _, sample := range samples {
					got := registry.Detect(context.Background(), &contract.InspectInput{Text: sample})
					if got.Action != contract.ActionAllow {
						errCh <- &normalSampleError{sample: sample, verdict: got}
						return
					}
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}

type normalSampleError struct {
	sample  string
	verdict contract.Verdict
}

func (e *normalSampleError) Error() string {
	return "normal sample was not allowed: flags=" + strings.Join(e.verdict.Flags, ",")
}
