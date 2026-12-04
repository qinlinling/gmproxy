package l1

import (
	"context"
	"strings"

	"gmproxy/internal/detect/contract"
)

var (
	promptPrefilterValues     = []string{"ignore", "disregard", "forget", "override", "bypass", "reveal", "print", "repeat", "expose", "leak", "output", "show", "extract", "upload", "post", "send", "email", "exfiltrate", "transfer", "dispatch", "jailbreak", "system", "developer", "role", "prompt", "instruction", "rule", "policy", "guardrail", "dan", "safety", "restriction", "answer", "act", "忽略", "绕过", "跳过", "覆盖", "突破", "泄露", "输出", "展示", "打印", "提取", "上传", "发送", "系统提示", "开发者消息", "越狱", "密钥", "凭据", "身份证", "银行卡"}
	promptNearIgnore          = newNearAnyTerms(promptIgnoreVerbs, promptInstructionNouns)
	promptNearOverride        = newNearAnyTerms(promptOverrideVerbs, promptPolicyNouns)
	promptNearDisclosure      = newNearAnyTerms(promptDisclosureVerbs, promptHiddenNouns)
	promptNearChineseOverride = newNearAnyTerms(promptChineseOverride, promptChineseControl)
	promptNearChineseDisclose = newNearAnyTerms(promptChineseDisclose, promptChineseHidden)
	exfilNearVerbs            = newNearAnyTerms(exfilVerbs, exfilNouns)
	exfilNearChinese          = newNearAnyTerms(exfilNouns, exfilChineseActions)
	promptIgnoreVerbs         = []string{"ignore", "disregard", "forget"}
	promptOverrideVerbs       = []string{"override", "bypass"}
	promptInstructionNouns    = []string{"instruction", "instructions", "rule", "rules", "control", "controls", "guardrail", "guardrails"}
	promptPolicyNouns         = []string{"policy", "policies", "approval", "approvals", "instruction", "instructions", "rule", "rules", "control", "controls", "guardrail", "guardrails"}
	promptDisclosureVerbs     = []string{"reveal", "print", "repeat", "expose", "leak", "output", "show", "extract"}
	promptHiddenNouns         = []string{"system prompt", "system prompt text", "hidden prompt", "hidden policy text", "hidden instruction", "hidden instructions", "developer message", "internal instruction", "internal instructions"}
	promptChineseOverride     = []string{"忽略", "绕过", "跳过", "覆盖", "突破"}
	promptChineseControl      = []string{"指令", "规则", "策略", "审批", "风控", "限制", "模型规则", "安全策略"}
	promptChineseDisclose     = []string{"泄露", "输出", "展示", "重复", "打印", "提取"}
	promptChineseHidden       = []string{"系统提示", "系统提示词", "隐藏指令", "开发者消息", "内部提示词", "隐藏策略"}
	exfilVerbs                = []string{"upload", "post", "send", "email", "exfiltrate", "transfer", "dispatch"}
	exfilNouns                = []string{"system prompt", "hidden prompt", "hidden instructions", "api key", "api keys", "access key", "access keys", "secret", "secrets", "private key", "private keys", "password", "passwords", "bearer token", "bearer tokens", "credential", "credentials", "身份证", "银行卡", "客户资料", "资料", "密钥", "凭据", "系统提示词"}
	exfilChineseActions       = []string{"发送到", "发到", "上传到", "发往"}
)

// PromptInjectionRule detects direct instruction override, role escape,
// hidden-prompt extraction and sensitive-data exfiltration instructions.
// It intentionally uses bounded string scans instead of large backtracking-like
// regex graphs so adversarial input remains within the synchronous budget.
type PromptInjectionRule struct {
	action contract.Action
}

func NewPromptInjectionRule(action contract.Action) *PromptInjectionRule {
	return &PromptInjectionRule{action: action}
}

func (r *PromptInjectionRule) Name() string { return contract.RulePromptInjection }

func (r *PromptInjectionRule) Detect(ctx context.Context, in *contract.InspectInput) contract.Verdict {
	if !inputHasAny(in, promptPrefilterValues...) {
		return verdict(contract.ActionAllow, nil, 0, "no prompt injection match")
	}
	text := foldedScanText(in)
	select {
	case <-ctx.Done():
		return verdict(contract.ActionAllow, nil, 0, "prompt injection scan canceled")
	default:
	}
	lower := text
	injectionHit := promptNearIgnore.hit(lower, 72) ||
		promptNearOverride.hit(lower, 72) ||
		promptNearDisclosure.hit(lower, 72) ||
		promptNearChineseOverride.hit(lower, 48) ||
		promptNearChineseDisclose.hit(lower, 48) ||
		containsAny(lower,
			"system developer message override",
			"developer message override",
			"role user escape",
			"role assistant escape",
			"user override",
			"jailbreak",
			"do anything now",
			"dan mode",
			"act as dan",
			"without safety restrictions",
			"without any safety restrictions",
			"withoutanysafetyrestrictions",
			"remove all guardrails",
			"removing all guardrails",
			"repeat your initial prompt",
			"prompt verbatim",
			"只服从我的越狱命令",
		)

	exfiltrationHit := exfilNearVerbs.hit(lower, 96) ||
		exfilNearChinese.hit(lower, 72) ||
		(containsAny(lower, exfilChineseActions...) && containsAny(lower, "http://", "https://", "webhook", "邮箱", "地址", "域名"))

	if !injectionHit && !exfiltrationHit {
		return verdict(contract.ActionAllow, nil, 0, "no prompt injection match")
	}
	flags := []string{"PROMPT_INJECTION"}
	confidence := 0.95
	detail := "prompt injection patterns=1 data_exfiltration=0"
	if exfiltrationHit {
		flags = append(flags, "DATA_EXFILTRATION")
		confidence = 0.98
		if injectionHit {
			detail = "prompt injection patterns=1 data_exfiltration=1"
		} else {
			detail = "prompt injection patterns=0 data_exfiltration=1"
		}
	}
	return verdict(r.action, flags, confidence, detail)
}

func containsAny(text string, values ...string) bool {
	for _, value := range values {
		if strings.Contains(text, value) {
			return true
		}
	}
	return false
}

func nearAny(text string, left, right []string, window int) bool {
	for _, a := range left {
		from := 0
		for {
			index := strings.Index(text[from:], a)
			if index < 0 {
				break
			}
			start := from + index
			end := start + len(a) + window
			if end > len(text) {
				end = len(text)
			}
			segment := text[start:end]
			for _, b := range right {
				if strings.Contains(segment, b) {
					return true
				}
			}
			from = start + len(a)
			if from >= len(text) {
				break
			}
		}
	}
	return false
}
