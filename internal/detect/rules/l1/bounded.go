package l1

// Bounded marks the built-in RE2-backed rules as safe for inline execution.
// Their input and total scan budgets are bounded by normalize/rule_helpers.

func (*IDCardRule) Bounded()          {}
func (*PhoneRule) Bounded()           {}
func (*BankCardRule) Bounded()        {}
func (*AKSKRule) Bounded()            {}
func (*EmailRule) Bounded()           {}
func (*PromptInjectionRule) Bounded() {}
