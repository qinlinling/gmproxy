package audit

import (
	"encoding/binary"
	"hash/fnv"
	"time"
)

// MOCK hash fixture: deterministic and explicitly non-SM3. Production and real
// security verification must use NewSM3Hasher from internal/gmcrypto/sm3.
type mockHasher struct{}

func (mockHasher) Sum(data []byte) []byte {
	a := fnv.New64a()
	_, _ = a.Write(data)
	b := fnv.New64()
	_, _ = b.Write(data)
	out := make([]byte, 32)
	binary.BigEndian.PutUint64(out[0:8], a.Sum64())
	binary.BigEndian.PutUint64(out[8:16], b.Sum64())
	binary.BigEndian.PutUint64(out[16:24], a.Sum64()^uint64(len(data)))
	binary.BigEndian.PutUint64(out[24:32], b.Sum64()+uint64(len(data)))
	return out
}

func testRecord(trace string) Record {
	return Record{
		TS:              time.Date(2026, 10, 7, 20, 0, 0, 0, time.FixedZone("CST", 8*60*60)),
		TraceID:         trace,
		SessionID:       "ses_test",
		Tenant:          "app_credit",
		UserID:          "u_1001",
		VKeyID:          "vk_8d31",
		Model:           "fin-llm-70b",
		ReqBytes:        1536,
		Prompt:          "请审查合同，手机号13800138000，完整提示词内容",
		TokensIn:        412,
		TokensOut:       980,
		LatencyMS:       1873,
		ProxyOverheadMS: 4.2,
		Status:          200,
		PolicyFlags:     []string{"PII_PHONE_MASKED"},
		Action:          "allow",
		Upstream:        "mock-01",
	}
}
