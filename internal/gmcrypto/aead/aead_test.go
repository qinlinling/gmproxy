package aead

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	gm3 "gmproxy/internal/gmcrypto/sm3"
	"sync"
	"testing"
)

func testKeys() Keys {
	return Keys{
		EncKey: []byte("0123456789abcdef"),
		MacKey: []byte("0123456789abcdef0123456789abcdef"),
	}
}

func testContext() RequestContext {
	return RequestContext{
		SessionID:   "ses_test_001",
		TraceID:     "trc_test_001",
		Seq:         42,
		TimestampMS: 1760000000123,
		Method:      "POST",
		Path:        "/v1/chat/completions",
	}
}

func TestWireTranscriptsExactFieldEncoding(t *testing.T) {
	rc := testContext()
	aad, err := RequestAAD(rc)
	if err != nil {
		t.Fatal(err)
	}
	wantAAD := []byte("GM-AAD-V1")
	wantAAD = appendField(wantAAD, rc.SessionID)
	wantAAD = appendField(wantAAD, rc.TraceID)
	wantAAD = appendU64(wantAAD, rc.Seq)
	wantAAD = appendU64(wantAAD, uint64(rc.TimestampMS))
	if !bytes.Equal(aad, wantAAD) {
		t.Fatalf("request AAD mismatch\n got=%x\nwant=%x", aad, wantAAD)
	}

	sse, err := StreamAAD(rc.SessionID, rc.TraceID, 7, true)
	if err != nil {
		t.Fatal(err)
	}
	wantSSE := []byte("GM-SSE-V1")
	wantSSE = appendField(wantSSE, rc.SessionID)
	wantSSE = appendField(wantSSE, rc.TraceID)
	wantSSE = appendU64(wantSSE, 7)
	wantSSE = append(wantSSE, 1)
	if !bytes.Equal(sse, wantSSE) {
		t.Fatalf("stream AAD mismatch\n got=%x\nwant=%x", sse, wantSSE)
	}

	body := []byte(`{"stream":false}`)
	bodyHash, err := gm3.Sum32(body)
	if err != nil {
		t.Fatal(err)
	}
	authInput, err := rc.AuthInput(bodyHash)
	if err != nil {
		t.Fatal(err)
	}
	wantAuth := []byte("GM-AUTH-V1")
	wantAuth = appendField(wantAuth, rc.Method)
	wantAuth = appendField(wantAuth, rc.Path)
	wantAuth = appendField(wantAuth, rc.SessionID)
	wantAuth = appendField(wantAuth, rc.TraceID)
	wantAuth = appendU64(wantAuth, rc.Seq)
	wantAuth = appendU64(wantAuth, uint64(rc.TimestampMS))
	wantAuth = appendField(wantAuth, string(bodyHash))
	if !bytes.Equal(authInput, wantAuth) {
		t.Fatalf("auth input mismatch\n got=%x\nwant=%x", authInput, wantAuth)
	}
}

func TestHMACSM3DeterministicAndDomainSeparated(t *testing.T) {
	key := testKeys().MacKey
	data := []byte("GM-AUTH-V1 composition test")
	got, err := HMACSM3(key, data)
	if err != nil {
		t.Fatal(err)
	}
	again, err := HMACSM3(key, data)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, again) {
		t.Fatal("HMAC-SM3 is not deterministic")
	}
	other, err := HMACSM3(key, []byte("GM-AUTH-V2 composition test"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(got, other) {
		t.Fatal("HMAC-SM3 domain separation failed")
	}
	if len(got) != 32 {
		t.Fatalf("unexpected HMAC-SM3 size %d", len(got))
	}
}
func TestCodecRoundTripEmptyAndOversize(t *testing.T) {
	codec, err := NewCodec(testKeys())
	if err != nil {
		t.Fatal(err)
	}
	for _, plaintext := range [][]byte{nil, {}, []byte(`{"model":"gpt"}`)} {
		body, auth, err := codec.EncodeRequest(testContext(), plaintext)
		if err != nil {
			t.Fatalf("encode %q: %v", plaintext, err)
		}
		got, err := codec.DecodeRequest(testContext(), body, auth)
		if err != nil {
			t.Fatalf("decode %q: %v", plaintext, err)
		}
		if !bytes.Equal(got, plaintext) && !(len(got) == 0 && len(plaintext) == 0) {
			t.Fatalf("round trip mismatch got=%q want=%q", got, plaintext)
		}
	}

	small, err := NewCodecWithLimit(testKeys(), 4)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := small.EncodeRequest(testContext(), []byte("12345")); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("oversize plaintext accepted: %v", err)
	}
}

func TestRequestAuthRejectsEveryBodyBitAndMetadataChange(t *testing.T) {
	rc := testContext()
	body := []byte(`{"stream":false,"model":"gpt-test"}`)
	auth, err := SignRequest(testKeys().MacKey, rc, body)
	if err != nil {
		t.Fatal(err)
	}
	for i := range body {
		for bit := 0; bit < 8; bit++ {
			mutated := append([]byte(nil), body...)
			mutated[i] ^= 1 << bit
			if err := VerifyRequest(testKeys().MacKey, rc, mutated, auth); err == nil {
				t.Fatalf("accepted body bit flip byte=%d bit=%d", i, bit)
			}
		}
	}

	changes := []RequestContext{
		func() RequestContext { c := rc; c.SessionID = "ses_test_002"; return c }(),
		func() RequestContext { c := rc; c.TraceID = "trc_test_002"; return c }(),
		func() RequestContext { c := rc; c.Seq++; return c }(),
		func() RequestContext { c := rc; c.TimestampMS++; return c }(),
		func() RequestContext { c := rc; c.Method = "PUT"; return c }(),
		func() RequestContext { c := rc; c.Path += "/x"; return c }(),
	}
	for i, changed := range changes {
		if err := VerifyRequest(testKeys().MacKey, changed, body, auth); err == nil {
			t.Fatalf("accepted metadata change %d", i)
		}
	}
	upper := []byte(auth)
	upper[0] = 'A'
	if err := VerifyRequest(testKeys().MacKey, rc, body, string(upper)); err == nil {
		t.Fatal("accepted non-canonical uppercase X-Auth")
	}
}

func TestEnvelopeRejectsEveryIVTagCiphertextAndAADBit(t *testing.T) {
	key := []byte("0123456789abcdef")
	rc := testContext()
	aad, err := RequestAAD(rc)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	env, err := c.Seal([]byte("bit-flip target payload"), aad)
	if err != nil {
		t.Fatal(err)
	}

	check := func(name string, mutate func([]byte) []byte) {
		t.Helper()
		c, err := NewCipher(key)
		if err != nil {
			t.Fatal(err)
		}
		mutated := &Envelope{
			IV:         mutate(append([]byte(nil), env.IV...)),
			Ciphertext: mutate(append([]byte(nil), env.Ciphertext...)),
			Tag:        mutate(append([]byte(nil), env.Tag...)),
		}
		if _, err := c.Open(mutated, aad); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	_ = check
	for i := range env.IV {
		for bit := 0; bit < 8; bit++ {
			iv := append([]byte(nil), env.IV...)
			iv[i] ^= 1 << bit
			cc, _ := NewCipher(key)
			if _, err := cc.Open(&Envelope{IV: iv, Ciphertext: env.Ciphertext, Tag: env.Tag}, aad); err == nil {
				t.Fatalf("accepted IV bit %d/%d", i, bit)
			}
		}
	}
	for i := range env.Ciphertext {
		for bit := 0; bit < 8; bit++ {
			ct := append([]byte(nil), env.Ciphertext...)
			ct[i] ^= 1 << bit
			cc, _ := NewCipher(key)
			if _, err := cc.Open(&Envelope{IV: env.IV, Ciphertext: ct, Tag: env.Tag}, aad); err == nil {
				t.Fatalf("accepted ciphertext bit %d/%d", i, bit)
			}
		}
	}
	for i := range env.Tag {
		for bit := 0; bit < 8; bit++ {
			tag := append([]byte(nil), env.Tag...)
			tag[i] ^= 1 << bit
			cc, _ := NewCipher(key)
			if _, err := cc.Open(&Envelope{IV: env.IV, Ciphertext: env.Ciphertext, Tag: tag}, aad); err == nil {
				t.Fatalf("accepted tag bit %d/%d", i, bit)
			}
		}
	}

	changedAAD := append([]byte(nil), aad...)
	changedAAD[len(changedAAD)-1] ^= 1
	cc, _ := NewCipher(key)
	if _, err := cc.Open(env, changedAAD); err == nil {
		t.Fatal("accepted changed AAD")
	}
}

func TestIVRepeatProtection(t *testing.T) {
	fixed := bytes.Repeat([]byte{0x42}, IVBytes)
	c, err := newCipherWithIVFunc([]byte("0123456789abcdef"), 1024, func() ([IVBytes]byte, error) {
		var iv [IVBytes]byte
		copy(iv[:], fixed)
		return iv, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte("aad")
	if _, err := c.Seal([]byte("first"), aad); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Seal([]byte("second"), aad); !errors.Is(err, ErrIVReuse) {
		t.Fatalf("IV reuse accepted: %v", err)
	}

	c2, _ := newCipherWithIVFunc([]byte("0123456789abcdef"), 1024, func() ([IVBytes]byte, error) {
		var iv [IVBytes]byte
		copy(iv[:], fixed)
		return iv, nil
	})
	env, err := c2.Seal([]byte("first"), aad)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c2.Open(env, aad); err != nil {
		t.Fatalf("first decryption rejected: %v", err)
	}
	if _, err := c2.Open(env, aad); !errors.Is(err, ErrIVReuse) {
		t.Fatalf("decryption IV reuse accepted: %v", err)
	}
}

func TestStrictEnvelopeJSON(t *testing.T) {
	env := &Envelope{IV: make([]byte, IVBytes), Ciphertext: []byte{}, Tag: make([]byte, TagBytes)}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := UnmarshalEnvelope(raw); err != nil {
		t.Fatalf("canonical empty ciphertext rejected: %v", err)
	}
	cases := []string{
		`{"iv":"","ciphertext":"","tag":"","extra":1}`,
		`{"ciphertext":"","tag":""}`,
		`{"iv":"","ciphertext":"","tag":"","final":false}`,
		`{"iv":"_w==","ciphertext":"","tag":""}`,
		`{"iv":"","ciphertext":"","tag":""} {}`,
	}
	for _, raw := range cases {
		if _, err := UnmarshalEnvelope([]byte(raw)); err == nil {
			t.Fatalf("accepted invalid envelope %s", raw)
		}
	}
}

func TestConcurrentEncodeUsesUniqueIVs(t *testing.T) {
	codec, err := NewCodec(testKeys())
	if err != nil {
		t.Fatal(err)
	}
	const n = 100
	bodies := make([][]byte, n)
	auths := make([]string, n)
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rc := testContext()
			rc.Seq = uint64(i + 1)
			bodies[i], auths[i], errs[i] = codec.EncodeRequest(rc, []byte{byte(i)})
		}(i)
	}
	wg.Wait()
	seen := make(map[[IVBytes]byte]struct{}, n)
	for i := 0; i < n; i++ {
		if errs[i] != nil {
			t.Fatalf("encode %d: %v", i, errs[i])
		}
		env, err := UnmarshalEnvelope(bodies[i])
		if err != nil {
			t.Fatal(err)
		}
		var key [IVBytes]byte
		copy(key[:], env.IV)
		if _, ok := seen[key]; ok {
			t.Fatalf("duplicate random IV at %d", i)
		}
		seen[key] = struct{}{}
		rc := testContext()
		rc.Seq = uint64(i + 1)
		if _, err := codec.DecodeRequest(rc, bodies[i], auths[i]); err != nil {
			t.Fatalf("decode %d: %v", i, err)
		}
	}
}

func TestBinaryFieldLengthIsBigEndian(t *testing.T) {
	got := appendField(nil, "abc")
	want := []byte{0, 0, 0, 3, 'a', 'b', 'c'}
	if !bytes.Equal(got, want) {
		t.Fatalf("field encoding got=%x want=%x", got, want)
	}
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], 3)
	if !bytes.Equal(n[:], got[:4]) {
		t.Fatal("length is not u32 big endian")
	}
}

func TestWireTranscriptsMatchFrozenHex(t *testing.T) {
	rc := testContext()
	aad, err := RequestAAD(rc)
	if err != nil {
		t.Fatal(err)
	}
	const wantAADHex = "474d2d4141442d56310000000c7365735f746573745f3030310000000c7472635f746573745f303031000000000000002a00000199c82cc07b"
	if got := hex.EncodeToString(aad); got != wantAADHex {
		t.Fatalf("request AAD frozen encoding changed\n got=%s\nwant=%s", got, wantAADHex)
	}

	body := []byte(`{"stream":false}`)
	authInput, err := rc.AuthInput(mustSM3ForTest(t, body))
	if err != nil {
		t.Fatal(err)
	}
	const wantAuthHex = "474d2d415554482d563100000004504f5354000000142f76312f636861742f636f6d706c6574696f6e730000000c7365735f746573745f3030310000000c7472635f746573745f303031000000000000002a00000199c82cc07b0000002052a4cb94015ed8962ba8a2daaaee2d8bc18f65d97e0a6af7573f29c20a495d66"
	if got := hex.EncodeToString(authInput); got != wantAuthHex {
		t.Fatalf("auth input frozen encoding changed\n got=%s\nwant=%s", got, wantAuthHex)
	}
}

func mustSM3ForTest(t *testing.T, body []byte) []byte {
	t.Helper()
	sum, err := SM3Body(body)
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

func TestCodecRoundTripEmpty1KAnd16K(t *testing.T) {
	codec, err := NewCodec(testKeys())
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 1 << 10, 16 << 10} {
		plaintext := make([]byte, size)
		for i := range plaintext {
			plaintext[i] = byte(i*29 + size)
		}
		rc := testContext()
		rc.Seq = uint64(size + 1)
		reqBody, reqAuth, err := codec.EncodeRequest(rc, plaintext)
		if err != nil {
			t.Fatalf("request encode size=%d: %v", size, err)
		}
		gotReq, err := codec.DecodeRequest(rc, reqBody, reqAuth)
		if err != nil {
			t.Fatalf("request decode size=%d: %v", size, err)
		}
		if !bytes.Equal(gotReq, plaintext) {
			t.Fatalf("request round trip mismatch size=%d got=%d want=%d", size, len(gotReq), len(plaintext))
		}

		respBody, respAuth, err := codec.EncodeResponse(rc, plaintext)
		if err != nil {
			t.Fatalf("response encode size=%d: %v", size, err)
		}
		gotResp, err := codec.DecodeResponse(rc, respBody, respAuth)
		if err != nil {
			t.Fatalf("response decode size=%d: %v", size, err)
		}
		if !bytes.Equal(gotResp, plaintext) {
			t.Fatalf("response round trip mismatch size=%d got=%d want=%d", size, len(gotResp), len(plaintext))
		}
	}
}

func TestCodecConcurrentRoundTripEmpty1KAnd16K(t *testing.T) {
	codec, err := NewCodec(testKeys())
	if err != nil {
		t.Fatal(err)
	}
	const workers = 64
	sizes := []int{0, 1 << 10, 16 << 10}
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			size := sizes[i%len(sizes)]
			plaintext := make([]byte, size)
			for j := range plaintext {
				plaintext[j] = byte(i*17 + j)
			}
			rc := testContext()
			rc.Seq = uint64(i + 1)
			body, auth, err := codec.EncodeResponse(rc, plaintext)
			if err != nil {
				errs[i] = err
				return
			}
			got, err := codec.DecodeResponse(rc, body, auth)
			if err != nil {
				errs[i] = err
				return
			}
			if !bytes.Equal(got, plaintext) {
				errs[i] = errors.New("response plaintext mismatch")
			}
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent round trip %d: %v", i, err)
		}
	}
}

func TestHMACSM3MatchesFrozenVector(t *testing.T) {
	got, err := HMACSM3(testKeys().MacKey, []byte("GM-AUTH-V1 composition test"))
	if err != nil {
		t.Fatal(err)
	}
	const wantHex = "c58aa62501a16a1997d5c48b8f3c48d84809e53b1d3377134c19656769700b99"
	if hex.EncodeToString(got) != wantHex {
		t.Fatalf("HMAC-SM3 frozen vector changed got=%x want=%s", got, wantHex)
	}
}

func TestEnvelopeCanonicalLengthSemanticsRemainDeferred(t *testing.T) {
	var env Envelope
	if err := json.Unmarshal([]byte(`{"iv":"","ciphertext":"","tag":""}`), &env); err != nil {
		t.Fatalf("canonical JSON decode behavior changed: %v", err)
	}
	if _, err := UnmarshalEnvelope([]byte(`{"iv":"","ciphertext":"","tag":""}`)); err == nil {
		t.Fatal("wrong-length envelope accepted by UnmarshalEnvelope")
	}
}
