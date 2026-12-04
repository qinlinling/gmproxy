package record

import (
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	tsm2 "github.com/tongsuo-project/tongsuo-go-sdk/crypto"
	tsm4 "github.com/tongsuo-project/tongsuo-go-sdk/crypto/sm4"

	tongsuoaead "gmproxy/internal/gmcrypto/tongsuo"
)

const maxTrackedIVs = 1 << 20

type RecordCipher struct {
	key        [KeyBytes]byte
	max        int
	ivFunc     func() ([IVBytes]byte, error)
	ivMu       sync.Mutex
	seenIVs    map[[IVBytes]byte]struct{}
	trackedIVs int64
}

func NewRecordCipher(key []byte) (*RecordCipher, error) {
	return NewRecordCipherWithLimit(key, DefaultMaxChunkBytes)
}

func NewRecordCipherWithLimit(key []byte, maxChunkBytes int) (*RecordCipher, error) {
	c := &RecordCipher{}
	if err := initRecordCipher(c, key, maxChunkBytes); err != nil {
		return nil, err
	}
	return c, nil
}

func initRecordCipher(c *RecordCipher, key []byte, maxChunkBytes int) error {
	if len(key) != KeyBytes {
		return ErrInvalidKey
	}
	if maxChunkBytes <= 0 {
		return errors.New("record: invalid chunk limit")
	}
	c.max = maxChunkBytes
	c.ivFunc = randomIV
	copy(c.key[:], key)
	return nil
}

func newRecordCipherWithIVFunc(key []byte, max int, fn func() ([IVBytes]byte, error)) (*RecordCipher, error) {
	c := &RecordCipher{}
	if err := initRecordCipher(c, key, max); err != nil {
		return nil, err
	}
	if fn != nil {
		c.ivFunc = fn
	}
	return c, nil
}

func randomIV() ([IVBytes]byte, error) {
	var iv [IVBytes]byte
	if _, err := rand.Read(iv[:]); err != nil {
		return [IVBytes]byte{}, err
	}
	return iv, nil
}

func ivKey(iv []byte) [IVBytes]byte {
	var key [IVBytes]byte
	copy(key[:], iv)
	return key
}

func (c *RecordCipher) reserveIVSlot() error {
	if atomic.AddInt64(&c.trackedIVs, 1) > maxTrackedIVs {
		atomic.AddInt64(&c.trackedIVs, -1)
		return ErrIVExhausted
	}
	return nil
}

func (c *RecordCipher) reserveIV(iv []byte) error {
	if len(iv) != IVBytes {
		return ErrInvalidIV
	}
	key := ivKey(iv)
	c.ivMu.Lock()
	defer c.ivMu.Unlock()
	if c.seenIVs == nil {
		c.seenIVs = make(map[[IVBytes]byte]struct{})
	}
	if _, ok := c.seenIVs[key]; ok {
		return ErrIVReuse
	}
	if err := c.reserveIVSlot(); err != nil {
		return err
	}
	c.seenIVs[key] = struct{}{}
	return nil
}

func (c *RecordCipher) Encode(sessionID, traceID string, streamSeq uint64, final bool, plaintext []byte) (*Record, error) {
	rec, err := c.encodeValue(sessionID, traceID, streamSeq, final, plaintext)
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (c *RecordCipher) encodeValue(sessionID, traceID string, streamSeq uint64, final bool, plaintext []byte) (Record, error) {
	if len(plaintext) > c.max {
		return Record{}, ErrPayloadTooLarge
	}
	var scratch [128]byte
	aad, err := streamAADInto(scratch[:0], sessionID, traceID, streamSeq, final)
	if err != nil {
		return Record{}, err
	}
	iv, err := c.ivFunc()
	if err != nil {
		return Record{}, err
	}
	if err := c.reserveIV(iv[:]); err != nil {
		return Record{}, err
	}
	ct, tag, err := tongsuoSM4Encrypt(c.key[:], iv[:], aad, plaintext)
	if err != nil {
		return Record{}, err
	}
	ivCopy := make([]byte, IVBytes)
	copy(ivCopy, iv[:])
	return Record{StreamSeq: streamSeq, Final: final, IV: ivCopy, Ciphertext: ct, Tag: tag}, nil
}

func (c *RecordCipher) Decode(sessionID, traceID string, rec *Record) ([]byte, error) {
	return c.decodeValue(sessionID, traceID, rec)
}

func (c *RecordCipher) decodeValue(sessionID, traceID string, rec *Record) ([]byte, error) {
	if rec == nil {
		return nil, ErrInvalidRecord
	}
	if len(rec.IV) != IVBytes {
		return nil, ErrInvalidIV
	}
	if len(rec.Tag) != TagBytes {
		return nil, ErrInvalidTag
	}
	if len(rec.Ciphertext) > c.max {
		return nil, ErrPayloadTooLarge
	}
	var scratch [128]byte
	aad, err := streamAADInto(scratch[:0], sessionID, traceID, rec.StreamSeq, rec.Final)
	if err != nil {
		return nil, err
	}
	if err := c.reserveIV(rec.IV); err != nil {
		return nil, err
	}
	pt, err := tongsuoSM4Decrypt(c.key[:], rec.IV, aad, rec.Ciphertext, rec.Tag)
	if err != nil {
		return nil, fmt.Errorf("%w", ErrAuthentication)
	}
	return pt, nil
}

type pooledSM4Encrypter struct {
	encrypter tsm4.Encrypter
	key       []byte
	iv        []byte
}

type pooledSM4Decrypter struct {
	decrypter tsm4.Decrypter
	key       []byte
	iv        []byte
}

var (
	sm4EncrypterPool sync.Pool
	sm4DecrypterPool sync.Pool
)

func acquireSM4Encrypter(key, iv []byte) (*pooledSM4Encrypter, error) {
	if len(key) != KeyBytes || len(iv) != IVBytes {
		return nil, ErrInvalidKey
	}
	if value := sm4EncrypterPool.Get(); value != nil {
		pooled := value.(*pooledSM4Encrypter)
		copy(pooled.key, key)
		copy(pooled.iv, iv)
		return pooled, nil
	}
	pooled := &pooledSM4Encrypter{
		key: make([]byte, KeyBytes),
		iv:  make([]byte, IVBytes),
	}
	copy(pooled.key, key)
	copy(pooled.iv, iv)
	encrypter, err := tsm4.NewEncrypter(tsm2.CipherModeGCM, pooled.key, pooled.iv)
	if err != nil {
		return nil, err
	}
	pooled.encrypter = encrypter
	return pooled, nil
}

func releaseSM4Encrypter(pooled *pooledSM4Encrypter) {
	if pooled == nil {
		return
	}
	clear(pooled.key)
	clear(pooled.iv)
	sm4EncrypterPool.Put(pooled)
}

func acquireSM4Decrypter(key, iv []byte) (*pooledSM4Decrypter, error) {
	if len(key) != KeyBytes || len(iv) != IVBytes {
		return nil, ErrInvalidKey
	}
	if value := sm4DecrypterPool.Get(); value != nil {
		pooled := value.(*pooledSM4Decrypter)
		copy(pooled.key, key)
		copy(pooled.iv, iv)
		return pooled, nil
	}
	pooled := &pooledSM4Decrypter{
		key: make([]byte, KeyBytes),
		iv:  make([]byte, IVBytes),
	}
	copy(pooled.key, key)
	copy(pooled.iv, iv)
	decrypter, err := tsm4.NewDecrypter(tsm2.CipherModeGCM, pooled.key, pooled.iv)
	if err != nil {
		return nil, err
	}
	pooled.decrypter = decrypter
	return pooled, nil
}

func releaseSM4Decrypter(pooled *pooledSM4Decrypter) {
	if pooled == nil {
		return
	}
	clear(pooled.key)
	clear(pooled.iv)
	sm4DecrypterPool.Put(pooled)
}

func tongsuoSM4Encrypt(key, iv, aad, plaintext []byte) ([]byte, []byte, error) {
	if len(key) != KeyBytes || len(iv) != IVBytes {
		return nil, nil, ErrInvalidKey
	}
	if len(plaintext) == 0 {
		enc, err := acquireSM4Encrypter(key, iv)
		if err != nil {
			return nil, nil, err
		}
		defer releaseSM4Encrypter(enc)
		enc.encrypter.SetAAD(aad)
		enc.encrypter.SetTagLen(TagBytes)
		ct, err := enc.encrypter.EncryptAll(plaintext)
		if err != nil {
			return nil, nil, err
		}
		tag, err := enc.encrypter.GetTag()
		if err != nil {
			return nil, nil, err
		}
		if ct == nil {
			ct = []byte{}
		}
		return ct, tag, nil
	}
	ct, tag, err := tongsuoaead.SM4GCMSeal(key, iv, aad, plaintext)
	if err != nil {
		return nil, nil, err
	}
	return ct, tag, nil
}

func tongsuoSM4Decrypt(key, iv, aad, ciphertext, tag []byte) ([]byte, error) {
	if len(key) != KeyBytes || len(iv) != IVBytes || len(tag) != TagBytes {
		return nil, ErrInvalidTag
	}
	if len(ciphertext) == 0 {
		dec, err := acquireSM4Decrypter(key, iv)
		if err != nil {
			return nil, err
		}
		defer releaseSM4Decrypter(dec)
		dec.decrypter.SetAAD(aad)
		dec.decrypter.SetTag(tag)
		pt, err := dec.decrypter.DecryptAll(ciphertext)
		if err != nil {
			return nil, ErrAuthentication
		}
		return pt, nil
	}
	pt, err := tongsuoaead.SM4GCMOpen(key, iv, aad, ciphertext, tag)
	if err != nil {
		return nil, ErrAuthentication
	}
	return pt, nil
}
