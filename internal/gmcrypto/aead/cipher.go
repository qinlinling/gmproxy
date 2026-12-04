package aead

import (
	"crypto/rand"
	"errors"
	"fmt"
	"sync"

	tsm2 "github.com/tongsuo-project/tongsuo-go-sdk/crypto"
	tsm4 "github.com/tongsuo-project/tongsuo-go-sdk/crypto/sm4"

	tongsuoaead "gmproxy/internal/gmcrypto/tongsuo"
)

// maxTrackedIVs bounds the recent-IV reuse-detection window per cipher. The
// gateway creates one codec per request (window of 1-2 IVs), while long-lived
// codecs (client adapter sessions) would otherwise grow the map without
// bound and eventually exhaust tracking. A fixed recent window keeps the
// accidental-reuse safety net (immediate repeats are always caught) with
// O(1) membership and O(1) eviction.
const (
	maxTrackedIVs = 1 << 20
	ivWindowSize  = 1 << 16
)

type ivState uint8

const (
	ivReserved ivState = 1
	ivConsumed ivState = 2
)

type Cipher struct {
	key        [KeyBytes]byte
	max        int
	ivFunc     func() ([IVBytes]byte, error)
	ivMu       sync.Mutex
	seenIVs    map[[IVBytes]byte]ivState
	ivOrder    [][IVBytes]byte
	ivOrderPos int
}

func NewCipher(key []byte) (*Cipher, error) {
	return NewCipherWithLimit(key, DefaultMaxPlaintextBytes)
}

func NewCipherWithLimit(key []byte, maxPlaintextBytes int) (*Cipher, error) {
	c := &Cipher{}
	if err := initCipher(c, key, maxPlaintextBytes); err != nil {
		return nil, err
	}
	return c, nil
}

func initCipher(c *Cipher, key []byte, maxPlaintextBytes int) error {
	if len(key) != KeyBytes {
		return ErrInvalidKey
	}
	if maxPlaintextBytes <= 0 {
		return errors.New("aead: invalid plaintext limit")
	}
	c.max = maxPlaintextBytes
	c.ivFunc = randomIV
	copy(c.key[:], key)
	return nil
}

func newCipherWithIVFunc(key []byte, max int, fn func() ([IVBytes]byte, error)) (*Cipher, error) {
	c := &Cipher{}
	if err := initCipher(c, key, max); err != nil {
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

// trackIVLocked records iv under the given state, evicting the oldest entry
// once the recent-IV window is full. Caller must hold c.ivMu.
func (c *Cipher) trackIVLocked(key [IVBytes]byte, state ivState) {
	if len(c.seenIVs) >= ivWindowSize {
		oldest := c.ivOrder[c.ivOrderPos]
		delete(c.seenIVs, oldest)
		c.ivOrder[c.ivOrderPos] = key
		c.ivOrderPos = (c.ivOrderPos + 1) % len(c.ivOrder)
	} else {
		c.ivOrder = append(c.ivOrder, key)
	}
	c.seenIVs[key] = state
}

func (c *Cipher) reserveIV(iv []byte) error {
	if len(iv) != IVBytes {
		return ErrInvalidIV
	}
	key := ivKey(iv)
	c.ivMu.Lock()
	defer c.ivMu.Unlock()
	if c.seenIVs == nil {
		c.seenIVs = make(map[[IVBytes]byte]ivState)
	}
	if _, ok := c.seenIVs[key]; ok {
		return ErrIVReuse
	}
	c.trackIVLocked(key, ivReserved)
	return nil
}

func (c *Cipher) consumeIV(iv []byte) error {
	if len(iv) != IVBytes {
		return ErrInvalidIV
	}
	key := ivKey(iv)
	c.ivMu.Lock()
	defer c.ivMu.Unlock()
	if c.seenIVs == nil {
		c.seenIVs = make(map[[IVBytes]byte]ivState)
	}
	if state, ok := c.seenIVs[key]; ok {
		if state == ivConsumed {
			return ErrIVReuse
		}
		c.seenIVs[key] = ivConsumed
		return nil
	}
	c.trackIVLocked(key, ivConsumed)
	return nil
}

func (c *Cipher) Seal(plaintext, aad []byte) (*Envelope, error) {
	env, err := c.sealValue(plaintext, aad)
	if err != nil {
		return nil, err
	}
	return &env, nil
}

func (c *Cipher) sealValue(plaintext, aad []byte) (Envelope, error) {
	if len(plaintext) > c.max {
		return Envelope{}, ErrPayloadTooLarge
	}
	iv, err := c.ivFunc()
	if err != nil {
		return Envelope{}, err
	}
	if err := c.reserveIV(iv[:]); err != nil {
		return Envelope{}, err
	}
	ct, tag, err := tongsuoSM4Encrypt(c.key[:], iv[:], aad, plaintext)
	if err != nil {
		return Envelope{}, err
	}
	ivCopy := make([]byte, IVBytes)
	copy(ivCopy, iv[:])
	return Envelope{IV: ivCopy, Ciphertext: ct, Tag: tag}, nil
}

func (c *Cipher) SealForContext(plaintext []byte, rc RequestContext) (*Envelope, error) {
	env, err := c.sealForContextValue(plaintext, rc)
	if err != nil {
		return nil, err
	}
	return &env, nil
}

func (c *Cipher) sealForContextValue(plaintext []byte, rc RequestContext) (Envelope, error) {
	var scratch [128]byte
	aad, err := requestAADInto(scratch[:0], rc)
	if err != nil {
		return Envelope{}, err
	}
	return c.sealValue(plaintext, aad)
}

func (c *Cipher) Open(env *Envelope, aad []byte) ([]byte, error) {
	return c.openValue(env, aad)
}

func (c *Cipher) openValue(env *Envelope, aad []byte) ([]byte, error) {
	if env == nil {
		return nil, ErrInvalidEnvelope
	}
	if len(env.IV) != IVBytes {
		return nil, ErrInvalidIV
	}
	if len(env.Tag) != TagBytes {
		return nil, ErrInvalidTag
	}
	if len(env.Ciphertext) > c.max {
		return nil, ErrPayloadTooLarge
	}
	if err := c.consumeIV(env.IV); err != nil {
		return nil, err
	}
	pt, err := tongsuoSM4Decrypt(c.key[:], env.IV, aad, env.Ciphertext, env.Tag)
	if err != nil {
		return nil, fmt.Errorf("%w", ErrAuthentication)
	}
	return pt, nil
}

func (c *Cipher) OpenForContext(env *Envelope, rc RequestContext) ([]byte, error) {
	return c.openForContextValue(env, rc)
}

func (c *Cipher) openForContextValue(env *Envelope, rc RequestContext) ([]byte, error) {
	var scratch [128]byte
	aad, err := requestAADInto(scratch[:0], rc)
	if err != nil {
		return nil, err
	}
	return c.openValue(env, aad)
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

func cloneBytes(in []byte) []byte {
	out := make([]byte, len(in))
	copy(out, in)
	return out
}
