package tongsuo

/*
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <stddef.h>

// gm_sm4_gcm_seal_ctx seals with a caller-owned EVP_CIPHER_CTX. The context
// must be freshly created or reset; the caller recycles it afterwards.
static int gm_sm4_gcm_seal_ctx(
    EVP_CIPHER_CTX *ctx,
    const EVP_CIPHER *cipher,
    const unsigned char *key, int key_len,
    const unsigned char *iv, int iv_len,
    const unsigned char *aad, int aad_len,
    const unsigned char *plaintext, int plaintext_len,
    unsigned char *ciphertext, int *ciphertext_len,
    unsigned char *tag, int tag_len
) {
    int out_len = 0;
    int final_len = 0;
    unsigned char dummy = 0;
    unsigned char *out = plaintext_len > 0 ? ciphertext : &dummy;
    if (ctx == NULL || cipher == NULL) return 0;
    if (EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1) return 0;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, iv_len, NULL) != 1) return 0;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv) != 1) return 0;
    if (aad_len > 0 && EVP_EncryptUpdate(ctx, NULL, &out_len, aad, aad_len) != 1) return 0;
    if (plaintext_len > 0 && EVP_EncryptUpdate(ctx, out, &out_len, plaintext, plaintext_len) != 1) return 0;
    *ciphertext_len = out_len;
    if (EVP_EncryptFinal_ex(ctx, out + out_len, &final_len) != 1) return 0;
    *ciphertext_len += final_len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, tag_len, tag) != 1) return 0;
    return 1;
}

static int gm_sm4_gcm_open_ctx(
    EVP_CIPHER_CTX *ctx,
    const EVP_CIPHER *cipher,
    const unsigned char *key, int key_len,
    const unsigned char *iv, int iv_len,
    const unsigned char *aad, int aad_len,
    const unsigned char *ciphertext, int ciphertext_len,
    const unsigned char *tag, int tag_len,
    unsigned char *plaintext, int *plaintext_len
) {
    int out_len = 0;
    int final_len = 0;
    unsigned char dummy = 0;
    unsigned char *out = ciphertext_len > 0 ? plaintext : &dummy;
    if (ctx == NULL || cipher == NULL) return 0;
    if (EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL) != 1) return 0;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, iv_len, NULL) != 1) return 0;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1) return 0;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, tag_len, (void *)tag) != 1) return 0;
    if (aad_len > 0 && EVP_DecryptUpdate(ctx, NULL, &out_len, aad, aad_len) != 1) return 0;
    if (ciphertext_len > 0 && EVP_DecryptUpdate(ctx, out, &out_len, ciphertext, ciphertext_len) != 1) return 0;
    *plaintext_len = out_len;
    if (EVP_DecryptFinal_ex(ctx, out + out_len, &final_len) != 1) return 0;
    *plaintext_len += final_len;
    return 1;
}

// gm_sm4_gcm_cipher resolves the SM4-GCM method once per process. The
// returned pointer is a static OpenSSL/Tongsuo object and is safe to share
// across goroutines for read-only EVP_CIPHER_CTX initialization.
static const EVP_CIPHER *gm_sm4_gcm_cipher(void) {
    return EVP_get_cipherbyname("SM4-GCM");
}
*/
import "C"

import (
	"errors"
	"sync"
	"unsafe"
)

var ErrSM4GCM = errors.New("tongsuo SM4-GCM operation failed")

// sm4CipherOnce caches the SM4-GCM EVP_CIPHER lookup. EVP_get_cipherbyname
// performs an OBJ name-table lookup on every call; the hot path resolves it
// exactly once.
var (
	sm4CipherOnce sync.Once
	sm4Cipher     *C.EVP_CIPHER
)

func sm4GCMCipher() *C.EVP_CIPHER {
	sm4CipherOnce.Do(func() {
		sm4Cipher = C.gm_sm4_gcm_cipher()
	})
	return sm4Cipher
}

// ctxPool recycles EVP_CIPHER_CTX objects. Each context keeps its internal
// key-schedule buffers across uses, so a reset makes it reusable without
// re-allocating.
var ctxPool sync.Pool

func acquireCtx() *C.EVP_CIPHER_CTX {
	if value := ctxPool.Get(); value != nil {
		return value.(*C.EVP_CIPHER_CTX)
	}
	return C.EVP_CIPHER_CTX_new()
}

func releaseCtx(ctx *C.EVP_CIPHER_CTX) {
	if ctx == nil {
		return
	}
	C.EVP_CIPHER_CTX_reset(ctx)
	ctxPool.Put(ctx)
}

func SM4GCMSeal(key, iv, aad, plaintext []byte) ([]byte, []byte, error) {
	if len(key) != 16 || len(iv) != 12 {
		return nil, nil, ErrSM4GCM
	}
	cipher := sm4GCMCipher()
	if cipher == nil {
		return nil, nil, ErrSM4GCM
	}
	ciphertext := make([]byte, len(plaintext))
	tag := make([]byte, 16)
	ctx := acquireCtx()
	if ctx == nil {
		return nil, nil, ErrSM4GCM
	}
	defer releaseCtx(ctx)

	var outLen C.int
	var keyPtr, ivPtr, aadPtr, ptPtr, ctPtr unsafe.Pointer
	if len(key) > 0 {
		keyPtr = unsafe.Pointer(&key[0])
	}
	if len(iv) > 0 {
		ivPtr = unsafe.Pointer(&iv[0])
	}
	if len(aad) > 0 {
		aadPtr = unsafe.Pointer(&aad[0])
	}
	if len(plaintext) > 0 {
		ptPtr = unsafe.Pointer(&plaintext[0])
	}
	if len(ciphertext) > 0 {
		ctPtr = unsafe.Pointer(&ciphertext[0])
	}
	if C.gm_sm4_gcm_seal_ctx(
		ctx, cipher,
		(*C.uchar)(keyPtr), C.int(len(key)),
		(*C.uchar)(ivPtr), C.int(len(iv)),
		(*C.uchar)(aadPtr), C.int(len(aad)),
		(*C.uchar)(ptPtr), C.int(len(plaintext)),
		(*C.uchar)(ctPtr), &outLen,
		(*C.uchar)(unsafe.Pointer(&tag[0])), C.int(len(tag)),
	) != 1 || int(outLen) != len(ciphertext) {
		return nil, nil, ErrSM4GCM
	}
	return ciphertext, tag, nil
}

func SM4GCMOpen(key, iv, aad, ciphertext, tag []byte) ([]byte, error) {
	if len(key) != 16 || len(iv) != 12 || len(tag) != 16 {
		return nil, ErrSM4GCM
	}
	cipher := sm4GCMCipher()
	if cipher == nil {
		return nil, ErrSM4GCM
	}
	plaintext := make([]byte, len(ciphertext))
	ctx := acquireCtx()
	if ctx == nil {
		return nil, ErrSM4GCM
	}
	defer releaseCtx(ctx)

	var outLen C.int
	var keyPtr, ivPtr, aadPtr, ctPtr unsafe.Pointer
	if len(key) > 0 {
		keyPtr = unsafe.Pointer(&key[0])
	}
	if len(iv) > 0 {
		ivPtr = unsafe.Pointer(&iv[0])
	}
	if len(aad) > 0 {
		aadPtr = unsafe.Pointer(&aad[0])
	}
	if len(ciphertext) > 0 {
		ctPtr = unsafe.Pointer(&ciphertext[0])
	}
	if C.gm_sm4_gcm_open_ctx(
		ctx, cipher,
		(*C.uchar)(keyPtr), C.int(len(key)),
		(*C.uchar)(ivPtr), C.int(len(iv)),
		(*C.uchar)(aadPtr), C.int(len(aad)),
		(*C.uchar)(ctPtr), C.int(len(ciphertext)),
		(*C.uchar)(unsafe.Pointer(&tag[0])), C.int(len(tag)),
		(*C.uchar)(unsafe.Pointer(&plaintext[0])), &outLen,
	) != 1 || int(outLen) != len(plaintext) {
		return nil, ErrSM4GCM
	}
	return plaintext, nil
}
