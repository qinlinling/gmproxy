package gmsession

import (
	"fmt"

	"gmproxy/internal/gmcrypto/kdf"
	"gmproxy/internal/gmcrypto/provider"
	"gmproxy/internal/gmcrypto/sm2"
	"gmproxy/internal/keys"
)

func deriveSessionKeys(p provider.CryptoProvider, sharedInput, nonceC, nonceS []byte, sessionID, keyMode string) (keys.SessionKeys, error) {
	info := make([]byte, 0, 64+len(sessionID)+len(keyMode))
	info = append(info, SessionInfoPrefix...)
	info = appendField(info, []byte(sessionID))
	info = appendField(info, []byte(keyMode))

	salt := make([]byte, 0, len(nonceC)+len(nonceS))
	salt = append(salt, nonceC...)
	salt = append(salt, nonceS...)
	okm, err := kdf.HKDFSM3With(p, sharedInput, salt, info, SessionKeyBytes)
	zero(salt)
	if err != nil {
		return keys.SessionKeys{}, newError(CodeInternal, "HKDF-SM3 failed", err)
	}
	sessionKeys, err := keys.NewSessionKeys(okm[:keys.EncKeyBytes], okm[keys.EncKeyBytes:])
	zero(okm)
	if err != nil {
		return keys.SessionKeys{}, newError(CodeSessionKeysInvalid, "invalid derived session keys", err)
	}
	return sessionKeys, nil
}

func deriveSharedInput(p provider.CryptoProvider, private *provider.PrivateKey, peerPubDER []byte) ([]byte, error) {
	peer, err := sm2.ParsePublicKeyDERWith(p, peerPubDER)
	if err != nil {
		return nil, newError(CodeAuthBadMessage, "invalid peer SM2 public key", err)
	}
	defer peer.Reset()
	shared, err := sm2.DeriveSharedSecretWith(p, private, peer)
	if err != nil {
		return nil, newError(CodeCryptoUnavailable, "SM2 DeriveSharedSecret failed", err)
	}
	if len(shared) == 0 {
		return nil, newError(CodeCryptoUnavailable, "SM2 DeriveSharedSecret returned empty secret", nil)
	}
	return shared, nil
}

func encryptSessionSecret(p provider.CryptoProvider, serverPubDER, secret []byte) ([]byte, error) {
	if len(secret) != SessionSecretBytes {
		return nil, newError(CodeKeyMaterialInvalid, "session secret must be 32 bytes", nil)
	}
	serverPub, err := sm2.ParsePublicKeyDERWith(p, serverPubDER)
	if err != nil {
		return nil, newError(CodeAuthBadMessage, "invalid server SM2 public key", err)
	}
	defer serverPub.Reset()
	encrypted, err := sm2.EncryptWith(p, serverPub, secret)
	if err != nil {
		return nil, newError(CodeCryptoUnavailable, "SM2 public-key encryption failed", err)
	}
	return encrypted, nil
}

func decryptSessionSecret(p provider.CryptoProvider, private *provider.PrivateKey, encrypted []byte) ([]byte, error) {
	secret, err := sm2.DecryptWith(p, private, encrypted)
	if err != nil {
		return nil, newError(CodeKeyMaterialInvalid, "SM2 public-key encrypted secret is invalid", err)
	}
	if len(secret) != SessionSecretBytes {
		zero(secret)
		return nil, newError(CodeKeyMaterialInvalid, fmt.Sprintf("decrypted secret must be %d bytes", SessionSecretBytes), nil)
	}
	return secret, nil
}
