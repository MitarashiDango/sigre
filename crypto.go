package sigre

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	// crypto.Hash.New panics unless the hash implementation is linked into the binary.
	_ "crypto/sha256"
	_ "crypto/sha512"
	"fmt"
)

func digestSigningString(hashID crypto.Hash, data []byte) []byte {
	h := hashID.New()
	h.Write(data)
	return h.Sum(nil)
}

func computeHMAC(hashID crypto.Hash, secret, data []byte) []byte {
	mac := hmac.New(hashID.New, secret)
	mac.Write(data)
	return mac.Sum(nil)
}

// The caller has already checked the key type against algorithm.keyKind.
func signAsymmetric(key crypto.PrivateKey, algorithm algorithmDefinition, data []byte) ([]byte, error) {
	switch algorithm.keyKind {
	case algorithmKeyRSA:
		digest := digestSigningString(algorithm.hash, data)
		return rsa.SignPKCS1v15(rand.Reader, key.(*rsa.PrivateKey), algorithm.hash, digest)
	case algorithmKeyECDSA:
		digest := digestSigningString(algorithm.hash, data)
		return ecdsa.SignASN1(rand.Reader, key.(*ecdsa.PrivateKey), digest)
	default:
		return ed25519.Sign(key.(ed25519.PrivateKey), data), nil
	}
}

// The caller has already checked the key type against algorithm.keyKind.
func verifyAsymmetric(key crypto.PublicKey, algorithm algorithmDefinition, sig, data []byte) error {
	switch algorithm.keyKind {
	case algorithmKeyRSA:
		return verifyRSAPKCS1v15(key.(*rsa.PublicKey), sig, data, algorithm.hash)
	case algorithmKeyECDSA:
		return verifyECDSAASN1(key.(*ecdsa.PublicKey), sig, data, algorithm.hash)
	default:
		return verifyEd25519(key.(ed25519.PublicKey), sig, data)
	}
}

func verifyRSAPKCS1v15(publicKey *rsa.PublicKey, sig, data []byte, hashID crypto.Hash) error {
	digest := digestSigningString(hashID, data)
	if err := rsa.VerifyPKCS1v15(publicKey, hashID, digest, sig); err != nil {
		return fmt.Errorf("%w: RSA PKCS #1 v1.5 verification failed: %v", ErrVerification, err)
	}
	return nil
}

func verifyECDSAASN1(publicKey *ecdsa.PublicKey, sig, data []byte, hashID crypto.Hash) error {
	digest := digestSigningString(hashID, data)
	if !ecdsa.VerifyASN1(publicKey, digest, sig) {
		return fmt.Errorf("%w: ECDSA verification failed", ErrVerification)
	}
	return nil
}

func verifyEd25519(publicKey ed25519.PublicKey, sig, data []byte) error {
	if !ed25519.Verify(publicKey, data, sig) {
		return fmt.Errorf("%w: Ed25519 verification failed", ErrVerification)
	}
	return nil
}

func verifyHMAC(secret, sig, data []byte, hashID crypto.Hash) error {
	mac := computeHMAC(hashID, secret, data)
	if !hmac.Equal(sig, mac) {
		return fmt.Errorf("%w: HMAC verification failed", ErrVerification)
	}
	return nil
}
