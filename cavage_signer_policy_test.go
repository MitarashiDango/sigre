package sigre_test

import (
	"bufio"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"math/big"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/MitarashiDango/sigre"
)

func newSignerPolicyRequest(t *testing.T) *http.Request {
	t.Helper()
	req := newTestRequest(t, http.MethodPost, "https://example.com/signer?fixed=1", "body")
	req.Header.Set("Date", testFixedTime.Format(http.TimeFormat))
	req.Header.Set("Digest", "SHA-256=present-but-not-implicitly-signed")
	req.Header.Set("X-Extra", "extra value")
	return req
}

func newSignerPolicyResponse() *http.Response {
	return &http.Response{Header: http.Header{
		"Date":    []string{testFixedTime.Format(http.TimeFormat)},
		"Digest":  []string{"SHA-256=present-but-not-implicitly-signed"},
		"X-Extra": []string{"extra value"},
	}}
}

func parseSignerPolicyRequest(t *testing.T, req *http.Request, now time.Time, opts *sigre.CavageVerificationOptions) (*sigre.CavageVerifier, *sigre.CavageSignature) {
	t.Helper()
	options := sigre.CavageVerificationOptions{}
	if opts != nil {
		options = *opts
	}
	options.Now = func() time.Time { return now }
	verifier, err := sigre.NewCavageVerifier(&options)
	if err != nil {
		t.Fatalf("NewCavageVerifier() failed: %v", err)
	}
	signature, err := verifier.ParseRequest(req)
	if err != nil {
		t.Fatalf("ParseRequest() failed: %v", err)
	}
	return verifier, signature
}

func parseSignerPolicyResponse(t *testing.T, res *http.Response, now time.Time, opts *sigre.CavageVerificationOptions) (*sigre.CavageVerifier, *sigre.CavageSignature) {
	t.Helper()
	options := sigre.CavageVerificationOptions{}
	if opts != nil {
		options = *opts
	}
	options.Now = func() time.Time { return now }
	verifier, err := sigre.NewCavageVerifier(&options)
	if err != nil {
		t.Fatalf("NewCavageVerifier() failed: %v", err)
	}
	signature, err := verifier.ParseResponse(res)
	if err != nil {
		t.Fatalf("ParseResponse() failed: %v", err)
	}
	return verifier, signature
}

func signerPolicyParameter(t *testing.T, value, name string) (string, bool) {
	t.Helper()
	prefix := name + "="
	start := strings.Index(value, prefix)
	if start < 0 || start > 0 && value[start-1] != ',' {
		return "", false
	}
	start += len(prefix)
	if start >= len(value) {
		t.Fatalf("parameter %q has no value in %q", name, value)
	}
	if value[start] != '"' {
		end := strings.IndexByte(value[start:], ',')
		if end < 0 {
			return value[start:], true
		}
		return value[start : start+end], true
	}

	start++
	var result strings.Builder
	for i := start; i < len(value); i++ {
		switch value[i] {
		case '\\':
			i++
			if i >= len(value) {
				t.Fatalf("parameter %q has an incomplete escape in %q", name, value)
			}
			result.WriteByte(value[i])
		case '"':
			return result.String(), true
		default:
			result.WriteByte(value[i])
		}
	}
	t.Fatalf("parameter %q is unterminated in %q", name, value)
	return "", false
}

func signerPolicySignatureBytes(t *testing.T, value string) []byte {
	t.Helper()
	encoded, ok := signerPolicyParameter(t, value, "signature")
	if !ok {
		t.Fatalf("signature parameter missing from %q", value)
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil {
		t.Fatalf("signature is not valid Base64: %v", err)
	}
	return signature
}

func assertSignerPolicyHMAC(t *testing.T, value, signingString string, secret []byte) {
	t.Helper()
	mac := hmac.New(sha512.New, secret)
	mac.Write([]byte(signingString))
	if !hmac.Equal(signerPolicySignatureBytes(t, value), mac.Sum(nil)) {
		t.Fatalf("generated HMAC does not cover %q", signingString)
	}
}

func TestCavageSignerUsesStrictDefaultsWithNilOrEmptyOptions(t *testing.T) {
	secret := []byte(testHMACSecret)
	now := time.Date(2026, 8, 4, 4, 0, 0, 0, time.UTC)
	signer := &sigre.CavageSigner{Now: func() time.Time { return now }}

	t.Run("request", func(t *testing.T) {
		for _, opts := range []*sigre.CavageSigningOptions{nil, {}} {
			req := newSignerPolicyRequest(t)
			key := fixedHMACSigningKey("strict-request", sigre.AlgorithmHMACSHA512, secret)
			if err := signer.SignRequestWithHMAC(req, key, sigre.CavageSignaturePlacementSignature, opts); err != nil {
				t.Fatalf("strict request signing failed: %v", err)
			}
			value := req.Header.Get(sigre.HeaderSignature)
			if algorithm, _ := signerPolicyParameter(t, value, "algorithm"); algorithm != "hs2019" {
				t.Fatalf("algorithm = %q, want hs2019", algorithm)
			}
			if headers, _ := signerPolicyParameter(t, value, "headers"); headers != "(request-target) (created)" {
				t.Fatalf("headers = %q, want strict request defaults", headers)
			}
			if created, _ := signerPolicyParameter(t, value, "created"); created != "1785816000" {
				t.Fatalf("created = %q, want 1785816000", created)
			}
			if _, present := signerPolicyParameter(t, value, "expires"); present {
				t.Fatalf("strict request unexpectedly contains expires: %s", value)
			}
			for _, name := range []string{"host", "date", "digest", "content-type", "content-length"} {
				if strings.Contains(value, name) {
					t.Fatalf("strict request implicitly included %q: %s", name, value)
				}
			}
			assertSignerPolicyHMAC(t, value, "(request-target): post /signer?fixed=1\n(created): 1785816000", secret)

			req.RequestURI = req.URL.RequestURI()
			verifier, signature := parseSignerPolicyRequest(t, req, now, nil)
			if err := verifier.VerifyHMAC(signature, fixedHMACVerificationKey("strict-request", sigre.AlgorithmHMACSHA512, secret)); err != nil {
				t.Fatalf("strict request verification failed: %v", err)
			}
		}
	})

	t.Run("response", func(t *testing.T) {
		for _, opts := range []*sigre.CavageSigningOptions{nil, {}} {
			res := newSignerPolicyResponse()
			key := fixedHMACSigningKey("strict-response", sigre.AlgorithmHMACSHA512, secret)
			if err := signer.SignResponseWithHMAC(res, key, opts); err != nil {
				t.Fatalf("strict response signing failed: %v", err)
			}
			value := res.Header.Get(sigre.HeaderSignature)
			if algorithm, _ := signerPolicyParameter(t, value, "algorithm"); algorithm != "hs2019" {
				t.Fatalf("algorithm = %q, want hs2019", algorithm)
			}
			if _, present := signerPolicyParameter(t, value, "headers"); present {
				t.Fatalf("strict response must omit headers: %s", value)
			}
			if created, _ := signerPolicyParameter(t, value, "created"); created != "1785816000" {
				t.Fatalf("created = %q, want 1785816000", created)
			}
			if _, present := signerPolicyParameter(t, value, "expires"); present {
				t.Fatalf("strict response unexpectedly contains expires: %s", value)
			}
			assertSignerPolicyHMAC(t, value, "(created): 1785816000", secret)

			verifier, signature := parseSignerPolicyResponse(t, res, now, nil)
			if err := verifier.VerifyHMAC(signature, fixedHMACVerificationKey("strict-response", sigre.AlgorithmHMACSHA512, secret)); err != nil {
				t.Fatalf("strict response verification failed: %v", err)
			}
		}
	})
}

func TestCavageSignerSignsWithStrictAlgorithms(t *testing.T) {
	rsaPrivateKey := fixedRSAPrivateKey(t)
	ecdsaPrivateKey := fixedECDSAPrivateKey(t)
	ed25519PrivateKey := fixedEd25519PrivateKey(t)
	ed25519PublicKey := ed25519PrivateKey.Public().(ed25519.PublicKey)
	secret := []byte(testHMACSecret)

	tests := []struct {
		name       string
		algorithm  sigre.AlgorithmID
		privateKey crypto.PrivateKey
		publicKey  crypto.PublicKey
		secret     []byte
	}{
		{name: "RSA SHA-512", algorithm: sigre.AlgorithmRSAPKCS1v15SHA512, privateKey: rsaPrivateKey, publicKey: &rsaPrivateKey.PublicKey},
		{name: "RSA SHA-512 without primes", algorithm: sigre.AlgorithmRSAPKCS1v15SHA512, privateKey: &rsa.PrivateKey{PublicKey: rsaPrivateKey.PublicKey, D: rsaPrivateKey.D}, publicKey: &rsaPrivateKey.PublicKey},
		{name: "ECDSA SHA-512", algorithm: sigre.AlgorithmECDSAASN1SHA512, privateKey: ecdsaPrivateKey, publicKey: &ecdsaPrivateKey.PublicKey},
		{name: "Ed25519", algorithm: sigre.AlgorithmEd25519, privateKey: ed25519PrivateKey, publicKey: ed25519PrivateKey.Public()},
		{name: "Ed25519 private key pointer with public key value", algorithm: sigre.AlgorithmEd25519, privateKey: &ed25519PrivateKey, publicKey: ed25519PublicKey},
		{name: "Ed25519 private and public key pointers", algorithm: sigre.AlgorithmEd25519, privateKey: &ed25519PrivateKey, publicKey: &ed25519PublicKey},
		{name: "HMAC SHA-512", algorithm: sigre.AlgorithmHMACSHA512, secret: secret},
	}

	for _, tt := range tests {
		for _, messageType := range []string{"request", "response"} {
			t.Run(tt.name+"/"+messageType, func(t *testing.T) {
				signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
				if messageType == "request" {
					req := newSignerPolicyRequest(t)
					var err error
					if tt.secret != nil {
						err = signer.SignRequestWithHMAC(req, fixedHMACSigningKey("active-key", tt.algorithm, tt.secret), sigre.CavageSignaturePlacementSignature, nil)
					} else {
						err = signer.SignRequest(req, fixedSigningKey("active-key", tt.algorithm, tt.privateKey), sigre.CavageSignaturePlacementSignature, nil)
					}
					if err != nil {
						t.Fatalf("request signing failed: %v", err)
					}
					if _, ok := tt.privateKey.(*ed25519.PrivateKey); ok {
						valueRequest := newSignerPolicyRequest(t)
						if err := signer.SignRequest(valueRequest, fixedSigningKey("active-key", tt.algorithm, ed25519PrivateKey), sigre.CavageSignaturePlacementSignature, nil); err != nil {
							t.Fatalf("request signing with a key value failed: %v", err)
						}
						if req.Header.Get(sigre.HeaderSignature) != valueRequest.Header.Get(sigre.HeaderSignature) {
							t.Fatal("Ed25519 private key pointer and value produced different request signatures")
						}
					}
					req.RequestURI = req.URL.RequestURI()
					verifier, signature := parseSignerPolicyRequest(t, req, testFixedTime, nil)
					if tt.secret != nil {
						err = verifier.VerifyHMAC(signature, fixedHMACVerificationKey("active-key", tt.algorithm, tt.secret))
					} else {
						err = verifier.Verify(signature, fixedPublicVerificationKey("active-key", tt.algorithm, tt.publicKey))
					}
					if err != nil {
						t.Fatalf("request verification failed: %v", err)
					}
					return
				}

				res := newSignerPolicyResponse()
				var err error
				if tt.secret != nil {
					err = signer.SignResponseWithHMAC(res, fixedHMACSigningKey("active-key", tt.algorithm, tt.secret), nil)
				} else {
					err = signer.SignResponse(res, fixedSigningKey("active-key", tt.algorithm, tt.privateKey), nil)
				}
				if err != nil {
					t.Fatalf("response signing failed: %v", err)
				}
				if _, ok := tt.privateKey.(*ed25519.PrivateKey); ok {
					valueResponse := newSignerPolicyResponse()
					if err := signer.SignResponse(valueResponse, fixedSigningKey("active-key", tt.algorithm, ed25519PrivateKey), nil); err != nil {
						t.Fatalf("response signing with a key value failed: %v", err)
					}
					if res.Header.Get(sigre.HeaderSignature) != valueResponse.Header.Get(sigre.HeaderSignature) {
						t.Fatal("Ed25519 private key pointer and value produced different response signatures")
					}
				}
				verifier, signature := parseSignerPolicyResponse(t, res, testFixedTime, nil)
				if tt.secret != nil {
					err = verifier.VerifyHMAC(signature, fixedHMACVerificationKey("active-key", tt.algorithm, tt.secret))
				} else {
					err = verifier.Verify(signature, fixedPublicVerificationKey("active-key", tt.algorithm, tt.publicKey))
				}
				if err != nil {
					t.Fatalf("response verification failed: %v", err)
				}
			})
		}
	}
}

func TestCavageSignerAcceptsSupportedECDSACurves(t *testing.T) {
	for _, curve := range []elliptic.Curve{elliptic.P224(), elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		t.Run(curve.Params().Name, func(t *testing.T) {
			privateKey, err := ecdsa.GenerateKey(curve, rand.Reader)
			if err != nil {
				t.Fatalf("failed to generate ECDSA key: %v", err)
			}
			req := newSignerPolicyRequest(t)
			signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
			if err := signer.SignRequest(req, fixedSigningKey("ecdsa-key", sigre.AlgorithmECDSAASN1SHA512, privateKey), sigre.CavageSignaturePlacementSignature, nil); err != nil {
				t.Fatalf("SignRequest() failed: %v", err)
			}
			req.RequestURI = req.URL.RequestURI()
			verifier, signature := parseSignerPolicyRequest(t, req, testFixedTime, nil)
			if err := verifier.Verify(signature, fixedPublicVerificationKey("ecdsa-key", sigre.AlgorithmECDSAASN1SHA512, &privateKey.PublicKey)); err != nil {
				t.Fatalf("Verify() failed: %v", err)
			}
		})
	}
}

func TestCavageSignerRejectsInvalidKeys(t *testing.T) {
	rsaPrivateKey := fixedRSAPrivateKey(t)
	ecdsaPrivateKey := fixedECDSAPrivateKey(t)
	secret := []byte(testHMACSecret)

	tests := []struct {
		name    string
		wantErr error
		run     func(*http.Request) error
	}{
		{
			name:    "empty KeyID",
			wantErr: sigre.ErrInvalidKeyMetadata,
			run: func(req *http.Request) error {
				return sigre.NewCavageSigner().SignRequest(req, fixedSigningKey("", sigre.AlgorithmRSAPKCS1v15SHA512, rsaPrivateKey), sigre.CavageSignaturePlacementSignature, nil)
			},
		},
		{
			name:    "unsafe KeyID",
			wantErr: sigre.ErrInvalidKeyMetadata,
			run: func(req *http.Request) error {
				return sigre.NewCavageSigner().SignRequest(req, fixedSigningKey("unsafe\nkey", sigre.AlgorithmRSAPKCS1v15SHA512, rsaPrivateKey), sigre.CavageSignaturePlacementSignature, nil)
			},
		},
		{
			name:    "zero AlgorithmID",
			wantErr: sigre.ErrInvalidKeyMetadata,
			run: func(req *http.Request) error {
				return sigre.NewCavageSigner().SignRequest(req, fixedSigningKey("key", 0, rsaPrivateKey), sigre.CavageSignaturePlacementSignature, nil)
			},
		},
		{
			name:    "nil private key",
			wantErr: sigre.ErrMissingPrivateKey,
			run: func(req *http.Request) error {
				return sigre.NewCavageSigner().SignRequest(req, fixedSigningKey("key", sigre.AlgorithmRSAPKCS1v15SHA512, nil), sigre.CavageSignaturePlacementSignature, nil)
			},
		},
		{
			name:    "nil RSA private key pointer",
			wantErr: sigre.ErrMissingPrivateKey,
			run: func(req *http.Request) error {
				return sigre.NewCavageSigner().SignRequest(req, fixedSigningKey("key", sigre.AlgorithmRSAPKCS1v15SHA512, (*rsa.PrivateKey)(nil)), sigre.CavageSignaturePlacementSignature, nil)
			},
		},
		{
			name:    "nil ECDSA private key pointer",
			wantErr: sigre.ErrMissingPrivateKey,
			run: func(req *http.Request) error {
				return sigre.NewCavageSigner().SignRequest(req, fixedSigningKey("key", sigre.AlgorithmECDSAASN1SHA512, (*ecdsa.PrivateKey)(nil)), sigre.CavageSignaturePlacementSignature, nil)
			},
		},
		{
			name:    "private key kind mismatch",
			wantErr: sigre.ErrAlgorithmMismatch,
			run: func(req *http.Request) error {
				return sigre.NewCavageSigner().SignRequest(req, fixedSigningKey("key", sigre.AlgorithmRSAPKCS1v15SHA512, ecdsaPrivateKey), sigre.CavageSignaturePlacementSignature, nil)
			},
		},
		{
			name:    "private key kind mismatch for ECDSA AlgorithmID",
			wantErr: sigre.ErrAlgorithmMismatch,
			run: func(req *http.Request) error {
				return sigre.NewCavageSigner().SignRequest(req, fixedSigningKey("key", sigre.AlgorithmECDSAASN1SHA512, rsaPrivateKey), sigre.CavageSignaturePlacementSignature, nil)
			},
		},
		{
			name:    "private key kind mismatch for Ed25519 AlgorithmID",
			wantErr: sigre.ErrAlgorithmMismatch,
			run: func(req *http.Request) error {
				return sigre.NewCavageSigner().SignRequest(req, fixedSigningKey("key", sigre.AlgorithmEd25519, rsaPrivateKey), sigre.CavageSignaturePlacementSignature, nil)
			},
		},
		{
			name:    "HMAC AlgorithmID in SigningKey",
			wantErr: sigre.ErrAlgorithmMismatch,
			run: func(req *http.Request) error {
				return sigre.NewCavageSigner().SignRequest(req, fixedSigningKey("key", sigre.AlgorithmHMACSHA512, rsaPrivateKey), sigre.CavageSignaturePlacementSignature, nil)
			},
		},
		{
			name:    "empty HMAC secret",
			wantErr: sigre.ErrMissingSharedSecret,
			run: func(req *http.Request) error {
				return sigre.NewCavageSigner().SignRequestWithHMAC(req, fixedHMACSigningKey("key", sigre.AlgorithmHMACSHA512, nil), sigre.CavageSignaturePlacementSignature, nil)
			},
		},
		{
			name:    "asymmetric AlgorithmID in HMACSigningKey",
			wantErr: sigre.ErrAlgorithmMismatch,
			run: func(req *http.Request) error {
				return sigre.NewCavageSigner().SignRequestWithHMAC(req, fixedHMACSigningKey("key", sigre.AlgorithmRSAPKCS1v15SHA512, secret), sigre.CavageSignaturePlacementSignature, nil)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := newSignerPolicyRequest(t)
			err := tt.run(req)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want errors.Is(_, %v)", err, tt.wantErr)
			}
			if req.Header.Get(sigre.HeaderSignature) != "" || strings.HasPrefix(req.Header.Get(sigre.HeaderAuthorization), "Signature ") {
				t.Fatal("signer wrote a signature after rejecting the key or placement")
			}
		})
	}

	var nilEd25519PrivateKey ed25519.PrivateKey
	emptyEd25519PrivateKey := ed25519.PrivateKey{}
	invalidEd25519PrivateKey := make(ed25519.PrivateKey, ed25519.PrivateKeySize-1)
	overlongEd25519PrivateKey := make(ed25519.PrivateKey, ed25519.PrivateKeySize+1)
	for _, tt := range []struct {
		name       string
		algorithm  sigre.AlgorithmID
		privateKey *ed25519.PrivateKey
		wantErr    error
	}{
		{name: "nil Ed25519 private key pointer", algorithm: sigre.AlgorithmEd25519, wantErr: sigre.ErrMissingPrivateKey},
		{name: "pointer to nil Ed25519 private key", algorithm: sigre.AlgorithmEd25519, privateKey: &nilEd25519PrivateKey, wantErr: sigre.ErrMissingPrivateKey},
		{name: "pointer to empty Ed25519 private key", algorithm: sigre.AlgorithmEd25519, privateKey: &emptyEd25519PrivateKey, wantErr: sigre.ErrMissingPrivateKey},
		{name: "pointer to invalid length Ed25519 private key", algorithm: sigre.AlgorithmEd25519, privateKey: &invalidEd25519PrivateKey, wantErr: sigre.ErrUnsupportedKeyFormat},
		{name: "pointer to overlong Ed25519 private key", algorithm: sigre.AlgorithmEd25519, privateKey: &overlongEd25519PrivateKey, wantErr: sigre.ErrUnsupportedKeyFormat},
		{name: "nil Ed25519 private key pointer with HMAC AlgorithmID", algorithm: sigre.AlgorithmHMACSHA512, wantErr: sigre.ErrAlgorithmMismatch},
	} {
		key := fixedSigningKey("key", tt.algorithm, tt.privateKey)
		t.Run(tt.name+"/request", func(t *testing.T) {
			req := newSignerPolicyRequest(t)
			// DeepEqual cannot compare non-nil functions; body replay is not needed here.
			req.GetBody = nil
			before := req.Clone(req.Context())
			err := sigre.NewCavageSigner().SignRequest(req, key, sigre.CavageSignaturePlacementSignature, nil)
			assertPackageError(t, err, tt.wantErr)
			if !reflect.DeepEqual(req, before) {
				t.Fatal("signer modified the request after rejecting the Ed25519 key pointer")
			}
		})
		t.Run(tt.name+"/response", func(t *testing.T) {
			res := newSignerPolicyResponse()
			res.Request = newSignerPolicyRequest(t)
			res.Request.GetBody = nil
			before := *res
			before.Header = res.Header.Clone()
			before.Request = res.Request.Clone(res.Request.Context())
			err := sigre.NewCavageSigner().SignResponse(res, key, nil)
			assertPackageError(t, err, tt.wantErr)
			if !reflect.DeepEqual(res, &before) {
				t.Fatal("signer modified the response or associated request after rejecting the Ed25519 key pointer")
			}
		})
	}

	params := *elliptic.P256().Params()
	params.Name = "custom-P256"
	invalidKeys := []struct {
		name       string
		algorithm  sigre.AlgorithmID
		privateKey crypto.PrivateKey
	}{
		{name: "empty ECDSA key", algorithm: sigre.AlgorithmECDSAASN1SHA512, privateKey: &ecdsa.PrivateKey{}},
		{
			name: "ECDSA nil Curve", algorithm: sigre.AlgorithmECDSAASN1SHA512,
			privateKey: &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{X: ecdsaPrivateKey.X, Y: ecdsaPrivateKey.Y}, D: ecdsaPrivateKey.D},
		},
		{
			name: "ECDSA nil X", algorithm: sigre.AlgorithmECDSAASN1SHA512,
			privateKey: &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: ecdsaPrivateKey.Curve, Y: ecdsaPrivateKey.Y}, D: ecdsaPrivateKey.D},
		},
		{
			name: "ECDSA nil Y", algorithm: sigre.AlgorithmECDSAASN1SHA512,
			privateKey: &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: ecdsaPrivateKey.Curve, X: ecdsaPrivateKey.X}, D: ecdsaPrivateKey.D},
		},
		{
			name: "ECDSA nil D", algorithm: sigre.AlgorithmECDSAASN1SHA512,
			privateKey: &ecdsa.PrivateKey{PublicKey: ecdsaPrivateKey.PublicKey},
		},
		{
			name: "ECDSA zero D", algorithm: sigre.AlgorithmECDSAASN1SHA512,
			privateKey: &ecdsa.PrivateKey{PublicKey: ecdsaPrivateKey.PublicKey, D: new(big.Int)},
		},
		{
			name: "ECDSA point off curve", algorithm: sigre.AlgorithmECDSAASN1SHA512,
			privateKey: &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: ecdsaPrivateKey.Curve, X: big.NewInt(1), Y: big.NewInt(1)}, D: ecdsaPrivateKey.D},
		},
		{
			name: "ECDSA custom curve", algorithm: sigre.AlgorithmECDSAASN1SHA512,
			privateKey: &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: &params, X: ecdsaPrivateKey.X, Y: ecdsaPrivateKey.Y}, D: ecdsaPrivateKey.D},
		},
		{name: "empty RSA key", algorithm: sigre.AlgorithmRSAPKCS1v15SHA512, privateKey: &rsa.PrivateKey{}},
		{name: "RSA nil D", algorithm: sigre.AlgorithmRSAPKCS1v15SHA512, privateKey: &rsa.PrivateKey{PublicKey: rsaPrivateKey.PublicKey}},
	}
	for _, tt := range invalidKeys {
		key := fixedSigningKey("key", tt.algorithm, tt.privateKey)
		t.Run(tt.name+"/request", func(t *testing.T) {
			req := newSignerPolicyRequest(t)
			// DeepEqual cannot compare non-nil functions; body replay is not needed here.
			req.GetBody = nil
			before := req.Clone(req.Context())
			err := sigre.NewCavageSigner().SignRequest(req, key, sigre.CavageSignaturePlacementSignature, nil)
			if !errors.Is(err, sigre.ErrUnsupportedKeyFormat) {
				t.Fatalf("error = %v, want ErrUnsupportedKeyFormat", err)
			}
			if !reflect.DeepEqual(req, before) {
				t.Fatal("signer modified the request after rejecting the key")
			}
		})
		t.Run(tt.name+"/response", func(t *testing.T) {
			res := newSignerPolicyResponse()
			before := *res
			before.Header = res.Header.Clone()
			err := sigre.NewCavageSigner().SignResponse(res, key, nil)
			if !errors.Is(err, sigre.ErrUnsupportedKeyFormat) {
				t.Fatalf("error = %v, want ErrUnsupportedKeyFormat", err)
			}
			if !reflect.DeepEqual(res, &before) {
				t.Fatal("signer modified the response after rejecting the key")
			}
		})
	}
}

func TestCavageSignerRejectsInvalidPlacement(t *testing.T) {
	rsaPrivateKey := fixedRSAPrivateKey(t)

	tests := []struct {
		name    string
		wantErr error
		run     func(*http.Request) error
	}{
		{
			name:    "zero placement",
			wantErr: sigre.ErrInvalidSignaturePlacement,
			run: func(req *http.Request) error {
				return sigre.NewCavageSigner().SignRequest(req, fixedSigningKey("key", sigre.AlgorithmRSAPKCS1v15SHA512, rsaPrivateKey), 0, nil)
			},
		},
		{
			name:    "unknown placement",
			wantErr: sigre.ErrInvalidSignaturePlacement,
			run: func(req *http.Request) error {
				return sigre.NewCavageSigner().SignRequest(req, fixedSigningKey("key", sigre.AlgorithmRSAPKCS1v15SHA512, rsaPrivateKey), 99, nil)
			},
		},
		{
			name:    "placement after the last defined value",
			wantErr: sigre.ErrInvalidSignaturePlacement,
			run: func(req *http.Request) error {
				return sigre.NewCavageSigner().SignRequest(req, fixedSigningKey("key", sigre.AlgorithmRSAPKCS1v15SHA512, rsaPrivateKey), sigre.CavageSignaturePlacementAuthorization+1, nil)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := newSignerPolicyRequest(t)
			err := tt.run(req)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want errors.Is(_, %v)", err, tt.wantErr)
			}
			if req.Header.Get(sigre.HeaderSignature) != "" || strings.HasPrefix(req.Header.Get(sigre.HeaderAuthorization), "Signature ") {
				t.Fatal("signer wrote a signature after rejecting the key or placement")
			}
		})
	}
}

func TestCavageSignerRejectsNilMessages(t *testing.T) {
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
	key := fixedSigningKey("nil-message-key", sigre.AlgorithmRSAPKCS1v15SHA512, fixedRSAPrivateKey(t))
	hmacKey := fixedHMACSigningKey("nil-message-key", sigre.AlgorithmHMACSHA512, []byte(testHMACSecret))
	for _, test := range []struct {
		name string
		sign func() error
	}{
		{name: "SignRequest", sign: func() error {
			return signer.SignRequest(nil, key, sigre.CavageSignaturePlacementSignature, nil)
		}},
		{name: "SignResponse", sign: func() error {
			return signer.SignResponse(nil, key, nil)
		}},
		{name: "SignRequestWithHMAC", sign: func() error {
			return signer.SignRequestWithHMAC(nil, hmacKey, sigre.CavageSignaturePlacementSignature, nil)
		}},
		{name: "SignResponseWithHMAC", sign: func() error {
			return signer.SignResponseWithHMAC(nil, hmacKey, nil)
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			assertPackageError(t, test.sign(), sigre.ErrInvalidHTTPMessage)
		})
	}
}

func TestCavageSignerUsesConfiguredSignedHeaders(t *testing.T) {
	privateKey := fixedEd25519PrivateKey(t)
	key := fixedSigningKey("header-key", sigre.AlgorithmEd25519, privateKey)
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}

	t.Run("AdditionalHeaders appends to request defaults", func(t *testing.T) {
		req := newSignerPolicyRequest(t)
		opts := &sigre.CavageSigningOptions{AdditionalHeaders: []string{"X-Extra"}}
		if err := signer.SignRequest(req, key, sigre.CavageSignaturePlacementSignature, opts); err != nil {
			t.Fatalf("signing failed: %v", err)
		}
		headers, _ := signerPolicyParameter(t, req.Header.Get(sigre.HeaderSignature), "headers")
		if headers != "(request-target) (created) x-extra" {
			t.Fatalf("headers = %q", headers)
		}
	})

	t.Run("AdditionalHeaders appends to effective response default", func(t *testing.T) {
		res := newSignerPolicyResponse()
		opts := &sigre.CavageSigningOptions{AdditionalHeaders: []string{"X-Extra"}}
		if err := signer.SignResponse(res, key, opts); err != nil {
			t.Fatalf("signing failed: %v", err)
		}
		headers, _ := signerPolicyParameter(t, res.Header.Get(sigre.HeaderSignature), "headers")
		if headers != "(created) x-extra" {
			t.Fatalf("headers = %q", headers)
		}
	})

	t.Run("ExactHeaders completely replaces defaults", func(t *testing.T) {
		req := newSignerPolicyRequest(t)
		opts := &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{
			ExactHeaders: []string{"Date", sigre.CavageRequestTarget},
		}}
		if err := signer.SignRequest(req, key, sigre.CavageSignaturePlacementSignature, opts); err != nil {
			t.Fatalf("signing failed: %v", err)
		}
		headers, _ := signerPolicyParameter(t, req.Header.Get(sigre.HeaderSignature), "headers")
		if headers != "date (request-target)" {
			t.Fatalf("headers = %q", headers)
		}
		if _, present := signerPolicyParameter(t, req.Header.Get(sigre.HeaderSignature), "created"); present {
			t.Fatal("ExactHeaders unexpectedly retained (created)")
		}
	})

	t.Run("OmitHeaders signs effective created", func(t *testing.T) {
		req := newSignerPolicyRequest(t)
		opts := &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{OmitHeaders: true}}
		if err := signer.SignRequest(req, key, sigre.CavageSignaturePlacementSignature, opts); err != nil {
			t.Fatalf("signing failed: %v", err)
		}
		value := req.Header.Get(sigre.HeaderSignature)
		if _, present := signerPolicyParameter(t, value, "headers"); present {
			t.Fatalf("headers was not omitted: %s", value)
		}
		if created, _ := signerPolicyParameter(t, value, "created"); created != "1717842600" {
			t.Fatalf("created = %q, want 1717842600", created)
		}
		const signingString = "(created): 1717842600"
		if !ed25519.Verify(privateKey.Public().(ed25519.PublicKey), []byte(signingString), signerPolicySignatureBytes(t, value)) {
			t.Fatalf("generated Ed25519 signature does not cover %q", signingString)
		}

		req.RequestURI = req.URL.RequestURI()
		verifier, signature := parseSignerPolicyRequest(t, req, testFixedTime, nil)
		if err := verifier.Verify(signature, fixedPublicVerificationKey("header-key", sigre.AlgorithmEd25519, privateKey.Public())); err != nil {
			t.Fatalf("Verify() failed: %v", err)
		}
	})

	t.Run("response OmitHeaders retains the strict wire form", func(t *testing.T) {
		strictResponse := newSignerPolicyResponse()
		if err := signer.SignResponse(strictResponse, key, nil); err != nil {
			t.Fatalf("strict response signing failed: %v", err)
		}
		omittedResponse := newSignerPolicyResponse()
		opts := &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{OmitHeaders: true}}
		if err := signer.SignResponse(omittedResponse, key, opts); err != nil {
			t.Fatalf("OmitHeaders response signing failed: %v", err)
		}
		if strictResponse.Header.Get(sigre.HeaderSignature) != omittedResponse.Header.Get(sigre.HeaderSignature) {
			t.Fatal("response OmitHeaders did not preserve the strict wire form")
		}
	})

	invalidOptions := []struct {
		name string
		opts *sigre.CavageSigningOptions
	}{
		{name: "empty ExactHeaders is rejected", opts: &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{ExactHeaders: []string{}}}},
		{name: "combining AdditionalHeaders and ExactHeaders is rejected", opts: &sigre.CavageSigningOptions{AdditionalHeaders: []string{"x-extra"}, Compatibility: &sigre.CavageSigningCompatibility{ExactHeaders: []string{"date"}}}},
		{name: "combining AdditionalHeaders and OmitHeaders is rejected", opts: &sigre.CavageSigningOptions{AdditionalHeaders: []string{"x-extra"}, Compatibility: &sigre.CavageSigningCompatibility{OmitHeaders: true}}},
		{name: "combining ExactHeaders and OmitHeaders is rejected", opts: &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{ExactHeaders: []string{"date"}, OmitHeaders: true}}},
		{name: "duplicate default is rejected", opts: &sigre.CavageSigningOptions{AdditionalHeaders: []string{sigre.CavageCreated}}},
		{name: "duplicate AdditionalHeaders is rejected", opts: &sigre.CavageSigningOptions{AdditionalHeaders: []string{"X-Extra", "x-extra"}}},
		{name: "duplicate ExactHeaders is rejected", opts: &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{ExactHeaders: []string{"Date", "date"}}}},
		{name: "empty name in AdditionalHeaders is rejected", opts: &sigre.CavageSigningOptions{AdditionalHeaders: []string{""}}},
		{name: "empty name in ExactHeaders is rejected", opts: &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{ExactHeaders: []string{""}}}},
		{name: "non-ASCII field in AdditionalHeaders is rejected", opts: &sigre.CavageSigningOptions{AdditionalHeaders: []string{"\u212A-foo"}}},
		{name: "non-ASCII pseudo-header in AdditionalHeaders is rejected", opts: &sigre.CavageSigningOptions{AdditionalHeaders: []string{"(exp\u0130res)"}, ExpiresAfter: time.Minute}},
		{name: "non-ASCII field in ExactHeaders is rejected", opts: &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{ExactHeaders: []string{"\u212A-foo"}}}},
		{name: "non-ASCII pseudo-header in ExactHeaders is rejected", opts: &sigre.CavageSigningOptions{ExpiresAfter: time.Minute, Compatibility: &sigre.CavageSigningCompatibility{ExactHeaders: []string{"(exp\u0130res)"}}}},
	}
	for _, tt := range invalidOptions {
		t.Run(tt.name, func(t *testing.T) {
			req := newSignerPolicyRequest(t)
			// DeepEqual cannot compare non-nil functions; body replay is not needed here.
			req.GetBody = nil
			beforeRequest := req.Clone(req.Context())
			if err := signer.SignRequest(req, key, sigre.CavageSignaturePlacementSignature, tt.opts); !errors.Is(err, sigre.ErrInvalidSigningOptions) {
				t.Fatalf("error = %v, want ErrInvalidSigningOptions", err)
			}
			if !reflect.DeepEqual(req, beforeRequest) {
				t.Fatal("request changed after rejected signing options")
			}
			res := newSignerPolicyResponse()
			beforeResponse := *res
			beforeResponse.Header = res.Header.Clone()
			if err := signer.SignResponse(res, key, tt.opts); !errors.Is(err, sigre.ErrInvalidSigningOptions) {
				t.Fatalf("response error = %v, want ErrInvalidSigningOptions", err)
			}
			if !reflect.DeepEqual(res, &beforeResponse) {
				t.Fatal("response changed after rejected signing options")
			}
		})
	}

	t.Run("missing normal header is rejected", func(t *testing.T) {
		req := newSignerPolicyRequest(t)
		opts := &sigre.CavageSigningOptions{AdditionalHeaders: []string{"X-Missing"}}
		err := signer.SignRequest(req, key, sigre.CavageSignaturePlacementSignature, opts)
		if !errors.Is(err, sigre.ErrSignedHeaderMissing) {
			t.Fatalf("error = %v, want ErrSignedHeaderMissing", err)
		}
	})
}

func TestCavageSignerRejectsMissingSignedFieldsWithoutMutation(t *testing.T) {
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
	key := fixedHMACSigningKey("missing-field-key", sigre.AlgorithmHMACSHA512, []byte(testHMACSecret))
	for _, name := range []string{"date", "digest"} {
		opts := &sigre.CavageSigningOptions{AdditionalHeaders: []string{name}}
		t.Run("request/"+name, func(t *testing.T) {
			req := newSignerPolicyRequest(t)
			req.Header.Del(name)
			// DeepEqual cannot compare non-nil functions; body replay is not needed here.
			req.GetBody = nil
			before := req.Clone(req.Context())
			err := signer.SignRequestWithHMAC(req, key, sigre.CavageSignaturePlacementSignature, opts)
			if !errors.Is(err, sigre.ErrSignedHeaderMissing) {
				t.Fatalf("error = %v, want ErrSignedHeaderMissing", err)
			}
			if !reflect.DeepEqual(req, before) {
				t.Fatal("request changed after a missing signed field")
			}
		})
		t.Run("response/"+name, func(t *testing.T) {
			res := newSignerPolicyResponse()
			res.Header.Del(name)
			before := *res
			before.Header = res.Header.Clone()
			err := signer.SignResponseWithHMAC(res, key, opts)
			if !errors.Is(err, sigre.ErrSignedHeaderMissing) {
				t.Fatalf("error = %v, want ErrSignedHeaderMissing", err)
			}
			if !reflect.DeepEqual(res, &before) {
				t.Fatal("response changed after a missing signed field")
			}
		})
	}
}

func TestCavageSignerSetsExpirationFromExpiresAfter(t *testing.T) {
	privateKey := fixedEd25519PrivateKey(t)
	key := fixedSigningKey("expires-key", sigre.AlgorithmEd25519, privateKey)
	now := time.Unix(100, 900_000_000)
	signer := &sigre.CavageSigner{Now: func() time.Time { return now }}
	requestOptions := func(expiresAfter time.Duration) *sigre.CavageSigningOptions {
		return &sigre.CavageSigningOptions{
			ExpiresAfter: expiresAfter,
			Compatibility: &sigre.CavageSigningCompatibility{
				ExactHeaders: []string{sigre.CavageRequestTarget, sigre.CavageCreated, sigre.CavageExpires},
			},
		}
	}

	t.Run("short expiration is accepted immediately", func(t *testing.T) {
		req := newSignerPolicyRequest(t)
		if err := signer.SignRequest(req, key, sigre.CavageSignaturePlacementSignature, requestOptions(50*time.Millisecond)); err != nil {
			t.Fatalf("signing failed: %v", err)
		}
		req.RequestURI = req.URL.RequestURI()
		verifier, signature := parseSignerPolicyRequest(t, req, now, nil)
		if err := verifier.Verify(signature, fixedPublicVerificationKey("expires-key", sigre.AlgorithmEd25519, privateKey.Public())); err != nil {
			t.Fatalf("verification failed: %v", err)
		}
	})

	t.Run("asymmetric request preserves fractional expiration", func(t *testing.T) {
		req := newSignerPolicyRequest(t)
		if err := signer.SignRequest(req, key, sigre.CavageSignaturePlacementSignature, requestOptions(50*time.Millisecond)); err != nil {
			t.Fatalf("signing failed: %v", err)
		}
		value := req.Header.Get(sigre.HeaderSignature)
		if created, _ := signerPolicyParameter(t, value, "created"); created != "100" {
			t.Fatalf("created = %q, want 100", created)
		}
		if expires, _ := signerPolicyParameter(t, value, "expires"); expires != "100.95" {
			t.Fatalf("expires = %q, want 100.95", expires)
		}

		const signingString = "(request-target): post /signer?fixed=1\n(created): 100\n(expires): 100.95"
		if !ed25519.Verify(privateKey.Public().(ed25519.PublicKey), []byte(signingString), signerPolicySignatureBytes(t, value)) {
			t.Fatalf("generated Ed25519 signature does not cover %q", signingString)
		}

		req.RequestURI = req.URL.RequestURI()
		for _, tt := range []struct {
			name    string
			now     time.Time
			wantErr error
		}{
			{name: "accepted before expiration", now: time.Unix(100, 949_999_999)},
			{name: "accepted at expiration", now: time.Unix(100, 950_000_000)},
			{name: "rejected after expiration", now: time.Unix(100, 950_000_001), wantErr: sigre.ErrSignatureExpired},
		} {
			t.Run(tt.name, func(t *testing.T) {
				verifier, err := sigre.NewCavageVerifier(&sigre.CavageVerificationOptions{Now: func() time.Time { return tt.now }})
				if err != nil {
					t.Fatalf("NewCavageVerifier() failed: %v", err)
				}
				signature, err := verifier.ParseRequest(req)
				if tt.wantErr != nil {
					if !errors.Is(err, tt.wantErr) {
						t.Fatalf("ParseRequest() error = %v, want errors.Is(_, %v)", err, tt.wantErr)
					}
					return
				}
				if err != nil {
					t.Fatalf("ParseRequest() failed: %v", err)
				}
				expires, ok := signature.Expires()
				if !ok || !expires.Equal(time.Unix(100, 950_000_000)) {
					t.Fatalf("Expires() = %v/%t, want %v/true", expires, ok, time.Unix(100, 950_000_000))
				}
				if err := verifier.Verify(signature, fixedPublicVerificationKey("expires-key", sigre.AlgorithmEd25519, privateKey.Public())); err != nil {
					t.Fatalf("Verify() failed: %v", err)
				}
			})
		}
	})

	t.Run("duration is added before Unix conversion", func(t *testing.T) {
		req := newSignerPolicyRequest(t)
		opts := requestOptions(200 * time.Millisecond)
		if err := signer.SignRequest(req, key, sigre.CavageSignaturePlacementSignature, opts); err != nil {
			t.Fatalf("signing failed: %v", err)
		}
		value := req.Header.Get(sigre.HeaderSignature)
		if created, _ := signerPolicyParameter(t, value, "created"); created != "100" {
			t.Fatalf("created = %q, want 100", created)
		}
		if expires, _ := signerPolicyParameter(t, value, "expires"); expires != "101.1" {
			t.Fatalf("expires = %q, want 101.1", expires)
		}
	})

	t.Run("HMAC response preserves fractional expiration", func(t *testing.T) {
		secret := []byte(testHMACSecret)
		res := newSignerPolicyResponse()
		opts := &sigre.CavageSigningOptions{
			ExpiresAfter: 50 * time.Millisecond,
			Compatibility: &sigre.CavageSigningCompatibility{
				ExactHeaders: []string{sigre.CavageCreated, sigre.CavageExpires},
			},
		}
		if err := signer.SignResponseWithHMAC(res, fixedHMACSigningKey("expires-hmac-key", sigre.AlgorithmHMACSHA512, secret), opts); err != nil {
			t.Fatalf("signing failed: %v", err)
		}
		value := res.Header.Get(sigre.HeaderSignature)
		if expires, _ := signerPolicyParameter(t, value, "expires"); expires != "100.95" {
			t.Fatalf("expires = %q, want 100.95", expires)
		}
		assertSignerPolicyHMAC(t, value, "(created): 100\n(expires): 100.95", secret)

		verifier, signature := parseSignerPolicyResponse(t, res, now, nil)
		if err := verifier.VerifyHMAC(signature, fixedHMACVerificationKey("expires-hmac-key", sigre.AlgorithmHMACSHA512, secret)); err != nil {
			t.Fatalf("verification failed: %v", err)
		}
	})

	t.Run("Now is called once for created and expires", func(t *testing.T) {
		nowCalls := 0
		countingSigner := &sigre.CavageSigner{Now: func() time.Time {
			nowCalls++
			return now
		}}
		req := newSignerPolicyRequest(t)
		if err := countingSigner.SignRequest(req, key, sigre.CavageSignaturePlacementSignature, requestOptions(50*time.Millisecond)); err != nil {
			t.Fatalf("signing failed: %v", err)
		}
		if nowCalls != 1 {
			t.Fatalf("Now calls = %d, want 1", nowCalls)
		}
		value := req.Header.Get(sigre.HeaderSignature)
		if created, _ := signerPolicyParameter(t, value, "created"); created != "100" {
			t.Fatalf("created = %q, want 100", created)
		}
		if expires, _ := signerPolicyParameter(t, value, "expires"); expires != "100.95" {
			t.Fatalf("expires = %q, want 100.95", expires)
		}
	})

	tests := []struct {
		name string
		opts *sigre.CavageSigningOptions
	}{
		{
			name: "expires header without duration is rejected",
			opts: &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{
				ExactHeaders: []string{sigre.CavageCreated, sigre.CavageExpires},
			}},
		},
		{
			name: "duration without expires header is rejected",
			opts: &sigre.CavageSigningOptions{ExpiresAfter: time.Second},
		},
		{
			name: "negative duration is rejected",
			opts: &sigre.CavageSigningOptions{ExpiresAfter: -time.Nanosecond},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := newSignerPolicyRequest(t)
			if err := signer.SignRequest(req, key, sigre.CavageSignaturePlacementSignature, tt.opts); !errors.Is(err, sigre.ErrInvalidSigningOptions) {
				t.Fatalf("error = %v, want ErrInvalidSigningOptions", err)
			}
		})
	}
}

func TestCavageSignerUsesExplicitAlgorithmCompatibility(t *testing.T) {
	rsaPrivateKey := fixedRSAPrivateKey(t)
	ecdsaPrivateKey := fixedECDSAPrivateKey(t)
	secret := []byte(testHMACSecret)
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}

	t.Run("SHA-256 algorithms require explicit compatibility", func(t *testing.T) {
		tests := []struct {
			name string
			sign func(*http.Request) error
		}{
			{
				name: "RSA",
				sign: func(req *http.Request) error {
					return signer.SignRequest(req, fixedSigningKey("sha256-key", sigre.AlgorithmRSAPKCS1v15SHA256, rsaPrivateKey), sigre.CavageSignaturePlacementSignature, nil)
				},
			},
			{
				name: "ECDSA",
				sign: func(req *http.Request) error {
					return signer.SignRequest(req, fixedSigningKey("sha256-key", sigre.AlgorithmECDSAASN1SHA256, ecdsaPrivateKey), sigre.CavageSignaturePlacementSignature, nil)
				},
			},
			{
				name: "HMAC",
				sign: func(req *http.Request) error {
					return signer.SignRequestWithHMAC(req, fixedHMACSigningKey("sha256-key", sigre.AlgorithmHMACSHA256, secret), sigre.CavageSignaturePlacementSignature, nil)
				},
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				err := tt.sign(newSignerPolicyRequest(t))
				if !errors.Is(err, sigre.ErrInvalidSigningOptions) || !errors.Is(err, sigre.ErrInvalidSignatureAlgorithm) {
					t.Fatalf("error = %v, want signing-options and signature-algorithm sentinels", err)
				}
			})
		}
	})

	t.Run("algorithm omission keeps the trusted SHA-256 algorithm", func(t *testing.T) {
		req := newSignerPolicyRequest(t)
		opts := &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{
			AlgorithmField: sigre.CavageAlgorithmFieldOmitted,
		}}
		key := fixedHMACSigningKey("omitted-key", sigre.AlgorithmHMACSHA256, secret)
		if err := signer.SignRequestWithHMAC(req, key, sigre.CavageSignaturePlacementSignature, opts); err != nil {
			t.Fatalf("signing failed: %v", err)
		}
		value := req.Header.Get(sigre.HeaderSignature)
		if _, present := signerPolicyParameter(t, value, "algorithm"); present {
			t.Fatalf("algorithm was not omitted: %s", value)
		}
		req.RequestURI = req.URL.RequestURI()
		verificationOptions := &sigre.CavageVerificationOptions{
			AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmHMACSHA256},
			Compatibility: &sigre.CavageVerificationCompatibility{
				AllowedLegacyAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmHMACSHA256},
			}}
		verifier, signature := parseSignerPolicyRequest(t, req, testFixedTime, verificationOptions)
		if err := verifier.VerifyHMAC(signature, fixedHMACVerificationKey("omitted-key", sigre.AlgorithmHMACSHA256, secret)); err != nil {
			t.Fatalf("omitted algorithm verification failed: %v", err)
		}
	})

	t.Run("legacy labels are explicit and algorithm-specific", func(t *testing.T) {
		tests := []struct {
			name      string
			algorithm sigre.AlgorithmID
			label     string
			sign      func(*http.Request, *sigre.CavageSigningOptions) error
		}{
			{
				name: "RSA", algorithm: sigre.AlgorithmRSAPKCS1v15SHA256, label: "rsa-sha256",
				sign: func(req *http.Request, opts *sigre.CavageSigningOptions) error {
					return signer.SignRequest(req, fixedSigningKey("legacy-key", sigre.AlgorithmRSAPKCS1v15SHA256, rsaPrivateKey), sigre.CavageSignaturePlacementSignature, opts)
				},
			},
			{
				name: "ECDSA", algorithm: sigre.AlgorithmECDSAASN1SHA256, label: "ecdsa-sha256",
				sign: func(req *http.Request, opts *sigre.CavageSigningOptions) error {
					return signer.SignRequest(req, fixedSigningKey("legacy-key", sigre.AlgorithmECDSAASN1SHA256, ecdsaPrivateKey), sigre.CavageSignaturePlacementSignature, opts)
				},
			},
			{
				name: "HMAC", algorithm: sigre.AlgorithmHMACSHA256, label: "hmac-sha256",
				sign: func(req *http.Request, opts *sigre.CavageSigningOptions) error {
					return signer.SignRequestWithHMAC(req, fixedHMACSigningKey("legacy-key", sigre.AlgorithmHMACSHA256, secret), sigre.CavageSignaturePlacementSignature, opts)
				},
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				req := newSignerPolicyRequest(t)
				opts := &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{
					AlgorithmField: sigre.CavageAlgorithmFieldLegacy,
					ExactHeaders:   []string{sigre.CavageRequestTarget, "Date"},
				}}
				if err := tt.sign(req, opts); err != nil {
					t.Fatalf("signing failed: %v", err)
				}
				if label, _ := signerPolicyParameter(t, req.Header.Get(sigre.HeaderSignature), "algorithm"); label != tt.label {
					t.Fatalf("algorithm = %q, want %q", label, tt.label)
				}
				if _, present := signerPolicyParameter(t, req.Header.Get(sigre.HeaderSignature), "created"); present {
					t.Fatal("legacy signature unexpectedly contains created")
				}
			})
		}
	})

	t.Run("legacy request and response require explicit fields", func(t *testing.T) {
		key := fixedSigningKey("legacy-key", sigre.AlgorithmRSAPKCS1v15SHA256, rsaPrivateKey)
		for _, tt := range []struct {
			name       string
			isResponse bool
			headers    []string
		}{
			{name: "request requires ExactHeaders", headers: nil},
			{name: "request requires request-target", headers: []string{"date"}},
			{name: "request requires date", headers: []string{sigre.CavageRequestTarget}},
			{name: "response requires date", isResponse: true, headers: []string{"x-extra"}},
		} {
			t.Run(tt.name, func(t *testing.T) {
				opts := &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{
					AlgorithmField: sigre.CavageAlgorithmFieldLegacy,
					ExactHeaders:   tt.headers,
				}}
				var err error
				if tt.isResponse {
					err = signer.SignResponse(newSignerPolicyResponse(), key, opts)
				} else {
					err = signer.SignRequest(newSignerPolicyRequest(t), key, sigre.CavageSignaturePlacementSignature, opts)
				}
				if !errors.Is(err, sigre.ErrInvalidSigningOptions) {
					t.Fatalf("error = %v, want ErrInvalidSigningOptions", err)
				}
			})
		}

		res := newSignerPolicyResponse()
		opts := &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{
			AlgorithmField: sigre.CavageAlgorithmFieldLegacy,
			ExactHeaders:   []string{"date"},
		}}
		if err := signer.SignResponse(res, key, opts); err != nil {
			t.Fatalf("legacy response signing failed: %v", err)
		}
		if label, _ := signerPolicyParameter(t, res.Header.Get(sigre.HeaderSignature), "algorithm"); label != "rsa-sha256" {
			t.Fatalf("response algorithm = %q", label)
		}
	})

	t.Run("legacy does not synthesize Date", func(t *testing.T) {
		req := newSignerPolicyRequest(t)
		req.Header.Del("Date")
		opts := &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{
			AlgorithmField: sigre.CavageAlgorithmFieldLegacy,
			ExactHeaders:   []string{sigre.CavageRequestTarget, "date"},
		}}
		err := signer.SignRequest(req, fixedSigningKey("legacy-key", sigre.AlgorithmRSAPKCS1v15SHA256, rsaPrivateKey), sigre.CavageSignaturePlacementSignature, opts)
		if !errors.Is(err, sigre.ErrSignedHeaderMissing) {
			t.Fatalf("error = %v, want ErrSignedHeaderMissing for Date", err)
		}
		if req.Header.Get("Date") != "" {
			t.Fatal("signer synthesized Date")
		}
	})

	t.Run("Fediverse hs2019 SHA-256 is RSA-only", func(t *testing.T) {
		opts := &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{
			AlgorithmField: sigre.CavageAlgorithmFieldHS2019WithSHA256,
		}}
		req := newSignerPolicyRequest(t)
		key := fixedSigningKey("fediverse-key", sigre.AlgorithmRSAPKCS1v15SHA256, rsaPrivateKey)
		if err := signer.SignRequest(req, key, sigre.CavageSignaturePlacementSignature, opts); err != nil {
			t.Fatalf("RSA signing failed: %v", err)
		}
		if label, _ := signerPolicyParameter(t, req.Header.Get(sigre.HeaderSignature), "algorithm"); label != "hs2019" {
			t.Fatalf("algorithm = %q, want hs2019", label)
		}
		req.RequestURI = req.URL.RequestURI()
		verificationOptions := &sigre.CavageVerificationOptions{
			AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256},
			Compatibility:     &sigre.CavageVerificationCompatibility{AllowHS2019WithSHA256: true},
		}
		verifier, signature := parseSignerPolicyRequest(t, req, testFixedTime, verificationOptions)
		if err := verifier.Verify(signature, fixedPublicVerificationKey("fediverse-key", sigre.AlgorithmRSAPKCS1v15SHA256, &rsaPrivateKey.PublicKey)); err != nil {
			t.Fatalf("Fediverse signature verification failed: %v", err)
		}

		err := signer.SignRequest(newSignerPolicyRequest(t), fixedSigningKey("key", sigre.AlgorithmECDSAASN1SHA256, ecdsaPrivateKey), sigre.CavageSignaturePlacementSignature, opts)
		if !errors.Is(err, sigre.ErrInvalidSigningOptions) {
			t.Fatalf("ECDSA error = %v, want ErrInvalidSigningOptions", err)
		}
		err = signer.SignRequestWithHMAC(newSignerPolicyRequest(t), fixedHMACSigningKey("key", sigre.AlgorithmHMACSHA256, secret), sigre.CavageSignaturePlacementSignature, opts)
		if !errors.Is(err, sigre.ErrInvalidSigningOptions) {
			t.Fatalf("HMAC error = %v, want ErrInvalidSigningOptions", err)
		}
		err = signer.SignRequest(newSignerPolicyRequest(t), fixedSigningKey("key", sigre.AlgorithmRSAPKCS1v15SHA512, rsaPrivateKey), sigre.CavageSignaturePlacementSignature, opts)
		if !errors.Is(err, sigre.ErrInvalidSigningOptions) {
			t.Fatalf("RSA SHA-512 error = %v, want ErrInvalidSigningOptions", err)
		}
	})
}

func TestCavageSignerUsesExtensionAlgorithmBinding(t *testing.T) {
	privateKey := fixedRSAPrivateKey(t)
	key := fixedSigningKey("extension-key", sigre.AlgorithmRSAPKCS1v15SHA512, privateKey)
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}

	t.Run("configured label-to-AlgorithmID binding is used", func(t *testing.T) {
		req := newSignerPolicyRequest(t)
		opts := &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{
			Extension: &sigre.CavageExtensionAlgorithm{Label: "example-rsa512", Algorithm: sigre.AlgorithmRSAPKCS1v15SHA512},
		}}
		if err := signer.SignRequest(req, key, sigre.CavageSignaturePlacementSignature, opts); err != nil {
			t.Fatalf("signing failed: %v", err)
		}
		if label, _ := signerPolicyParameter(t, req.Header.Get(sigre.HeaderSignature), "algorithm"); label != "example-rsa512" {
			t.Fatalf("algorithm = %q", label)
		}
		req.RequestURI = req.URL.RequestURI()
		verificationOptions := &sigre.CavageVerificationOptions{Compatibility: &sigre.CavageVerificationCompatibility{
			ExtensionAlgorithms: map[string]sigre.AlgorithmID{"example-rsa512": sigre.AlgorithmRSAPKCS1v15SHA512},
		}}
		verifier, signature := parseSignerPolicyRequest(t, req, testFixedTime, verificationOptions)
		if err := verifier.Verify(signature, fixedPublicVerificationKey("extension-key", sigre.AlgorithmRSAPKCS1v15SHA512, &privateKey.PublicKey)); err != nil {
			t.Fatalf("extension verification failed: %v", err)
		}
	})

	invalid := []struct {
		name          string
		compatibility sigre.CavageSigningCompatibility
	}{
		{name: "empty label is rejected", compatibility: sigre.CavageSigningCompatibility{Extension: &sigre.CavageExtensionAlgorithm{Algorithm: sigre.AlgorithmRSAPKCS1v15SHA512}}},
		{name: "zero AlgorithmID is rejected", compatibility: sigre.CavageSigningCompatibility{Extension: &sigre.CavageExtensionAlgorithm{Label: "example", Algorithm: 0}}},
		{name: "mismatched AlgorithmID is rejected", compatibility: sigre.CavageSigningCompatibility{Extension: &sigre.CavageExtensionAlgorithm{Label: "example", Algorithm: sigre.AlgorithmECDSAASN1SHA512}}},
		{name: "known hs2019 label is rejected", compatibility: sigre.CavageSigningCompatibility{Extension: &sigre.CavageExtensionAlgorithm{Label: "hs2019", Algorithm: sigre.AlgorithmRSAPKCS1v15SHA512}}},
		{name: "known legacy label is rejected", compatibility: sigre.CavageSigningCompatibility{Extension: &sigre.CavageExtensionAlgorithm{Label: "rsa-sha256", Algorithm: sigre.AlgorithmRSAPKCS1v15SHA512}}},
		{name: "known rsa-sha1 label without created or expires is rejected", compatibility: sigre.CavageSigningCompatibility{ExactHeaders: []string{sigre.CavageRequestTarget, "date"}, Extension: &sigre.CavageExtensionAlgorithm{Label: "rsa-sha1", Algorithm: sigre.AlgorithmRSAPKCS1v15SHA512}}},
		{name: "known legacy label without created or expires is rejected", compatibility: sigre.CavageSigningCompatibility{ExactHeaders: []string{sigre.CavageRequestTarget, "date"}, Extension: &sigre.CavageExtensionAlgorithm{Label: "rsa-sha256", Algorithm: sigre.AlgorithmRSAPKCS1v15SHA512}}},
		{name: "combining extension and omitted mode is rejected", compatibility: sigre.CavageSigningCompatibility{AlgorithmField: sigre.CavageAlgorithmFieldOmitted, Extension: &sigre.CavageExtensionAlgorithm{Label: "example", Algorithm: sigre.AlgorithmRSAPKCS1v15SHA512}}},
		{name: "rsa prefix with created is rejected", compatibility: sigre.CavageSigningCompatibility{Extension: &sigre.CavageExtensionAlgorithm{Label: "rsa-custom", Algorithm: sigre.AlgorithmRSAPKCS1v15SHA512}}},
		{name: "ecdsa prefix with created is rejected", compatibility: sigre.CavageSigningCompatibility{Extension: &sigre.CavageExtensionAlgorithm{Label: "ecdsa-custom", Algorithm: sigre.AlgorithmRSAPKCS1v15SHA512}}},
	}
	for _, tt := range invalid {
		t.Run(tt.name, func(t *testing.T) {
			req := newSignerPolicyRequest(t)
			opts := &sigre.CavageSigningOptions{Compatibility: &tt.compatibility}
			if err := signer.SignRequest(req, key, sigre.CavageSignaturePlacementSignature, opts); !errors.Is(err, sigre.ErrInvalidSigningOptions) {
				t.Fatalf("error = %v, want ErrInvalidSigningOptions", err)
			}
		})
	}

	t.Run("rsa prefix also rejects expires", func(t *testing.T) {
		req := newSignerPolicyRequest(t)
		opts := &sigre.CavageSigningOptions{
			ExpiresAfter: time.Second,
			Compatibility: &sigre.CavageSigningCompatibility{
				ExactHeaders: []string{sigre.CavageRequestTarget, sigre.CavageExpires},
				Extension:    &sigre.CavageExtensionAlgorithm{Label: "rsa-custom", Algorithm: sigre.AlgorithmRSAPKCS1v15SHA512},
			},
		}
		if err := signer.SignRequest(req, key, sigre.CavageSignaturePlacementSignature, opts); !errors.Is(err, sigre.ErrInvalidSigningOptions) {
			t.Fatalf("error = %v, want ErrInvalidSigningOptions", err)
		}
	})
}

func TestCavageSignerWritesSignatureToSelectedHeader(t *testing.T) {
	secret := []byte(testHMACSecret)
	key := fixedHMACSigningKey("placement-key", sigre.AlgorithmHMACSHA512, secret)
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}

	t.Run("Signature header", func(t *testing.T) {
		req := newSignerPolicyRequest(t)
		if err := signer.SignRequestWithHMAC(req, key, sigre.CavageSignaturePlacementSignature, nil); err != nil {
			t.Fatalf("signing failed: %v", err)
		}
		if req.Header.Get(sigre.HeaderSignature) == "" {
			t.Fatal("Signature header is missing")
		}
		if strings.HasPrefix(req.Header.Get(sigre.HeaderAuthorization), "Signature ") {
			t.Fatal("Authorization also contains a Cavage signature")
		}
	})

	t.Run("Authorization Signature scheme", func(t *testing.T) {
		req := newSignerPolicyRequest(t)
		if err := signer.SignRequestWithHMAC(req, key, sigre.CavageSignaturePlacementAuthorization, nil); err != nil {
			t.Fatalf("signing failed: %v", err)
		}
		if req.Header.Get(sigre.HeaderSignature) != "" {
			t.Fatal("Signature header was also written")
		}
		if !strings.HasPrefix(req.Header.Get(sigre.HeaderAuthorization), "Signature keyId=") {
			t.Fatalf("Authorization = %q", req.Header.Get(sigre.HeaderAuthorization))
		}
	})

	t.Run("existing signature source is not overwritten", func(t *testing.T) {
		for _, placement := range []sigre.CavageSignaturePlacement{
			sigre.CavageSignaturePlacementSignature,
			sigre.CavageSignaturePlacementAuthorization,
		} {
			for name, setup := range map[string]func(*http.Request){
				"canonical Signature": func(req *http.Request) { req.Header.Set(sigre.HeaderSignature, `keyId="existing"`) },
				"canonical Authorization": func(req *http.Request) {
					req.Header.Set(sigre.HeaderAuthorization, `Signature keyId="existing"`)
				},
				"noncanonical signature": func(req *http.Request) { req.Header["signature"] = []string{`keyId="existing"`} },
				"noncanonical authorization": func(req *http.Request) {
					req.Header["authorization"] = []string{`Signature keyId="existing"`}
				},
			} {
				t.Run(map[sigre.CavageSignaturePlacement]string{
					sigre.CavageSignaturePlacementSignature:     "signature placement",
					sigre.CavageSignaturePlacementAuthorization: "authorization placement",
				}[placement]+"/"+name, func(t *testing.T) {
					req := newSignerPolicyRequest(t)
					setup(req)
					before := req.Header.Clone()
					err := signer.SignRequestWithHMAC(req, key, placement, nil)
					if !errors.Is(err, sigre.ErrInvalidSignaturePlacement) {
						t.Errorf("placement %d: error = %v, want ErrInvalidSignaturePlacement", placement, err)
					}
					if !reflect.DeepEqual(req.Header, before) {
						t.Errorf("Header changed after failed signing\ngot:  %#v\nwant: %#v", req.Header, before)
					}
				})
			}
		}
	})

	t.Run("response noncanonical signature is not overwritten", func(t *testing.T) {
		res := newSignerPolicyResponse()
		res.Header["signature"] = []string{`keyId="existing"`}
		before := res.Header.Clone()
		err := signer.SignResponseWithHMAC(res, key, nil)
		if !errors.Is(err, sigre.ErrInvalidSignaturePlacement) {
			t.Errorf("error = %v, want ErrInvalidSignaturePlacement", err)
		}
		if !reflect.DeepEqual(res.Header, before) {
			t.Errorf("Header changed after failed signing\ngot:  %#v\nwant: %#v", res.Header, before)
		}
	})

	t.Run("noncanonical Bearer authorization is accepted", func(t *testing.T) {
		for _, placement := range []sigre.CavageSignaturePlacement{
			sigre.CavageSignaturePlacementSignature,
			sigre.CavageSignaturePlacementAuthorization,
		} {
			req := newSignerPolicyRequest(t)
			req.Header["authorization"] = []string{"Bearer x"}
			if err := signer.SignRequestWithHMAC(req, key, placement, nil); err != nil {
				t.Fatalf("placement %d: signing failed: %v", placement, err)
			}
			if !reflect.DeepEqual(req.Header["authorization"], []string{"Bearer x"}) {
				t.Fatalf("noncanonical authorization changed: %#v", req.Header["authorization"])
			}
			var wire strings.Builder
			if err := req.Write(&wire); err != nil {
				t.Fatalf("Request.Write() failed: %v", err)
			}
			received, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire.String())))
			if err != nil {
				t.Fatalf("http.ReadRequest() failed: %v", err)
			}
			defer received.Body.Close()
			verifier, signature := parseSignerPolicyRequest(t, received, testFixedTime, &sigre.CavageVerificationOptions{
				RequestSignatureSource: sigre.CavageRequestSignatureSourceSignatureOrAuthorization,
			})
			if err := verifier.VerifyHMAC(signature, fixedHMACVerificationKey("placement-key", sigre.AlgorithmHMACSHA512, secret)); err != nil {
				t.Fatalf("placement %d: VerifyHMAC() after Request.Write() failed: %v", placement, err)
			}
		}
	})

	t.Run("second placement cannot create two sources", func(t *testing.T) {
		req := newSignerPolicyRequest(t)
		if err := signer.SignRequestWithHMAC(req, key, sigre.CavageSignaturePlacementSignature, nil); err != nil {
			t.Fatalf("first signing failed: %v", err)
		}
		err := signer.SignRequestWithHMAC(req, key, sigre.CavageSignaturePlacementAuthorization, nil)
		if !errors.Is(err, sigre.ErrInvalidSignaturePlacement) {
			t.Fatalf("second error = %v, want ErrInvalidSignaturePlacement", err)
		}
		if strings.HasPrefix(req.Header.Get(sigre.HeaderAuthorization), "Signature ") {
			t.Fatal("second placement was written")
		}
	})
}

func TestCavageSignerSignsRequestWithCurrentTimeFromZeroValue(t *testing.T) {
	req := newSignerPolicyRequest(t)
	privateKey := fixedEd25519PrivateKey(t)
	key := fixedSigningKey("zero-value-key", sigre.AlgorithmEd25519, privateKey)
	signer := &sigre.CavageSigner{}
	before := time.Now()
	err := signer.SignRequest(req, key, sigre.CavageSignaturePlacementSignature, nil)
	after := time.Now()
	if err != nil {
		t.Fatalf("SignRequest() failed: %v", err)
	}
	req.RequestURI = req.URL.RequestURI()
	verifier, signature := parseSignerPolicyRequest(t, req, after, nil)
	created, ok := signature.Created()
	if !ok || created.Before(before.Truncate(time.Second)) || created.After(after.Truncate(time.Second)) {
		t.Fatalf("Created() = %v/%t, want a time between %v and %v at second precision", created, ok, before, after)
	}
	if err := verifier.Verify(signature, fixedPublicVerificationKey(key.Metadata.KeyID, key.Metadata.Algorithm, privateKey.Public())); err != nil {
		t.Fatalf("Verify() failed: %v", err)
	}
}

func TestCavageSignerReplacesExistingAuthorizationForAuthorizationPlacement(t *testing.T) {
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
	key := fixedHMACSigningKey("replacement-key", sigre.AlgorithmHMACSHA512, []byte(testHMACSecret))
	for _, tt := range []struct {
		name   string
		values []string
	}{
		{name: "one Bearer value", values: []string{"Bearer x"}},
		{name: "multiple values", values: []string{"Bearer x", "Basic eDp5"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := newSignerPolicyRequest(t)
			req.Header[sigre.HeaderAuthorization] = tt.values
			if err := signer.SignRequestWithHMAC(req, key, sigre.CavageSignaturePlacementAuthorization, nil); err != nil {
				t.Fatalf("SignRequestWithHMAC() failed: %v", err)
			}
			values := req.Header.Values(sigre.HeaderAuthorization)
			if len(values) != 1 || !strings.HasPrefix(values[0], "Signature ") {
				t.Fatalf("Authorization = %q, want one Signature value", values)
			}
			var wire strings.Builder
			if err := req.Write(&wire); err != nil {
				t.Fatalf("Request.Write() failed: %v", err)
			}
			received, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire.String())))
			if err != nil {
				t.Fatalf("http.ReadRequest() failed: %v", err)
			}
			defer received.Body.Close()
			verifier, signature := parseSignerPolicyRequest(t, received, testFixedTime, &sigre.CavageVerificationOptions{
				RequestSignatureSource: sigre.CavageRequestSignatureSourceAuthorization,
			})
			if err := verifier.VerifyHMAC(signature, sigre.HMACVerificationKey{Metadata: key.Metadata, Secret: key.Secret}); err != nil {
				t.Fatalf("VerifyHMAC() after Request.Write() failed: %v", err)
			}
		})
	}
}

func TestCavageSignerPreservesAdditionalHeaderOrderIncludingPseudoHeaders(t *testing.T) {
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
	key := fixedHMACSigningKey("additional-key", sigre.AlgorithmHMACSHA512, []byte(testHMACSecret))
	opts := &sigre.CavageSigningOptions{
		AdditionalHeaders: []string{"X-Extra", "(ExPiReS)", "Date"},
		ExpiresAfter:      time.Second,
	}
	for _, messageType := range []string{"request", "response"} {
		t.Run(messageType, func(t *testing.T) {
			var header http.Header
			want := "(created) x-extra (expires) date"
			if messageType == "request" {
				req := newSignerPolicyRequest(t)
				if err := signer.SignRequestWithHMAC(req, key, sigre.CavageSignaturePlacementSignature, opts); err != nil {
					t.Fatalf("SignRequestWithHMAC() failed: %v", err)
				}
				header = req.Header
				want = "(request-target) " + want
			} else {
				res := newSignerPolicyResponse()
				if err := signer.SignResponseWithHMAC(res, key, opts); err != nil {
					t.Fatalf("SignResponseWithHMAC() failed: %v", err)
				}
				header = res.Header
			}
			if got, _ := signerPolicyParameter(t, header.Get(sigre.HeaderSignature), "headers"); got != want {
				t.Fatalf("headers = %q, want %q", got, want)
			}
		})
	}
}

func TestCavageSignerReturnsBothSentinelsForIncompatibleAlgorithmMode(t *testing.T) {
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
	key := fixedHMACSigningKey("incompatible-key", sigre.AlgorithmHMACSHA512, []byte(testHMACSecret))
	for _, tt := range []struct {
		name string
		mode sigre.CavageAlgorithmFieldMode
	}{
		{name: "legacy with SHA512", mode: sigre.CavageAlgorithmFieldLegacy},
		{name: "HS2019WithSHA256 with HMAC", mode: sigre.CavageAlgorithmFieldHS2019WithSHA256},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{
				AlgorithmField: tt.mode,
				ExactHeaders:   []string{sigre.CavageRequestTarget, "date"},
			}}
			err := signer.SignRequestWithHMAC(newSignerPolicyRequest(t), key, sigre.CavageSignaturePlacementSignature, opts)
			if !errors.Is(err, sigre.ErrInvalidSigningOptions) || !errors.Is(err, sigre.ErrInvalidSignatureAlgorithm) {
				t.Fatalf("error = %v, want signing-options and signature-algorithm sentinels", err)
			}
		})
	}
}

func TestCavageSignerRejectsUnknownAlgorithmField(t *testing.T) {
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
	key := fixedHMACSigningKey("unknown-mode-key", sigre.AlgorithmHMACSHA512, []byte(testHMACSecret))
	opts := &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{
		AlgorithmField: sigre.CavageAlgorithmFieldHS2019WithSHA256 + 1,
	}}
	req := newSignerPolicyRequest(t)
	err := signer.SignRequestWithHMAC(req, key, sigre.CavageSignaturePlacementSignature, opts)
	assertPackageError(t, err, sigre.ErrInvalidSigningOptions)
	if errors.Is(err, sigre.ErrInvalidSignatureAlgorithm) {
		t.Fatalf("error = %v, want no match for %v", err, sigre.ErrInvalidSignatureAlgorithm)
	}
	if req.Header.Get(sigre.HeaderSignature) != "" {
		t.Fatal("signer wrote a signature after rejecting AlgorithmField")
	}
}

func TestCavageSignerAcceptsSupportedAlgorithmsWithOmittedAlgorithmField(t *testing.T) {
	rsaKey := fixedRSAPrivateKey(t)
	ecdsaKey := fixedECDSAPrivateKey(t)
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
	opts := &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{
		AlgorithmField: sigre.CavageAlgorithmFieldOmitted,
	}}
	for _, tt := range []struct {
		name       string
		algorithm  sigre.AlgorithmID
		privateKey crypto.PrivateKey
	}{
		{name: "RSA SHA256", algorithm: sigre.AlgorithmRSAPKCS1v15SHA256, privateKey: rsaKey},
		{name: "RSA SHA512", algorithm: sigre.AlgorithmRSAPKCS1v15SHA512, privateKey: rsaKey},
		{name: "ECDSA SHA256", algorithm: sigre.AlgorithmECDSAASN1SHA256, privateKey: ecdsaKey},
		{name: "ECDSA SHA512", algorithm: sigre.AlgorithmECDSAASN1SHA512, privateKey: ecdsaKey},
		{name: "Ed25519", algorithm: sigre.AlgorithmEd25519, privateKey: fixedEd25519PrivateKey(t)},
		{name: "HMAC SHA512", algorithm: sigre.AlgorithmHMACSHA512},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := newSignerPolicyRequest(t)
			var err error
			if tt.privateKey != nil {
				err = signer.SignRequest(req, fixedSigningKey("omitted-key", tt.algorithm, tt.privateKey), sigre.CavageSignaturePlacementSignature, opts)
			} else {
				err = signer.SignRequestWithHMAC(req, fixedHMACSigningKey("omitted-key", tt.algorithm, []byte(testHMACSecret)), sigre.CavageSignaturePlacementSignature, opts)
			}
			if err != nil {
				t.Fatalf("signing failed: %v", err)
			}
			if value, present := signerPolicyParameter(t, req.Header.Get(sigre.HeaderSignature), "algorithm"); present {
				t.Fatalf("algorithm = %q, want an omitted parameter", value)
			}
		})
	}
}

func TestCavageSignerRejectsUnsafeAndReservedExtensionLabels(t *testing.T) {
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
	key := fixedHMACSigningKey("extension-key", sigre.AlgorithmHMACSHA512, []byte(testHMACSecret))
	for _, tt := range []struct {
		name  string
		label string
	}{
		{name: "control byte", label: "vendor\nlabel"},
		{name: "reserved ecdsa-sha256", label: "ecdsa-sha256"},
		{name: "reserved hmac-sha256", label: "hmac-sha256"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{
				ExactHeaders: []string{"date"},
				Extension:    &sigre.CavageExtensionAlgorithm{Label: tt.label, Algorithm: key.Metadata.Algorithm},
			}}
			err := signer.SignRequestWithHMAC(newSignerPolicyRequest(t), key, sigre.CavageSignaturePlacementSignature, opts)
			if !errors.Is(err, sigre.ErrInvalidSigningOptions) {
				t.Fatalf("error = %v, want ErrInvalidSigningOptions", err)
			}
		})
	}
}

func TestCavageSignerRequiresExcludingTimestampsForExtensionFamilyLabels(t *testing.T) {
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
	key := fixedHMACSigningKey("extension-key", sigre.AlgorithmHMACSHA512, []byte(testHMACSecret))
	for _, tt := range []struct {
		name    string
		label   string
		headers []string
		expires time.Duration
		wantErr error
	}{
		{name: "hmac with created is rejected", label: "hmac-custom", wantErr: sigre.ErrInvalidSigningOptions},
		{name: "hmac with expires is rejected", label: "hmac-custom", headers: []string{sigre.CavageExpires}, expires: time.Second, wantErr: sigre.ErrInvalidSigningOptions},
		{name: "ecdsa with expires is rejected", label: "ecdsa-custom", headers: []string{sigre.CavageExpires}, expires: time.Second, wantErr: sigre.ErrInvalidSigningOptions},
		{name: "rsa without timestamps is accepted", label: "rsa-custom", headers: []string{"date"}},
		{name: "hmac without timestamps is accepted", label: "hmac-custom", headers: []string{"date"}},
		{name: "ecdsa without timestamps is accepted", label: "ecdsa-custom", headers: []string{"date"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := newSignerPolicyRequest(t)
			opts := &sigre.CavageSigningOptions{
				ExpiresAfter: tt.expires,
				Compatibility: &sigre.CavageSigningCompatibility{
					ExactHeaders: tt.headers,
					Extension:    &sigre.CavageExtensionAlgorithm{Label: tt.label, Algorithm: key.Metadata.Algorithm},
				},
			}
			err := signer.SignRequestWithHMAC(req, key, sigre.CavageSignaturePlacementSignature, opts)
			if tt.wantErr == nil {
				if err != nil {
					t.Fatalf("SignRequestWithHMAC() failed: %v", err)
				}
				if label, _ := signerPolicyParameter(t, req.Header.Get(sigre.HeaderSignature), "algorithm"); label != tt.label {
					t.Fatalf("algorithm = %q, want %q", label, tt.label)
				}
			} else if !errors.Is(err, tt.wantErr) {
				t.Fatalf("error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestCavageResponseSignerRejectsRequestTargetWithoutRequest(t *testing.T) {
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
	res := newSignerPolicyResponse()
	key := fixedHMACSigningKey("response-key", sigre.AlgorithmHMACSHA512, []byte(testHMACSecret))
	err := signer.SignResponseWithHMAC(res, key, &sigre.CavageSigningOptions{AdditionalHeaders: []string{sigre.CavageRequestTarget}})
	if !errors.Is(err, sigre.ErrInvalidHTTPMessage) {
		t.Fatalf("error = %v, want ErrInvalidHTTPMessage", err)
	}
}

func TestCavageSignerRejectsTimestampHeadersWithLegacyAlgorithms(t *testing.T) {
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
	for _, test := range []struct {
		name      string
		header    string
		expires   time.Duration
		algorithm sigre.AlgorithmID
	}{
		{name: "RSA SHA256 with created", header: sigre.CavageCreated, algorithm: sigre.AlgorithmRSAPKCS1v15SHA256},
		{name: "HMAC SHA256 with expires", header: sigre.CavageExpires, expires: time.Minute, algorithm: sigre.AlgorithmHMACSHA256},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts := &sigre.CavageSigningOptions{
				ExpiresAfter: test.expires,
				Compatibility: &sigre.CavageSigningCompatibility{
					AlgorithmField: sigre.CavageAlgorithmFieldLegacy,
					ExactHeaders:   []string{sigre.CavageRequestTarget, "date", test.header},
				},
			}
			req := newSignerPolicyRequest(t)
			var err error
			if test.algorithm == sigre.AlgorithmHMACSHA256 {
				err = signer.SignRequestWithHMAC(req, fixedHMACSigningKey("key", test.algorithm, []byte(testHMACSecret)), sigre.CavageSignaturePlacementSignature, opts)
			} else {
				err = signer.SignRequest(req, fixedSigningKey("key", test.algorithm, fixedRSAPrivateKey(t)), sigre.CavageSignaturePlacementSignature, opts)
			}
			assertPackageError(t, err, sigre.ErrInvalidSigningOptions)
			assertPackageError(t, err, sigre.ErrInvalidSignatureAlgorithm)
		})
	}
}

func TestCavageSignerPreservesKeyIDThroughAuthorizationRoundTrip(t *testing.T) {
	const keyID = "key\"quote\\slash"
	req := newSignerPolicyRequest(t)
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
	err := signer.SignRequest(req, fixedSigningKey(keyID, sigre.AlgorithmRSAPKCS1v15SHA256, fixedRSAPrivateKey(t)), sigre.CavageSignaturePlacementAuthorization, &sigre.CavageSigningOptions{
		Compatibility: &sigre.CavageSigningCompatibility{
			AlgorithmField: sigre.CavageAlgorithmFieldOmitted,
			ExactHeaders:   []string{"date"},
		},
	})
	if err != nil {
		t.Fatalf("SignRequest() failed: %v", err)
	}
	if value := req.Header.Get(sigre.HeaderAuthorization); !strings.Contains(value, `keyId="key\"quote\\slash"`) {
		t.Fatalf("Authorization does not contain escaped KeyID: %s", value)
	}
	_, signature := parseSignerPolicyRequest(t, req, testFixedTime, &sigre.CavageVerificationOptions{
		RequestSignatureSource: sigre.CavageRequestSignatureSourceAuthorization,
	})
	if got := signature.KeyID(); got != keyID {
		t.Fatalf("KeyID() = %q, want %q", got, keyID)
	}
}

func TestCavageResponseSignerRejectsMissingPrivateKey(t *testing.T) {
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
	err := signer.SignResponse(newSignerPolicyResponse(), fixedSigningKey("key", sigre.AlgorithmRSAPKCS1v15SHA512, nil), nil)
	assertPackageError(t, err, sigre.ErrMissingPrivateKey)
}

func TestCavageResponseSignerRejectsEmptyHMACSecret(t *testing.T) {
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
	err := signer.SignResponseWithHMAC(newSignerPolicyResponse(), fixedHMACSigningKey("key", sigre.AlgorithmHMACSHA512, nil), nil)
	assertPackageError(t, err, sigre.ErrMissingSharedSecret)
}

func TestCavageSignerRejectsInvalidKeyID(t *testing.T) {
	signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
	privateKey := fixedRSAPrivateKey(t)
	for _, path := range []struct {
		name string
		sign func(string) (http.Header, error)
	}{
		{name: "SignRequest", sign: func(keyID string) (http.Header, error) {
			req := newSignerPolicyRequest(t)
			err := signer.SignRequest(req, fixedSigningKey(keyID, sigre.AlgorithmRSAPKCS1v15SHA512, privateKey), sigre.CavageSignaturePlacementSignature, nil)
			return req.Header, err
		}},
		{name: "SignResponse", sign: func(keyID string) (http.Header, error) {
			res := newSignerPolicyResponse()
			err := signer.SignResponse(res, fixedSigningKey(keyID, sigre.AlgorithmRSAPKCS1v15SHA512, privateKey), nil)
			return res.Header, err
		}},
		{name: "SignRequestWithHMAC", sign: func(keyID string) (http.Header, error) {
			req := newSignerPolicyRequest(t)
			err := signer.SignRequestWithHMAC(req, fixedHMACSigningKey(keyID, sigre.AlgorithmHMACSHA512, []byte(testHMACSecret)), sigre.CavageSignaturePlacementSignature, nil)
			return req.Header, err
		}},
		{name: "SignResponseWithHMAC", sign: func(keyID string) (http.Header, error) {
			res := newSignerPolicyResponse()
			err := signer.SignResponseWithHMAC(res, fixedHMACSigningKey(keyID, sigre.AlgorithmHMACSHA512, []byte(testHMACSecret)), nil)
			return res.Header, err
		}},
	} {
		for _, test := range []struct{ name, keyID string }{
			{name: "empty"},
			{name: "LF", keyID: "unsafe\nkey"},
			{name: "CR", keyID: "unsafe\rkey"},
			{name: "NUL", keyID: "unsafe\x00key"},
			{name: "DEL", keyID: "unsafe\x7fkey"},
		} {
			t.Run(path.name+"/"+test.name, func(t *testing.T) {
				header, err := path.sign(test.keyID)
				assertPackageError(t, err, sigre.ErrInvalidKeyMetadata)
				if header.Get(sigre.HeaderSignature) != "" || header.Get(sigre.HeaderAuthorization) != "" {
					t.Fatal("signer wrote a signature after rejecting KeyID")
				}
			})
		}
	}
}

func TestCavageSignerProducesVerifiableCompatibilitySignatures(t *testing.T) {
	rsaKey := fixedRSAPrivateKey(t)
	edKey := fixedEd25519PrivateKey(t)
	for _, test := range []struct {
		name              string
		algorithm         sigre.AlgorithmID
		label             string
		privateKey        crypto.PrivateKey
		publicKey         crypto.PublicKey
		response          bool
		rootPath          bool
		additionalAllowed []sigre.AlgorithmID
	}{
		{name: "request Legacy RSA SHA256 with root path", algorithm: sigre.AlgorithmRSAPKCS1v15SHA256, label: "rsa-sha256", privateKey: rsaKey, publicKey: &rsaKey.PublicKey, rootPath: true},
		{name: "request Legacy ECDSA SHA256", algorithm: sigre.AlgorithmECDSAASN1SHA256, label: "ecdsa-sha256", privateKey: fixedECDSAPrivateKey(t), publicKey: fixedECDSAPublicKey(t)},
		{name: "request Legacy HMAC SHA256", algorithm: sigre.AlgorithmHMACSHA256, label: "hmac-sha256"},
		{name: "request extension Ed25519", algorithm: sigre.AlgorithmEd25519, label: "ed25519", privateKey: edKey, publicKey: edKey.Public()},
		{name: "request extension RSA SHA512 with multiple allowed algorithms", algorithm: sigre.AlgorithmRSAPKCS1v15SHA512, label: "rsa-sha512", privateKey: rsaKey, publicKey: &rsaKey.PublicKey, additionalAllowed: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256}},
		{name: "response Legacy RSA SHA256", algorithm: sigre.AlgorithmRSAPKCS1v15SHA256, label: "rsa-sha256", privateKey: rsaKey, publicKey: &rsaKey.PublicKey, response: true},
		{name: "response extension RSA SHA512", algorithm: sigre.AlgorithmRSAPKCS1v15SHA512, label: "rsa-sha512", privateKey: rsaKey, publicKey: &rsaKey.PublicKey, response: true},
		{name: "response Legacy HMAC SHA256", algorithm: sigre.AlgorithmHMACSHA256, label: "hmac-sha256", response: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			opts := &sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{ExactHeaders: []string{"date", "digest"}}}
			verification := &sigre.CavageVerificationOptions{
				AllowedAlgorithms: append([]sigre.AlgorithmID{test.algorithm}, test.additionalAllowed...),
				Compatibility:     &sigre.CavageVerificationCompatibility{},
			}
			if test.label == "rsa-sha512" || test.label == "ed25519" {
				opts.Compatibility.Extension = &sigre.CavageExtensionAlgorithm{Label: test.label, Algorithm: test.algorithm}
				verification.Compatibility.ExtensionAlgorithms = map[string]sigre.AlgorithmID{test.label: test.algorithm}
			} else {
				opts.Compatibility.AlgorithmField = sigre.CavageAlgorithmFieldLegacy
				verification.Compatibility.AllowedLegacyAlgorithms = []sigre.AlgorithmID{test.algorithm}
			}
			signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
			key := fixedSigningKey("compatibility-key", test.algorithm, test.privateKey)
			hmacKey := fixedHMACSigningKey("compatibility-key", test.algorithm, []byte(testHMACSecret))
			var verifier *sigre.CavageVerifier
			var signature *sigre.CavageSignature
			var err error
			var header http.Header
			if test.response {
				res := newSignerPolicyResponse()
				if test.algorithm == sigre.AlgorithmHMACSHA256 {
					err = signer.SignResponseWithHMAC(res, hmacKey, opts)
				} else {
					err = signer.SignResponse(res, key, opts)
				}
				if err != nil {
					t.Fatalf("response signing failed: %v", err)
				}
				verifier, signature = parseSignerPolicyResponse(t, res, testFixedTime, verification)
				header = res.Header
			} else {
				opts.Compatibility.ExactHeaders = []string{sigre.CavageRequestTarget, "host", "date", "digest"}
				req := newSignerPolicyRequest(t)
				if test.rootPath {
					req.URL.Path = "/"
					req.URL.RawQuery = ""
					req.RequestURI = req.URL.RequestURI()
				}
				if test.algorithm == sigre.AlgorithmHMACSHA256 {
					err = signer.SignRequestWithHMAC(req, hmacKey, sigre.CavageSignaturePlacementSignature, opts)
				} else {
					err = signer.SignRequest(req, key, sigre.CavageSignaturePlacementSignature, opts)
				}
				if err != nil {
					t.Fatalf("request signing failed: %v", err)
				}
				verifier, signature = parseSignerPolicyRequest(t, req, testFixedTime, verification)
				header = req.Header
			}
			if got, _ := signerPolicyParameter(t, header.Get(sigre.HeaderSignature), "algorithm"); got != test.label {
				t.Fatalf("algorithm = %q, want %q", got, test.label)
			}
			if got := signature.KeyID(); got != key.Metadata.KeyID {
				t.Fatalf("KeyID() = %q, want %q", got, key.Metadata.KeyID)
			}
			if test.algorithm == sigre.AlgorithmHMACSHA256 {
				err = verifier.VerifyHMAC(signature, fixedHMACVerificationKey(hmacKey.Metadata.KeyID, test.algorithm, hmacKey.Secret))
			} else {
				err = verifier.Verify(signature, fixedPublicVerificationKey(key.Metadata.KeyID, test.algorithm, test.publicKey))
			}
			if err != nil {
				t.Fatalf("verification failed: %v", err)
			}
		})
	}
}
