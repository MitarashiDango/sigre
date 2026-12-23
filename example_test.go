package sigre_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"time"

	"github.com/MitarashiDango/sigre"
)

func exampleEd25519Key() (ed25519.PublicKey, ed25519.PrivateKey) {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	return privateKey.Public().(ed25519.PublicKey), privateKey
}

func exampleEd25519ServerKey() (ed25519.PublicKey, ed25519.PrivateKey) {
	privateKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{1}, ed25519.SeedSize))
	return privateKey.Public().(ed25519.PublicKey), privateKey
}

// exampleNow returns the time at which the Go Playground starts its clock, so
// examples that verify with the default clock also run there.
func exampleNow() time.Time {
	return time.Unix(1_257_894_000, 0)
}

func ExampleCavageSigner_SignRequest() {
	_, privateKey := exampleEd25519Key()
	req, err := http.NewRequest(http.MethodPost, "https://example.test/inbox?view=full", nil)
	if err != nil {
		panic(err)
	}

	signer := sigre.NewCavageSigner()
	signer.Now = exampleNow
	err = signer.SignRequest(
		req,
		sigre.SigningKey{
			Metadata: sigre.TrustedKeyMetadata{
				KeyID:     "https://example.test/actor#main-key",
				Algorithm: sigre.AlgorithmEd25519,
			},
			PrivateKey: privateKey,
		},
		sigre.CavageSignaturePlacementSignature,
		nil,
	)
	if err != nil {
		panic(err)
	}

	fmt.Println(req.Header.Get(sigre.HeaderSignature))
	// Output:
	// keyId="https://example.test/actor#main-key",signature="i10MkO3YGd1vdQi4UxRrMCC/zfiMTrdcy62wXuZ2JORNIZq4lEuLvEy302ZCZyiNATjf3OiLmXA1PtEAK8WOCw==",algorithm="hs2019",created=1257894000,headers="(request-target) (created)"
}

// The caller computes the Digest value, because signing never reads the body.
func ExampleCavageSigner_SignRequest_digest() {
	_, privateKey := exampleEd25519Key()
	body := `{"type":"Follow"}`
	req, err := http.NewRequest(http.MethodPost, "https://example.test/inbox", strings.NewReader(body))
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256([]byte(body))
	req.Header.Set("Digest", "SHA-256="+base64.StdEncoding.EncodeToString(sum[:]))

	signer := sigre.NewCavageSigner()
	signer.Now = exampleNow
	err = signer.SignRequest(
		req,
		sigre.SigningKey{
			Metadata: sigre.TrustedKeyMetadata{
				KeyID:     "https://example.test/actor#main-key",
				Algorithm: sigre.AlgorithmEd25519,
			},
			PrivateKey: privateKey,
		},
		sigre.CavageSignaturePlacementSignature,
		&sigre.CavageSigningOptions{
			AdditionalHeaders: []string{"digest", sigre.CavageExpires},
			ExpiresAfter:      5 * time.Minute,
		},
	)
	if err != nil {
		panic(err)
	}

	fmt.Println(req.Header.Get("Digest"))
	fmt.Println(req.Header.Get(sigre.HeaderSignature))
	// Output:
	// SHA-256=GYwYnH3BiO6aICFt0ThC5bUIJ4byvqdpWtR8m5fNkww=
	// keyId="https://example.test/actor#main-key",signature="YodAai3ZrJBRgHdYo4LTIFtyh9qvnZOH4HJSVWYj0bjg3XoSPDmXHFAU3LqVSZGZj+LXT80eP9pgmCKDypj7DQ==",algorithm="hs2019",created=1257894000,expires=1257894300,headers="(request-target) (created) digest (expires)"
}

// Some peers expect the deprecated rsa-sha256 label. That label cannot sign
// (created), so this example signs the Date field instead.
func ExampleCavageSigner_SignRequest_compatibility() {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	metadata := sigre.TrustedKeyMetadata{
		KeyID:     "https://social.example/actor#main-key",
		Algorithm: sigre.AlgorithmRSAPKCS1v15SHA256,
	}
	req, err := http.NewRequest(http.MethodPost, "https://peer.example/inbox", nil)
	if err != nil {
		panic(err)
	}
	req.Header.Set("Date", exampleNow().UTC().Format(http.TimeFormat))

	err = sigre.NewCavageSigner().SignRequest(
		req,
		sigre.SigningKey{Metadata: metadata, PrivateKey: privateKey},
		sigre.CavageSignaturePlacementSignature,
		&sigre.CavageSigningOptions{
			Compatibility: &sigre.CavageSigningCompatibility{
				AlgorithmField: sigre.CavageAlgorithmFieldLegacy,
				ExactHeaders:   []string{sigre.CavageRequestTarget, "host", "date"},
			},
		},
	)
	if err != nil {
		panic(err)
	}

	// A server sets RequestURI on the requests it receives.
	req.RequestURI = req.URL.RequestURI()
	verifier, err := sigre.NewCavageVerifier(&sigre.CavageVerificationOptions{
		RequiredHeaders:   []string{sigre.CavageRequestTarget, "host", "date"},
		AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256},
		MaxDateAge:        time.Minute,
		Now:               exampleNow,
		Compatibility: &sigre.CavageVerificationCompatibility{
			AllowedLegacyAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256},
		},
	})
	if err != nil {
		panic(err)
	}
	signature, err := verifier.ParseRequest(req)
	if err != nil {
		panic(err)
	}
	err = verifier.Verify(signature, sigre.VerificationKey{Metadata: metadata, PublicKey: &privateKey.PublicKey})
	if err != nil {
		panic(err)
	}

	label, _ := signature.AlgorithmLabel()
	fmt.Println("algorithm:", label)
	fmt.Println("signed headers:", signature.SignedHeaders())
	// Output:
	// algorithm: rsa-sha256
	// signed headers: [(request-target) host date]
}

// Some Fediverse implementations send hs2019 for RSA PKCS #1 v1.5 with SHA-256.
// Both sides must enable that interpretation explicitly.
func ExampleCavageSigner_SignRequest_hs2019WithSHA256() {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	metadata := sigre.TrustedKeyMetadata{
		KeyID:     "https://social.example/actor#main-key",
		Algorithm: sigre.AlgorithmRSAPKCS1v15SHA256,
	}
	req, err := http.NewRequest(http.MethodPost, "https://peer.example/inbox", nil)
	if err != nil {
		panic(err)
	}

	signer := sigre.NewCavageSigner()
	signer.Now = exampleNow
	err = signer.SignRequest(
		req,
		sigre.SigningKey{Metadata: metadata, PrivateKey: privateKey},
		sigre.CavageSignaturePlacementSignature,
		&sigre.CavageSigningOptions{
			Compatibility: &sigre.CavageSigningCompatibility{
				AlgorithmField: sigre.CavageAlgorithmFieldHS2019WithSHA256,
			},
		},
	)
	if err != nil {
		panic(err)
	}

	// A server sets RequestURI on the requests it receives.
	req.RequestURI = req.URL.RequestURI()
	verifier, err := sigre.NewCavageVerifier(&sigre.CavageVerificationOptions{
		RequiredHeaders:   []string{sigre.CavageRequestTarget},
		AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256},
		Now:               exampleNow,
		Compatibility: &sigre.CavageVerificationCompatibility{
			AllowHS2019WithSHA256: true,
		},
	})
	if err != nil {
		panic(err)
	}
	signature, err := verifier.ParseRequest(req)
	if err != nil {
		panic(err)
	}
	err = verifier.Verify(signature, sigre.VerificationKey{Metadata: metadata, PublicKey: &privateKey.PublicKey})
	if err != nil {
		panic(err)
	}

	label, _ := signature.AlgorithmLabel()
	fmt.Println("algorithm:", label)
	fmt.Println("signed headers:", signature.SignedHeaders())
	// Output:
	// algorithm: hs2019
	// signed headers: [(request-target) (created)]
}

func ExampleCavageSigner_SignRequestWithHMAC() {
	req, err := http.NewRequest(http.MethodGet, "https://example.test/resource?a=1", nil)
	if err != nil {
		panic(err)
	}

	signer := sigre.NewCavageSigner()
	signer.Now = exampleNow
	err = signer.SignRequestWithHMAC(
		req,
		sigre.HMACSigningKey{
			Metadata: sigre.TrustedKeyMetadata{KeyID: "client-1", Algorithm: sigre.AlgorithmHMACSHA512},
			Secret:   []byte("example-secret-do-not-use-in-production"),
		},
		sigre.CavageSignaturePlacementAuthorization,
		nil,
	)
	if err != nil {
		panic(err)
	}

	fmt.Println(req.Header.Get(sigre.HeaderAuthorization))
	// Output:
	// Signature keyId="client-1",signature="JHVkICFxmWheECYmx91SEygWCLzD0zYykS4s+W2RCx4gVRjnlXw93+yYEs2J0O+NuRCfxNRemehOqpy1zCsy7Q==",algorithm="hs2019",created=1257894000,headers="(request-target) (created)"
}

// A handler can sign its response by passing the ResponseWriter's Header map
// before writing the status code or body.
//
// Responses need a key that is not trusted for requests. A signature does not
// state which kind of message it belongs to, so this one would also be valid for
// a request with the same method, path, query, and Content-Type.
func ExampleCavageSigner_SignResponse() {
	_, privateKey := exampleEd25519ServerKey()
	signer := sigre.NewCavageSigner()
	signer.Now = exampleNow

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		err := signer.SignResponse(
			&http.Response{Request: r, Header: w.Header()},
			sigre.SigningKey{
				Metadata: sigre.TrustedKeyMetadata{
					KeyID:     "https://example.test/server#main-key",
					Algorithm: sigre.AlgorithmEd25519,
				},
				PrivateKey: privateKey,
			},
			&sigre.CavageSigningOptions{
				AdditionalHeaders: []string{sigre.CavageRequestTarget, "content-type"},
			},
		)
		if err != nil {
			http.Error(w, "signing failed", http.StatusInternalServerError)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true}`)
	})

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/resource?a=1", nil))
	fmt.Println(recorder.Result().Header.Get(sigre.HeaderSignature))
	// Output:
	// keyId="https://example.test/server#main-key",signature="X6giOtDBKM3dNWHnzx7zx/B6sAdLaiun9WOCpKgzuq9Ct3kJ9kYXPOTWr0Pxv78IaMCg4MGv1OeW7dEbK+TmDQ==",algorithm="hs2019",created=1257894000,headers="(created) (request-target) content-type"
}

// RequiredHeaders rejects a signature that does not cover the method and path.
// Without it, the verifier accepts a signature that covers only (created), such
// as one copied from a signed response.
func ExampleCavageVerifier_Verify() {
	publicKey, _ := exampleEd25519Key()
	// httptest.NewRequest returns a request in the form that a server receives.
	req := httptest.NewRequest(http.MethodPost, "/inbox?view=full", nil)
	req.Header.Set(sigre.HeaderSignature, `keyId="https://example.test/actor#main-key",signature="i10MkO3YGd1vdQi4UxRrMCC/zfiMTrdcy62wXuZ2JORNIZq4lEuLvEy302ZCZyiNATjf3OiLmXA1PtEAK8WOCw==",algorithm="hs2019",created=1257894000,headers="(request-target) (created)"`)

	verifier, err := sigre.NewCavageVerifier(&sigre.CavageVerificationOptions{
		RequiredHeaders: []string{sigre.CavageRequestTarget},
	})
	if err != nil {
		panic(err)
	}
	signature, err := verifier.ParseRequest(req)
	if err != nil {
		panic(err)
	}
	// keyId is attacker-controlled input. A resolver that fetches keys over the
	// network must follow the constraints in the package documentation.
	trustedKeys := map[string]sigre.VerificationKey{
		"https://example.test/actor#main-key": {
			Metadata: sigre.TrustedKeyMetadata{
				KeyID:     "https://example.test/actor#main-key",
				Algorithm: sigre.AlgorithmEd25519,
			},
			PublicKey: publicKey,
		},
	}
	verificationKey, ok := trustedKeys[signature.KeyID()]
	if !ok {
		panic("keyId did not resolve to a trusted key")
	}
	if err := verifier.Verify(signature, verificationKey); err != nil {
		panic(err)
	}

	fmt.Println("verified:", signature.KeyID())
	// Output:
	// verified: https://example.test/actor#main-key
}

// The caller compares Digest with the body, because verification never reads the
// body. RequiredHeaders rejects a request whose signature does not cover Digest.
func ExampleCavageVerifier_Verify_digest() {
	publicKey, _ := exampleEd25519Key()
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/inbox", strings.NewReader(`{"type":"Follow"}`))
	req.Header.Set("Digest", "SHA-256=GYwYnH3BiO6aICFt0ThC5bUIJ4byvqdpWtR8m5fNkww=")
	req.Header.Set(sigre.HeaderSignature, `keyId="https://example.test/actor#main-key",signature="YodAai3ZrJBRgHdYo4LTIFtyh9qvnZOH4HJSVWYj0bjg3XoSPDmXHFAU3LqVSZGZj+LXT80eP9pgmCKDypj7DQ==",algorithm="hs2019",created=1257894000,expires=1257894300,headers="(request-target) (created) digest (expires)"`)

	verifier, err := sigre.NewCavageVerifier(&sigre.CavageVerificationOptions{
		RequiredHeaders: []string{sigre.CavageRequestTarget, "digest"},
		MaxSignatureAge: 5 * time.Minute,
		Now:             func() time.Time { return exampleNow().Add(time.Minute) },
	})
	if err != nil {
		panic(err)
	}
	signature, err := verifier.ParseRequest(req)
	if err != nil {
		panic(err)
	}
	err = verifier.Verify(signature, sigre.VerificationKey{
		Metadata: sigre.TrustedKeyMetadata{
			KeyID:     "https://example.test/actor#main-key",
			Algorithm: sigre.AlgorithmEd25519,
		},
		PublicKey: publicKey,
	})
	if err != nil {
		panic(err)
	}

	// The body is not verified yet, so limit how much of it is read.
	body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, 1<<20))
	if err != nil {
		panic(err)
	}
	sum := sha256.Sum256(body)
	if req.Header.Get("Digest") != "SHA-256="+base64.StdEncoding.EncodeToString(sum[:]) {
		panic("Digest does not match the body")
	}
	// Later handlers can read the body again.
	req.Body = io.NopCloser(bytes.NewReader(body))

	fmt.Printf("verified body: %s\n", body)
	// Output:
	// verified body: {"type":"Follow"}
}

func ExampleCavageVerifier_VerifyHMAC() {
	req := httptest.NewRequest(http.MethodGet, "/resource?a=1", nil)
	req.Header.Set(sigre.HeaderAuthorization, `Signature keyId="client-1",signature="JHVkICFxmWheECYmx91SEygWCLzD0zYykS4s+W2RCx4gVRjnlXw93+yYEs2J0O+NuRCfxNRemehOqpy1zCsy7Q==",algorithm="hs2019",created=1257894000,headers="(request-target) (created)"`)

	verifier, err := sigre.NewCavageVerifier(&sigre.CavageVerificationOptions{
		RequestSignatureSource: sigre.CavageRequestSignatureSourceAuthorization,
		RequiredHeaders:        []string{sigre.CavageRequestTarget},
	})
	if err != nil {
		panic(err)
	}
	signature, err := verifier.ParseRequest(req)
	if err != nil {
		panic(err)
	}
	err = verifier.VerifyHMAC(signature, sigre.HMACVerificationKey{
		Metadata: sigre.TrustedKeyMetadata{KeyID: "client-1", Algorithm: sigre.AlgorithmHMACSHA512},
		Secret:   []byte("example-secret-do-not-use-in-production"),
	})
	if err != nil {
		panic(err)
	}

	fmt.Println("verified:", signature.KeyID())
	// Output:
	// verified: client-1
}

func ExampleCavageVerifier_ParseResponse() {
	publicKey, _ := exampleEd25519ServerKey()
	req, err := http.NewRequest(http.MethodGet, "https://example.test/resource?a=1", nil)
	if err != nil {
		panic(err)
	}
	// The standard http.Transport sets Request on the responses it returns.
	res := &http.Response{Request: req, Header: make(http.Header)}
	res.Header.Set("Content-Type", "application/json")
	res.Header.Set(sigre.HeaderSignature, `keyId="https://example.test/server#main-key",signature="X6giOtDBKM3dNWHnzx7zx/B6sAdLaiun9WOCpKgzuq9Ct3kJ9kYXPOTWr0Pxv78IaMCg4MGv1OeW7dEbK+TmDQ==",algorithm="hs2019",created=1257894000,headers="(created) (request-target) content-type"`)

	verifier, err := sigre.NewCavageVerifier(&sigre.CavageVerificationOptions{
		RequiredHeaders: []string{sigre.CavageRequestTarget, "content-type"},
	})
	if err != nil {
		panic(err)
	}
	signature, err := verifier.ParseResponse(res)
	if err != nil {
		panic(err)
	}
	err = verifier.Verify(signature, sigre.VerificationKey{
		Metadata: sigre.TrustedKeyMetadata{
			KeyID:     "https://example.test/server#main-key",
			Algorithm: sigre.AlgorithmEd25519,
		},
		PublicKey: publicKey,
	})
	if err != nil {
		panic(err)
	}

	fmt.Println("verified:", signature.KeyID())
	// Output:
	// verified: https://example.test/server#main-key
}

func ExampleError() {
	req, err := http.NewRequest(http.MethodGet, "https://example.test/unsigned", nil)
	if err != nil {
		panic(err)
	}
	verifier, err := sigre.NewCavageVerifier(nil)
	if err != nil {
		panic(err)
	}
	_, err = verifier.ParseRequest(req)

	var packageError *sigre.Error
	fmt.Println("missing signature:", errors.Is(err, sigre.ErrMissingSignature))
	fmt.Println("package error:", errors.As(err, &packageError))
	// Output:
	// missing signature: true
	// package error: true
}
