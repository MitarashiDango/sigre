package sigre_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/MitarashiDango/sigre"
)

const verifierPolicyKeyID = "policy-key"

func rawVerifierPolicyRequest(parameters string) *http.Request {
	return &http.Request{
		Method:     http.MethodPost,
		RequestURI: "/policy?fixed=1",
		URL:        &url.URL{Path: "/policy", RawQuery: "fixed=1"},
		Host:       "example.test",
		Header: http.Header{
			"Signature": {parameters},
			"X-Test":    {"test value"},
			"Date":      {time.Unix(100, 0).UTC().Format(http.TimeFormat)},
		},
	}
}

func verifierPolicyParameters(algorithm, headers, times string) string {
	value := `keyId="` + verifierPolicyKeyID + `",signature="c2ln"`
	if algorithm != "" {
		value += `,algorithm="` + algorithm + `"`
	}
	if headers != "" {
		value += `,headers="` + headers + `"`
	}
	return value + times
}

func parseVerifierPolicyRequest(req *http.Request, opts *sigre.CavageVerificationOptions) (*sigre.CavageVerifier, *sigre.CavageSignature, error) {
	verifier, err := sigre.NewCavageVerifier(opts)
	if err != nil {
		return nil, nil, err
	}
	signature, err := verifier.ParseRequest(req)
	return verifier, signature, err
}

func TestNewCavageVerifierRejectsInvalidOptions(t *testing.T) {
	invalid := []struct {
		name    string
		options *sigre.CavageVerificationOptions
	}{
		{name: "unknown request signature source", options: &sigre.CavageVerificationOptions{RequestSignatureSource: 255}},
		{name: "request signature source after the last defined value", options: &sigre.CavageVerificationOptions{RequestSignatureSource: sigre.CavageRequestSignatureSourceSignatureOrAuthorization + 1}},
		{name: "required header is empty", options: &sigre.CavageVerificationOptions{RequiredHeaders: []string{""}}},
		{name: "required header contains a space", options: &sigre.CavageVerificationOptions{RequiredHeaders: []string{"bad field"}}},
		{name: "required header contains non-ASCII Kelvin sign", options: &sigre.CavageVerificationOptions{RequiredHeaders: []string{"\u212A-foo"}}},
		{name: "required pseudo-header contains non-ASCII dotted I", options: &sigre.CavageVerificationOptions{RequiredHeaders: []string{"(exp\u0130res)"}}},
		{name: "unsupported allowed algorithm", options: &sigre.CavageVerificationOptions{AllowedAlgorithms: []sigre.AlgorithmID{0}}},
		{name: "negative maximum signature age", options: &sigre.CavageVerificationOptions{MaxSignatureAge: -time.Nanosecond}},
		{name: "negative maximum Date age", options: &sigre.CavageVerificationOptions{MaxDateAge: -time.Nanosecond}},
		{name: "negative created future skew", options: &sigre.CavageVerificationOptions{Compatibility: &sigre.CavageVerificationCompatibility{AllowedCreatedFutureSkew: -time.Nanosecond}}},
		{name: "negative expired skew", options: &sigre.CavageVerificationOptions{Compatibility: &sigre.CavageVerificationCompatibility{AllowedExpiredSkew: -time.Nanosecond}}},
		{name: "non-legacy algorithm in legacy algorithms", options: &sigre.CavageVerificationOptions{Compatibility: &sigre.CavageVerificationCompatibility{AllowedLegacyAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmEd25519}}}},
		{name: "empty extension label", options: &sigre.CavageVerificationOptions{Compatibility: &sigre.CavageVerificationCompatibility{ExtensionAlgorithms: map[string]sigre.AlgorithmID{"": sigre.AlgorithmEd25519}}}},
		{name: "reserved hs2019 extension label", options: &sigre.CavageVerificationOptions{Compatibility: &sigre.CavageVerificationCompatibility{ExtensionAlgorithms: map[string]sigre.AlgorithmID{"hs2019": sigre.AlgorithmEd25519}}}},
		{name: "reserved rsa-sha1 extension label", options: &sigre.CavageVerificationOptions{Compatibility: &sigre.CavageVerificationCompatibility{ExtensionAlgorithms: map[string]sigre.AlgorithmID{"rsa-sha1": sigre.AlgorithmEd25519}}}},
		{name: "reserved ecdsa-sha256 extension label", options: &sigre.CavageVerificationOptions{Compatibility: &sigre.CavageVerificationCompatibility{ExtensionAlgorithms: map[string]sigre.AlgorithmID{"ecdsa-sha256": sigre.AlgorithmEd25519}}}},
		{name: "legacy algorithm absent from allowed algorithms", options: &sigre.CavageVerificationOptions{Compatibility: &sigre.CavageVerificationCompatibility{AllowedLegacyAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256}}}},
		{name: "extension algorithm absent from allowed algorithms", options: &sigre.CavageVerificationOptions{AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmEd25519}, Compatibility: &sigre.CavageVerificationCompatibility{ExtensionAlgorithms: map[string]sigre.AlgorithmID{"vendor-rsa512": sigre.AlgorithmRSAPKCS1v15SHA512}}}},
		{name: "hs2019 SHA-256 exception without an allowed SHA-256 algorithm", options: &sigre.CavageVerificationOptions{Compatibility: &sigre.CavageVerificationCompatibility{AllowHS2019WithSHA256: true}}},
	}
	for i, test := range invalid {
		t.Run(test.name, func(t *testing.T) {
			if _, err := sigre.NewCavageVerifier(test.options); err == nil {
				t.Fatalf("invalid options case %d succeeded", i)
			} else {
				assertPackageError(t, err, sigre.ErrInvalidVerificationOptions)
			}
		})
	}
}

func TestNewCavageVerifierCopiesOptions(t *testing.T) {
	nowCalls := 0
	compatibility := &sigre.CavageVerificationCompatibility{
		AllowedCreatedFutureSkew: time.Second,
		AllowedLegacyAlgorithms:  []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256},
		ExtensionAlgorithms:      map[string]sigre.AlgorithmID{"vendor-rsa512": sigre.AlgorithmRSAPKCS1v15SHA512},
	}
	required := []string{"x-test"}
	allowed := []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA512, sigre.AlgorithmRSAPKCS1v15SHA256}
	options := &sigre.CavageVerificationOptions{
		RequiredHeaders:   required,
		AllowedAlgorithms: allowed,
		Now: func() time.Time {
			nowCalls++
			return time.Unix(100, 0)
		},
		Compatibility: compatibility,
	}
	verifier, err := sigre.NewCavageVerifier(options)
	if err != nil {
		t.Fatalf("NewCavageVerifier() failed: %v", err)
	}

	options.RequestSignatureSource = sigre.CavageRequestSignatureSourceAuthorization
	required[0] = "missing"
	allowed[0] = sigre.AlgorithmRSAPKCS1v15SHA256
	compatibility.AllowedLegacyAlgorithms[0] = sigre.AlgorithmHMACSHA256
	compatibility.ExtensionAlgorithms["vendor-rsa512"] = sigre.AlgorithmECDSAASN1SHA512
	compatibility.AllowedCreatedFutureSkew = -time.Second

	req := rawVerifierPolicyRequest(verifierPolicyParameters("vendor-rsa512", "x-test", ""))
	signature, err := verifier.ParseRequest(req)
	if err != nil {
		t.Fatalf("mutating options changed verifier behavior: %v", err)
	}
	if nowCalls != 0 {
		t.Fatalf("time-independent parse called Now %d times", nowCalls)
	}
	rsaPublicKey := fixedRSAPublicKey(t)
	err = verifier.Verify(signature, fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmRSAPKCS1v15SHA512, rsaPublicKey))
	assertPackageError(t, err, sigre.ErrVerification)

	future := rawVerifierPolicyRequest(verifierPolicyParameters("hs2019", "(created) x-test", ",created=101"))
	if _, err := verifier.ParseRequest(future); err != nil {
		t.Fatalf("mutating Compatibility changed copied future skew: %v", err)
	}
	if nowCalls != 1 {
		t.Fatalf("time comparison called Now %d times, want 1", nowCalls)
	}
	legacy := rawVerifierPolicyRequest(verifierPolicyParameters("rsa-sha256", "x-test", ""))
	if _, err := verifier.ParseRequest(legacy); err != nil {
		t.Fatalf("mutating AllowedLegacyAlgorithms changed verifier behavior: %v", err)
	}
}

func TestCavageVerifierPreservesParsedSignaturesAfterMessageMutation(t *testing.T) {
	secret := []byte(testHMACSecret)
	now := time.Unix(100, 0).UTC()
	req := newTestRequest(t, http.MethodPost, "https://example.test/original?x=%2F", "")
	req.Host = "example.test"
	req.Header.Set("X-Test", "original")
	signer := &sigre.CavageSigner{Now: func() time.Time { return now }}
	if err := signer.SignRequestWithHMAC(
		req,
		fixedHMACSigningKey(verifierPolicyKeyID, sigre.AlgorithmHMACSHA512, secret),
		sigre.CavageSignaturePlacementSignature,
		&sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{
			ExactHeaders: []string{sigre.CavageRequestTarget, "host", "x-test"},
		}},
	); err != nil {
		t.Fatalf("signing failed: %v", err)
	}
	req.RequestURI = req.URL.RequestURI()
	originalMethod := req.Method
	originalRequestURI := req.RequestURI
	originalHost := req.Host
	originalURL := *req.URL
	originalHeader := req.Header.Clone()
	verifier, signature, err := parseVerifierPolicyRequest(req, nil)
	if err != nil {
		t.Fatalf("ParseRequest() failed: %v", err)
	}
	if req.Method != originalMethod || req.RequestURI != originalRequestURI || req.Host != originalHost || *req.URL != originalURL || !equalHTTPHeader(req.Header, originalHeader) {
		t.Fatal("ParseRequest() modified the request")
	}

	firstHeaders := signature.SignedHeaders()
	firstHeaders[0] = "changed"
	if slices.Equal(firstHeaders, signature.SignedHeaders()) {
		t.Fatal("SignedHeaders returned verifier-owned storage")
	}
	req.Method = http.MethodDelete
	req.RequestURI = "/changed"
	req.Host = "changed.example"
	req.URL.Path = "/changed-url"
	req.URL.RawQuery = "changed=true"
	req.Header.Set("X-Test", "changed")
	req.Header.Set(sigre.HeaderSignature, "malformed")
	if err := verifier.VerifyHMAC(signature, fixedHMACVerificationKey(verifierPolicyKeyID, sigre.AlgorithmHMACSHA512, secret)); err != nil {
		t.Fatalf("request mutation changed verification result: %v", err)
	}

	response := &http.Response{
		Request: &http.Request{Method: http.MethodGet, RequestURI: "/response?fixed=1", Host: "example.test", URL: &url.URL{Path: "/response", RawQuery: "fixed=1"}},
		Header:  make(http.Header),
	}
	response.Header.Set("X-Test", "response")
	response.Header.Set("Host", "response.example")
	if err := signer.SignResponseWithHMAC(
		response,
		fixedHMACSigningKey(verifierPolicyKeyID, sigre.AlgorithmHMACSHA512, secret),
		&sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{ExactHeaders: []string{sigre.CavageRequestTarget, "host", "x-test"}}},
	); err != nil {
		t.Fatalf("response signing failed: %v", err)
	}
	responseVerifier, err := sigre.NewCavageVerifier(nil)
	if err != nil {
		t.Fatalf("NewCavageVerifier() failed: %v", err)
	}
	responseSignature, err := responseVerifier.ParseResponse(response)
	if err != nil {
		t.Fatalf("ParseResponse() failed: %v", err)
	}
	response.Header.Set("X-Test", "changed")
	response.Header.Set("Host", "changed-response.example")
	response.Request.Method = http.MethodDelete
	response.Request.RequestURI = "/changed"
	response.Request.Host = "changed.example"
	response.Request.URL.Path = "/changed-url"
	response.Request.URL.RawQuery = "changed=true"
	if err := responseVerifier.VerifyHMAC(responseSignature, fixedHMACVerificationKey(verifierPolicyKeyID, sigre.AlgorithmHMACSHA512, secret)); err != nil {
		t.Fatalf("response mutation changed verification result: %v", err)
	}
}

func equalHTTPHeader(left, right http.Header) bool {
	if len(left) != len(right) {
		return false
	}
	for name, values := range left {
		if !slices.Equal(values, right[name]) {
			return false
		}
	}
	return true
}

func TestCavageSignatureReturnsParsedParameterValues(t *testing.T) {
	nowCalls := 0
	params := verifierPolicyParameters("hs2019", "(created) (expires) x-test", ",created=100,expires=101.5")
	verifier, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{
		Now: func() time.Time {
			nowCalls++
			return time.Unix(100, 0)
		},
	})
	if err != nil {
		t.Fatalf("ParseRequest() failed: %v", err)
	}
	_ = verifier
	if nowCalls != 1 {
		t.Fatalf("Now calls = %d, want 1", nowCalls)
	}
	if signature.KeyID() != verifierPolicyKeyID || signature.Placement() != sigre.CavageSignaturePlacementSignature {
		t.Fatalf("unexpected KeyID/Placement: %q/%d", signature.KeyID(), signature.Placement())
	}
	if label, ok := signature.AlgorithmLabel(); !ok || label != "hs2019" {
		t.Fatalf("AlgorithmLabel() = %q/%t", label, ok)
	}
	if created, ok := signature.Created(); !ok || !created.Equal(time.Unix(100, 0)) {
		t.Fatalf("Created() = %v/%t", created, ok)
	}
	if expires, ok := signature.Expires(); !ok || !expires.Equal(time.Unix(101, 500_000_000)) {
		t.Fatalf("Expires() = %v/%t", expires, ok)
	}
	if !signature.HeadersExplicit() || !slices.Equal(signature.SignedHeaders(), []string{sigre.CavageCreated, sigre.CavageExpires, "x-test"}) {
		t.Fatalf("unexpected signed headers: explicit=%t headers=%q", signature.HeadersExplicit(), signature.SignedHeaders())
	}

	omitted := rawVerifierPolicyRequest(verifierPolicyParameters("", "", ",created=100"))
	_, omittedSignature, err := parseVerifierPolicyRequest(omitted, &sigre.CavageVerificationOptions{Now: func() time.Time { return time.Unix(100, 0) }})
	if err != nil {
		t.Fatalf("omitted parameters failed: %v", err)
	}
	if _, ok := omittedSignature.AlgorithmLabel(); ok || omittedSignature.HeadersExplicit() || !slices.Equal(omittedSignature.SignedHeaders(), []string{sigre.CavageCreated}) {
		t.Fatalf("omitted accessor state is incorrect")
	}
	if _, ok := omittedSignature.Expires(); ok {
		t.Fatal("Expires() ok = true for a signature without expires")
	}

	withoutCreated := rawVerifierPolicyRequest(verifierPolicyParameters("hs2019", "x-test", ",expires=101"))
	_, withoutCreatedSignature, err := parseVerifierPolicyRequest(withoutCreated, &sigre.CavageVerificationOptions{Now: func() time.Time { return time.Unix(100, 0) }})
	if err != nil {
		t.Fatalf("signature without created failed: %v", err)
	}
	if _, ok := withoutCreatedSignature.Created(); ok {
		t.Fatal("Created() ok = true for a signature without created")
	}
}

func TestCavageVerifierParseRequestEnforcesHeaderRequirements(t *testing.T) {
	tests := []struct {
		name string
		opts *sigre.CavageVerificationOptions
	}{
		{name: "RequiredHeaders", opts: &sigre.CavageVerificationOptions{RequiredHeaders: []string{"digest"}}},
		{name: "RequireExplicitHeaders", opts: &sigre.CavageVerificationOptions{RequireExplicitHeaders: true}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			params := verifierPolicyParameters("", "", ",created=100")
			req := rawVerifierPolicyRequest(params)
			test.opts.Now = func() time.Time { return time.Unix(100, 0) }
			_, _, err := parseVerifierPolicyRequest(req, test.opts)
			assertPackageError(t, err, sigre.ErrRequiredHeaderMissing)
		})
	}
}

func TestCavageVerifierAcceptsExplicitHeadersWithRequireExplicitHeaders(t *testing.T) {
	params := verifierPolicyParameters("", "x-test", "")
	_, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{RequireExplicitHeaders: true})
	if err != nil {
		t.Fatalf("ParseRequest() failed: %v", err)
	}
	if !signature.HeadersExplicit() {
		t.Fatal("HeadersExplicit() = false, want true")
	}
}

func TestCavageVerifierRejectsMissingSignedHeader(t *testing.T) {
	req := rawVerifierPolicyRequest(verifierPolicyParameters("hs2019", "x-missing", ""))
	_, _, err := parseVerifierPolicyRequest(req, nil)
	assertPackageError(t, err, sigre.ErrSignedHeaderMissing)
}

func TestCavageVerifierRejectsInvalidTimestamps(t *testing.T) {
	createdInvalid := []string{
		"", "+1", "1.0", "1e3", "--1", "9223372036854775808", "-9223372036854775809",
		"9223371974719179008", "9223372036854775807",
	}
	for _, value := range createdInvalid {
		t.Run("created/"+value, func(t *testing.T) {
			params := verifierPolicyParameters("hs2019", "x-test", ",created="+value)
			if value == "" {
				params = verifierPolicyParameters("hs2019", "x-test", `,created=""`)
			}
			nowCalls := 0
			_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{Now: func() time.Time { nowCalls++; return time.Unix(0, 0) }})
			assertPackageError(t, err, sigre.ErrInvalidCreationTime)
			if nowCalls != 0 {
				t.Fatalf("invalid created called Now %d times", nowCalls)
			}
		})
	}

	expiresInvalid := []string{
		"", ".", "+1", ".5", "1.", "1e3", "1.2x000", "1. 000", "1.2\t000", "1.-000", "1.２000",
		"1.1234567891", "1.12345678910", "0.0000000001",
		"9223371974719179008", "9223372036854775807", "9223372036854775807.0000000000",
		"9223372036854775808", "9223372036854775808.0000000000",
		"-9223372036854775808.1", "-9223372036854775808.0000000010",
		"-9223372036854775809.0000000000", "18446744073709551616.0000000000",
	}
	for _, value := range expiresInvalid {
		t.Run("expires/"+value, func(t *testing.T) {
			parameter := `,expires="` + value + `"`
			nowCalls := 0
			params := verifierPolicyParameters("hs2019", "x-test", parameter)
			_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{Now: func() time.Time { nowCalls++; return time.Unix(0, 0) }})
			assertPackageError(t, err, sigre.ErrInvalidExpirationTime)
			if nowCalls != 0 {
				t.Fatalf("invalid expires called Now %d times", nowCalls)
			}
		})
	}
	for _, value := range []string{"1.1234567891", "9223372036854775808"} {
		t.Run("expires/bare/"+value, func(t *testing.T) {
			nowCalls := 0
			params := verifierPolicyParameters("hs2019", "x-test", ",expires="+value)
			_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{Now: func() time.Time { nowCalls++; return time.Unix(0, 0) }})
			assertPackageError(t, err, sigre.ErrInvalidExpirationTime)
			if nowCalls != 0 {
				t.Fatalf("invalid expires called Now %d times", nowCalls)
			}
		})
	}

	extensionOptions := &sigre.CavageVerificationOptions{
		Compatibility: &sigre.CavageVerificationCompatibility{
			ExtensionAlgorithms: map[string]sigre.AlgorithmID{"vendor-ed25519": sigre.AlgorithmEd25519},
		},
	}
	for _, test := range []struct {
		name      string
		algorithm string
		headers   string
		opts      *sigre.CavageVerificationOptions
		wantErr   error
	}{
		{name: "missing signed created", algorithm: "hs2019", headers: "(created) x-test", wantErr: sigre.ErrInvalidCreationTime},
		{name: "missing created with omitted headers", algorithm: "hs2019", wantErr: sigre.ErrInvalidCreationTime},
		{name: "missing signed created without algorithm", headers: "(created) x-test", wantErr: sigre.ErrInvalidCreationTime},
		{name: "missing signed created with extension label", algorithm: "vendor-ed25519", headers: "(created) x-test", opts: extensionOptions, wantErr: sigre.ErrInvalidCreationTime},
		{name: "missing signed expires", algorithm: "hs2019", headers: "(expires) x-test", wantErr: sigre.ErrInvalidExpirationTime},
		{name: "missing signed expires without algorithm", headers: "(expires) x-test", wantErr: sigre.ErrInvalidExpirationTime},
		{name: "missing signed expires with extension label", algorithm: "vendor-ed25519", headers: "(expires) x-test", opts: extensionOptions, wantErr: sigre.ErrInvalidExpirationTime},
	} {
		t.Run(test.name, func(t *testing.T) {
			params := verifierPolicyParameters(test.algorithm, test.headers, "")
			_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), test.opts)
			assertPackageError(t, err, test.wantErr)
		})
	}
}

func TestCavageVerifierEnforcesTimeBoundaries(t *testing.T) {
	t.Run("negative fractional expires is exact", func(t *testing.T) {
		params := verifierPolicyParameters("hs2019", "(expires) x-test", ",expires=-0.5")
		_, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{Now: func() time.Time { return time.Unix(-1, 500_000_000) }})
		if err != nil {
			t.Fatalf("ParseRequest() failed: %v", err)
		}
		expires, ok := signature.Expires()
		if !ok || !expires.Equal(time.Unix(-1, 500_000_000)) {
			t.Fatalf("Expires() = %v/%t", expires, ok)
		}
	})
	t.Run("supported second boundaries round trip", func(t *testing.T) {
		for _, test := range []struct {
			name      string
			parameter string
			header    string
			now       time.Time
			read      func(*sigre.CavageSignature) (time.Time, bool)
		}{
			{name: "created minimum", parameter: ",created=-9223372036854775808", header: "(created) x-test", now: time.Unix(-1<<63, 0), read: (*sigre.CavageSignature).Created},
			{name: "created maximum", parameter: ",created=9223371974719179007", header: "(created) x-test", now: time.Unix(9223371974719179007, 0), read: (*sigre.CavageSignature).Created},
			{name: "expires minimum", parameter: ",expires=-9223372036854775808", header: "(expires) x-test", now: time.Unix(-1<<63, 0), read: (*sigre.CavageSignature).Expires},
			{name: "expires maximum", parameter: ",expires=9223371974719179007", header: "(expires) x-test", now: time.Unix(9223371974719179007, 0), read: (*sigre.CavageSignature).Expires},
		} {
			t.Run(test.name, func(t *testing.T) {
				params := verifierPolicyParameters("hs2019", test.header, test.parameter)
				_, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{Now: func() time.Time { return test.now }})
				if err != nil {
					t.Fatalf("ParseRequest() failed: %v", err)
				}
				got, ok := test.read(signature)
				if !ok || got.Unix() != test.now.Unix() || got.Nanosecond() != 0 {
					t.Fatalf("parsed time = %v/%t, want %v", got, ok, test.now)
				}
			})
		}
	})
	t.Run("extreme time comparisons preserve chronological order", func(t *testing.T) {
		now := time.Unix(0, 0)
		createdMaximum := verifierPolicyParameters("hs2019", "(created) x-test", ",created=9223371974719179007")
		_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(createdMaximum), &sigre.CavageVerificationOptions{
			Now: func() time.Time { return now },
		})
		assertPackageError(t, err, sigre.ErrInvalidCreationTime)

		expiresMaximum := verifierPolicyParameters("hs2019", "(expires) x-test", ",expires=9223371974719179007")
		_, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(expiresMaximum), &sigre.CavageVerificationOptions{
			Now: func() time.Time { return now },
		})
		if err != nil {
			t.Fatalf("maximum expires was treated as expired: %v", err)
		}
		expires, present := signature.Expires()
		if !present || !expires.After(now) {
			t.Fatalf("Expires() = %v/%t, want a time after %v", expires, present, now)
		}

		oldCreated := verifierPolicyParameters("hs2019", "(created) x-test", ",created=0")
		maximumAge := time.Duration(1<<63 - 1)
		maximumAgeBoundary := time.Unix(int64(maximumAge/time.Second), int64(maximumAge%time.Second))
		if _, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(oldCreated), &sigre.CavageVerificationOptions{
			MaxSignatureAge: maximumAge,
			Now:             func() time.Time { return maximumAgeBoundary },
		}); err != nil {
			t.Fatalf("maximum signature age boundary failed: %v", err)
		}
		_, _, err = parseVerifierPolicyRequest(rawVerifierPolicyRequest(oldCreated), &sigre.CavageVerificationOptions{
			MaxSignatureAge: maximumAge,
			Now:             func() time.Time { return time.Unix(10_000_000_000, 0) },
		})
		assertPackageError(t, err, sigre.ErrInvalidCreationTime)
	})
	t.Run("inclusive created age and skew accept the limit and reject excessive age", func(t *testing.T) {
		params := verifierPolicyParameters("hs2019", "(created) x-test", ",created=100")
		options := &sigre.CavageVerificationOptions{
			MaxSignatureAge: time.Second,
			Now:             func() time.Time { return time.Unix(101, 0) },
		}
		if _, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), options); err != nil {
			t.Fatalf("age boundary failed: %v", err)
		}
		options.Now = func() time.Time { return time.Unix(101, 1) }
		_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), options)
		assertPackageError(t, err, sigre.ErrInvalidCreationTime)

		future := verifierPolicyParameters("hs2019", "(created) x-test", ",created=101")
		options = &sigre.CavageVerificationOptions{
			Now: func() time.Time { return time.Unix(100, 0) },
			Compatibility: &sigre.CavageVerificationCompatibility{
				AllowedCreatedFutureSkew: time.Second,
			},
		}
		if _, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(future), options); err != nil {
			t.Fatalf("future skew boundary failed: %v", err)
		}
	})
	t.Run("inclusive Date age accepts the limit and rejects excessive age", func(t *testing.T) {
		params := verifierPolicyParameters("hs2019", "date x-test", "")
		req := rawVerifierPolicyRequest(params)
		options := &sigre.CavageVerificationOptions{MaxDateAge: time.Second, Now: func() time.Time { return time.Unix(101, 0) }}
		if _, _, err := parseVerifierPolicyRequest(req, options); err != nil {
			t.Fatalf("Date boundary failed: %v", err)
		}
		options.Now = func() time.Time { return time.Unix(101, 1) }
		_, _, err := parseVerifierPolicyRequest(req, options)
		assertPackageError(t, err, sigre.ErrInvalidDate)
	})
}

func TestCavageVerifierEnforcesPositiveSkewBoundaries(t *testing.T) {
	expiredSkew := &sigre.CavageVerificationCompatibility{AllowedExpiredSkew: 1500 * time.Millisecond}
	createdFutureSkew := &sigre.CavageVerificationCompatibility{AllowedCreatedFutureSkew: 1500 * time.Millisecond}
	expiresParams := verifierPolicyParameters("hs2019", "(expires) x-test", ",expires=100")
	createdParams := verifierPolicyParameters("hs2019", "(created) x-test", ",created=102")

	tests := []struct {
		name          string
		params        string
		compatibility *sigre.CavageVerificationCompatibility
		now           time.Time
		wantErr       error
	}{
		{name: "expired skew accepts the exact boundary", params: expiresParams, compatibility: expiredSkew, now: time.Unix(101, 500_000_000)},
		{name: "expired skew rejects beyond the boundary", params: expiresParams, compatibility: expiredSkew, now: time.Unix(101, 500_000_001), wantErr: sigre.ErrSignatureExpired},
		{name: "created future skew accepts the exact boundary", params: createdParams, compatibility: createdFutureSkew, now: time.Unix(100, 500_000_000)},
		{name: "created future skew rejects beyond the boundary", params: createdParams, compatibility: createdFutureSkew, now: time.Unix(100, 499_999_999), wantErr: sigre.ErrInvalidCreationTime},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			options := &sigre.CavageVerificationOptions{
				Now:           func() time.Time { return test.now },
				Compatibility: test.compatibility,
			}
			_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(test.params), options)
			if test.wantErr != nil {
				assertPackageError(t, err, test.wantErr)
				return
			}
			if err != nil {
				t.Fatalf("ParseRequest() failed: %v", err)
			}
		})
	}
}

func TestCavageVerifierRejectsInvalidDateBeforeReadingNow(t *testing.T) {
	t.Run("Date count and syntax fail before reading Now", func(t *testing.T) {
		for _, test := range []struct {
			name   string
			values []string
		}{
			{name: "missing"},
			{name: "multiple", values: []string{time.Unix(100, 0).UTC().Format(http.TimeFormat), time.Unix(100, 0).UTC().Format(http.TimeFormat)}},
			{name: "invalid", values: []string{"not a date"}},
		} {
			t.Run(test.name, func(t *testing.T) {
				req := rawVerifierPolicyRequest(verifierPolicyParameters("hs2019", "date x-test", ""))
				req.Header["Date"] = test.values
				nowCalls := 0
				_, _, err := parseVerifierPolicyRequest(req, &sigre.CavageVerificationOptions{
					MaxDateAge: time.Second,
					Now:        func() time.Time { nowCalls++; return time.Unix(100, 0) },
				})
				assertPackageError(t, err, sigre.ErrInvalidDate)
				if nowCalls != 0 {
					t.Fatalf("invalid Date called Now %d times", nowCalls)
				}
			})
		}
	})
}

func TestCavageVerifierAcceptsTimeAllowanceAdditionBeyondUpperLimit(t *testing.T) {
	for _, test := range []struct {
		name               string
		parameter          string
		header             string
		maxSignatureAge    time.Duration
		allowedExpiredSkew time.Duration
	}{
		{
			name:               "expires with fractional carry",
			parameter:          ",expires=9223371974719179007.9",
			header:             "(expires) x-test",
			allowedExpiredSkew: 500 * time.Millisecond,
		},
		{
			name:               "expires with whole second overflow",
			parameter:          ",expires=9223371974719179006.9",
			header:             "(expires) x-test",
			allowedExpiredSkew: 1500 * time.Millisecond,
		},
		{
			name:            "created age overflow",
			parameter:       ",created=9223371974719179007",
			header:          "(created) x-test",
			maxSignatureAge: time.Second,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			nowCalls := 0
			params := verifierPolicyParameters("hs2019", test.header, test.parameter)
			_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{
				MaxSignatureAge: test.maxSignatureAge,
				Now: func() time.Time {
					nowCalls++
					return time.Unix(9223371974719179007, 500_000_000)
				},
				Compatibility: &sigre.CavageVerificationCompatibility{
					AllowedExpiredSkew: test.allowedExpiredSkew,
				},
			})
			if nowCalls != 1 {
				t.Errorf("Now calls = %d, want 1", nowCalls)
			}
			if err != nil {
				t.Fatalf("ParseRequest() failed: %v", err)
			}
		})
	}
}

func TestCavageVerifierCallsNowOnceOnlyForTimeComparisons(t *testing.T) {
	t.Run("constructor and early failures do not call Now", func(t *testing.T) {
		calls := 0
		verifier, err := sigre.NewCavageVerifier(&sigre.CavageVerificationOptions{Now: func() time.Time { calls++; return time.Unix(100, 0) }})
		if err != nil {
			t.Fatalf("NewCavageVerifier() failed: %v", err)
		}
		if calls != 0 {
			t.Fatalf("constructor called Now %d times", calls)
		}
		if _, err := verifier.ParseRequest(nil); !errors.Is(err, sigre.ErrInvalidHTTPMessage) {
			t.Fatalf("ParseRequest(nil) error = %v", err)
		}
		if _, err := verifier.ParseRequest(&http.Request{}); !errors.Is(err, sigre.ErrMissingSignature) {
			t.Fatalf("missing signature error = %v", err)
		}
		bad := rawVerifierPolicyRequest(`keyId="key"`)
		if _, err := verifier.ParseRequest(bad); !errors.Is(err, sigre.ErrInvalidSignatureParameters) {
			t.Fatalf("parameter error = %v", err)
		}
		if calls != 0 {
			t.Fatalf("early failures called Now %d times", calls)
		}
	})

	t.Run("all time comparisons share one call and VerifyHMAC uses none", func(t *testing.T) {
		calls := 0
		now := time.Unix(100, 0).UTC()
		params := verifierPolicyParameters("hs2019", "(created) (expires) date x-test", ",created=100,expires=101")
		req := rawVerifierPolicyRequest(params)
		options := &sigre.CavageVerificationOptions{
			MaxSignatureAge: time.Second,
			MaxDateAge:      time.Second,
			Now: func() time.Time {
				calls++
				return now
			},
		}
		verifier, signature, err := parseVerifierPolicyRequest(req, options)
		if err != nil {
			t.Fatalf("ParseRequest() failed: %v", err)
		}
		if calls != 1 {
			t.Fatalf("ParseRequest() called Now %d times, want 1", calls)
		}
		err = verifier.VerifyHMAC(signature, fixedHMACVerificationKey(verifierPolicyKeyID, sigre.AlgorithmHMACSHA512, []byte("secret")))
		assertPackageError(t, err, sigre.ErrVerification)
		if calls != 1 {
			t.Fatalf("VerifyHMAC() called Now; total calls = %d", calls)
		}
	})

	t.Run("time-independent parse does not call Now", func(t *testing.T) {
		calls := 0
		params := verifierPolicyParameters("hs2019", "x-test", "")
		_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{Now: func() time.Time { calls++; return time.Now() }})
		if err != nil {
			t.Fatalf("ParseRequest() failed: %v", err)
		}
		if calls != 0 {
			t.Fatalf("time-independent parse called Now %d times", calls)
		}
	})
}

func TestCavageVerifierEnforcesConfiguredAlgorithmRestrictions(t *testing.T) {
	rsaPublicKey := fixedRSAPublicKey(t)
	rsa256Key := fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmRSAPKCS1v15SHA256, rsaPublicKey)
	rsa512Key := fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmRSAPKCS1v15SHA512, rsaPublicKey)
	ecdsa256Key := fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmECDSAASN1SHA256, fixedECDSAPublicKey(t))

	tests := []struct {
		name       string
		algorithm  string
		opts       *sigre.CavageVerificationOptions
		key        sigre.VerificationKey
		parseError error
		verifyErr  error
	}{
		{name: "strict hs2019 SHA-512 reaches signature verification", algorithm: "hs2019", key: rsa512Key, verifyErr: sigre.ErrVerification},
		{name: "non-empty allowed set replaces defaults", algorithm: "hs2019", opts: &sigre.CavageVerificationOptions{AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmEd25519}}, key: rsa512Key, verifyErr: sigre.ErrInvalidSignatureAlgorithm},
		{name: "label is case-sensitive", algorithm: "HS2019", key: rsa512Key, parseError: sigre.ErrInvalidSignatureAlgorithm},
		{name: "legacy label disabled", algorithm: "rsa-sha256", key: rsa256Key, parseError: sigre.ErrInvalidSignatureAlgorithm},
		{
			name:      "legacy exact permission reaches signature verification",
			algorithm: "rsa-sha256",
			opts:      &sigre.CavageVerificationOptions{AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256}, Compatibility: &sigre.CavageVerificationCompatibility{AllowedLegacyAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256}}},
			key:       rsa256Key,
			verifyErr: sigre.ErrVerification,
		},
		{
			name:       "hs2019 SHA-256 requires explicit exception during parsing",
			algorithm:  "hs2019",
			opts:       &sigre.CavageVerificationOptions{AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256}},
			parseError: sigre.ErrInvalidSignatureAlgorithm,
		},
		{
			name:      "hs2019 SHA-256 requires explicit exception for trusted key",
			algorithm: "hs2019",
			opts:      &sigre.CavageVerificationOptions{AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256, sigre.AlgorithmRSAPKCS1v15SHA512}},
			key:       rsa256Key,
			verifyErr: sigre.ErrAlgorithmMismatch,
		},
		{
			name:      "hs2019 SHA-256 explicit exception reaches signature verification",
			algorithm: "hs2019",
			opts:      &sigre.CavageVerificationOptions{AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256}, Compatibility: &sigre.CavageVerificationCompatibility{AllowHS2019WithSHA256: true}},
			key:       rsa256Key,
			verifyErr: sigre.ErrVerification,
		},
		{
			name:      "hs2019 SHA-256 explicit exception excludes ECDSA",
			algorithm: "hs2019",
			opts:      &sigre.CavageVerificationOptions{AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256, sigre.AlgorithmECDSAASN1SHA256}, Compatibility: &sigre.CavageVerificationCompatibility{AllowHS2019WithSHA256: true}},
			key:       ecdsa256Key,
			verifyErr: sigre.ErrAlgorithmMismatch,
		},
		{
			name:      "extension exact mapping reaches signature verification",
			algorithm: "vendor-rsa512",
			opts:      &sigre.CavageVerificationOptions{Compatibility: &sigre.CavageVerificationCompatibility{ExtensionAlgorithms: map[string]sigre.AlgorithmID{"vendor-rsa512": sigre.AlgorithmRSAPKCS1v15SHA512}}},
			key:       rsa512Key,
			verifyErr: sigre.ErrVerification,
		},
		{
			name:      "extension mapping mismatch is rejected",
			algorithm: "vendor-rsa512",
			opts:      &sigre.CavageVerificationOptions{AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256, sigre.AlgorithmRSAPKCS1v15SHA512}, Compatibility: &sigre.CavageVerificationCompatibility{ExtensionAlgorithms: map[string]sigre.AlgorithmID{"vendor-rsa512": sigre.AlgorithmRSAPKCS1v15SHA512}}},
			key:       rsa256Key,
			verifyErr: sigre.ErrAlgorithmMismatch,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			params := verifierPolicyParameters(test.algorithm, "x-test", "")
			verifier, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), test.opts)
			if test.parseError != nil {
				assertPackageError(t, err, test.parseError)
				return
			}
			if err != nil {
				t.Fatalf("ParseRequest() failed: %v", err)
			}
			err = verifier.Verify(signature, test.key)
			assertPackageError(t, err, test.verifyErr)
		})
	}

	t.Run("hs2019 SHA-256 explicit exception excludes HMAC", func(t *testing.T) {
		params := verifierPolicyParameters("hs2019", "x-test", "")
		options := &sigre.CavageVerificationOptions{
			AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256, sigre.AlgorithmHMACSHA256},
			Compatibility:     &sigre.CavageVerificationCompatibility{AllowHS2019WithSHA256: true},
		}
		verifier, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), options)
		if err != nil {
			t.Fatalf("ParseRequest() failed: %v", err)
		}
		err = verifier.VerifyHMAC(signature, fixedHMACVerificationKey(verifierPolicyKeyID, sigre.AlgorithmHMACSHA256, []byte(testHMACSecret)))
		assertPackageError(t, err, sigre.ErrAlgorithmMismatch)
	})

	t.Run("legacy label rejects created pseudo-header", func(t *testing.T) {
		params := verifierPolicyParameters("rsa-sha256", "(request-target) (created)", ",created=1")
		options := &sigre.CavageVerificationOptions{
			AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256},
			Compatibility: &sigre.CavageVerificationCompatibility{
				AllowedLegacyAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256},
			},
		}
		_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), options)
		assertPackageError(t, err, sigre.ErrInvalidSignatureAlgorithm)
	})

	t.Run("omitted algorithm accepts explicitly allowed SHA-256", func(t *testing.T) {
		params := verifierPolicyParameters("", "x-test", "")
		options := &sigre.CavageVerificationOptions{AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256}}
		verifier, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), options)
		if err != nil {
			t.Fatalf("ParseRequest() failed: %v", err)
		}
		err = verifier.Verify(signature, rsa256Key)
		assertPackageError(t, err, sigre.ErrVerification)
	})
	t.Run("empty label is not treated as an omitted algorithm", func(t *testing.T) {
		params := `keyId="` + verifierPolicyKeyID + `",signature="c2ln",algorithm="",headers="x-test"`
		_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), nil)
		assertPackageError(t, err, sigre.ErrInvalidSignatureAlgorithm)
	})
	t.Run("RequireAlgorithm controls omission and rejects missing algorithm", func(t *testing.T) {
		params := verifierPolicyParameters("", "x-test", "")
		_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{RequireAlgorithm: true})
		assertPackageError(t, err, sigre.ErrInvalidSignatureAlgorithm)
	})
	t.Run("RequireAlgorithm accepts a present algorithm", func(t *testing.T) {
		params := verifierPolicyParameters("hs2019", "x-test", "")
		_, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{RequireAlgorithm: true})
		if err != nil {
			t.Fatalf("ParseRequest() failed: %v", err)
		}
		if label, ok := signature.AlgorithmLabel(); !ok || label != "hs2019" {
			t.Fatalf("AlgorithmLabel() = %q/%t, want hs2019/true", label, ok)
		}
	})
}

func TestCavageVerifierReportsVerificationErrorsInPriorityOrder(t *testing.T) {
	params := verifierPolicyParameters("hs2019", "x-test", "")
	verifier, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), nil)
	if err != nil {
		t.Fatalf("ParseRequest() failed: %v", err)
	}
	rsaPublicKey := fixedRSAPublicKey(t)
	ecdsaPrivateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ECDSA key: %v", err)
	}

	var zeroVerifier sigre.CavageVerifier
	assertPackageError(t, zeroVerifier.Verify(signature, sigre.VerificationKey{}), sigre.ErrInvalidVerificationOptions)
	var nilVerifier *sigre.CavageVerifier
	assertPackageError(t, nilVerifier.Verify(signature, sigre.VerificationKey{}), sigre.ErrInvalidVerificationOptions)

	assertPackageError(t, verifier.Verify(signature, sigre.VerificationKey{}), sigre.ErrInvalidKeyMetadata)
	assertPackageError(t, verifier.Verify(signature, fixedPublicVerificationKey("", sigre.AlgorithmRSAPKCS1v15SHA512, rsaPublicKey)), sigre.ErrInvalidKeyMetadata)
	assertPackageError(t, verifier.Verify(signature, fixedPublicVerificationKey("wrong", sigre.AlgorithmRSAPKCS1v15SHA512, nil)), sigre.ErrKeyIDMismatch)
	assertPackageError(t, verifier.Verify(signature, fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmRSAPKCS1v15SHA512, nil)), sigre.ErrMissingPublicKey)
	assertPackageError(t, verifier.Verify(signature, fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmHMACSHA512, nil)), sigre.ErrMissingPublicKey)
	assertPackageError(t, verifier.Verify(signature, fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmHMACSHA512, rsaPublicKey)), sigre.ErrAlgorithmMismatch)
	assertPackageError(t, verifier.Verify(signature, fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmRSAPKCS1v15SHA512, &ecdsaPrivateKey.PublicKey)), sigre.ErrAlgorithmMismatch)
	assertPackageError(t, verifier.Verify(signature, fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmECDSAASN1SHA512, rsaPublicKey)), sigre.ErrAlgorithmMismatch)
	assertPackageError(t, verifier.Verify(signature, fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmEd25519, rsaPublicKey)), sigre.ErrAlgorithmMismatch)

	var nilEd25519PublicKey ed25519.PublicKey
	emptyEd25519PublicKey := ed25519.PublicKey{}
	invalidEd25519PublicKey := make(ed25519.PublicKey, ed25519.PublicKeySize-1)
	overlongEd25519PublicKey := make(ed25519.PublicKey, ed25519.PublicKeySize+1)
	for _, tt := range []struct {
		name      string
		algorithm sigre.AlgorithmID
		publicKey *ed25519.PublicKey
		wantErr   error
	}{
		{name: "nil Ed25519 public key pointer returns ErrMissingPublicKey", algorithm: sigre.AlgorithmEd25519, wantErr: sigre.ErrMissingPublicKey},
		{name: "pointer to nil Ed25519 public key returns ErrMissingPublicKey", algorithm: sigre.AlgorithmEd25519, publicKey: &nilEd25519PublicKey, wantErr: sigre.ErrMissingPublicKey},
		{name: "pointer to empty Ed25519 public key returns ErrMissingPublicKey", algorithm: sigre.AlgorithmEd25519, publicKey: &emptyEd25519PublicKey, wantErr: sigre.ErrMissingPublicKey},
		{name: "pointer to invalid length Ed25519 public key returns ErrUnsupportedKeyFormat", algorithm: sigre.AlgorithmEd25519, publicKey: &invalidEd25519PublicKey, wantErr: sigre.ErrUnsupportedKeyFormat},
		{name: "pointer to overlong Ed25519 public key returns ErrUnsupportedKeyFormat", algorithm: sigre.AlgorithmEd25519, publicKey: &overlongEd25519PublicKey, wantErr: sigre.ErrUnsupportedKeyFormat},
		{name: "nil Ed25519 public key pointer with HMAC AlgorithmID returns ErrMissingPublicKey", algorithm: sigre.AlgorithmHMACSHA512, wantErr: sigre.ErrMissingPublicKey},
	} {
		t.Run(tt.name, func(t *testing.T) {
			key := fixedPublicVerificationKey(verifierPolicyKeyID, tt.algorithm, tt.publicKey)
			assertPackageError(t, verifier.Verify(signature, key), tt.wantErr)
		})
	}

	restrictedVerifier, restrictedSignature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{
		AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmEd25519},
	})
	if err != nil {
		t.Fatalf("restricted ParseRequest() failed: %v", err)
	}
	assertPackageError(t, restrictedVerifier.Verify(restrictedSignature, fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmRSAPKCS1v15SHA512, &ecdsaPrivateKey.PublicKey)), sigre.ErrAlgorithmMismatch)
	assertPackageError(t, restrictedVerifier.Verify(restrictedSignature, fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmRSAPKCS1v15SHA512, rsaPublicKey)), sigre.ErrInvalidSignatureAlgorithm)

	customParams := *elliptic.P256().Params()
	customParams.Name = "custom-P256"
	for _, tt := range []struct {
		name string
		key  *ecdsa.PublicKey
	}{
		{name: "ECDSA point off curve returns ErrUnsupportedKeyFormat", key: &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}},
		{name: "ECDSA nil Curve returns ErrUnsupportedKeyFormat", key: &ecdsa.PublicKey{X: ecdsaPrivateKey.X, Y: ecdsaPrivateKey.Y}},
		{name: "ECDSA nil X returns ErrUnsupportedKeyFormat", key: &ecdsa.PublicKey{Curve: elliptic.P256(), Y: ecdsaPrivateKey.Y}},
		{name: "ECDSA nil Y returns ErrUnsupportedKeyFormat", key: &ecdsa.PublicKey{Curve: elliptic.P256(), X: ecdsaPrivateKey.X}},
		{name: "ECDSA custom curve returns ErrUnsupportedKeyFormat", key: &ecdsa.PublicKey{Curve: &customParams, X: ecdsaPrivateKey.X, Y: ecdsaPrivateKey.Y}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			key := fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmECDSAASN1SHA512, tt.key)
			assertPackageError(t, verifier.Verify(signature, key), sigre.ErrUnsupportedKeyFormat)
			assertPackageError(t, restrictedVerifier.Verify(restrictedSignature, key), sigre.ErrUnsupportedKeyFormat)
		})
	}

	hmacVerifier, hmacSignature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), nil)
	if err != nil {
		t.Fatalf("ParseRequest() failed: %v", err)
	}
	assertPackageError(t, hmacVerifier.VerifyHMAC(hmacSignature, sigre.HMACVerificationKey{}), sigre.ErrInvalidKeyMetadata)
	assertPackageError(t, hmacVerifier.VerifyHMAC(hmacSignature, fixedHMACVerificationKey("", sigre.AlgorithmHMACSHA512, []byte(testHMACSecret))), sigre.ErrInvalidKeyMetadata)
	assertPackageError(t, hmacVerifier.VerifyHMAC(hmacSignature, fixedHMACVerificationKey("wrong", sigre.AlgorithmHMACSHA512, nil)), sigre.ErrKeyIDMismatch)
	assertPackageError(t, hmacVerifier.VerifyHMAC(hmacSignature, fixedHMACVerificationKey(verifierPolicyKeyID, sigre.AlgorithmHMACSHA512, nil)), sigre.ErrMissingSharedSecret)
	assertPackageError(t, hmacVerifier.VerifyHMAC(hmacSignature, fixedHMACVerificationKey(verifierPolicyKeyID, sigre.AlgorithmRSAPKCS1v15SHA512, nil)), sigre.ErrMissingSharedSecret)
}

func TestCavageVerifierVerifyRejectsSignatureNotParsedByVerifier(t *testing.T) {
	params := verifierPolicyParameters("hs2019", "x-test", "")
	verifier, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), nil)
	if err != nil {
		t.Fatalf("ParseRequest() failed: %v", err)
	}
	assertPackageError(t, verifier.Verify(nil, sigre.VerificationKey{}), sigre.ErrInvalidHTTPMessage)
	assertPackageError(t, verifier.Verify(&sigre.CavageSignature{}, sigre.VerificationKey{}), sigre.ErrInvalidHTTPMessage)
	otherVerifier, err := sigre.NewCavageVerifier(nil)
	if err != nil {
		t.Fatalf("NewCavageVerifier() failed: %v", err)
	}
	assertPackageError(t, otherVerifier.Verify(signature, sigre.VerificationKey{}), sigre.ErrInvalidHTTPMessage)
}

func TestCavageVerifierVerifyRejectsECDSASignatureWithAnotherPublicKey(t *testing.T) {
	ecdsaPrivateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ECDSA key: %v", err)
	}

	t.Run("ECDSA signature with another public key", func(t *testing.T) {
		req := newSignerPolicyRequest(t)
		signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
		if err := signer.SignRequest(req, fixedSigningKey(verifierPolicyKeyID, sigre.AlgorithmECDSAASN1SHA512, ecdsaPrivateKey), sigre.CavageSignaturePlacementSignature, nil); err != nil {
			t.Fatalf("SignRequest() failed: %v", err)
		}
		req.RequestURI = req.URL.RequestURI()
		ecdsaVerifier, ecdsaSignature := parseSignerPolicyRequest(t, req, testFixedTime, nil)
		if err := ecdsaVerifier.Verify(ecdsaSignature, fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmECDSAASN1SHA512, &ecdsaPrivateKey.PublicKey)); err != nil {
			t.Fatalf("Verify() with the signing key failed: %v", err)
		}
		otherPrivateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("failed to generate another ECDSA key: %v", err)
		}
		err = ecdsaVerifier.Verify(ecdsaSignature, fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmECDSAASN1SHA512, &otherPrivateKey.PublicKey))
		assertPackageError(t, err, sigre.ErrVerification)
	})
}

func TestCavageVerifierReportsParseErrorsInPriorityOrder(t *testing.T) {
	t.Run("constructor before nil message", func(t *testing.T) {
		var verifier sigre.CavageVerifier
		_, err := verifier.ParseRequest(nil)
		assertPackageError(t, err, sigre.ErrInvalidVerificationOptions)
		var nilVerifier *sigre.CavageVerifier
		_, err = nilVerifier.ParseResponse(nil)
		assertPackageError(t, err, sigre.ErrInvalidVerificationOptions)
	})
	t.Run("source conflict before malformed parameters", func(t *testing.T) {
		verifier, err := sigre.NewCavageVerifier(&sigre.CavageVerificationOptions{RequestSignatureSource: sigre.CavageRequestSignatureSourceSignatureOrAuthorization})
		if err != nil {
			t.Fatal(err)
		}
		req := rawVerifierPolicyRequest("malformed")
		req.Header.Set(sigre.HeaderAuthorization, "Signature malformed")
		_, err = verifier.ParseRequest(req)
		assertPackageError(t, err, sigre.ErrSignatureSourceConflict)
	})
	t.Run("created syntax before expires syntax", func(t *testing.T) {
		params := verifierPolicyParameters("hs2019", "x-test", ",created=bad,expires=bad")
		_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), nil)
		assertPackageError(t, err, sigre.ErrInvalidCreationTime)
	})
	t.Run("required header before missing pseudo parameter", func(t *testing.T) {
		params := verifierPolicyParameters("hs2019", "(created) x-test", "")
		_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{RequiredHeaders: []string{"digest"}})
		assertPackageError(t, err, sigre.ErrRequiredHeaderMissing)
	})
	t.Run("pseudo parameter before algorithm", func(t *testing.T) {
		params := verifierPolicyParameters("invalid", "(created) x-test", "")
		_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), nil)
		assertPackageError(t, err, sigre.ErrInvalidCreationTime)
	})
	t.Run("expires pseudo parameter before algorithm", func(t *testing.T) {
		params := verifierPolicyParameters("invalid", "(expires) x-test", "")
		_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), nil)
		assertPackageError(t, err, sigre.ErrInvalidExpirationTime)
	})
	t.Run("algorithm before signed header", func(t *testing.T) {
		params := verifierPolicyParameters("invalid", "x-missing", "")
		_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), nil)
		assertPackageError(t, err, sigre.ErrInvalidSignatureAlgorithm)
	})
	t.Run("signed header before HTTP message", func(t *testing.T) {
		params := verifierPolicyParameters("hs2019", "x-missing (request-target)", "")
		req := rawVerifierPolicyRequest(params)
		req.Method = ""
		req.RequestURI = ""
		_, _, err := parseVerifierPolicyRequest(req, nil)
		assertPackageError(t, err, sigre.ErrSignedHeaderMissing)
	})
	t.Run("missing Date before missing signed header", func(t *testing.T) {
		params := verifierPolicyParameters("hs2019", "x-missing date", "")
		req := rawVerifierPolicyRequest(params)
		req.Header.Del("Date")
		_, _, err := parseVerifierPolicyRequest(req, &sigre.CavageVerificationOptions{MaxDateAge: time.Second})
		assertPackageError(t, err, sigre.ErrInvalidDate)
	})
	t.Run("multiple Date values before missing signed header", func(t *testing.T) {
		params := verifierPolicyParameters("hs2019", "x-missing date", "")
		req := rawVerifierPolicyRequest(params)
		req.Header.Add("Date", req.Header.Get("Date"))
		_, _, err := parseVerifierPolicyRequest(req, &sigre.CavageVerificationOptions{MaxDateAge: time.Second})
		assertPackageError(t, err, sigre.ErrInvalidDate)
	})
	t.Run("missing Date with MaxDateAge disabled returns ErrSignedHeaderMissing", func(t *testing.T) {
		params := verifierPolicyParameters("hs2019", "date", "")
		req := rawVerifierPolicyRequest(params)
		req.Header.Del("Date")
		_, _, err := parseVerifierPolicyRequest(req, &sigre.CavageVerificationOptions{MaxDateAge: 0})
		assertPackageError(t, err, sigre.ErrSignedHeaderMissing)
	})
	t.Run("Date syntax before HTTP message", func(t *testing.T) {
		params := verifierPolicyParameters("hs2019", "(request-target) date", "")
		req := rawVerifierPolicyRequest(params)
		req.Method = ""
		req.Header.Set("Date", "invalid")
		_, _, err := parseVerifierPolicyRequest(req, &sigre.CavageVerificationOptions{MaxDateAge: time.Second})
		assertPackageError(t, err, sigre.ErrInvalidDate)
	})
	t.Run("Date syntax before created policy", func(t *testing.T) {
		params := verifierPolicyParameters("hs2019", "date x-test", ",created=101")
		req := rawVerifierPolicyRequest(params)
		req.Header.Set("Date", "invalid")
		_, _, err := parseVerifierPolicyRequest(req, &sigre.CavageVerificationOptions{MaxDateAge: time.Second, Now: func() time.Time { return time.Unix(100, 0) }})
		assertPackageError(t, err, sigre.ErrInvalidDate)
	})
	t.Run("created policy before expiration", func(t *testing.T) {
		params := verifierPolicyParameters("hs2019", "x-test", ",created=101,expires=99")
		_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{Now: func() time.Time { return time.Unix(100, 0) }})
		assertPackageError(t, err, sigre.ErrInvalidCreationTime)
	})
	t.Run("expiration before Date range", func(t *testing.T) {
		params := verifierPolicyParameters("hs2019", "(expires) date x-test", ",expires=199")
		_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{
			MaxDateAge: time.Second,
			Now:        func() time.Time { return time.Unix(200, 0) },
		})
		assertPackageError(t, err, sigre.ErrSignatureExpired)
	})
}

func TestCavageVerifierPreservesExpiresNanosecondPrecision(t *testing.T) {
	for _, test := range []struct {
		value       string
		seconds     int64
		nanoseconds int
	}{
		{value: "1.1234567890", seconds: 1, nanoseconds: 123456789},
		{value: "1.123456789000", seconds: 1, nanoseconds: 123456789},
		{value: "0.0000000010", nanoseconds: 1},
		{value: "1.0000000000", seconds: 1},
		{value: "0"},
		{value: "0.0000000000"},
		{value: "-0.0000000000"},
		{value: "-0.0000000010", seconds: -1, nanoseconds: 999999999},
		{value: "-1.1234567890", seconds: -2, nanoseconds: 876543211},
		{value: "9223371974719179007.0000000000", seconds: 9223371974719179007},
		{value: "9223371974719179007.5", seconds: 9223371974719179007, nanoseconds: 500000000},
		{value: "-9223372036854775808.0000000000", seconds: -1 << 63},
		{value: "-9223372036854775807.9999999990", seconds: -1 << 63, nanoseconds: 1},
	} {
		t.Run(test.value, func(t *testing.T) {
			params := verifierPolicyParameters("hs2019", "(expires)", ",expires="+test.value)
			_, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{
				Now: func() time.Time { return time.Unix(test.seconds, int64(test.nanoseconds)) },
			})
			if err != nil {
				t.Fatalf("ParseRequest() failed: %v", err)
			}
			expires, present := signature.Expires()
			if !present || expires.Unix() != test.seconds || expires.Nanosecond() != test.nanoseconds {
				t.Fatalf("Expires() = (%d, %d)/%t, want (%d, %d)/true", expires.Unix(), expires.Nanosecond(), present, test.seconds, test.nanoseconds)
			}
		})
	}
}

func TestCavageVerifierEnforcesExactExpirationBoundary(t *testing.T) {
	for _, value := range []string{"1.123456789", "1.1234567890"} {
		for _, headers := range []string{"(expires)", "x-test"} {
			for _, test := range []struct {
				name    string
				now     time.Time
				wantErr error
			}{
				{name: "before is accepted", now: time.Unix(1, 123456788)},
				{name: "equal is accepted", now: time.Unix(1, 123456789)},
				{name: "after is rejected", now: time.Unix(1, 123456790), wantErr: sigre.ErrSignatureExpired},
			} {
				t.Run(value+"/"+headers+"/"+test.name, func(t *testing.T) {
					params := verifierPolicyParameters("hs2019", headers, ",expires="+value)
					_, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{
						Now: func() time.Time { return test.now },
					})
					if test.wantErr != nil {
						assertPackageError(t, err, test.wantErr)
						return
					}
					if err != nil {
						t.Fatalf("ParseRequest() failed: %v", err)
					}
					expires, present := signature.Expires()
					if !present || !expires.Equal(time.Unix(1, 123456789)) {
						t.Fatalf("Expires() = %v/%t, want %v/true", expires, present, time.Unix(1, 123456789))
					}
				})
			}
		}
	}
}

func FuzzCavageVerifierParseRequest(f *testing.F) {
	f.Add(`keyId="key",signature="c2ln",algorithm="hs2019",headers="x-test"`)
	f.Add(`keyId="key",signature="not-base64"`)
	f.Add(`keyId="key",signature="c2ln",algorithm="hs2019",headers="(expires)",expires=1.1234567890`)
	f.Add(`keyId="key",signature="c2ln",algorithm="hs2019",headers="x-test",expires=-0.0000000000`)
	f.Add(`keyId="key",signature="c2ln",algorithm="hs2019",headers="x-test",expires=1.12345678910`)
	f.Add(`keyId="key",signature="c2ln",headers="(created) (expires) x-test",created=1,expires=9999999999.5`)
	f.Add("")
	f.Fuzz(func(t *testing.T, parameters string) {
		verifier, err := sigre.NewCavageVerifier(&sigre.CavageVerificationOptions{
			Now: func() time.Time { return testFixedTime },
		})
		if err != nil {
			t.Fatalf("NewCavageVerifier() failed: %v", err)
		}
		req := rawVerifierPolicyRequest(parameters)
		signature, err := verifier.ParseRequest(req)
		if err != nil {
			var packageError *sigre.Error
			if !errors.As(err, &packageError) {
				t.Fatalf("ParseRequest() returned an unwrapped error: %v", err)
			}
			if signature != nil {
				t.Fatalf("ParseRequest() returned a signature with error %v", err)
			}
			return
		}

		headers := signature.SignedHeaders()
		if signature.KeyID() == "" || len(headers) == 0 {
			t.Fatalf("ParseRequest() accepted KeyID %q and signed headers %q", signature.KeyID(), headers)
		}
		if _, present := signature.Created(); !present && slices.Contains(headers, sigre.CavageCreated) {
			t.Fatal("ParseRequest() accepted signed (created) without a created parameter")
		}
		if _, present := signature.Expires(); !present && slices.Contains(headers, sigre.CavageExpires) {
			t.Fatal("ParseRequest() accepted signed (expires) without an expires parameter")
		}
	})
}

func TestCavageVerifierReturnsVerificationErrorForRSAPublicKeyRejectedByCryptoRSA(t *testing.T) {
	params := verifierPolicyParameters("hs2019", "x-test", "")
	verifier, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), nil)
	if err != nil {
		t.Fatalf("ParseRequest() failed: %v", err)
	}
	validRSA := fixedRSAPublicKey(t)
	for _, test := range []struct {
		name string
		key  *rsa.PublicKey
	}{
		{name: "missing modulus", key: &rsa.PublicKey{}},
		{name: "exponent one", key: &rsa.PublicKey{N: validRSA.N, E: 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := verifier.Verify(signature, fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmRSAPKCS1v15SHA512, test.key))
			assertPackageError(t, err, sigre.ErrVerification)
		})
	}
}

func TestCavageVerifierSupportsConcurrentParsingAndVerification(t *testing.T) {
	secret := []byte(testHMACSecret)
	req := newTestRequest(t, http.MethodPost, "https://example.test/concurrent?value=1", "")
	req.Host = "example.test"
	req.RequestURI = req.URL.RequestURI()
	req.Header.Set("X-Test", "value")
	signer := sigre.NewCavageSigner()
	if err := signer.SignRequestWithHMAC(
		req,
		fixedHMACSigningKey(verifierPolicyKeyID, sigre.AlgorithmHMACSHA512, secret),
		sigre.CavageSignaturePlacementSignature,
		&sigre.CavageSigningOptions{Compatibility: &sigre.CavageSigningCompatibility{ExactHeaders: []string{sigre.CavageRequestTarget, "host", "x-test"}}},
	); err != nil {
		t.Fatalf("signing failed: %v", err)
	}
	verifier, err := sigre.NewCavageVerifier(nil)
	if err != nil {
		t.Fatalf("NewCavageVerifier() failed: %v", err)
	}

	const workers = 32
	errorsByWorker := make(chan error, workers)
	var wait sync.WaitGroup
	for range workers {
		wait.Add(1)
		go func() {
			defer wait.Done()
			signature, err := verifier.ParseRequest(req)
			if err == nil {
				err = verifier.VerifyHMAC(signature, fixedHMACVerificationKey(verifierPolicyKeyID, sigre.AlgorithmHMACSHA512, secret))
			}
			errorsByWorker <- err
		}()
	}
	wait.Wait()
	close(errorsByWorker)
	for err := range errorsByWorker {
		if err != nil {
			t.Fatalf("concurrent ParseRequest/VerifyHMAC failed: %v", err)
		}
	}
}

func TestCavageVerifierRejectsUnsupportedTrustedAlgorithm(t *testing.T) {
	params := verifierPolicyParameters("hs2019", "x-test", "")
	verifier, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), nil)
	if err != nil {
		t.Fatalf("ParseRequest() failed: %v", err)
	}
	t.Run("Verify", func(t *testing.T) {
		key := fixedPublicVerificationKey(verifierPolicyKeyID, 255, fixedEd25519PrivateKey(t).Public())
		assertPackageError(t, verifier.Verify(signature, key), sigre.ErrInvalidKeyMetadata)
	})
	t.Run("VerifyHMAC", func(t *testing.T) {
		key := fixedHMACVerificationKey(verifierPolicyKeyID, 255, []byte(testHMACSecret))
		assertPackageError(t, verifier.VerifyHMAC(signature, key), sigre.ErrInvalidKeyMetadata)
	})
}

func TestCavageVerifierVerifyHMACRejectsNonHMACAlgorithm(t *testing.T) {
	params := verifierPolicyParameters("hs2019", "x-test", "")
	verifier, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), nil)
	if err != nil {
		t.Fatalf("ParseRequest() failed: %v", err)
	}
	key := fixedHMACVerificationKey(verifierPolicyKeyID, sigre.AlgorithmEd25519, []byte(testHMACSecret))
	assertPackageError(t, verifier.VerifyHMAC(signature, key), sigre.ErrAlgorithmMismatch)
}

func TestCavageVerifierReportsUnsafeTrustedKeyIDAsMismatch(t *testing.T) {
	params := verifierPolicyParameters("hs2019", "x-test", "")
	verifier, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), nil)
	if err != nil {
		t.Fatalf("ParseRequest() failed: %v", err)
	}
	key := fixedPublicVerificationKey(verifierPolicyKeyID+"\n", sigre.AlgorithmEd25519, fixedEd25519PrivateKey(t).Public())
	assertPackageError(t, verifier.Verify(signature, key), sigre.ErrKeyIDMismatch)
}

func TestCavageVerifierVerifyHMACRejectsUnconstructedVerifier(t *testing.T) {
	params := verifierPolicyParameters("hs2019", "x-test", "")
	_, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), nil)
	if err != nil {
		t.Fatalf("ParseRequest() failed: %v", err)
	}
	for _, test := range []struct {
		name     string
		verifier *sigre.CavageVerifier
	}{
		{name: "zero value", verifier: &sigre.CavageVerifier{}},
		{name: "nil"},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := test.verifier.VerifyHMAC(signature, sigre.HMACVerificationKey{})
			assertPackageError(t, err, sigre.ErrInvalidVerificationOptions)
		})
	}
}

func TestCavageVerifierVerifyHMACRejectsSignatureNotParsedByVerifier(t *testing.T) {
	params := verifierPolicyParameters("hs2019", "x-test", "")
	_, otherSignature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), nil)
	if err != nil {
		t.Fatalf("ParseRequest() failed: %v", err)
	}
	verifier, err := sigre.NewCavageVerifier(nil)
	if err != nil {
		t.Fatalf("NewCavageVerifier() failed: %v", err)
	}
	for _, test := range []struct {
		name      string
		signature *sigre.CavageSignature
	}{
		{name: "nil"},
		{name: "zero value", signature: &sigre.CavageSignature{}},
		{name: "parsed by another verifier", signature: otherSignature},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := verifier.VerifyHMAC(test.signature, sigre.HMACVerificationKey{})
			assertPackageError(t, err, sigre.ErrInvalidHTTPMessage)
		})
	}
}

func TestCavageVerifierVerifyDoesNotCallNow(t *testing.T) {
	calls := 0
	params := verifierPolicyParameters("hs2019", "(created)", ",created=100")
	verifier, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{
		Now: func() time.Time { calls++; return time.Unix(100, 0) },
	})
	if err != nil {
		t.Fatalf("ParseRequest() failed: %v", err)
	}
	before := calls
	key := fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmEd25519, fixedEd25519PublicKey(t))
	assertPackageError(t, verifier.Verify(signature, key), sigre.ErrVerification)
	if calls != before {
		t.Fatalf("Verify() called Now %d times, want 0", calls-before)
	}
}

func TestCavageVerifierRequiresSignedCreatedWithMaxSignatureAge(t *testing.T) {
	params := verifierPolicyParameters("hs2019", "x-test", ",created=100")
	_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{
		MaxSignatureAge: time.Second,
		Now:             func() time.Time { return time.Unix(100, 0) },
	})
	assertPackageError(t, err, sigre.ErrRequiredHeaderMissing)
}

func TestCavageVerifierRequiresSignedDateWithMaxDateAge(t *testing.T) {
	params := verifierPolicyParameters("hs2019", "x-test", "")
	_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{
		MaxDateAge: time.Second,
		Now:        func() time.Time { return time.Unix(100, 0) },
	})
	assertPackageError(t, err, sigre.ErrRequiredHeaderMissing)
}

func TestCavageVerifierAcceptsObsoleteHTTPTimeFormatsWithMaxDateAge(t *testing.T) {
	now := time.Date(2024, time.June, 8, 12, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		name   string
		format string
	}{
		{name: "RFC850", format: time.RFC850},
		{name: "ANSI C", format: time.ANSIC},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := rawVerifierPolicyRequest(verifierPolicyParameters("hs2019", "date", ""))
			req.Header.Set("Date", now.Format(test.format))
			_, _, err := parseVerifierPolicyRequest(req, &sigre.CavageVerificationOptions{
				MaxDateAge: time.Second,
				Now:        func() time.Time { return now },
			})
			if err != nil {
				t.Fatalf("ParseRequest() rejected a valid Date: %v", err)
			}
		})
	}
}

func TestCavageVerifierEnforcesFutureDateBoundaryWithMaxDateAge(t *testing.T) {
	for _, test := range []struct {
		name    string
		now     time.Time
		wantErr error
	}{
		{name: "exact limit is accepted", now: time.Unix(99, 0)},
		{name: "one nanosecond beyond limit is rejected", now: time.Unix(98, 999_999_999), wantErr: sigre.ErrInvalidDate},
	} {
		t.Run(test.name, func(t *testing.T) {
			params := verifierPolicyParameters("hs2019", "date", "")
			_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{
				MaxDateAge: time.Second,
				Now:        func() time.Time { return test.now },
			})
			if test.wantErr != nil {
				assertPackageError(t, err, test.wantErr)
			} else if err != nil {
				t.Fatalf("ParseRequest() rejected the exact Date boundary: %v", err)
			}
		})
	}
}

func TestNewCavageVerifierRejectsUnsafeExtensionLabels(t *testing.T) {
	_, err := sigre.NewCavageVerifier(&sigre.CavageVerificationOptions{
		Compatibility: &sigre.CavageVerificationCompatibility{
			ExtensionAlgorithms: map[string]sigre.AlgorithmID{"vendor\nlabel": sigre.AlgorithmEd25519},
		},
	})
	assertPackageError(t, err, sigre.ErrInvalidVerificationOptions)
}

func TestCavageVerifierRejectsSignedTimestampsWithFamilyExtensionLabels(t *testing.T) {
	for _, label := range []string{"rsa-custom", "hmac-custom", "ecdsa-custom"} {
		for _, header := range []string{sigre.CavageCreated, sigre.CavageExpires} {
			t.Run(label+"/"+header, func(t *testing.T) {
				params := verifierPolicyParameters(label, header, ",created=100,expires=101")
				_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{
					Now: func() time.Time { return time.Unix(100, 0) },
					Compatibility: &sigre.CavageVerificationCompatibility{
						ExtensionAlgorithms: map[string]sigre.AlgorithmID{label: sigre.AlgorithmHMACSHA512},
					},
				})
				assertPackageError(t, err, sigre.ErrInvalidSignatureAlgorithm)
			})
		}
	}
}

func TestCavageVerifierParseRequestRejectsUnresolvableRequestTarget(t *testing.T) {
	for _, test := range []struct {
		name       string
		method     string
		requestURI string
		url        *url.URL
	}{
		{name: "empty method", requestURI: "/policy", url: &url.URL{Path: "/policy"}},
		{name: "opaque absolute-form URL", method: http.MethodGet, requestURI: "example.com:80", url: &url.URL{Scheme: "example.com", Opaque: "80"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := rawVerifierPolicyRequest(verifierPolicyParameters("hs2019", "(request-target)", ""))
			req.Method = test.method
			req.RequestURI = test.requestURI
			req.URL = test.url
			_, _, err := parseVerifierPolicyRequest(req, nil)
			assertPackageError(t, err, sigre.ErrInvalidHTTPMessage)
		})
	}
}

func TestCavageVerifierParseResponseRejectsSignedRequestTargetWithoutRequest(t *testing.T) {
	verifier, err := sigre.NewCavageVerifier(nil)
	if err != nil {
		t.Fatalf("NewCavageVerifier() failed: %v", err)
	}
	res := &http.Response{Header: http.Header{
		"Signature": {verifierPolicyParameters("hs2019", "(request-target)", "")},
	}}
	_, err = verifier.ParseResponse(res)
	assertPackageError(t, err, sigre.ErrInvalidHTTPMessage)
}

func TestCavageVerifierParseRequestDoesNotCallNowWhenMessageChecksFail(t *testing.T) {
	for _, test := range []struct {
		name    string
		headers string
		prepare func(*http.Request)
		wantErr error
	}{
		{name: "missing signed field", headers: "x-missing", wantErr: sigre.ErrSignedHeaderMissing},
		{name: "unresolvable request-target", headers: "(request-target)", prepare: func(req *http.Request) { req.Method = "" }, wantErr: sigre.ErrInvalidHTTPMessage},
		{name: "forbidden control character", headers: "x-test", prepare: func(req *http.Request) { req.Header.Set("X-Test", "value\x00") }, wantErr: sigre.ErrInvalidHTTPMessage},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := rawVerifierPolicyRequest(verifierPolicyParameters("hs2019", test.headers, ",created=100"))
			if test.prepare != nil {
				test.prepare(req)
			}
			calls := 0
			_, _, err := parseVerifierPolicyRequest(req, &sigre.CavageVerificationOptions{
				Now: func() time.Time { calls++; return time.Unix(100, 0) },
			})
			assertPackageError(t, err, test.wantErr)
			if calls != 0 {
				t.Fatalf("ParseRequest() called Now %d times, want 0", calls)
			}
		})
	}
}

func TestCavageVerifierParseRequestRejectsUppercaseLegacyAlgorithmLabel(t *testing.T) {
	params := verifierPolicyParameters("RSA-SHA256", "x-test", "")
	_, _, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{
		AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256},
		Compatibility: &sigre.CavageVerificationCompatibility{
			AllowedLegacyAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256},
		},
	})
	assertPackageError(t, err, sigre.ErrInvalidSignatureAlgorithm)
}

func TestCavageVerifierVerifyHMACRejectsAlgorithmLabelMismatch(t *testing.T) {
	params := verifierPolicyParameters("hmac-sha256", "x-test", "")
	verifier, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{
		AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmHMACSHA256, sigre.AlgorithmHMACSHA512},
		Compatibility: &sigre.CavageVerificationCompatibility{
			AllowedLegacyAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmHMACSHA256},
		},
	})
	if err != nil {
		t.Fatalf("ParseRequest() failed: %v", err)
	}
	key := fixedHMACVerificationKey(verifierPolicyKeyID, sigre.AlgorithmHMACSHA512, []byte(testHMACSecret))
	assertPackageError(t, verifier.VerifyHMAC(signature, key), sigre.ErrAlgorithmMismatch)
}

func TestCavageVerifierRejectsDisallowedTrustedAlgorithmsWithOmittedAlgorithm(t *testing.T) {
	for _, test := range []struct {
		name string
		hmac bool
	}{
		{name: "RSA SHA256"},
		{name: "HMAC SHA256", hmac: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			params := verifierPolicyParameters("", "x-test", "")
			verifier, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{
				AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA512, sigre.AlgorithmHMACSHA512},
				Now:               func() time.Time { return testFixedTime },
			})
			if err != nil {
				t.Fatalf("ParseRequest() failed: %v", err)
			}
			if test.hmac {
				err = verifier.VerifyHMAC(signature, fixedHMACVerificationKey(verifierPolicyKeyID, sigre.AlgorithmHMACSHA256, []byte(testHMACSecret)))
			} else {
				err = verifier.Verify(signature, fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmRSAPKCS1v15SHA256, fixedRSAPublicKey(t)))
			}
			assertPackageError(t, err, sigre.ErrInvalidSignatureAlgorithm)
		})
	}
}

func TestCavageVerifierEnforcesRequiredHeadersWithLegacyRSA(t *testing.T) {
	for _, test := range []struct {
		name     string
		required []string
		wantErr  error
	}{
		{name: "signed fields satisfy requirements", required: []string{"date", "host", "digest"}},
		{name: "unsigned field is rejected", required: []string{"x-extra"}, wantErr: sigre.ErrRequiredHeaderMissing},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := newSignerPolicyRequest(t)
			signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
			key := fixedSigningKey(verifierPolicyKeyID, sigre.AlgorithmRSAPKCS1v15SHA256, fixedRSAPrivateKey(t))
			err := signer.SignRequest(req, key, sigre.CavageSignaturePlacementSignature, &sigre.CavageSigningOptions{
				Compatibility: &sigre.CavageSigningCompatibility{
					AlgorithmField: sigre.CavageAlgorithmFieldLegacy,
					ExactHeaders:   []string{sigre.CavageRequestTarget, "host", "date", "digest"},
				},
			})
			if err != nil {
				t.Fatalf("SignRequest() failed: %v", err)
			}
			verifier, signature, err := parseVerifierPolicyRequest(req, &sigre.CavageVerificationOptions{
				RequiredHeaders:   test.required,
				AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256, sigre.AlgorithmRSAPKCS1v15SHA512},
				Compatibility:     &sigre.CavageVerificationCompatibility{AllowedLegacyAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256}},
				Now:               func() time.Time { return testFixedTime },
			})
			if test.wantErr != nil {
				assertPackageError(t, err, test.wantErr)
				return
			}
			if err != nil {
				t.Fatalf("ParseRequest() failed: %v", err)
			}
			if err := verifier.Verify(signature, fixedPublicVerificationKey(verifierPolicyKeyID, key.Metadata.Algorithm, fixedRSAPublicKey(t))); err != nil {
				t.Fatalf("Verify() failed: %v", err)
			}
		})
	}
}

func TestCavageVerifierEnforcesMaxSignatureAgeWithExtensionEd25519(t *testing.T) {
	for _, test := range []struct {
		name    string
		age     time.Duration
		wantErr error
	}{
		{name: "within limit is accepted", age: 30 * time.Second},
		{name: "at limit is accepted", age: time.Minute},
		{name: "beyond limit is rejected", age: 61 * time.Second, wantErr: sigre.ErrInvalidCreationTime},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := newSignerPolicyRequest(t)
			signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
			key := fixedSigningKey(verifierPolicyKeyID, sigre.AlgorithmEd25519, fixedEd25519PrivateKey(t))
			err := signer.SignRequest(req, key, sigre.CavageSignaturePlacementSignature, &sigre.CavageSigningOptions{
				Compatibility: &sigre.CavageSigningCompatibility{
					ExactHeaders: []string{sigre.CavageRequestTarget, sigre.CavageCreated, "date", "host"},
					Extension:    &sigre.CavageExtensionAlgorithm{Label: "ed25519", Algorithm: sigre.AlgorithmEd25519},
				},
			})
			if err != nil {
				t.Fatalf("SignRequest() failed: %v", err)
			}
			verifier, signature, err := parseVerifierPolicyRequest(req, &sigre.CavageVerificationOptions{
				AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmEd25519},
				MaxSignatureAge:   time.Minute,
				Compatibility:     &sigre.CavageVerificationCompatibility{ExtensionAlgorithms: map[string]sigre.AlgorithmID{"ed25519": sigre.AlgorithmEd25519}},
				Now:               func() time.Time { return testFixedTime.Add(test.age) },
			})
			if test.wantErr != nil {
				assertPackageError(t, err, test.wantErr)
				return
			}
			if err != nil {
				t.Fatalf("ParseRequest() failed: %v", err)
			}
			if err := verifier.Verify(signature, fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmEd25519, fixedEd25519PublicKey(t))); err != nil {
				t.Fatalf("Verify() failed: %v", err)
			}
		})
	}
}

func TestCavageVerifierEnforcesExpirationWithExtensionEd25519(t *testing.T) {
	for _, test := range []struct {
		name    string
		age     time.Duration
		skew    time.Duration
		wantErr error
	}{
		{name: "before expiration is accepted", age: 30 * time.Second},
		{name: "after expiration is rejected", age: 61 * time.Second, wantErr: sigre.ErrSignatureExpired},
		{name: "within expired skew is accepted", age: 61 * time.Second, skew: 2 * time.Second},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := newSignerPolicyRequest(t)
			signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
			err := signer.SignRequest(req, fixedSigningKey(verifierPolicyKeyID, sigre.AlgorithmEd25519, fixedEd25519PrivateKey(t)), sigre.CavageSignaturePlacementSignature, &sigre.CavageSigningOptions{
				ExpiresAfter: time.Minute,
				Compatibility: &sigre.CavageSigningCompatibility{
					ExactHeaders: []string{sigre.CavageRequestTarget, sigre.CavageCreated, sigre.CavageExpires, "host"},
					Extension:    &sigre.CavageExtensionAlgorithm{Label: "ed25519", Algorithm: sigre.AlgorithmEd25519},
				},
			})
			if err != nil {
				t.Fatalf("SignRequest() failed: %v", err)
			}
			verifier, signature, err := parseVerifierPolicyRequest(req, &sigre.CavageVerificationOptions{
				AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmEd25519},
				Compatibility: &sigre.CavageVerificationCompatibility{
					ExtensionAlgorithms: map[string]sigre.AlgorithmID{"ed25519": sigre.AlgorithmEd25519},
					AllowedExpiredSkew:  test.skew,
				},
				Now: func() time.Time { return testFixedTime.Add(test.age) },
			})
			if test.wantErr != nil {
				assertPackageError(t, err, test.wantErr)
				return
			}
			if err != nil {
				t.Fatalf("ParseRequest() failed: %v", err)
			}
			if err := verifier.Verify(signature, fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmEd25519, fixedEd25519PublicKey(t))); err != nil {
				t.Fatalf("Verify() failed: %v", err)
			}
		})
	}
}

func TestCavageVerifierRejectsEd25519PublicKeyWithLegacyRSA(t *testing.T) {
	params := verifierPolicyParameters("rsa-sha256", "x-test", "")
	verifier, signature, err := parseVerifierPolicyRequest(rawVerifierPolicyRequest(params), &sigre.CavageVerificationOptions{
		AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256},
		Compatibility:     &sigre.CavageVerificationCompatibility{AllowedLegacyAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmRSAPKCS1v15SHA256}},
		Now:               func() time.Time { return testFixedTime },
	})
	if err != nil {
		t.Fatalf("ParseRequest() failed: %v", err)
	}
	key := fixedPublicVerificationKey(verifierPolicyKeyID, sigre.AlgorithmRSAPKCS1v15SHA256, fixedEd25519PublicKey(t))
	assertPackageError(t, verifier.Verify(signature, key), sigre.ErrAlgorithmMismatch)
}

func TestCavageResponseVerifierRejectsChangesWithLegacyHMAC(t *testing.T) {
	for _, test := range []struct {
		name            string
		differentSecret bool
	}{
		{name: "different secret", differentSecret: true},
		{name: "tampered signed Date"},
	} {
		t.Run(test.name, func(t *testing.T) {
			res := newSignerPolicyResponse()
			signer := &sigre.CavageSigner{Now: func() time.Time { return testFixedTime }}
			secret := []byte(testHMACSecret)
			err := signer.SignResponseWithHMAC(res, fixedHMACSigningKey(verifierPolicyKeyID, sigre.AlgorithmHMACSHA256, secret), &sigre.CavageSigningOptions{
				Compatibility: &sigre.CavageSigningCompatibility{
					AlgorithmField: sigre.CavageAlgorithmFieldLegacy,
					ExactHeaders:   []string{"date", "digest"},
				},
			})
			if err != nil {
				t.Fatalf("SignResponseWithHMAC() failed: %v", err)
			}
			if test.differentSecret {
				secret = []byte("wrong-secret")
			} else {
				res.Header.Set("Date", testFixedTime.Add(time.Minute).Format(http.TimeFormat))
			}
			verifier, signature := parseSignerPolicyResponse(t, res, testFixedTime, &sigre.CavageVerificationOptions{
				AllowedAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmHMACSHA256},
				Compatibility:     &sigre.CavageVerificationCompatibility{AllowedLegacyAlgorithms: []sigre.AlgorithmID{sigre.AlgorithmHMACSHA256}},
			})
			assertPackageError(t, verifier.VerifyHMAC(signature, fixedHMACVerificationKey(verifierPolicyKeyID, sigre.AlgorithmHMACSHA256, secret)), sigre.ErrVerification)
		})
	}
}

func TestCavageVerifierChecksFixedCompatibilitySignatures(t *testing.T) {
	for _, test := range []struct {
		name      string
		method    string
		url       string
		keyID     string
		algorithm sigre.AlgorithmID
		label     string
		signature string
		publicKey crypto.PublicKey
		secret    []byte
		date      string
		wantErr   error
	}{
		{
			name: "Legacy RSA SHA256 fixed signature is accepted", method: "POST", url: "https://example.com/foo?param=value&pet=dog",
			keyID: "test-key-rsa", algorithm: sigre.AlgorithmRSAPKCS1v15SHA256, label: "rsa-sha256",
			signature: `keyId="test-key-rsa",signature="dOtpLN/dEThM4gw4WBel/t5AybfCgIerAzkHzj2S3rU6OH+ODDLxcwS0UcL0L6NOCnCgw/ndz67ATcpbkSwRZ0QDAn+fTCP4Xe8Yjal/GyC9FhglQ3wTxFp6rUp5bpT7Al3NrYeAMAcvHlMeHi3b64LovkCtPY8TAf+MbKOdtxFiU8F264O5eRZ0wkSp2cBX5JOrPGEWsLY/wO1n1nG02yBzswntBsSK2CCEDra4XjIKFfzooB3tUco4b+1mflALaHMezUP8sn/B48ShoCH4+vUxjcuuJaL162coMgbw+6T1oCOCdXLUSjveqPi8PCRPkO7OIELkTdKOf+VqE5nqlA==",algorithm="rsa-sha256",headers="(request-target) host date digest"`,
			publicKey: fixedRSAPublicKey(t),
			date:      "Sat, 08 Jun 2024 10:30:00 UTC", wantErr: nil,
		},
		{
			name: "extension Ed25519 fixed signature is accepted", method: "GET", url: "https://example.com/",
			keyID: "test-key-ed25519", algorithm: sigre.AlgorithmEd25519, label: "ed25519",
			signature: `keyId="test-key-ed25519",signature="UMoMdVYlZBWj9umkv0oWSu5SDuOiZcE621beuDE7UmiGX9ttA/5drFgi5ZweInRDPj5fS70q8jQEgJni5ZGNAA==",algorithm="ed25519",headers="(request-target) host date"`,
			publicKey: fixedEd25519PublicKey(t),
			date:      "Sat, 08 Jun 2024 10:30:00 UTC", wantErr: nil,
		},
		{
			name: "Legacy HMAC SHA256 fixed signature is accepted", method: "DELETE", url: "https://example.com/resource/123",
			keyID: "test-key-hmac", algorithm: sigre.AlgorithmHMACSHA256, label: "hmac-sha256",
			signature: `keyId="test-key-hmac",signature="Su9pRLxbHq1uWcYC53G6vM07vvi57kexqkakgMi3pTs=",algorithm="hmac-sha256",headers="(request-target) date"`,
			secret:    []byte(testHMACSecret),
			date:      "Sat, 08 Jun 2024 10:30:00 UTC", wantErr: nil,
		},
		{
			name: "Legacy RSA SHA256 tampered signature is rejected", method: "POST", url: "https://example.com/foo?param=value&pet=dog",
			keyID: "test-key-rsa", algorithm: sigre.AlgorithmRSAPKCS1v15SHA256, label: "rsa-sha256",
			signature: `keyId="test-key-rsa",signature="AOtpLN/dEThM4gw4WBel/t5AybfCgIerAzkHzj2S3rU6OH+ODDLxcwS0UcL0L6NOCnCgw/ndz67ATcpbkSwRZ0QDAn+fTCP4Xe8Yjal/GyC9FhglQ3wTxFp6rUp5bpT7Al3NrYeAMAcvHlMeHi3b64LovkCtPY8TAf+MbKOdtxFiU8F264O5eRZ0wkSp2cBX5JOrPGEWsLY/wO1n1nG02yBzswntBsSK2CCEDra4XjIKFfzooB3tUco4b+1mflALaHMezUP8sn/B48ShoCH4+vUxjcuuJaL162coMgbw+6T1oCOCdXLUSjveqPi8PCRPkO7OIELkTdKOf+VqE5nqlA==",algorithm="rsa-sha256",headers="(request-target) host date digest"`,
			publicKey: fixedRSAPublicKey(t),
			date:      "Sat, 08 Jun 2024 10:30:00 UTC", wantErr: sigre.ErrVerification,
		},
		{
			name: "extension Ed25519 tampered signature is rejected", method: "GET", url: "https://example.com/",
			keyID: "test-key-ed25519", algorithm: sigre.AlgorithmEd25519, label: "ed25519",
			signature: `keyId="test-key-ed25519",signature="AMoMdVYlZBWj9umkv0oWSu5SDuOiZcE621beuDE7UmiGX9ttA/5drFgi5ZweInRDPj5fS70q8jQEgJni5ZGNAA==",algorithm="ed25519",headers="(request-target) host date"`,
			publicKey: fixedEd25519PublicKey(t),
			date:      "Sat, 08 Jun 2024 10:30:00 UTC", wantErr: sigre.ErrVerification,
		},
		{
			name: "Legacy HMAC SHA256 tampered signature is rejected", method: "DELETE", url: "https://example.com/resource/123",
			keyID: "test-key-hmac", algorithm: sigre.AlgorithmHMACSHA256, label: "hmac-sha256",
			signature: `keyId="test-key-hmac",signature="Au9pRLxbHq1uWcYC53G6vM07vvi57kexqkakgMi3pTs=",algorithm="hmac-sha256",headers="(request-target) date"`,
			secret:    []byte(testHMACSecret),
			date:      "Sat, 08 Jun 2024 10:30:00 UTC", wantErr: sigre.ErrVerification,
		},
		{
			name: "Legacy RSA SHA256 tampered Date is rejected", method: "POST", url: "https://example.com/foo?param=value&pet=dog",
			keyID: "test-key-rsa", algorithm: sigre.AlgorithmRSAPKCS1v15SHA256, label: "rsa-sha256",
			signature: `keyId="test-key-rsa",signature="dOtpLN/dEThM4gw4WBel/t5AybfCgIerAzkHzj2S3rU6OH+ODDLxcwS0UcL0L6NOCnCgw/ndz67ATcpbkSwRZ0QDAn+fTCP4Xe8Yjal/GyC9FhglQ3wTxFp6rUp5bpT7Al3NrYeAMAcvHlMeHi3b64LovkCtPY8TAf+MbKOdtxFiU8F264O5eRZ0wkSp2cBX5JOrPGEWsLY/wO1n1nG02yBzswntBsSK2CCEDra4XjIKFfzooB3tUco4b+1mflALaHMezUP8sn/B48ShoCH4+vUxjcuuJaL162coMgbw+6T1oCOCdXLUSjveqPi8PCRPkO7OIELkTdKOf+VqE5nqlA==",algorithm="rsa-sha256",headers="(request-target) host date digest"`,
			publicKey: fixedRSAPublicKey(t),
			date:      "Sat, 08 Jun 2024 11:00:00 UTC", wantErr: sigre.ErrVerification,
		},
		{
			name: "Legacy RSA SHA256 different public key is rejected", method: "POST", url: "https://example.com/foo?param=value&pet=dog",
			keyID: "test-key-rsa", algorithm: sigre.AlgorithmRSAPKCS1v15SHA256, label: "rsa-sha256",
			signature: `keyId="test-key-rsa",signature="dOtpLN/dEThM4gw4WBel/t5AybfCgIerAzkHzj2S3rU6OH+ODDLxcwS0UcL0L6NOCnCgw/ndz67ATcpbkSwRZ0QDAn+fTCP4Xe8Yjal/GyC9FhglQ3wTxFp6rUp5bpT7Al3NrYeAMAcvHlMeHi3b64LovkCtPY8TAf+MbKOdtxFiU8F264O5eRZ0wkSp2cBX5JOrPGEWsLY/wO1n1nG02yBzswntBsSK2CCEDra4XjIKFfzooB3tUco4b+1mflALaHMezUP8sn/B48ShoCH4+vUxjcuuJaL162coMgbw+6T1oCOCdXLUSjveqPi8PCRPkO7OIELkTdKOf+VqE5nqlA==",algorithm="rsa-sha256",headers="(request-target) host date digest"`,
			publicKey: loadTestPublicKeyFile(t, "testdata/cavage-draft-12/keys/rsa-public.pem"),
			date:      "Sat, 08 Jun 2024 10:30:00 UTC", wantErr: sigre.ErrVerification,
		},
		{
			name: "extension Ed25519 different public key is rejected", method: "GET", url: "https://example.com/",
			keyID: "test-key-ed25519", algorithm: sigre.AlgorithmEd25519, label: "ed25519",
			signature: `keyId="test-key-ed25519",signature="UMoMdVYlZBWj9umkv0oWSu5SDuOiZcE621beuDE7UmiGX9ttA/5drFgi5ZweInRDPj5fS70q8jQEgJni5ZGNAA==",algorithm="ed25519",headers="(request-target) host date"`,
			publicKey: ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)).Public(),
			date:      "Sat, 08 Jun 2024 10:30:00 UTC", wantErr: sigre.ErrVerification,
		},
		{
			name: "Legacy HMAC SHA256 different secret is rejected", method: "DELETE", url: "https://example.com/resource/123",
			keyID: "test-key-hmac", algorithm: sigre.AlgorithmHMACSHA256, label: "hmac-sha256",
			signature: `keyId="test-key-hmac",signature="Su9pRLxbHq1uWcYC53G6vM07vvi57kexqkakgMi3pTs=",algorithm="hmac-sha256",headers="(request-target) date"`,
			secret:    []byte("wrong-secret"),
			date:      "Sat, 08 Jun 2024 10:30:00 UTC", wantErr: sigre.ErrVerification,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			req := newTestRequest(t, test.method, test.url, "")
			req.Header.Set("Date", test.date)
			req.Header.Set("Signature", test.signature)
			req.Header.Set("Digest", "SHA-256=X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=")
			opts := &sigre.CavageVerificationOptions{
				AllowedAlgorithms: []sigre.AlgorithmID{test.algorithm},
				Compatibility:     &sigre.CavageVerificationCompatibility{},
				Now:               func() time.Time { return testFixedTime },
			}
			if test.label == "ed25519" {
				opts.Compatibility.ExtensionAlgorithms = map[string]sigre.AlgorithmID{test.label: test.algorithm}
			} else {
				opts.Compatibility.AllowedLegacyAlgorithms = []sigre.AlgorithmID{test.algorithm}
			}
			verifier, signature, err := parseVerifierPolicyRequest(req, opts)
			if err != nil {
				t.Fatalf("ParseRequest() failed: %v", err)
			}
			if got := signature.KeyID(); got != test.keyID {
				t.Fatalf("KeyID() = %q, want %q", got, test.keyID)
			}
			if test.algorithm == sigre.AlgorithmHMACSHA256 {
				err = verifier.VerifyHMAC(signature, fixedHMACVerificationKey(test.keyID, test.algorithm, test.secret))
			} else {
				err = verifier.Verify(signature, fixedPublicVerificationKey(test.keyID, test.algorithm, test.publicKey))
			}
			if test.wantErr != nil {
				assertPackageError(t, err, test.wantErr)
			} else if err != nil {
				t.Fatalf("verification failed: %v", err)
			}
		})
	}
}
