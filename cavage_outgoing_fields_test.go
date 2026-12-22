package sigre

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"errors"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCavageSignerRequiresCanonicalMapKeysOnlyForSignedFields(t *testing.T) {
	key := HMACSigningKey{
		Metadata: TrustedKeyMetadata{KeyID: "outgoing-map-key", Algorithm: AlgorithmHMACSHA512},
		Secret:   signingStringTestSecret,
	}
	fixedTime := time.Unix(1700000000, 0)
	tests := []struct {
		name          string
		response      bool
		header        http.Header
		signedHeaders []string
		wantErr       error
	}{
		{
			name:          "request canonical and noncanonical signed keys",
			header:        http.Header{"X-Test": {"one"}, "x-test": {"two"}},
			signedHeaders: []string{"x-test"},
			wantErr:       ErrInvalidHTTPMessage,
		},
		{
			name:          "request only noncanonical signed key",
			header:        http.Header{"x-test": {"two"}},
			signedHeaders: []string{"x-test"},
			wantErr:       ErrInvalidHTTPMessage,
		},
		{
			name:          "response canonical and noncanonical signed keys",
			response:      true,
			header:        http.Header{"X-Test": {"one"}, "x-test": {"two"}},
			signedHeaders: []string{"x-test"},
			wantErr:       ErrInvalidHTTPMessage,
		},
		{
			name:          "request signed noncanonical Bearer authorization",
			header:        http.Header{"authorization": {"Bearer x"}},
			signedHeaders: []string{"authorization"},
			wantErr:       ErrInvalidHTTPMessage,
		},
		{
			name:          "response only noncanonical host key",
			response:      true,
			header:        http.Header{"host": {"example.test"}},
			signedHeaders: []string{"host"},
			wantErr:       ErrInvalidHTTPMessage,
		},
		{
			name:   "unsigned noncanonical keys are accepted",
			header: http.Header{"X-Unrelated": {"one"}, "x-unrelated": {"two"}},
		},
		{
			name:          "invalid field name is ignored",
			header:        http.Header{"Hoſt": {"ignored.example"}},
			signedHeaders: []string{"host"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			header := tt.header.Clone()
			before := header.Clone()
			opts := &CavageSigningOptions{AdditionalHeaders: tt.signedHeaders}
			signer := &CavageSigner{Now: func() time.Time { return fixedTime }}
			req := outgoingTestRequest(http.MethodGet)
			var err error
			if tt.response {
				res := outgoingTestResponse()
				res.Header = header
				err = signer.SignResponseWithHMAC(res, key, opts)
			} else {
				req.Header = header
				err = signer.SignRequestWithHMAC(req, key, CavageSignaturePlacementSignature, opts)
			}
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Errorf("signing error = %v, want %v", err, tt.wantErr)
				}
				if !reflect.DeepEqual(header, before) {
					t.Errorf("Header changed after failed signing\ngot:  %#v\nwant: %#v", header, before)
				}
				return
			}
			if err != nil {
				t.Fatalf("signing failed: %v", err)
			}
			wire := writeOutgoingRequest(t, req)
			if strings.Contains(wire, "Hoſt") {
				t.Fatal("Request.Write() sent an invalid field name")
			}
			received, err := http.ReadRequest(bufio.NewReader(strings.NewReader(wire)))
			if err != nil {
				t.Fatalf("http.ReadRequest() failed: %v", err)
			}
			defer received.Body.Close()
			verifier, err := NewCavageVerifier(&CavageVerificationOptions{Now: func() time.Time { return fixedTime }})
			if err != nil {
				t.Fatalf("NewCavageVerifier() failed: %v", err)
			}
			signature, err := verifier.ParseRequest(received)
			if err != nil {
				t.Fatalf("ParseRequest() failed: %v", err)
			}
			if err := verifier.VerifyHMAC(signature, HMACVerificationKey{Metadata: key.Metadata, Secret: key.Secret}); err != nil {
				t.Fatalf("VerifyHMAC() after Request.Write() failed: %v", err)
			}
		})
	}
}

func TestCavageRequestSignerUsesOutgoingHost(t *testing.T) {
	tests := []struct {
		name string
		host string
		url  *url.URL
		want string
	}{
		{
			name: "Request Host",
			host: "real.example:8443",
			url:  &url.URL{Scheme: "https", Host: "url.example", Path: "/"},
			want: "real.example:8443",
		},
		{
			name: "URL Host fallback",
			url:  &url.URL{Scheme: "https", Host: "fallback.example:8080", Path: "/"},
			want: "fallback.example:8080",
		},
		{
			name: "international domain name",
			host: "münich.example:8443",
			url:  &url.URL{Scheme: "https", Host: "unused.example", Path: "/"},
			want: "xn--mnich-kva.example:8443",
		},
		{
			name: "zoned IPv6 literal",
			host: "[fe80::1%en0]:8080",
			url:  &url.URL{Scheme: "https", Host: "unused.example", Path: "/"},
			want: "[fe80::1]:8080",
		},
		{
			name: "IPv6 literal",
			host: "[2001:db8::1]:443",
			url:  &url.URL{Scheme: "https", Host: "unused.example", Path: "/"},
			want: "[2001:db8::1]:443",
		},
		{
			name: "empty Host field",
			url:  &url.URL{Path: "/"},
			want: "",
		},
		{
			name: "invalid Host field is cleared by net/http",
			host: "invalid host",
			url:  &url.URL{Scheme: "https", Host: "unused.example", Path: "/"},
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := &http.Request{
				Method: "GET",
				URL:    tt.url,
				Host:   tt.host,
				Header: make(http.Header),
			}
			if err := NewCavageSigner().SignRequestWithHMAC(
				req,
				signingStringHMACSigningKey("outgoing-host-key"),
				CavageSignaturePlacementSignature,
				signingStringOptions([]string{"host"}),
			); err != nil {
				t.Fatalf("SignRequestWithHMAC() failed: %v", err)
			}
			assertCavageHMACSignature(t, req.Header.Get(HeaderSignature), "host: "+tt.want)

			wireReq := &http.Request{
				Method: "GET",
				URL:    cloneOutgoingTestURL(tt.url),
				Host:   tt.host,
				Header: make(http.Header),
			}
			wire := writeOutgoingRequest(t, wireReq)
			assertOutgoingWireField(t, wire, "Host", []string{tt.want})
		})
	}
}

func TestCavageRequestSignerRejectsHostWithoutURL(t *testing.T) {
	req := &http.Request{Method: "GET", Host: "example.test", Header: make(http.Header)}
	err := NewCavageSigner().SignRequestWithHMAC(
		req,
		signingStringHMACSigningKey("missing-url-key"),
		CavageSignaturePlacementSignature,
		signingStringOptions([]string{"host"}),
	)
	if !errors.Is(err, ErrInvalidHTTPMessage) {
		t.Fatalf("SignRequestWithHMAC() error = %v, want ErrInvalidHTTPMessage", err)
	}
	if req.Header.Get(HeaderSignature) != "" {
		t.Fatalf("Signature was added after failed signing: %q", req.Header.Get(HeaderSignature))
	}
}

func TestCavageRequestSignerRejectsHostNotConvertibleToASCII(t *testing.T) {
	req := &http.Request{
		Method: "GET",
		Host:   "xn--é.example",
		URL:    &url.URL{Scheme: "https", Host: "unused.example", Path: "/"},
		Header: make(http.Header),
	}
	err := NewCavageSigner().SignRequestWithHMAC(
		req,
		signingStringHMACSigningKey("unconvertible-host-key"),
		CavageSignaturePlacementSignature,
		signingStringOptions([]string{"host"}),
	)
	if !errors.Is(err, ErrInvalidHTTPMessage) {
		t.Fatalf("SignRequestWithHMAC() error = %v, want ErrInvalidHTTPMessage", err)
	}
	assertOutgoingHeaderUnchanged(t, req.Header, http.Header{})
}

func TestCavageRequestSignerRejectsHostUnderNonCanonicalMapKey(t *testing.T) {
	for _, key := range []string{"host", "HOST", "hOsT"} {
		t.Run(key, func(t *testing.T) {
			req := &http.Request{
				Method: "GET",
				URL:    &url.URL{Scheme: "https", Host: "example.test", Path: "/"},
				Host:   "example.test",
				Header: http.Header{key: []string{"example.test"}},
			}
			err := NewCavageSigner().SignRequestWithHMAC(
				req,
				signingStringHMACSigningKey("noncanonical-host-key"),
				CavageSignaturePlacementSignature,
				signingStringOptions([]string{"host"}),
			)
			if !errors.Is(err, ErrInvalidHTTPMessage) {
				t.Fatalf("SignRequestWithHMAC() error = %v, want ErrInvalidHTTPMessage", err)
			}
			if req.Header.Get(HeaderSignature) != "" {
				t.Fatalf("Signature was added after failed signing: %q", req.Header.Get(HeaderSignature))
			}
		})
	}
}

func TestCavageSignerIgnoresHostAndContentLengthInHeader(t *testing.T) {
	t.Run("request", func(t *testing.T) {
		body := &outgoingCountingBody{reader: strings.NewReader("abc")}
		req := outgoingTestRequest("POST")
		req.Host = "real.example"
		req.Body = body
		req.ContentLength = 3
		req.Header["Host"] = []string{"header.example"}
		req.Header["Content-Length"] = []string{"999"}
		wantHeader := req.Header.Clone()
		if err := NewCavageSigner().SignRequestWithHMAC(
			req,
			signingStringHMACSigningKey("request-header-ignored-key"),
			CavageSignaturePlacementSignature,
			signingStringOptions([]string{"host", "content-length"}),
		); err != nil {
			t.Fatalf("SignRequestWithHMAC() failed: %v", err)
		}
		assertCavageHMACSignature(t, req.Header.Get(HeaderSignature), "host: real.example\ncontent-length: 3")
		wantHeader.Set(HeaderSignature, req.Header.Get(HeaderSignature))
		if !reflect.DeepEqual(req.Header, wantHeader) {
			t.Fatalf("signing modified fields other than Signature\ngot:  %#v\nwant: %#v", req.Header, wantHeader)
		}
		if body.reads != 0 || body.closes != 0 {
			t.Fatalf("signing used Body: reads=%d closes=%d", body.reads, body.closes)
		}

		wire := writeOutgoingRequest(t, req)
		assertOutgoingWireField(t, wire, "Host", []string{"real.example"})
		assertOutgoingWireField(t, wire, "Content-Length", []string{"3"})
	})

	t.Run("response", func(t *testing.T) {
		body := &outgoingCountingBody{reader: strings.NewReader("abc")}
		res := outgoingTestResponse()
		res.Body = body
		res.ContentLength = 3
		res.Header["Content-Length"] = []string{"999"}
		wantHeader := res.Header.Clone()
		if err := NewCavageSigner().SignResponseWithHMAC(
			res,
			signingStringHMACSigningKey("response-header-ignored-key"),
			signingStringOptions([]string{"content-length"}),
		); err != nil {
			t.Fatalf("SignResponseWithHMAC() failed: %v", err)
		}
		assertCavageHMACSignature(t, res.Header.Get(HeaderSignature), "content-length: 3")
		wantHeader.Set(HeaderSignature, res.Header.Get(HeaderSignature))
		if !reflect.DeepEqual(res.Header, wantHeader) {
			t.Fatalf("signing modified fields other than Signature\ngot:  %#v\nwant: %#v", res.Header, wantHeader)
		}
		if body.reads != 0 || body.closes != 0 {
			t.Fatalf("signing used Body: reads=%d closes=%d", body.reads, body.closes)
		}

		assertOutgoingWireField(t, writeOutgoingResponse(t, res), "Content-Length", []string{"3"})
	})
}

func TestCavageRequestSignerSignsContentLengthThatRequestWriteSends(t *testing.T) {
	for _, method := range []string{"GET", "HEAD", "DELETE", "POST", "PUT", "PATCH", "CUSTOM"} {
		t.Run(method, func(t *testing.T) {
			body := &outgoingCountingBody{reader: strings.NewReader("abc")}
			req := outgoingTestRequest(method)
			req.Body = body
			req.ContentLength = 3
			if err := NewCavageSigner().SignRequestWithHMAC(
				req,
				signingStringHMACSigningKey("request-content-length-key"),
				CavageSignaturePlacementSignature,
				signingStringOptions([]string{"content-length"}),
			); err != nil {
				t.Fatalf("SignRequestWithHMAC() failed: %v", err)
			}
			assertCavageHMACSignature(t, req.Header.Get(HeaderSignature), "content-length: 3")
			if body.reads != 0 || body.closes != 0 {
				t.Fatalf("signing used Body: reads=%d closes=%d", body.reads, body.closes)
			}

			assertOutgoingWireField(t, writeOutgoingRequest(t, req), "Content-Length", []string{"3"})
		})
	}
}

func TestCavageResponseSignerSignsContentLengthThatResponseWriteSends(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		protoMinor int
		request    *http.Request
	}{
		{name: "200", statusCode: http.StatusOK, protoMinor: 1},
		{name: "204", statusCode: http.StatusNoContent, protoMinor: 1},
		{name: "304", statusCode: http.StatusNotModified, protoMinor: 1},
		{name: "response to HEAD", statusCode: http.StatusOK, protoMinor: 1, request: &http.Request{Method: http.MethodHead}},
		{name: "HTTP/1.0", statusCode: http.StatusOK, protoMinor: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := &outgoingCountingBody{reader: strings.NewReader("abc")}
			res := outgoingTestResponse()
			res.Status = ""
			res.StatusCode = tt.statusCode
			res.ProtoMinor = tt.protoMinor
			res.Request = tt.request
			res.Body = body
			res.ContentLength = 3
			if err := NewCavageSigner().SignResponseWithHMAC(
				res,
				signingStringHMACSigningKey("response-content-length-key"),
				signingStringOptions([]string{"content-length"}),
			); err != nil {
				t.Fatalf("SignResponseWithHMAC() failed: %v", err)
			}
			assertCavageHMACSignature(t, res.Header.Get(HeaderSignature), "content-length: 3")
			if body.reads != 0 || body.closes != 0 {
				t.Fatalf("signing used Body: reads=%d closes=%d", body.reads, body.closes)
			}

			assertOutgoingWireField(t, writeOutgoingResponse(t, res), "Content-Length", []string{"3"})
		})
	}
}

func TestCavageSignerSignsSmallestPositiveContentLength(t *testing.T) {
	t.Run("request", func(t *testing.T) {
		req := outgoingTestRequest("POST")
		req.Body = io.NopCloser(strings.NewReader("a"))
		req.ContentLength = 1
		if err := NewCavageSigner().SignRequestWithHMAC(
			req,
			signingStringHMACSigningKey("request-length-one-key"),
			CavageSignaturePlacementSignature,
			signingStringOptions([]string{"content-length"}),
		); err != nil {
			t.Fatalf("SignRequestWithHMAC() failed: %v", err)
		}
		assertCavageHMACSignature(t, req.Header.Get(HeaderSignature), "content-length: 1")
	})

	t.Run("response", func(t *testing.T) {
		res := outgoingTestResponse()
		res.Body = io.NopCloser(strings.NewReader("a"))
		res.ContentLength = 1
		if err := NewCavageSigner().SignResponseWithHMAC(
			res,
			signingStringHMACSigningKey("response-length-one-key"),
			signingStringOptions([]string{"content-length"}),
		); err != nil {
			t.Fatalf("SignResponseWithHMAC() failed: %v", err)
		}
		assertCavageHMACSignature(t, res.Header.Get(HeaderSignature), "content-length: 1")
	})
}

func TestCavageSignerRejectsContentLengthUnlessBodyHasPositiveLengthAndNoTransferEncoding(t *testing.T) {
	tests := []struct {
		name             string
		body             io.ReadCloser
		contentLength    int64
		transferEncoding []string
	}{
		{name: "nil Body", body: nil, contentLength: 3},
		{name: "http.NoBody", body: http.NoBody, contentLength: 3},
		{name: "zero ContentLength", body: io.NopCloser(strings.NewReader("abc")), contentLength: 0},
		{name: "negative ContentLength", body: io.NopCloser(strings.NewReader("abc")), contentLength: -1},
		{name: "chunked TransferEncoding", body: io.NopCloser(strings.NewReader("abc")), contentLength: 3, transferEncoding: []string{"chunked"}},
		{name: "identity TransferEncoding", body: io.NopCloser(strings.NewReader("abc")), contentLength: 3, transferEncoding: []string{"identity"}},
	}
	for _, tt := range tests {
		t.Run("request with "+tt.name, func(t *testing.T) {
			req := outgoingTestRequest("POST")
			req.Body = tt.body
			req.ContentLength = tt.contentLength
			req.TransferEncoding = tt.transferEncoding
			before := req.Header.Clone()
			err := NewCavageSigner().SignRequestWithHMAC(
				req,
				signingStringHMACSigningKey("request-unsignable-length-key"),
				CavageSignaturePlacementSignature,
				signingStringOptions([]string{"content-length"}),
			)
			if !errors.Is(err, ErrInvalidHTTPMessage) {
				t.Fatalf("SignRequestWithHMAC() error = %v, want ErrInvalidHTTPMessage", err)
			}
			assertOutgoingHeaderUnchanged(t, req.Header, before)
		})

		t.Run("response with "+tt.name, func(t *testing.T) {
			res := outgoingTestResponse()
			res.Body = tt.body
			res.ContentLength = tt.contentLength
			res.TransferEncoding = tt.transferEncoding
			before := res.Header.Clone()
			err := NewCavageSigner().SignResponseWithHMAC(
				res,
				signingStringHMACSigningKey("response-unsignable-length-key"),
				signingStringOptions([]string{"content-length"}),
			)
			if !errors.Is(err, ErrInvalidHTTPMessage) {
				t.Fatalf("SignResponseWithHMAC() error = %v, want ErrInvalidHTTPMessage", err)
			}
			assertOutgoingHeaderUnchanged(t, res.Header, before)
		})
	}
}

func TestCavageSignerRejectsTransferEncodingAndTrailerAsSignedHeaders(t *testing.T) {
	key := HMACSigningKey{
		Metadata: TrustedKeyMetadata{KeyID: "framing-field-key", Algorithm: AlgorithmHMACSHA512},
		Secret:   signingStringTestSecret,
	}
	tests := []struct {
		name string
		opts *CavageSigningOptions
	}{
		{name: "AdditionalHeaders transfer-encoding", opts: &CavageSigningOptions{AdditionalHeaders: []string{"transfer-encoding"}}},
		{name: "AdditionalHeaders Trailer", opts: &CavageSigningOptions{AdditionalHeaders: []string{"Trailer"}}},
		{name: "ExactHeaders Transfer-Encoding", opts: signingStringOptions([]string{"Transfer-Encoding"})},
		{name: "ExactHeaders trailer", opts: signingStringOptions([]string{"trailer"})},
	}
	for _, tt := range tests {
		t.Run("request with "+tt.name, func(t *testing.T) {
			req := outgoingTestRequest("POST")
			req.Body = io.NopCloser(strings.NewReader("abc"))
			req.TransferEncoding = []string{"chunked"}
			req.Trailer = http.Header{"X-Trace": nil}
			before := req.Header.Clone()
			err := NewCavageSigner().SignRequestWithHMAC(
				req,
				key,
				CavageSignaturePlacementSignature,
				tt.opts,
			)
			if !errors.Is(err, ErrInvalidSigningOptions) {
				t.Fatalf("SignRequestWithHMAC() error = %v, want ErrInvalidSigningOptions", err)
			}
			assertOutgoingHeaderUnchanged(t, req.Header, before)
		})

		t.Run("response with "+tt.name, func(t *testing.T) {
			res := outgoingTestResponse()
			res.Body = io.NopCloser(strings.NewReader("abc"))
			res.TransferEncoding = []string{"chunked"}
			res.Trailer = http.Header{"X-Trace": nil}
			before := res.Header.Clone()
			err := NewCavageSigner().SignResponseWithHMAC(
				res,
				key,
				tt.opts,
			)
			if !errors.Is(err, ErrInvalidSigningOptions) {
				t.Fatalf("SignResponseWithHMAC() error = %v, want ErrInvalidSigningOptions", err)
			}
			assertOutgoingHeaderUnchanged(t, res.Header, before)
		})
	}
}

func TestCavageRequestSignerChecksContentLengthOnlyWhenSigned(t *testing.T) {
	body := &outgoingCountingBody{reader: strings.NewReader("abc")}
	req := outgoingTestRequest("GET")
	req.Body = body
	req.ContentLength = 0
	if err := NewCavageSigner().SignRequestWithHMAC(
		req,
		signingStringHMACSigningKey("unsigned-content-length-key"),
		CavageSignaturePlacementSignature,
		signingStringOptions([]string{"host"}),
	); err != nil {
		t.Fatalf("SignRequestWithHMAC() rejected an unsigned content-length: %v", err)
	}
	assertCavageHMACSignature(t, req.Header.Get(HeaderSignature), "host: example.test")
	if body.reads != 0 || body.closes != 0 {
		t.Fatalf("signing used Body: reads=%d closes=%d", body.reads, body.closes)
	}
}

func TestCavageSignerPreservesNilHeaderOnOutgoingFieldError(t *testing.T) {
	t.Run("request", func(t *testing.T) {
		req := &http.Request{
			Method: "GET",
			URL:    &url.URL{Scheme: "https", Host: "example.test", Path: "/"},
			Host:   "example.test",
			Header: nil,
		}
		err := NewCavageSigner().SignRequestWithHMAC(
			req,
			signingStringHMACSigningKey("nil-request-header-key"),
			CavageSignaturePlacementSignature,
			signingStringOptions([]string{"content-length"}),
		)
		if !errors.Is(err, ErrInvalidHTTPMessage) {
			t.Fatalf("SignRequestWithHMAC() error = %v, want ErrInvalidHTTPMessage", err)
		}
		if req.Header != nil {
			t.Fatalf("Request.Header = %#v, want nil", req.Header)
		}
	})

	t.Run("response", func(t *testing.T) {
		body := &outgoingCountingBody{reader: strings.NewReader("abc")}
		res := outgoingTestResponse()
		res.Header = nil
		res.Body = body
		res.ContentLength = 0
		err := NewCavageSigner().SignResponseWithHMAC(
			res,
			signingStringHMACSigningKey("nil-response-header-key"),
			signingStringOptions([]string{"content-length"}),
		)
		if !errors.Is(err, ErrInvalidHTTPMessage) {
			t.Fatalf("SignResponseWithHMAC() error = %v, want ErrInvalidHTTPMessage", err)
		}
		if res.Header != nil {
			t.Fatalf("Response.Header = %#v, want nil", res.Header)
		}
		if body.reads != 0 || body.closes != 0 {
			t.Fatalf("failed signing used Body: reads=%d closes=%d", body.reads, body.closes)
		}
	})
}

func TestCavageSignerSignsOutgoingContentLengthWithAsymmetricKey(t *testing.T) {
	req, err := http.NewRequest("POST", "https://example.test/inbox", strings.NewReader("abc"))
	if err != nil {
		t.Fatalf("http.NewRequest() failed: %v", err)
	}
	privateKey := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	err = NewCavageSigner().SignRequest(
		req,
		SigningKey{
			Metadata:   TrustedKeyMetadata{KeyID: "asymmetric-outgoing-key", Algorithm: AlgorithmEd25519},
			PrivateKey: privateKey,
		},
		CavageSignaturePlacementSignature,
		signingStringOptions([]string{"content-length"}),
	)
	if err != nil {
		t.Fatalf("SignRequest() failed: %v", err)
	}
	if req.Header.Get(HeaderSignature) == "" {
		t.Fatal("SignRequest() did not write Signature")
	}

	params, err := parseCavageParams(req.Header.Get(HeaderSignature))
	if err != nil {
		t.Fatalf("parseCavageParams() failed: %v", err)
	}
	if !ed25519.Verify(privateKey.Public().(ed25519.PublicKey), []byte("content-length: 3"), params.Signature) {
		t.Fatal("SignRequest() signature does not cover fixed signing string")
	}
}

func outgoingTestRequest(method string) *http.Request {
	return &http.Request{
		Method: method,
		URL:    &url.URL{Scheme: "https", Host: "example.test", Path: "/inbox"},
		Host:   "example.test",
		Header: make(http.Header),
	}
}

func outgoingTestResponse() *http.Response {
	return &http.Response{
		Status:        "200 OK",
		StatusCode:    http.StatusOK,
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        make(http.Header),
		ContentLength: 0,
	}
}

type outgoingCountingBody struct {
	reader io.Reader
	reads  int
	closes int
}

func (b *outgoingCountingBody) Read(p []byte) (int, error) {
	b.reads++
	return b.reader.Read(p)
}

func (b *outgoingCountingBody) Close() error {
	b.closes++
	return nil
}

func cloneOutgoingTestURL(u *url.URL) *url.URL {
	if u == nil {
		return nil
	}
	clone := *u
	return &clone
}

func writeOutgoingRequest(t *testing.T, req *http.Request) string {
	t.Helper()
	var wire bytes.Buffer
	if err := req.Write(&wire); err != nil {
		t.Fatalf("Request.Write() failed: %v", err)
	}
	return wire.String()
}

func writeOutgoingResponse(t *testing.T, res *http.Response) string {
	t.Helper()
	var wire bytes.Buffer
	if err := res.Write(&wire); err != nil {
		t.Fatalf("Response.Write() failed: %v", err)
	}
	return wire.String()
}

func assertOutgoingHeaderUnchanged(t *testing.T, got, want http.Header) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Header changed after failed signing\ngot:  %#v\nwant: %#v", got, want)
	}
}

func assertOutgoingWireField(t *testing.T, wire, name string, want []string) {
	t.Helper()
	headerEnd := strings.Index(wire, "\r\n\r\n")
	if headerEnd < 0 {
		t.Fatalf("HTTP wire form has no complete header section: %q", wire)
	}
	var got []string
	for _, line := range strings.Split(wire[:headerEnd], "\r\n")[1:] {
		fieldName, fieldValue, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(fieldName, name) {
			got = append(got, strings.Trim(fieldValue, " \t"))
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("wire field %s = %#v, want %#v\nwire: %q", name, got, want, wire[:headerEnd])
	}
}
