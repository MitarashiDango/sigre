package sigre

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// rejectNonCanonicalOutgoingFieldKeys rejects alternate spellings of signed
// fields because Request.Write and Response.Write send them, while the signing
// string reads only canonical map keys. Invalid field names are excluded because
// net/http drops them when writing headers.
func rejectNonCanonicalOutgoingFieldKeys(header http.Header, signedHeaders []string) error {
	for key := range header {
		canonicalName := http.CanonicalHeaderKey(key)
		if key != canonicalName && slices.Contains(signedHeaders, strings.ToLower(key)) {
			return fmt.Errorf("%w: non-canonical %s map key is ambiguous for outgoing signing", ErrInvalidHTTPMessage, canonicalName)
		}
	}
	return nil
}

func resolveOutgoingRequestFields(req *http.Request, header http.Header, signedHeaders []string) (http.Header, error) {
	signsHost := slices.Contains(signedHeaders, "host")
	signsContentLength := slices.Contains(signedHeaders, "content-length")
	if !signsHost && !signsContentLength {
		return header, nil
	}
	resolved := header.Clone()
	if signsHost {
		host, err := outgoingRequestHost(req)
		if err != nil {
			return nil, err
		}
		resolved["Host"] = []string{host}
	}
	if signsContentLength {
		contentLength, err := outgoingContentLength(req.ContentLength, req.TransferEncoding, req.Body)
		if err != nil {
			return nil, err
		}
		resolved["Content-Length"] = []string{contentLength}
	}
	return resolved, nil
}

func resolveOutgoingResponseFields(res *http.Response, header http.Header, signedHeaders []string) (http.Header, error) {
	if !slices.Contains(signedHeaders, "content-length") {
		return header, nil
	}
	contentLength, err := outgoingContentLength(res.ContentLength, res.TransferEncoding, res.Body)
	if err != nil {
		return nil, err
	}
	resolved := header.Clone()
	resolved["Content-Length"] = []string{contentLength}
	return resolved, nil
}

// Other combinations are rejected rather than predicted: whether net/http sends
// Content-Length for them depends on the method, the status code, and the
// protocol version, and those rules are not part of the net/http contract.
func outgoingContentLength(contentLength int64, transferEncoding []string, body io.ReadCloser) (string, error) {
	if contentLength <= 0 || len(transferEncoding) > 0 || body == nil || body == http.NoBody {
		return "", fmt.Errorf("%w: content-length can be signed only with a Body, a positive ContentLength, and no TransferEncoding", ErrInvalidHTTPMessage)
	}
	return strconv.FormatInt(contentLength, 10), nil
}

func validateOutgoingHTTPFieldValue(name, value string) error {
	if byteIndex, ok := forbiddenHeaderValueByteIndex(value); ok {
		return fmt.Errorf("%w: HTTP field %q value index 0 contains a forbidden control byte at byte position %d", ErrInvalidHTTPMessage, name, byteIndex+1)
	}
	return nil
}

func outgoingRequestHost(req *http.Request) (string, error) {
	if req.URL == nil {
		return "", fmt.Errorf("%w: request host cannot be determined without URL", ErrInvalidHTTPMessage)
	}
	source := req.Host
	if source == "" {
		source = req.URL.Host
	}
	if err := validateOutgoingHTTPFieldValue("host", source); err != nil {
		return "", err
	}
	return normalizeOutgoingRequestHost(source)
}

// normalizeOutgoingRequestHost delegates to Request.Write so host IDNA
// conversion, invalid-host clearing, and IPv6 zone removal stay aligned with
// the Go 1.26 net/http request writer without copying its internal httpguts use.
// TestCavageRequestSignerUsesOutgoingHost checks this behavior against
// Request.Write output.
func normalizeOutgoingRequestHost(host string) (string, error) {
	req := &http.Request{
		Method: "GET",
		URL:    &url.URL{Host: host, Path: "/"},
		Host:   host,
		Header: make(http.Header),
	}
	var wire bytes.Buffer
	if err := req.Write(&wire); err != nil {
		return "", fmt.Errorf("%w: request Host cannot be represented by net/http", ErrInvalidHTTPMessage)
	}
	lines := strings.SplitN(wire.String(), "\r\n", 3)
	if len(lines) < 2 {
		return "", fmt.Errorf("%w: net/http did not write a Host field", ErrInvalidHTTPMessage)
	}
	name, value, ok := strings.Cut(lines[1], ":")
	if !ok || name != "Host" {
		return "", fmt.Errorf("%w: net/http did not write a Host field", ErrInvalidHTTPMessage)
	}
	return strings.TrimPrefix(value, " "), nil
}
