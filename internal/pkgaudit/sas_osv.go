package pkgaudit

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"time"

	"github.com/superbiche/safe/internal/jsonfile"
)

// Sas asks OSV in this process, so that a qualification needs no curl on its
// worker and reads no curl configuration. Every other reading of this package
// still goes through Auditor.request, and neither stands in for the other: a
// question that fails here is a gap.

const (
	// maxSasResponse bounds one answer as it is read, whatever length it
	// states.
	maxSasResponse = 16 << 20
	maxSasHeader   = 64 << 10
)

// The errors are fixed words: those of net/http can hold an address of the
// operator's proxy, and an answer can hold anything.
var (
	errSasRequest  = errors.New("the OSV request could not be formed")
	errSasExchange = errors.New("the OSV request failed")
	errSasStatus   = errors.New("OSV did not answer with a document")
	errSasBody     = errors.New("the OSV answer could not be read whole")
	errSasTooLarge = errors.New("the OSV answer is too large")
)

// newSasOSV is the client of one Sas batch. The caller closes its idle
// connections.
//
// host.Start replaced this process's environment by the operator's: the proxy
// is install.network's, and so is the certificate file that the system's roots
// are read from. Neither is the caller's.
func newSasOSV(transport http.RoundTripper) *http.Client {
	if transport == nil {
		tr := &http.Transport{
			Proxy:                  http.ProxyFromEnvironment,
			ForceAttemptHTTP2:      true,
			MaxIdleConnsPerHost:    recordsAtOnce,
			MaxResponseHeaderBytes: maxSasHeader,
			// None is asked for, so that the bytes counted are the bytes read.
			DisableCompression: true,
		}
		if path := os.Getenv("SSL_CERT_FILE"); path != "" {
			// SystemCertPool would also include the system directories.
			// A broken explicit bundle must leave a gap, never fall back.
			roots := x509.NewCertPool()
			if raw, err := jsonfile.ReadRegular(path); err == nil {
				roots.AppendCertsFromPEM(raw)
			}
			tr.TLSClientConfig = &tls.Config{RootCAs: roots}
		}
		transport = tr
	}
	return &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// askOSV puts a question to one endpoint of OSV.
func (a *Auditor) askOSV(endpoint string, seconds int, question any) ([]byte, error) {
	if a.sasOSV == nil {
		return a.post(osvAPI+endpoint, seconds, question)
	}
	body, err := json.Marshal(question)
	if err != nil {
		return nil, errSasRequest
	}
	return a.exchangeOSV(http.MethodPost, endpoint, seconds, body)
}

// readOSV fetches the record of one advisory. What curl says of a failure goes
// to stderr; the client of Sas says nothing.
func (a *Auditor) readOSV(stderr io.Writer, id string) ([]byte, error) {
	const seconds = 8
	endpoint := "vulns/" + url.PathEscape(id)
	if a.sasOSV == nil {
		return a.getSaying(stderr, osvAPI+endpoint, seconds)
	}
	return a.exchangeOSV(http.MethodGet, endpoint, seconds, nil)
}

// exchangeOSV makes one request. The deadline covers all of it, to the last
// byte of the answer.
func (a *Auditor) exchangeOSV(method, endpoint string, seconds int, body []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(a.ctx, time.Duration(seconds)*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, method, osvAPI+endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, errSasRequest
	}
	if method == http.MethodPost {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := a.sasOSV.Do(request)
	if err != nil {
		return nil, errSasExchange
	}
	defer response.Body.Close()
	// A redirect, a partial answer and an encoding nobody asked for are no
	// document.
	encodings := response.Header.Values("Content-Encoding")
	if response.StatusCode != http.StatusOK || len(response.Header.Values("Content-Range")) != 0 ||
		len(encodings) > 1 || len(encodings) == 1 && encodings[0] != "identity" {
		return nil, errSasStatus
	}
	if response.ContentLength > maxSasResponse {
		return nil, errSasTooLarge
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxSasResponse+1))
	switch {
	case err != nil:
		return nil, errSasBody
	case len(raw) > maxSasResponse:
		return nil, errSasTooLarge
	}
	return raw, nil
}
