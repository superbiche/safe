package pkgaudit

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/superbiche/safe/internal/host"
)

// quiet: a server says every cut connection.
var quiet = log.New(io.Discard, "", 0)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

// noCurl is a worker without curl: whoever asks for it gets what host.Command
// gives there, and is noted.
func (d *desk) noCurl() *atomic.Int64 {
	var asked atomic.Int64
	d.request = func(io.Writer, ...string) ([]byte, error) {
		asked.Add(1)
		return nil, &host.MissingTool{Name: "curl"}
	}
	return &asked
}

// osvServer puts an HTTPS server in OSV's place, behind the transport of
// production: only the address it dials and the roots it trusts are the test's.
func (d *desk) osvServer(http2 bool, handler http.HandlerFunc) {
	d.t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = http2
	server.Config.ErrorLog = quiet
	server.StartTLS()
	d.t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	transport := newSasOSV(nil).Transport.(*http.Transport)
	transport.Proxy = nil
	transport.TLSClientConfig = &tls.Config{RootCAs: roots, ServerName: "example.com"}
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != "api.osv.dev:443" {
			d.t.Errorf("dialled %s", address)
			return nil, errors.New("not OSV")
		}
		return new(net.Dialer).DialContext(ctx, network, server.Listener.Addr().String())
	}
	d.sasTransport = transport
}

const oneListed = `{"results":[{"vulns":[{"id":"GHSA-1","modified":"` + sasAt + `"}]}]}`
const oneRecord = `{"id":"GHSA-1","modified":"` + sasAt + `","database_specific":{"severity":"LOW"}}`

func TestSasReadsOSVWithoutCurl(t *testing.T) {
	for _, http2 := range []bool{false, true} {
		d := newDesk(t)
		curl := d.noCurl()
		var asked []string
		var asking sync.Mutex
		d.osvServer(http2, func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			asking.Lock()
			asked = append(asked, r.Method+" "+r.URL.String()+" "+string(body))
			asking.Unlock()
			if r.Host != "api.osv.dev" || (r.ProtoMajor == 2) != http2 || r.Header.Get("Accept-Encoding") != "" ||
				r.Method == "POST" && r.Header.Get("Content-Type") != "application/json" {
				t.Errorf("%s %s %v", r.Proto, r.Host, r.Header)
			}
			switch r.URL.Path {
			case "/v1/querybatch":
				io.WriteString(w, `{"results":[{"vulns":[{"id":"GO-1","modified":"`+sasAt+`"}],"next_page_token":"n"}]}`)
			case "/v1/query":
				io.WriteString(w, `{"vulns":[{"id":"GHSA-1","modified":"`+sasAt+`"}]}`)
			case "/v1/vulns/GO-1": // its severity is in the record of its alias
				io.WriteString(w, `{"id":"GO-1","modified":"`+sasAt+`","aliases":["GHSA-2"]}`)
			case "/v1/vulns/GHSA-1":
				io.WriteString(w, oneRecord)
			case "/v1/vulns/GHSA-2":
				io.WriteString(w, `{"id":"GHSA-2","database_specific":{"severity":"HIGH"}}`)
			default:
				http.NotFound(w, r)
			}
		})
		osv := d.sas("npm", "left@1.0.0")[0].OSV
		if osv.Status != "complete" || len(osv.Advisories) != 2 || osv.Advisories[0].Severity != "low" || osv.Advisories[1].Severity != "high" {
			t.Errorf("%+v", osv)
		}
		all := strings.Join(asked, "\n")
		for _, want := range []string{
			`POST /v1/querybatch {"queries":[{"package":{"ecosystem":"npm","name":"left"},"version":"1.0.0"}]}`,
			`POST /v1/query {"package":{"ecosystem":"npm","name":"left"},"version":"1.0.0"}`,
			"GET /v1/vulns/GO-1 ", "GET /v1/vulns/GHSA-1 ", "GET /v1/vulns/GHSA-2 ",
		} {
			if !strings.Contains(all+"\n", want+"\n") {
				t.Errorf("not asked: %s, in\n%s", want, all)
			}
		}
		if len(asked) != 5 || curl.Load() != 0 {
			t.Errorf("curl was asked %d times, OSV:\n%s", curl.Load(), all)
		}

		// The other readers keep curl, and do not get this client.
		code, document, _ := d.evidence(t, packages("left"))
		if code != exitGO || document.Identities[0].Coverage != "missing" || len(asked) != 5 || curl.Load() != 1 {
			t.Errorf("the lane: exit %d, %+v, OSV %d, curl %d", code, document, len(asked), curl.Load())
		}
	}
}

// Every answer here holds a good document, so that only the way it came can
// make it a gap.
func TestSasTakesNoPartOfAnOSVAnswer(t *testing.T) {
	const secret = "upstream-secret"
	pad := func(document string, size int) string { return document + strings.Repeat(" ", size-len(document)) }
	answers := map[string]func(w http.ResponseWriter, document string){
		"an error":       func(w http.ResponseWriter, s string) { w.WriteHeader(500); io.WriteString(w, s) },
		"a rate limit":   func(w http.ResponseWriter, s string) { w.WriteHeader(429); io.WriteString(w, s) },
		"another status": func(w http.ResponseWriter, s string) { w.WriteHeader(203); io.WriteString(w, s) },
		"a part":         func(w http.ResponseWriter, s string) { w.WriteHeader(206); io.WriteString(w, s) },
		"nothing":        func(w http.ResponseWriter, s string) { w.WriteHeader(204) },
		"a redirect": func(w http.ResponseWriter, s string) {
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(307)
			io.WriteString(w, s)
		},
		"another origin": func(w http.ResponseWriter, s string) {
			w.Header().Set("Location", "https://evil.example/")
			w.WriteHeader(302)
			io.WriteString(w, s)
		},
		"an encoding": func(w http.ResponseWriter, s string) {
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			io.WriteString(z, s)
			z.Close()
		},
		"conflicting encodings": func(w http.ResponseWriter, s string) {
			w.Header().Add("Content-Encoding", "identity")
			w.Header().Add("Content-Encoding", "gzip")
			io.WriteString(w, s)
		},
		"unsolicited range": func(w http.ResponseWriter, s string) {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", len(s)-1, len(s)+10))
			io.WriteString(w, s)
		},
		"a short answer": func(w http.ResponseWriter, s string) {
			w.Header().Set("Content-Length", fmt.Sprint(len(s)+1))
			io.WriteString(w, s)
		},
		"a cut stream": func(w http.ResponseWriter, s string) {
			io.WriteString(w, s)
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		},
		"too long, as stated": func(w http.ResponseWriter, s string) {
			w.Header().Set("Content-Length", fmt.Sprint(maxSasResponse+1))
			io.WriteString(w, pad(s, maxSasResponse+1))
		},
		"too long, streamed": func(w http.ResponseWriter, s string) {
			w.(http.Flusher).Flush()
			io.WriteString(w, pad(s, maxSasResponse+1))
		},
		"a long header": func(w http.ResponseWriter, s string) {
			w.Header().Set("X-Long", strings.Repeat("x", 2*maxSasHeader))
			io.WriteString(w, s)
		},
		// The one that passes: the limit itself.
		"": func(w http.ResponseWriter, s string) {
			w.(http.Flusher).Flush()
			io.WriteString(w, pad(s, maxSasResponse))
		},
	}
	for name, answer := range answers {
		for _, http2 := range []bool{false, true} {
			for path, document := range map[string]string{"/v1/querybatch": `{"results":[{}]}`, "/v1/vulns/GHSA-1": oneRecord} {
				t.Run(fmt.Sprintf("%s%s http2=%v", name, path, http2), func(t *testing.T) {
					d := newDesk(t)
					curl := d.noCurl()
					var asked atomic.Int64
					d.osvServer(http2, func(w http.ResponseWriter, r *http.Request) {
						switch r.URL.Path {
						case path:
							asked.Add(1)
							w.Header().Set("X-Told", secret)
							answer(w, document)
						case "/v1/querybatch":
							io.WriteString(w, oneListed)
						default:
							t.Errorf("asked %s", r.URL)
						}
					})
					osv := d.sas("npm", "left@1.0.0")[0].OSV
					reason, hits := "OSV batch query failed", 0
					if path != "/v1/querybatch" {
						reason, hits = recordNotFetched, 1 // still listed
					}
					if name == "" {
						if osv.Status != "complete" || len(osv.Advisories) != hits {
							t.Errorf("%+v", osv)
						}
					} else if osv.Status != "missing" || !strings.Contains(osv.Reason, reason) || len(osv.Advisories) != hits {
						t.Errorf("%+v", osv)
					}
					if said := osv.Reason + d.read("out") + d.read("err"); strings.Contains(said, secret) || strings.Contains(said, "elsewhere") {
						t.Errorf("said %q", said)
					}
					if asked.Load() != 1 || curl.Load() != 0 {
						t.Errorf("asked OSV %d times, curl %d", asked.Load(), curl.Load())
					}
				})
			}
		}
	}
}

func TestSasLeavesAnOSVAnswerThatStalls(t *testing.T) {
	for _, headers := range []bool{false, true} {
		d := newDesk(t)
		waiting := make(chan struct{}, 1)
		d.osvServer(true, func(w http.ResponseWriter, r *http.Request) {
			if headers {
				w.(http.Flusher).Flush()
			}
			waiting <- struct{}{}
			<-r.Context().Done()
		})

		// The caller's cancellation reaches a request that is under way.
		ctx, cancel := context.WithCancel(context.Background())
		go func() { <-waiting; cancel() }()
		began := time.Now()
		if out, err := d.SasSignals(ctx, "npm", sasItems("npm", "left@1.0.0")); !errors.Is(err, context.Canceled) || out != nil {
			t.Errorf("headers %v: %v, %v", headers, out, err)
		}
		if took := time.Since(began); took > 8*time.Second {
			t.Errorf("headers %v: it took %v to stop", headers, took)
		}

		// So does the time of one request, which covers its body.
		d.sasOSV = newSasOSV(d.sasTransport)
		want := errSasExchange
		if headers {
			want = errSasBody
		}
		began = time.Now()
		if raw, err := d.askOSV("query", 1, osvQuery{}); err != want || raw != nil {
			t.Errorf("headers %v: %q, %v", headers, raw, err)
		}
		if took := time.Since(began); took < time.Second || took > 8*time.Second {
			t.Errorf("headers %v: a request of one second took %v", headers, took)
		}
		d.sasOSV = nil
	}
}

// body is the body of an answer, and knows whether it was closed.
type body struct {
	io.Reader
	open *atomic.Int64
}

func (b body) Close() error { b.open.Add(-1); return nil }

func TestSasClosesEveryAnswerAndHasOneClientPerBatch(t *testing.T) {
	d := newDesk(t)
	var open, asked atomic.Int64
	d.sasTransport = roundTrip(func(r *http.Request) (*http.Response, error) {
		if d.sasOSV == nil {
			t.Error("a question outside the reading")
		}
		answer := &http.Response{StatusCode: 200, Header: http.Header{}, ContentLength: -1, Request: r}
		text := oneRecord
		switch asked.Add(1) {
		case 1:
			text = `{"results":[` + listed("GHSA-1", "GHSA-2", "GHSA-3") + `]}`
		case 2:
			answer.StatusCode = 500
		case 3:
			answer.ContentLength = maxSasResponse + 1
		}
		open.Add(1)
		answer.Body = body{strings.NewReader(text), &open}
		return answer, nil
	})
	d.sas("npm", "left@1.0.0")
	if open.Load() != 0 || asked.Load() != 4 {
		t.Errorf("%d of %d answers left open", open.Load(), asked.Load())
	}
	if d.sasOSV != nil {
		t.Error("the reading changed the requests that follow it")
	}
}

func TestSasLooksAtTheWholeBatchBeforeItsFirstQuestion(t *testing.T) {
	d := newDesk(t)
	curl := d.noCurl()
	d.private("npm", "@own/*")
	d.osvServer(true, func(_ http.ResponseWriter, r *http.Request) { t.Errorf("asked %s", r.URL) })
	// The private name is alone in the second chunk of a thousand.
	specs := make([]string, 1000, 1001)
	for i := range specs {
		specs[i] = fmt.Sprintf("p%d@1.0.0", i)
	}
	out, err := d.SasSignals(context.Background(), "npm", sasItems("npm", append(specs, "@own/secret@1.0.0")...))
	if !errors.Is(err, ErrSasBatch) || out != nil || curl.Load() != 0 {
		t.Errorf("%v, %v, curl %d", out, err, curl.Load())
	}
}

// The transport of production itself, in a process that has the environment
// host.Start leaves: the operator's proxy and certificate file. The proxy leads
// to a server of this test, so nothing goes further.
func TestSasUsesTheOperatorsProxyAndCertificates(t *testing.T) {
	const child = "sas-osv-child"
	if flag.Arg(0) == child {
		d := newDesk(t)
		d.sasTransport = nil
		d.noCurl()
		if err := json.NewEncoder(os.Stderr).Encode(d.sas("npm", "left@1.0.0")[0].OSV); err != nil {
			t.Fatal(err)
		}
		return
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, DNSNames: []string{"api.osv.dev"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca := t.TempDir() + "/ca.pem"
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	osv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/querybatch" {
			io.WriteString(w, oneListed)
		} else {
			io.WriteString(w, oneRecord)
		}
	}))
	osv.Config.ErrorLog = quiet
	osv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	osv.StartTLS()
	defer osv.Close()

	var tunnels atomic.Int64
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != "api.osv.dev:443" {
			t.Errorf("the proxy was asked %s %s", r.Method, r.Host)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		tunnels.Add(1)
		far, err := net.Dial("tcp", osv.Listener.Addr().String())
		if err != nil {
			t.Error(err)
			return
		}
		defer far.Close()
		near, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer near.Close()
		io.WriteString(near, "HTTP/1.1 200 OK\r\n\r\n")
		go func() { io.Copy(far, near); far.Close() }()
		io.Copy(near, far)
	}))
	defer proxy.Close()

	runVia := func(endpoint string, environ ...string) string {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSasUsesTheOperatorsProxyAndCertificates$", child)
		cmd.Env = append([]string{"TMPDIR=" + t.TempDir(), "HTTPS_PROXY=" + endpoint}, environ...)
		var said bytes.Buffer
		cmd.Stderr = &said
		if out, err := cmd.Output(); err != nil {
			t.Fatalf("%v\n%s%s", err, out, said.String())
		}
		return said.String()
	}
	run := func(environ ...string) string { return runVia(proxy.URL, environ...) }
	if got := run("SSL_CERT_FILE=" + ca); !strings.Contains(got, `"status":"complete"`) || !strings.Contains(got, `"severity":"low"`) || tunnels.Load() == 0 {
		t.Errorf("%d tunnels, %s", tunnels.Load(), got)
	}
	// Without the operator's file the server is a stranger.
	if got := run(); !strings.Contains(got, `"status":"missing"`) || strings.Contains(got, "127.0.0.1") || strings.Contains(got, "certificate") {
		t.Errorf("an unknown certificate: %s", got)
	}
	// Simulate a system CA directory containing the server certificate.
	// An explicit bundle must not fall back to those certificates.
	dir := "SSL_CERT_DIR=" + strings.TrimSuffix(ca, "/ca.pem")
	if got := run(dir); !strings.Contains(got, `"status":"complete"`) {
		t.Errorf("directory control: %s", got)
	}
	invalid := t.TempDir() + "/bundle.pem"
	if err := os.WriteFile(invalid, []byte("no certificates"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{invalid, invalid + ".missing"} {
		if got := run(dir, "SSL_CERT_FILE="+path); !strings.Contains(got, `"status":"missing"`) || strings.Contains(got, path) {
			t.Errorf("accepted a directory certificate outside the configured bundle: %s", got)
		}
	}
	// HTTPS proxies have a second TLS handshake with an independent root.
	secure := httptest.NewUnstartedServer(proxy.Config.Handler)
	secure.Config.ErrorLog = quiet
	secure.StartTLS()
	defer secure.Close()
	if got := runVia(secure.URL, "SSL_CERT_FILE="+ca); !strings.Contains(got, `"status":"missing"`) || strings.Contains(got, secure.URL) {
		t.Fatal("accepted an untrusted proxy or exposed its address", got)
	}
	both := t.TempDir() + "/proxy-and-osv.pem"
	bundle := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: secure.Certificate().Raw})
	bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	if err := os.WriteFile(both, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := runVia(secure.URL, "SSL_CERT_FILE="+both); !strings.Contains(got, `"status":"complete"`) {
		t.Fatal("could not use a trusted HTTPS proxy", got)
	}
}
