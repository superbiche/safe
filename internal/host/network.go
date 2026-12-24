package host

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

// A proxy and a certificate bundle are the operator's configuration, never
// the caller's environment.
type networkConfig struct {
	Install struct {
		Network struct {
			Proxy   any `json:"proxy"`
			NoProxy any `json:"no_proxy"`
			CAFile  any `json:"ca_file"`
		} `json:"network"`
	} `json:"install"`
}

var httpURL = regexp.MustCompile(`^https?://\S+$`)

func (h *Host) readNetwork() {
	raw := readRegular(h.Roots.Config + "/run/config.json")
	if !strings.Contains(string(raw), `"network"`) {
		return
	}
	var cfg networkConfig
	if json.Unmarshal(raw, &cfg) != nil {
		return
	}
	net := cfg.Install.Network
	if proxy := setting(net.Proxy); proxy != "" {
		if httpURL.MatchString(proxy) {
			for _, name := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
				h.network = append(h.network, name+"="+proxy)
			}
		} else {
			h.Errorf("safe: install.network.proxy is not an http(s) URL; ignored")
		}
	}
	if exclude := setting(net.NoProxy); exclude != "" {
		h.network = append(h.network, "NO_PROXY="+exclude, "no_proxy="+exclude)
	}
	if ca := setting(net.CAFile); ca != "" {
		if info, err := os.Stat(ca); filepath.IsAbs(ca) && err == nil && info.Mode().IsRegular() {
			h.network = append(h.network, "SSL_CERT_FILE="+ca, "CURL_CA_BUNDLE="+ca)
		} else {
			h.Errorf("safe: install.network.ca_file is not an absolute file; ignored")
		}
	}
}

// setting reads an optional text value. false and null mean not set.
func setting(value any) string {
	switch value := value.(type) {
	case nil:
		return ""
	case string:
		return value
	case bool:
		if !value {
			return ""
		}
	}
	return "not a text value"
}

// readRegular reads a file without ever waiting for the writer of a FIFO.
func readRegular(path string) []byte {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil
	}
	defer file.Close()
	if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil
	}
	raw, err := io.ReadAll(file)
	if err != nil {
		return nil
	}
	return raw
}
