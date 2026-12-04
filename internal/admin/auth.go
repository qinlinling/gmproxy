package admin

import (
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"
)

type BasicCredentials struct {
	Username string
	Password []byte
}

type Identity struct {
	Actor  string
	Method string
}

type Authenticator struct {
	Basic *BasicCredentials
	MTLS  bool
}

func (a *Authenticator) Authenticate(r *http.Request) (Identity, bool) {
	username, password, hasBasic := r.BasicAuth()
	if hasBasic {
		if a.Basic == nil || a.Basic.Username == "" || len(a.Basic.Password) == 0 {
			return Identity{}, false
		}
		userOK := subtle.ConstantTimeCompare([]byte(username), []byte(a.Basic.Username)) == 1
		passOK := subtle.ConstantTimeCompare([]byte(password), a.Basic.Password) == 1
		if userOK && passOK {
			return Identity{Actor: a.Basic.Username, Method: "basic"}, true
		}
		return Identity{}, false
	}
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0 {
		certificate := r.TLS.PeerCertificates[0]
		actor := certificate.Subject.CommonName
		if actor == "" {
			actor = "mTLS-" + certificate.SerialNumber.String()
		}
		return Identity{Actor: actor, Method: "mTLS"}, true
	}
	return Identity{}, false
}

type TLSMaterial struct {
	CertFile     string
	KeyFile      string
	ClientCAFile string
}

func (m TLSMaterial) Enabled() bool {
	return m.CertFile != "" || m.KeyFile != "" || m.ClientCAFile != ""
}

func (m TLSMaterial) Validate() error {
	if m.CertFile == "" || m.KeyFile == "" {
		return errors.New("admin TLS requires both cert and key files")
	}
	if m.ClientCAFile != "" {
		pemData, err := os.ReadFile(m.ClientCAFile)
		if err != nil {
			return fmt.Errorf("read admin client CA: %w", err)
		}
		for rest := pemData; len(rest) > 0; {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" {
				continue
			}
			if _, err := x509.ParseCertificate(block.Bytes); err != nil {
				return fmt.Errorf("parse admin client CA: %w", err)
			}
		}
	}
	return nil
}

func (m TLSMaterial) ServerTLSConfig() (*tls.Config, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	certificate, err := tls.LoadX509KeyPair(m.CertFile, m.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load admin TLS key pair: %w", err)
	}
	config := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate},
		// Basic-only clients can connect without a certificate. mTLS clients
		// are verified against the separate admin CA when one is configured.
		ClientAuth: tls.VerifyClientCertIfGiven,
	}
	if m.ClientCAFile != "" {
		pool := x509.NewCertPool()
		pemData, err := os.ReadFile(m.ClientCAFile)
		if err != nil {
			return nil, fmt.Errorf("read admin client CA: %w", err)
		}
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, errors.New("admin client CA contains no certificates")
		}
		config.ClientCAs = pool
	}
	return config, nil
}

func (m TLSMaterial) MTLSActive() bool {
	return m.ClientCAFile != ""
}

// EnvCredentials loads only admin-specific variables. It never reads or
// reuses data-plane credentials such as GM_MASTER_KEK.
func EnvCredentials() (BasicCredentials, TLSMaterial, error) {
	username := strings.TrimSpace(os.Getenv("GM_ADMIN_BASIC_USER"))
	password := os.Getenv("GM_ADMIN_BASIC_PASSWORD")
	if password == "" {
		if file := os.Getenv("GM_ADMIN_BASIC_PASSWORD_FILE"); file != "" {
			data, err := os.ReadFile(file)
			if err != nil {
				return BasicCredentials{}, TLSMaterial{}, fmt.Errorf("read admin basic password file: %w", err)
			}
			password = strings.TrimRight(string(data), "\r\n")
		}
	}
	basic := BasicCredentials{Username: username, Password: []byte(password)}
	tlsMaterial := TLSMaterial{
		CertFile:     os.Getenv("GM_ADMIN_TLS_CERT_FILE"),
		KeyFile:      os.Getenv("GM_ADMIN_TLS_KEY_FILE"),
		ClientCAFile: os.Getenv("GM_ADMIN_MTLS_CA_FILE"),
	}
	basicConfigured := username != "" || password != "" || os.Getenv("GM_ADMIN_BASIC_PASSWORD_FILE") != ""
	if basicConfigured {
		if username == "" || len(basic.Password) == 0 {
			return BasicCredentials{}, TLSMaterial{}, errors.New("admin Basic username and password are both required")
		}
		if len(basic.Password) < 16 {
			return BasicCredentials{}, TLSMaterial{}, errors.New("admin Basic password must be at least 16 characters")
		}
	}
	if tlsMaterial.Enabled() {
		if err := tlsMaterial.Validate(); err != nil {
			return BasicCredentials{}, TLSMaterial{}, err
		}
	}
	if !basicConfigured && !tlsMaterial.MTLSActive() {
		return BasicCredentials{}, TLSMaterial{}, errors.New("admin Basic or mTLS credentials are required")
	}
	return basic, tlsMaterial, nil
}

func newTraceID() string {
	var bytes [12]byte
	if _, err := rand.Read(bytes[:]); err != nil {
		return fmt.Sprintf("trc_%d", time.Now().UnixNano())
	}
	return "trc_" + hex.EncodeToString(bytes[:])
}
