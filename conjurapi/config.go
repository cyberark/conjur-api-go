package conjurapi

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/sirupsen/logrus"
	"go.yaml.in/yaml/v3"

	"encoding/base64"
	"path/filepath"

	"github.com/cyberark/conjur-api-go/conjurapi/logging"
	"github.com/cyberark/conjur-api-go/conjurapi/spiffe"
)

const (
	// HTTPTimeoutDefaultValue is the default value for the HTTP client timeout
	HTTPTimeoutDefaultValue = 60
	// HTTPTimeoutMaxValue is the maximum value allowed for the HTTP client timeout
	HTTPTimeoutMaxValue = 600
	// HTTPDialTimeout is the default value for the DialTimeout in the HTTP client
	HTTPDialTimeout = 10
	// DisableKeepAlivesDefaultValue is the default value for DisableKeepAlivesDefaultValue in the HTTP client
	DisableKeepAlivesDefaultValue = false

	ConjurSourceHeader = "x-cybr-telemetry"
	// DefaultIntegrationName is the default name for the integration
	DefaultIntegrationName = "SecretsManagerGo SDK"
	// DefaultIntegrationType is the default type for the integration
	DefaultIntegrationType = "cybr-secretsmanager"
	// DefaultIntegrationVersion is the default version when none is provided
	DefaultIntegrationVersion = "0.0.0"
	// DefaultVendorName is the default vendor name
	DefaultVendorName = "CyberArk"
)

var supportedAuthnTypes = []string{"authn", "ldap", "oidc", "jwt", "iam", "azure", "gcp", "cloud", "cert"}

// Config holds all connection and authentication settings for a Conjur client.
type Config struct {
	Account              string          `yaml:"account,omitempty"`
	ApplianceURL         string          `yaml:"appliance_url,omitempty"`
	NetRCPath            string          `yaml:"netrc_path,omitempty"`
	SSLCert              string          `yaml:"-"`
	SSLCertPath          string          `yaml:"cert_file,omitempty"`
	AuthnType            string          `yaml:"authn_type,omitempty"`
	ServiceID            string          `yaml:"service_id,omitempty"`
	CredentialStorage     string                `yaml:"credential_storage,omitempty"`
	// CredentialStorageMode is resolved by Validate and LoadConfig when unset; an explicit
	// value on Config wins over env and WithDefaultCredentialStorageMode.
	CredentialStorageMode CredentialStorageMode `yaml:"-"`
	// KeychainNamespace is resolved by Validate and LoadConfig when unset; an explicit
	// value on Config wins over env, and env overrides YAML from conjur.conf / .conjurrc.
	KeychainNamespace string `yaml:"keychain_namespace,omitempty"`
	JWTHostID            string          `yaml:"jwt_host_id,omitempty"`
	JWTContent           string          `yaml:"-"`
	JWTFilePath          string          `yaml:"jwt_file,omitempty"`
	HTTPTimeout          int             `yaml:"http_timeout,omitempty"`
	DisableKeepAlives    bool            `yaml:"disable_keep_alives,omitempty"`
	IntegrationName      string          `yaml:"-"`
	IntegrationType      string          `yaml:"-"`
	IntegrationVersion   string          `yaml:"-"`
	VendorVersion        string          `yaml:"-"`
	VendorName           string          `yaml:"-"`
	finalTelemetryHeader string          `yaml:"-"`
	Environment          EnvironmentType `yaml:"environment,omitempty"`
	Proxy                string          `yaml:"proxy,omitempty"`
	ConjurCloudTimeout   int             `yaml:"cc_timeout,omitempty"`
	AzureClientID        string          `yaml:"azure_client_id,omitempty"`
	// ClientCertFile is the path to a PEM-encoded client certificate for authn-cert (mTLS).
	ClientCertFile string `yaml:"client_cert_file,omitempty"`
	// ClientCertKeyFile is the path to the PEM-encoded private key for the client certificate.
	ClientCertKeyFile string `yaml:"client_cert_key_file,omitempty"`
	// ClientCert holds an inline PEM-encoded client certificate. Never written to disk.
	ClientCert string `yaml:"-"`
	// ClientCertKey holds the inline PEM-encoded private key. Never written to disk.
	ClientCertKey string `yaml:"-"`
	// ClientCertProvider, when non-nil, is called on every TLS handshake to supply the
	// mTLS client certificate for authn-cert. It takes precedence over ClientCertFile
	// and ClientCert. Use conjurapi/spiffe.NewProvider() to source the certificate from
	// a SPIFFE Workload API (SPIRE agent), or set SPIFFE_ENDPOINT_SOCKET in the
	// environment to have LoadConfig wire the SPIFFE provider automatically.
	ClientCertProvider func(context.Context) (*tls.Certificate, error) `yaml:"-"`
	// JWTProvider, when non-nil, is called on every authentication attempt to obtain
	// the JWT string for authn-jwt. It takes precedence over JWTFilePath and the
	// Kubernetes service-account token path. Use conjurapi/spiffe.NewJWTProvider() to
	// source the token from a SPIFFE Workload API (SPIRE agent). When
	// SPIFFE_ENDPOINT_SOCKET and CONJUR_AUTHN_JWT_SERVICE_ID are set and no static
	// credential env var is configured, LoadFromEnvironment auto-wires this field
	// (FR-AUTH-SPIFFE-05).
	JWTProvider func(context.Context) (string, error) `yaml:"-"`
	// CertHostID is the Conjur host path for authn-cert request mode
	// (e.g. "host/vm-workloads/vm-01"). Leave empty for SPIFFE mode.
	CertHostID string `yaml:"cert_host_id,omitempty"`
	// keychainNamespaceResolved is set by LoadConfig after env/YAML precedence is applied.
	keychainNamespaceResolved bool `yaml:"-"`
	// ServerVersion is the backend version, either read from .conjurrc or
	// learned by the Client and saved back to it. Not settable via
	// environment variable. Distinct from the legacy "version" key, which
	// older CLIs use for the .conjurrc format and this field never reads.
	ServerVersion string `yaml:"server_version,omitempty"`
	// Edge marks the appliance URL as a Secrets Manager Edge. An Edge is
	// configured with Environment=saas, so this flag is what tells it apart
	// from a SaaS tenant. Persisted to .conjurrc as "edge: true"; not settable
	// via environment variable.
	Edge bool `yaml:"edge,omitempty"`
}

// SetKeychainNamespaceResolved controls whether Validate re-reads
// CONJUR_KEYCHAIN_NAMESPACE. LoadConfig sets this to true after resolving env
// over YAML. Call with true on hand-built Configs after adjusting
// KeychainNamespace to keep env from re-applying on later Validate calls.
func (c *Config) SetKeychainNamespaceResolved(resolved bool) {
	c.keychainNamespaceResolved = resolved
}

func (c *Config) IsHttps() bool {
	return c.SSLCertPath != "" || c.SSLCert != ""
}

func (c *Config) Validate() error {
	c.applyDefaults(false)
	if !c.keychainNamespaceResolved {
		resolveKeychainNamespace(c, true)
	}
	resolveCredentialStorageMode(c)

	errors := []string{}

	if err := validateKeychainNamespace(c.KeychainNamespace); err != nil {
		errors = append(errors, err.Error())
	}

	if c.ApplianceURL == "" {
		errors = append(errors, "Must specify an ApplianceURL")
	}

	if c.Account == "" {
		errors = append(errors, "Must specify an Account")
	}

	if c.Environment == "" {
		errors = append(errors, "Must specify an Environment")
	}

	if c.AuthnType != "" && !contains(supportedAuthnTypes, c.AuthnType) {
		errors = append(errors, fmt.Sprintf("AuthnType must be one of %v", supportedAuthnTypes))
	}

	// serviceIDVar maps each authn type that requires a service ID to the
	// environment variable the caller should set to provide one. Naming the
	// variable in the error makes the message immediately actionable.
	serviceIDVar := map[string]string{
		"azure": "CONJUR_SERVICE_ID",
		"cert":  "CONJUR_AUTHN_CERT_SERVICE_ID",
		"iam":   "CONJUR_SERVICE_ID",
		"jwt":   "CONJUR_AUTHN_JWT_SERVICE_ID",
		"ldap":  "CONJUR_SERVICE_ID",
		"oidc":  "CONJUR_SERVICE_ID",
	}
	if envVar, ok := serviceIDVar[c.AuthnType]; ok && c.ServiceID == "" {
		errors = append(errors, fmt.Sprintf(
			"Must specify a service ID (%s) when using %s authentication", envVar, c.AuthnType))
	}

	if c.AuthnType == "jwt" && (c.JWTContent == "" && c.JWTFilePath == "" && c.JWTProvider == nil) {
		errors = append(errors, fmt.Sprintf("Must specify a JWT token when using %s authentication", c.AuthnType))
	}

	if (c.AuthnType == "iam" || c.AuthnType == "azure") && c.JWTHostID == "" {
		errors = append(errors, fmt.Sprintf("Must specify a HostID when using %s authentication", c.AuthnType))
	}

	if c.AuthnType == "cert" {
		if !strings.HasPrefix(strings.ToLower(c.BaseURL()), "https://") {
			errors = append(errors, "Certificate authentication requires an HTTPS connection")
		}
		if isConjurCloudURL(c.ApplianceURL) {
			errors = append(errors, "Certificate authentication is not supported in Idira Secrets Manager, SaaS")
		}
		// ClientCertProvider is an alternative to static cert+key fields. When it is
		// set the provider function supplies the certificate at handshake time, so the
		// static fields are not required. If both ClientCertProvider and a static cert
		// field are set, the provider takes exclusive precedence in newMTLSClient and
		// the static fields are ignored — this is by design, not an oversight.
		if c.ClientCertProvider == nil {
			if c.ClientCert == "" && c.ClientCertFile == "" {
				errors = append(errors, "Must specify a client certificate (ClientCert, ClientCertFile, or ClientCertProvider) when using cert authentication")
			}
			if c.ClientCertKey == "" && c.ClientCertKeyFile == "" {
				errors = append(errors, "Must specify a client certificate key (ClientCertKey, ClientCertKeyFile, or ClientCertProvider) when using cert authentication")
			}
			if c.ClientCert != "" && c.ClientCertFile != "" {
				errors = append(errors, "Must not specify both ClientCert and ClientCertFile when using cert authentication")
			}
			if c.ClientCertKey != "" && c.ClientCertKeyFile != "" {
				errors = append(errors, "Must not specify both ClientCertKey and ClientCertKeyFile when using cert authentication")
			}
			// When inline PEM is provided, parse it now so misconfiguration is caught
			// at construction time rather than at the first TLS handshake.
			if c.ClientCert != "" && c.ClientCertKey != "" {
				if cert, err := tls.X509KeyPair([]byte(c.ClientCert), []byte(c.ClientCertKey)); err != nil {
					errors = append(errors, fmt.Sprintf("invalid client certificate or key: %s", err))
				} else if len(cert.Certificate) > 0 {
					if parsed, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
						if time.Now().After(parsed.NotAfter) {
							logging.ApiLog.Warnf("client certificate expired at %s", parsed.NotAfter)
						}
					}
				}
			}
			// Inline PEM takes precedence over file paths in ReadClientCert; validate
			// each file path when the corresponding inline field is unset.
			if c.ClientCert == "" && c.ClientCertFile != "" {
				if err := validateClientCertFilePath("client certificate file", c.ClientCertFile); err != nil {
					errors = append(errors, err.Error())
				}
			}
			if c.ClientCertKey == "" && c.ClientCertKeyFile != "" {
				if err := validateClientCertFilePath("client certificate key file", c.ClientCertKeyFile); err != nil {
					errors = append(errors, err.Error())
				}
			}
		}
	}

	if c.HTTPTimeout < 0 || c.HTTPTimeout > HTTPTimeoutMaxValue {
		errors = append(errors, fmt.Sprintf("HTTPTimeout must be between 1 and %d seconds", HTTPTimeoutMaxValue))
	}

	if c.Environment != "" && !environmentIsSupported(string(c.Environment)) {
		errors = append(errors, fmt.Sprintf("Environment must be one of %v, got '%s'", SupportedEnvironments, strings.ToLower(string(c.Environment))))
	}

	if len(errors) == 0 {
		return nil
	} else if logging.ApiLog.Level == logrus.DebugLevel {
		errors = append(errors, fmt.Sprintf("config: %s", c))
	}
	return fmt.Errorf("%s", strings.Join(errors, " -- "))
}

// statClientCertPath is os.Stat by default; tests replace it to simulate permission
// errors (CI unit tests run as root, where chmod 000 on a parent dir does not yield EACCES).
var statClientCertPath = os.Stat

func validateClientCertFilePath(label, path string) error {
	_, err := statClientCertPath(path)
	if err == nil {
		return nil
	}
	if os.IsNotExist(err) {
		return fmt.Errorf("%s not found: %s", label, path)
	}
	if os.IsPermission(err) {
		return fmt.Errorf("%s is not readable: %s (permission denied)", label, path)
	}
	return fmt.Errorf("failed to access %s: %w", label, err)
}

func (c *Config) ReadSSLCert() ([]byte, error) {
	if c.SSLCert != "" {
		if c.SSLCertPath != "" {
			logging.ApiLog.Debugf("SSL certificate sourced from CONJUR_SSL_CERTIFICATE (inline PEM); CONJUR_CERT_FILE is ignored.")
		}
		return []byte(c.SSLCert), nil
	}
	cert, err := os.ReadFile(c.SSLCertPath)
	if err != nil {
		return nil, fmt.Errorf("SSL certificate (CONJUR_CERT_FILE=%s): %w", c.SSLCertPath, err)
	}
	return cert, nil
}

// ReadClientCert loads the mTLS client certificate and key for authn-cert.
// Inline PEM content (ClientCert/ClientCertKey) takes precedence over file paths.
func (c *Config) ReadClientCert() (tls.Certificate, error) {
	var certPEM, keyPEM []byte
	var err error

	if c.ClientCert != "" {
		certPEM = []byte(c.ClientCert)
	} else {
		certPEM, err = os.ReadFile(c.ClientCertFile)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("failed to read client certificate file: %w", err)
		}
	}

	if c.ClientCertKey != "" {
		keyPEM = []byte(c.ClientCertKey)
	} else {
		keyPEM, err = os.ReadFile(c.ClientCertKeyFile)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("failed to read client certificate key file: %w", err)
		}
	}

	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failed to parse client certificate and key: %w", err)
	}
	return cert, nil
}

// String returns a redacted representation of the Config suitable for debug logging.
// Sensitive fields containing inline credentials are replaced with "[REDACTED]"
// to prevent accidental leakage in log output.
func (c Config) redacted() Config {
	if c.ClientCert != "" {
		c.ClientCert = "[REDACTED]"
	}
	if c.ClientCertKey != "" {
		c.ClientCertKey = "[REDACTED]"
	}
	if c.JWTContent != "" {
		c.JWTContent = "[REDACTED]"
	}

	return c
}

func (c Config) String() string {
	// Use a local alias so fmt does not call String() recursively.
	type configAlias Config
	return fmt.Sprintf("%+v", configAlias(c.redacted()))
}

// Format implements fmt.Formatter, extending credential redaction to all
// applicable formatting verbs.
func (c Config) Format(state fmt.State, verb rune) {
	r := c.redacted()
	// configAlias breaks the Formatter interface so fmt uses its default
	// struct formatting (field names for %+v, Go syntax for %#v, etc.)
	// rather than recursing into this method.
	type configAlias Config
	switch verb {
	case 's':
		fmt.Fprint(state, r.String())
	case 'q':
		fmt.Fprintf(state, "%q", r.String())
	case 'x':
		fmt.Fprintf(state, "%x", r.String())
	case 'X':
		fmt.Fprintf(state, "%X", r.String())
	case 'v':
		format := ""
		if state.Flag('+') {
			format += "+"
		}
		if state.Flag('#') {
			format += "#"
		}
		format += "v"

		fmt.Fprintf(state, "%"+format, configAlias(r))
	}
}

func (c *Config) BaseURL() string {
	prefix := ""
	if !strings.HasPrefix(c.ApplianceURL, "http") {
		if c.IsHttps() {
			prefix = "https://"
		} else {
			prefix = "http://"
		}
	}
	return prefix + c.ApplianceURL
}

// The GetHttpTimeout function retrieves the Timeout value from the config struc.
// If config.HTTPTimeout is
// - less than 0, GetHttpTimeout returns the default value (constant HTTPTimeoutDefaultValue)
// - equal to 0, GetHttpTimeout assumes no value passed and returns the default value (constant HTTPTimeoutDefaultValue)
// - grater than HTTPTimeoutMaxValue, GetHttpTimeout returns the default value (constant HTTPTimeoutDefaultValue)
// Otherwise, GetHttpTimeout returns the value of config.HTTPTimeout
func (c *Config) GetHttpTimeout() int {
	switch {
	case c.HTTPTimeout <= 0:
		return HTTPTimeoutDefaultValue
	case c.HTTPTimeout > HTTPTimeoutMaxValue:
		return HTTPTimeoutDefaultValue
	default:
		return c.HTTPTimeout
	}
}

func mergeValue[T comparable](a, b T) T {
	if b != *new(T) { // Check if `b` is not the zero value for its type
		return b
	}
	return a
}

func (c *Config) merge(o *Config) {
	c.ApplianceURL = mergeValue(c.ApplianceURL, o.ApplianceURL)
	c.Account = mergeValue(c.Account, o.Account)
	c.SSLCert = mergeValue(c.SSLCert, o.SSLCert)
	c.SSLCertPath = mergeValue(c.SSLCertPath, o.SSLCertPath)
	c.NetRCPath = mergeValue(c.NetRCPath, o.NetRCPath)
	c.CredentialStorage = mergeValue(c.CredentialStorage, o.CredentialStorage)
	c.CredentialStorageMode = mergeCredentialStorageMode(c.CredentialStorageMode, o.CredentialStorageMode)
	c.KeychainNamespace = mergeValue(c.KeychainNamespace, o.KeychainNamespace)
	c.AuthnType = mergeValue(c.AuthnType, o.AuthnType)
	c.ServiceID = mergeValue(c.ServiceID, o.ServiceID)
	c.JWTHostID = mergeValue(c.JWTHostID, o.JWTHostID)
	c.JWTContent = mergeValue(c.JWTContent, o.JWTContent)
	c.JWTFilePath = mergeValue(c.JWTFilePath, o.JWTFilePath)
	c.HTTPTimeout = mergeValue(c.HTTPTimeout, o.HTTPTimeout)
	c.DisableKeepAlives = mergeValue(c.DisableKeepAlives, o.DisableKeepAlives)
	c.Environment = EnvironmentType(mergeValue(string(c.Environment), string(o.Environment)))
	c.Proxy = mergeValue(c.Proxy, o.Proxy)
	c.AzureClientID = mergeValue(c.AzureClientID, o.AzureClientID)
	c.ClientCertFile = mergeValue(c.ClientCertFile, o.ClientCertFile)
	c.ClientCertKeyFile = mergeValue(c.ClientCertKeyFile, o.ClientCertKeyFile)
	c.ClientCert = mergeValue(c.ClientCert, o.ClientCert)
	c.ClientCertKey = mergeValue(c.ClientCertKey, o.ClientCertKey)
	c.CertHostID = mergeValue(c.CertHostID, o.CertHostID)
	c.ServerVersion = mergeValue(c.ServerVersion, o.ServerVersion)
	c.Edge = mergeValue(c.Edge, o.Edge)
	// ClientCertProvider is a function and cannot use the generic mergeValue helper
	// (functions are not comparable). Apply the override only when the incoming value
	// is non-nil so that explicit nil does not clear a previously set provider.
	if o.ClientCertProvider != nil {
		c.ClientCertProvider = o.ClientCertProvider
	}
	// JWTProvider is also a function; same nil-guard applies.
	if o.JWTProvider != nil {
		c.JWTProvider = o.JWTProvider
	}
}

func (c *Config) mergeYAML(filename string) error {
	// Read the YAML file
	buf, err := os.ReadFile(filename)

	if err != nil {
		logging.ApiLog.Debugf("Failed reading %s, %v\n", filename, err)
		return err
	}

	var doc yaml.Node
	if err := yaml.Unmarshal(buf, &doc); err != nil {
		logging.ApiLog.Errorf("Parsing error %s: %s\n", filename, err)
		return err
	}
	// Validate key presence before decoding: a bare or empty keychain_namespace
	// must be rejected even when expressed via merge keys or YAML anchors.
	if err := rejectEmptyYAMLKeychainNamespace(&doc); err != nil {
		return err
	}

	// Parse the YAML file into a new struct containing the same
	// fields as Config, plus a few extra fields for compatibility
	aux := struct {
		// ConjurVersion absorbs the legacy "version" key (the .conjurrc
		// format version, written by older CLIs) so it's never mistaken for
		// Config.ServerVersion's "server_version" key. Not otherwise used.
		ConjurVersion string `yaml:"version"`
		Config        `yaml:",inline"`
		// BEGIN COMPATIBILITY WITH PYTHON CLI
		ConjurURL     string `yaml:"conjur_url"`
		ConjurAccount string `yaml:"conjur_account"`
		// END COMPATIBILITY WITH PYTHON CLI
	}{}

	if err := doc.Decode(&aux); err != nil {
		logging.ApiLog.Errorf("Parsing error %s: %s\n", filename, err)
		return err
	}

	// Now merge the parsed config into the current config object
	logging.ApiLog.Debugf("Config from %s: %+v\n", filename, aux.Config)
	c.merge(&aux.Config)

	// BEGIN COMPATIBILITY WITH PYTHON CLI
	// The Python CLI uses the keys conjur_url and conjur_account
	// instead of appliance_url and account. Check if those keys
	// are present and use them if the new keys are not present.
	if c.ApplianceURL == "" && aux.ConjurURL != "" {
		c.ApplianceURL = aux.ConjurURL
	}

	if c.Account == "" && aux.ConjurAccount != "" {
		c.Account = aux.ConjurAccount
	}
	// END COMPATIBILITY WITH PYTHON CLI

	return nil
}

func (c *Config) mergeEnv() {
	// Most fields merge here via mergeValue (non-empty env overrides YAML). CredentialStorageMode
	// and KeychainNamespace use resolveCredentialStorageMode and resolveKeychainNamespace after
	// mergeEnv so caller-built Config, explicit empty env, and YAML precedence can be applied.
	env := Config{
		ApplianceURL:      os.Getenv("CONJUR_APPLIANCE_URL"),
		SSLCert:           os.Getenv("CONJUR_SSL_CERTIFICATE"),
		SSLCertPath:       os.Getenv("CONJUR_CERT_FILE"),
		Account:           os.Getenv("CONJUR_ACCOUNT"),
		NetRCPath:         os.Getenv("CONJUR_NETRC_PATH"),
		CredentialStorage: os.Getenv("CONJUR_CREDENTIAL_STORAGE"),
		CredentialStorageMode: CredentialStorageMode(os.Getenv(credentialStorageModeEnvVar)),
		AuthnType:         os.Getenv("CONJUR_AUTHN_TYPE"),
		ServiceID:         os.Getenv("CONJUR_SERVICE_ID"),
		JWTContent:        os.Getenv("CONJUR_AUTHN_JWT_TOKEN"),
		JWTFilePath:       os.Getenv("JWT_TOKEN_PATH"),
		JWTHostID:         os.Getenv("CONJUR_AUTHN_JWT_HOST_ID"),
		HTTPTimeout:       httpTimoutFromEnv(),
		DisableKeepAlives: disableKeepAlivesFromEnv(),
		Environment:       EnvironmentType(os.Getenv("CONJUR_ENVIRONMENT")),
		AzureClientID:     os.Getenv("CONJUR_AUTHN_AZURE_CLIENT_ID"),
		ClientCertFile:    os.Getenv("CONJUR_AUTHN_CERT_FILE"),
		ClientCertKeyFile: os.Getenv("CONJUR_AUTHN_CERT_KEY_FILE"),
		CertHostID:        os.Getenv("CONJUR_AUTHN_CERT_HOST_ID"),
	}

	if os.Getenv("CONJUR_AUTHN_JWT_SERVICE_ID") != "" {
		// If the CONJUR_AUTHN_JWT_SERVICE_ID env var is set, we are implicitly using authn-jwt
		env.AuthnType = "jwt"
		// If using authn-jwt, CONJUR_AUTHN_JWT_SERVICE_ID overrides CONJUR_SERVICE_ID
		env.ServiceID = mergeValue(env.ServiceID, os.Getenv("CONJUR_AUTHN_JWT_SERVICE_ID"))
	}

	// FR-AUTH-SPIFFE-05: when SPIFFE_ENDPOINT_SOCKET and CONJUR_AUTHN_JWT_SERVICE_ID
	// are set and no static JWT token or file path is configured, auto-wire the SPIFFE
	// JWT-SVID provider so no additional credential env var is needed.
	if os.Getenv("SPIFFE_ENDPOINT_SOCKET") != "" &&
		os.Getenv("CONJUR_AUTHN_JWT_SERVICE_ID") != "" &&
		os.Getenv("CONJUR_AUTHN_JWT_TOKEN") == "" &&
		os.Getenv("JWT_TOKEN_PATH") == "" {
		env.JWTProvider = spiffe.NewJWTProvider()
	}

	if os.Getenv("CONJUR_AUTHN_CERT_SERVICE_ID") != "" {
		// If the CONJUR_AUTHN_CERT_SERVICE_ID env var is set, we are implicitly using authn-cert
		env.AuthnType = "cert"
		// CONJUR_AUTHN_CERT_SERVICE_ID overrides CONJUR_SERVICE_ID
		env.ServiceID = mergeValue(env.ServiceID, os.Getenv("CONJUR_AUTHN_CERT_SERVICE_ID"))
	}

	logging.ApiLog.Debugf("Config from environment: %s\n", env)
	c.merge(&env)

	// Auto-wire the SPIFFE Workload API as the cert source when all three
	// conditions are met after the full env merge:
	//   1. SPIFFE_ENDPOINT_SOCKET is set — a Workload API socket is available.
	//   2. AuthnType is "cert" — cert auth is selected (e.g. via CONJUR_AUTHN_CERT_SERVICE_ID).
	//   3. No static certificate is configured — neither a cert file path nor
	//      inline PEM is present, and no explicit ClientCertProvider was set.
	// This mirrors how CONJUR_AUTHN_JWT_SERVICE_ID auto-wires JWT token sources.
	if os.Getenv("SPIFFE_ENDPOINT_SOCKET") != "" &&
		c.AuthnType == "cert" &&
		c.ClientCert == "" && c.ClientCertFile == "" && c.ClientCertProvider == nil {
		c.ClientCertProvider = spiffe.NewProvider()
	}

	if c.SSLCert != "" && c.SSLCertPath != "" {
		logging.ApiLog.Warnf(
			"Both CONJUR_SSL_CERTIFICATE (inline PEM) and a cert file path " +
				"(CONJUR_CERT_FILE / cert_file) are set; " +
				"the inline certificate takes precedence. " +
				"Remove the unused cert path to suppress this warning.",
		)
	}
}

func httpTimoutFromEnv() int {
	timeoutStr, ok := os.LookupEnv("CONJUR_HTTP_TIMEOUT")
	if !ok || len(timeoutStr) == 0 {
		return 0
	}
	timeout, err := strconv.Atoi(timeoutStr)
	if err != nil {
		logging.ApiLog.Infof(
			"Could not parse CONJUR_HTTP_TIMEOUT, using default value (%ds): %s",
			HTTPTimeoutDefaultValue,
			err)
		timeout = HTTPTimeoutDefaultValue
	}
	return timeout
}

func disableKeepAlivesFromEnv() bool {
	disableKeepAlivesStr, ok := os.LookupEnv("CONJUR_DISABLE_KEEP_ALIVES")
	if !ok || len(disableKeepAlivesStr) == 0 {
		return DisableKeepAlivesDefaultValue
	}

	value, err := strconv.ParseBool(disableKeepAlivesStr)
	if err != nil {
		logging.ApiLog.Infof(
			"Could not parse CONJUR_DISABLE_KEEP_ALIVES, using default value (%t): %s",
			DisableKeepAlivesDefaultValue,
			err)
	} else {
		return value
	}
	return DisableKeepAlivesDefaultValue
}

func (c *Config) applyDefaults(persist bool) {
	if isConjurCloudURL(c.ApplianceURL) && len(c.Account) == 0 {
		logging.ApiLog.Info("Detected Idira Secrets Manager, SaaS URL, setting 'Account' to 'conjur'")
		c.Account = "conjur"
		if persist {
			c.AddToConjurRc("account", c.Account)
		}
	}
	if len(c.Environment) == 0 && c.ApplianceURL != "" {
		env, persistEnv := resolveDefaultEnvironment(*c, persist)
		c.Environment = env
		if persist && persistEnv {
			c.AddToConjurRc("environment", string(c.Environment))
		}
	}
}

func (c *Config) Conjurrc() []byte {
	data, _ := yaml.Marshal(&c)
	return data
}

func LoadConfig() (Config, error) {
	config := Config{}

	home, err := os.UserHomeDir()
	if err != nil {
		logging.ApiLog.Warningf("Could not detect homedir.")
	}

	// Default to using ~/.netrc, subsequent configuration can
	// override it if the home dir is set.
	if home != "" {
		config = Config{NetRCPath: path.Join(home, ".netrc")}
	}

	err = config.mergeYAML(path.Join(getSystemPath(), "conjur.conf"))

	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return config, err
	}

	conjurrcExists := false
	conjurrc := os.Getenv("CONJURRC")
	if len(conjurrc) == 0 && len(home) > 0 {
		conjurrc = path.Join(home, ".conjurrc")
	}
	if len(conjurrc) > 0 {
		err = config.mergeYAML(conjurrc)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return config, err
		}
		if err == nil {
			conjurrcExists = true
		}
	}

	fileApplianceURL := config.ApplianceURL
	config.mergeEnv()
	// A saved version and the Edge marker belong to the config file's appliance
	// URL: preloading the version, or treating the target as an Edge, against an
	// env-overridden URL would judge the wrong backend.
	if config.ApplianceURL != fileApplianceURL {
		config.ServerVersion = ""
		config.Edge = false
	}
	resolveKeychainNamespace(&config, false)
	config.keychainNamespaceResolved = true

	if err := validateKeychainNamespace(config.KeychainNamespace); err != nil {
		return config, err
	}

	config.applyDefaults(conjurrcExists)
	resolveCredentialStorageMode(&config)

	logging.ApiLog.Debugf("Final config: %+v\n", config)
	return config, nil
}

func validateKeychainNamespace(namespace string) error {
	if namespace == "" {
		if v, ok := os.LookupEnv(keychainNamespaceEnvVar); ok && v == "" {
			return fmt.Errorf("CONJUR_KEYCHAIN_NAMESPACE must not be empty")
		}
		return nil
	}

	for _, r := range namespace {
		switch r {
		case '/', '\\', ':', '\x00':
			return fmt.Errorf("keychain namespace contains invalid character %q", r)
		}
	}

	return nil
}

func getSystemPath() string {
	if runtime.GOOS == "windows" {
		// No way to use SHGetKnownFolderPath()
		// Hardcoding should be fine for now since CONJURRC is available
		return "C:\\windows"
	} else {
		return "/etc"
	}
}

func contains(s []string, str string) bool {
	for _, v := range s {
		if v == str {
			return true
		}
	}

	return false
}

// SetIntegrationName sets the name of the integration. If the provided name is
// an empty string, it defaults to "SecretsManagerGo SDK".
//
// Parameters:
//   - inname (string): The name of the integration. If empty, the default value is used.
func (c *Config) SetIntegrationName(inname string) {
	c.IntegrationName = inname
	c.finalTelemetryHeader = ""
}

// SetIntegrationType sets the type of the integration.
// Parameters:
//   - intype (string): The type of the integration.
func (c *Config) SetIntegrationType(intype string) {
	c.IntegrationType = intype
	c.finalTelemetryHeader = ""
}

// SetIntegrationVersion sets the version of the integration. If the provided version is
// DefaultIntegrationVersion, it tries to fetch the version from the "VERSION" file located in the parent
// directory of the current working directory.
//
// Parameters:
//   - inversion (string): The version of the integration. If empty, the version is fetched from the VERSION file.
func (c *Config) SetIntegrationVersion(inversion string) {
	if inversion == DefaultIntegrationVersion {
		currentDir, err := filepath.Abs(".")
		if err != nil {
			logging.ApiLog.Debugf("Error getting current directory: %v", err)
		}
		versionPath := filepath.Join(currentDir, "..", "VERSION")

		latestVersion, err := GetReleaseVersion(versionPath)
		if err != nil {
			logging.ApiLog.Debugf("Error reading release version: %v", err)
		}
		c.IntegrationVersion = latestVersion
	} else {
		c.IntegrationVersion = inversion
	}
	c.finalTelemetryHeader = ""
}

// SetVendorName sets the name of the vendor.
// Parameters:
//   - vname (string): The name of the vendor.
func (c *Config) SetVendorName(vname string) {
	c.VendorName = vname
	c.finalTelemetryHeader = ""
}

// SetVendorVersion sets the version of the vendor.
// Parameters:
//   - vversion (string): The version of the vendor.
func (c *Config) SetVendorVersion(vversion string) {
	c.VendorVersion = vversion
	c.finalTelemetryHeader = ""
}

// GetReleaseVersion reads the version from a specified file located at versionPath.
// If the file cannot be read, it returns the DefaultIntegrationVersion along with an error.
//
// Parameters:
//   - versionPath (string): The path to the VERSION file that contains the release version.
//
// Returns:
//   - string: The version read from the file.
//   - error: Any error that occurred while reading the file.
func GetReleaseVersion(versionPath string) (string, error) {
	data, err := os.ReadFile(versionPath)
	if err != nil {
		return DefaultIntegrationVersion, fmt.Errorf("error reading VERSION file: %v", err)
	}
	return string(data), nil
}

func (c *Config) setDefaultIntegrationMetadata() {
	if c.IntegrationName == "" {
		c.SetIntegrationName(DefaultIntegrationName)
	}
	if c.IntegrationType == "" {
		c.SetIntegrationType(DefaultIntegrationType)
	}
	if c.IntegrationVersion == "" {
		c.SetIntegrationVersion(DefaultIntegrationVersion)
	}
	if c.VendorName == "" {
		c.SetVendorName(DefaultVendorName)
	}
}

// SetFinalTelemetryHeader constructs and returns a base64-encoded telemetry header
// based on the values of the integration and vendor properties. If the header has already been constructed, it returns the cached value.
//
// Returns:
//   - string: The base64-encoded telemetry header.
func (c *Config) SetFinalTelemetryHeader() string {
	if c.finalTelemetryHeader != "" {
		return c.finalTelemetryHeader
	}

	c.setDefaultIntegrationMetadata()

	finalTelemetryHeader := ""
	if c.IntegrationName != "" {
		finalTelemetryHeader += "in=" + c.IntegrationName
		if c.IntegrationVersion != "" {
			finalTelemetryHeader += "&iv=" + c.IntegrationVersion
		}
		if c.IntegrationType != "" {
			finalTelemetryHeader += "&it=" + c.IntegrationType
		}
	}
	if c.VendorName != "" {
		finalTelemetryHeader += "&vn=" + c.VendorName
		if c.VendorVersion != "" {
			finalTelemetryHeader += "&vv=" + c.VendorVersion
		}
	}
	encodedHeader := base64.RawURLEncoding.EncodeToString([]byte(finalTelemetryHeader))
	c.finalTelemetryHeader = encodedHeader
	return c.finalTelemetryHeader
}

// IsSaaS returns true if the Environment is set to SaaS, false otherwise.
func (c *Config) IsSaaS() bool {
	return c.Environment == EnvironmentSaaS
}

// IsEdge returns true if the config targets a Secrets Manager Edge. An Edge
// uses the SaaS environment, so IsSaaS is also true for it.
func (c *Config) IsEdge() bool {
	return c.Edge
}

// IsSelfHosted returns true if the Environment is set to Self-Hosted, false otherwise.
func (c *Config) IsSelfHosted() bool {
	return c.Environment == EnvironmentSH
}

// IsConjurOSS returns true if the Environment is set to Conjur OSS, false otherwise.
func (c *Config) IsConjurOSS() bool {
	return c.Environment == EnvironmentOSS
}

// ProxyURL parses the Proxy string from the Config and returns a url.URL pointer. If the Proxy string is empty or invalid, it returns nil.
func (c *Config) ProxyURL() *url.URL {
	if len(c.Proxy) == 0 {
		return nil
	}
	proxyURL, err := url.Parse(c.Proxy)
	if err != nil {
		logging.ApiLog.Errorf("Failed to parse proxy URL: %v", err)
		return nil
	}
	return proxyURL
}

// AddToConjurRc appends a key-value pair to the conjurrc file located at $CONJURRC or ~/.conjurrc if $CONJURRC is not set.
// If the home directory cannot be determined, it logs a warning and attempts to use $CONJURRC directly.
// Parameters:
//   - key (string): The key to add to the conjurrc file.
//   - val (string): The value associated with the key.
func (c *Config) AddToConjurRc(key, val string) {
	home, err := os.UserHomeDir()
	if err != nil {
		logging.ApiLog.Warningf("Could not detect homedir.")
	}

	conjurrc := os.Getenv("CONJURRC")
	if conjurrc == "" && home != "" {
		conjurrc = path.Join(home, ".conjurrc")
	}

	// append the key-value pair to the conjurrc file
	file, err := os.OpenFile(conjurrc, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		logging.ApiLog.Errorf("Failed to open %s: %v", conjurrc, err)
		return
	}
	defer file.Close()

	if _, err := file.WriteString(fmt.Sprintf("%s: %s\n", key, val)); err != nil {
		logging.ApiLog.Errorf("Failed to write to %s: %v", conjurrc, err)
		return
	}
}
