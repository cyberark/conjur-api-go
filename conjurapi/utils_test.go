package conjurapi

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/cyberark/conjur-api-go/conjurapi/authn"
	"github.com/cyberark/conjur-api-go/conjurapi/contract"
)

// SkipIfCloud skips the current test when running against Secrets Manager SaaS.
// Reason should include a Jira ID when applicable.
func SkipIfCloud(t *testing.T, reason string) {
	t.Helper()
	if isConjurCloudURL(os.Getenv("CONJUR_APPLIANCE_URL")) {
		t.Skipf("Skipping test on Secrets Manager SaaS: %s", reason)
	}
}

// enterpriseByURL caches isEnterprise results per appliance URL so the
// Skip helpers don't probe '/info' on every call.
var enterpriseByURL sync.Map

// isEnterprise reports whether c talks to Conjur Enterprise, detected by the
// server answering on the Enterprise-only '/info' endpoint. Only answers from
// a reachable server are cached, so a transient failure isn't sticky.
func isEnterprise(c *Client) bool {
	url := c.config.ApplianceURL
	if cached, ok := enterpriseByURL.Load(url); ok {
		return cached.(bool)
	}
	reachable, success := c.probeEnterpriseInfoEndpoint()
	if reachable {
		enterpriseByURL.Store(url, success)
	}
	return success
}

// SkipIfEnterprise skips the current test when running against Conjur Enterprise.
func SkipIfEnterprise(t *testing.T, c *Client, reason string) {
	t.Helper()
	if isEnterprise(c) {
		t.Skipf("Skipping test on Conjur Enterprise: %s", reason)
	}
}

// SkipIfNotEnterprise skips the current test unless running against Conjur Enterprise.
func SkipIfNotEnterprise(t *testing.T, c *Client, reason string) {
	t.Helper()
	if !isEnterprise(c) {
		t.Skipf("Skipping test off Conjur Enterprise: %s", reason)
	}
}

// SkipIfUnsupported skips the current test when the server doesn't support cap.
func SkipIfUnsupported(t *testing.T, c *Client, cap contract.Capability) {
	t.Helper()
	if c.CapabilityStatus(cap) == contract.StatusUnsupported {
		t.Skipf("Skipping test: the server doesn't support %s", cap)
	}
}

// SkipUnlessSaaS skips t unless c talks to Secrets Manager SaaS. The V2 e2e
// tests only run there: the Self-Hosted test server (cyberark/conjur:edge)
// doesn't reliably serve the V2 routes, so a version check isn't enough.
// TODO: run these against edge and Self-Hosted too (see the follow-up Jira).
func SkipUnlessSaaS(t *testing.T, c *Client) {
	t.Helper()
	if !c.config.IsSaaS() {
		t.Skip("Skipping V2 e2e test: runs on Secrets Manager SaaS only")
	}
}

type TestUtils interface {
	Client() *Client
	Setup(policy string) (map[string]string, error)
	SetupWithAuthenticator(authnType string, authenticatorPolicy string, policy string) error
	PolicyBranch() string
	IDWithPath(id string) string
	AdminUser() string
	DefaultTestPolicy() string
}

type BaseTestUtils struct {
	client *Client
}

// We want a sub-path under 'data' to simplify compatibility with Secrets Manager SaaS
// where adding resources under 'root' is restricted
func (b *BaseTestUtils) PolicyBranch() string {
	return "data/test"
}

func (b *BaseTestUtils) IDWithPath(id string) string {
	return b.PolicyBranch() + "/" + id
}

func (b *BaseTestUtils) Client() *Client {
	return b.client
}

type CloudTestUtils struct {
	BaseTestUtils
}

// Setup handles cleaning up resources and loading a test policy into the correct sub-branch (via replace)
// It returns the created roles and their API keys as a map.
func (u *CloudTestUtils) Setup(policy string) (map[string]string, error) {
	emptyTestBranch := fmt.Sprintf(`
- !policy
  id: test
  owner: !user /%s`, u.AdminUser())

	_, err := u.client.LoadPolicy(
		PolicyModePatch, // Secrets Manager SaaS doesn't allow 'replace' on 'data' branch
		"data",
		strings.NewReader(emptyTestBranch),
	)
	if err != nil {
		fmt.Println("Policy load error: ", err)
	}
	// Clear the database
	if _, err := u.client.LoadPolicy(
		PolicyModePut,
		"data/test",
		strings.NewReader(`--- []`),
	); err != nil {
		fmt.Println("Policy load error: ", err)
	}
	roles, err := u.client.LoadPolicy(
		PolicyModePut,
		u.PolicyBranch(),
		strings.NewReader(policy),
	)
	if err != nil {
		fmt.Println("Policy load error: ", err)
	}

	// Extract the last part of the role ID and the API key to return as a map
	keys := make(map[string]string)
	for _, role := range roles.CreatedRoles {
		keys[extractLogin(role.ID)] = role.APIKey
	}

	return keys, err
}

// SetupWithAuthenticator loads a test policy followed by an authenticator policy
func (u *CloudTestUtils) SetupWithAuthenticator(authnType string, authenticatorPolicy string, policy string) error {
	_, err := u.Setup(policy)
	if err != nil {
		return err
	}

	// Cloud is preconfigured with empty authenticator policy branches
	authenticatorPath := fmt.Sprintf("conjur/authn-%s", authnType)

	_, err = u.client.LoadPolicy(
		PolicyModePost,
		authenticatorPath,
		strings.NewReader(authenticatorPolicy),
	)

	return err
}

func (u *CloudTestUtils) AdminUser() string {
	return os.Getenv("CONJUR_AUTHN_LOGIN")
}

func (u *CloudTestUtils) DefaultTestPolicy() string {
	return fmt.Sprintf(`
- !host
  id: bob
  owner: !user /%s
  annotations:
    authn/api-key: true
- !host
  id: jimmy
  owner: !user /%s
  annotations:
    authn/api-key: true

- !variable db-password
- !variable db-password-2
- !variable password

- !permit
  role: !host bob
  privilege: [ execute ]
  resource: !variable db-password

- !policy
  id: prod
  body:
  - !variable cluster-admin
  - !variable cluster-admin-password

  - !policy
    id: database
    body:
    - !variable username
    - !variable password
`, u.AdminUser(), u.AdminUser())
}

type DefaultTestUtils struct {
	BaseTestUtils
}

// Setup handles loading a test policy into the correct sub-branch (via replace)
// It returns the created roles and their API keys as a map.
func (u *DefaultTestUtils) Setup(policy string) (map[string]string, error) {
	// Clear the database
	if _, err := u.client.LoadPolicy(
		PolicyModePut,
		"root",
		strings.NewReader(`--- []`),
	); err != nil {
		fmt.Println("Policy load error: ", err)
	}
	// Ensure we have a 'data/test' policy branch.
	emptyTestBranch := `
- !policy
  id: data
  body:
    - !policy test`

	_, err := u.client.LoadPolicy(
		PolicyModePut,
		"root",
		strings.NewReader(emptyTestBranch),
	)
	if err != nil {
		fmt.Println("Policy load error: ", err)
	}

	roles, err := u.client.LoadPolicy(
		PolicyModePut,
		u.PolicyBranch(),
		strings.NewReader(policy),
	)
	if err != nil {
		fmt.Println("Policy load error: ", err)
	}

	// Extract the last part of the role ID and the API key to return as a map
	keys := make(map[string]string)
	for _, role := range roles.CreatedRoles {
		keys[extractLogin(role.ID)] = role.APIKey
	}

	return keys, err
}

// SetupWithAuthenticator loads a test policy followed by an authenticator policy
func (u *DefaultTestUtils) SetupWithAuthenticator(authnType string, authenticatorPolicy string, policy string) error {
	_, err := u.Setup(policy)
	if err != nil {
		return err
	}

	authenticatorPath := fmt.Sprintf("conjur/authn-%s", authnType)
	emptyAuthenticatorBranch := fmt.Sprintf(`
- !policy
  id: %s
`, authenticatorPath)

	// Ensure the policy branch 'conjur/authn-<authnType>' exists
	_, err = u.client.LoadPolicy(
		PolicyModePost,
		"root",
		strings.NewReader(emptyAuthenticatorBranch),
	)
	if err != nil {
		return err
	}

	_, err = u.client.LoadPolicy(
		PolicyModePost,
		authenticatorPath,
		strings.NewReader(authenticatorPolicy),
	)

	return err
}

func (u *DefaultTestUtils) AdminUser() string {
	return "admin"
}

func (u *DefaultTestUtils) DefaultTestPolicy() string {
	return `
- !host bob
- !host jimmy

- !variable db-password
- !variable db-password-2
- !variable password

- !permit
  role: !host bob
  privilege: [ execute ]
  resource: !variable db-password

- !policy
  id: prod
  body:
  - !variable cluster-admin
  - !variable cluster-admin-password

  - !policy
    id: database
    body:
    - !variable username
    - !variable password
`
}

// Creates a set of test utils depending on which Conjur environment is being used.
//
// OSS/Enterprise - we assume that the env variables include CONJUR_AUTHN_LOGIN and CONJUR_AUTHN_API_KEY
// were populated with the default admin user credentials during Conjur startup.
//
// Cloud - we assume that the env variables include CONJUR_AUTHN_LOGIN and CONJUR_AUTHN_TOKEN
// retrieved during the CI tenant creation process.
func NewTestUtils(config *Config) (TestUtils, error) {
	if config == nil {
		config = &Config{}
	}

	config.mergeEnv()

	if os.Getenv("HOME") == "" {
		os.Setenv("HOME", "/tmp")
	}

	if isConjurCloudURL(os.Getenv("CONJUR_APPLIANCE_URL")) {
		client, err := NewClientFromEnvironment(*config)
		if err != nil {
			return nil, fmt.Errorf("failed to create cloud client: %w", err)
		}
		return &CloudTestUtils{BaseTestUtils{client: client}}, nil
	}

	apiKey := os.Getenv("CONJUR_AUTHN_API_KEY")
	login := os.Getenv("CONJUR_AUTHN_LOGIN")
	client, err := NewClientFromKey(*config, authn.LoginPair{Login: login, APIKey: apiKey})
	if err != nil {
		return nil, fmt.Errorf("failed to create default client: %w", err)
	}
	return &DefaultTestUtils{BaseTestUtils{client: client}}, nil
}

func extractLogin(fullyQualifiedRoleID string) string {
	// Remove the account/kind prefixes
	parts := strings.Split(fullyQualifiedRoleID, ":")
	roleID := parts[len(parts)-1]

	// Remove the policy path if it exists
	if strings.Contains(roleID, "/") {
		subParts := strings.Split(roleID, "/")
		roleID = subParts[len(subParts)-1]
	}

	return roleID
}
