package conjurapi

import (
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Version should be a number but can also contain dots and dashes (eg. 1.21.0.1-25).
// It can also contain trailing characters (eg. 0.0.dev).
var versionRegex = regexp.MustCompile(`^[\d.-]+`)

func TestServerVersion(t *testing.T) {
	if isConjurCloudURL(os.Getenv("CONJUR_APPLIANCE_URL")) {
		t.Run("Server version not supported on Secrets Manager SaaS", func(t *testing.T) {
			utils, err := NewTestUtils(&Config{})
			assert.NoError(t, err)
			conjur := utils.Client()

			version, err := conjur.ServerVersion()
			require.Error(t, err)
			assert.ErrorContains(t, err, "not supported in Idira Secrets Manager, SaaS")
			assert.Empty(t, version)
		})
		return
	}

	t.Run("Gets server version", func(t *testing.T) {
		utils, err := NewTestUtils(&Config{})
		assert.NoError(t, err)
		conjur := utils.Client()

		version, err := conjur.ServerVersion()
		require.NoError(t, err)

		assert.NotEmpty(t, version)
		assert.Regexp(t, versionRegex, version)
	})

	t.Run("Enterprise (Mocked): Gets server version", func(t *testing.T) {
		mockServer, mockClient, _ := createMockConjurClient(t)
		defer mockServer.Close()
		version, err := mockClient.ServerVersion()
		require.NoError(t, err)

		assert.NotEmpty(t, version)
		assert.Regexp(t, versionRegex, version)
	})

	t.Run("Mocked: Fails to get server version", func(t *testing.T) {
		// Store the original mocked values
		originalMockEnterpriseInfo := mockEnterpriseInfo
		originalMockRootResponse := mockRootResponse

		// Set the mock values
		mockEnterpriseInfo = ""
		mockRootResponse = ""

		// Restore the original mocked values
		defer func() {
			mockEnterpriseInfo = originalMockEnterpriseInfo
			mockRootResponse = originalMockRootResponse
		}()

		mockServer, mockClient, _ := createMockConjurClient(t)
		defer mockServer.Close()
		version, err := mockClient.ServerVersion()
		require.Error(t, err)
		assert.ErrorContains(t, err, "failed to retrieve server version")
		assert.Empty(t, version)
	})
}

func TestEnterpriseServerInfo(t *testing.T) {
	if isConjurCloudURL(os.Getenv("CONJUR_APPLIANCE_URL")) {
		t.Run("Server version not supported on Secrets Manager SaaS", func(t *testing.T) {
			utils, err := NewTestUtils(&Config{})
			assert.NoError(t, err)
			conjur := utils.Client()

			info, err := conjur.EnterpriseServerInfo()
			require.Error(t, err)
			assert.ErrorContains(t, err, "not supported in Idira Secrets Manager, SaaS")
			assert.Nil(t, info)
		})
		return
	}

	t.Run("Enterprise (Mocked): Gets server info from the '/info' endpoint", func(t *testing.T) {
		mockServer, mockClient, _ := createMockConjurClient(t)
		defer mockServer.Close()
		info, err := mockClient.EnterpriseServerInfo()
		require.NoError(t, err)

		assert.NotEmpty(t, info.Version)
		assert.NotEmpty(t, info.Release)
		assert.NotEmpty(t, info.Role)
		assert.Regexp(t, versionRegex, info.Version)
		assert.Contains(t, info.Services, "ui")
		assert.Contains(t, info.Services, "possum")
		assert.Regexp(t, versionRegex, info.Services["possum"].Version)
	})

	t.Run("Enterprise: Gets server info from the '/info' endpoint", func(t *testing.T) {
		utils, err := NewTestUtils(&Config{})
		require.NoError(t, err)
		conjur := utils.Client()
		SkipIfNotEnterprise(t, conjur, "'/info' is Enterprise-only")

		info, err := conjur.EnterpriseServerInfo()
		require.NoError(t, err)
		assert.Regexp(t, versionRegex, info.Version)
		assert.Contains(t, info.Services, "possum")
		assert.Regexp(t, versionRegex, info.Services["possum"].Version)
	})

	t.Run("OSS: Fails to get server info from the '/info' endpoint", func(t *testing.T) {
		// Use a real Conjur client to test the '/info' endpoint.
		utils, err := NewTestUtils(&Config{})
		assert.NoError(t, err)
		conjur := utils.Client()
		SkipIfEnterprise(t, conjur, "'/info' is served by Enterprise")

		info, err := conjur.EnterpriseServerInfo()
		require.Error(t, err)
		assert.ErrorContains(t, err, "404")
		assert.Nil(t, info)
	})
}

func TestHasSelfHostedSurface(t *testing.T) {
	t.Run("Enterprise mock responds on /info", func(t *testing.T) {
		mockServer, mockClient, _ := createMockConjurClient(t)
		defer mockServer.Close()
		assert.True(t, mockClient.HasSelfHostedSurface())
	})

	t.Run("Missing /info and root endpoints", func(t *testing.T) {
		originalMockEnterpriseInfo := mockEnterpriseInfo
		originalMockRootResponse := mockRootResponse
		mockEnterpriseInfo = ""
		mockRootResponse = ""
		t.Cleanup(func() {
			mockEnterpriseInfo = originalMockEnterpriseInfo
			mockRootResponse = originalMockRootResponse
		})

		mockServer, mockClient, _ := createMockConjurClient(t)
		defer mockServer.Close()
		assert.False(t, mockClient.HasSelfHostedSurface())
	})

	t.Run("Not supported on Secrets Manager SaaS URL", func(t *testing.T) {
		client := &Client{config: Config{ApplianceURL: "https://tenant.secretsmgr.cyberark.cloud"}}
		assert.False(t, client.HasSelfHostedSurface())
	})

	t.Run("classifySelfHostedSurface reports inconclusive when unreachable", func(t *testing.T) {
		client := &Client{
			config:     Config{ApplianceURL: "http://127.0.0.1:1/api"},
			httpClient: &http.Client{Timeout: time.Second},
		}
		hasSurface, confident := client.classifySelfHostedSurface()
		assert.False(t, hasSurface)
		assert.False(t, confident)
	})
}

func TestProbeSelfHostedSurface(t *testing.T) {
	t.Run("reports a self-hosted surface", func(t *testing.T) {
		mockServer, mockClient, _ := createMockConjurClient(t)
		defer mockServer.Close()

		got, err := ProbeSelfHostedSurface(mockClient.GetConfig())
		require.NoError(t, err)
		assert.Equal(t, SelfHostedSurfacePresent, got)
	})

	t.Run("reports no surface for a server without the self-hosted endpoints", func(t *testing.T) {
		originalMockEnterpriseInfo := mockEnterpriseInfo
		originalMockRootResponse := mockRootResponse
		mockEnterpriseInfo = ""
		mockRootResponse = ""
		t.Cleanup(func() {
			mockEnterpriseInfo = originalMockEnterpriseInfo
			mockRootResponse = originalMockRootResponse
		})

		mockServer, mockClient, _ := createMockConjurClient(t)
		defer mockServer.Close()

		got, err := ProbeSelfHostedSurface(mockClient.GetConfig())
		require.NoError(t, err)
		assert.Equal(t, SelfHostedSurfaceAbsent, got)
	})

	t.Run("reports unknown when nothing answers", func(t *testing.T) {
		got, err := ProbeSelfHostedSurface(Config{
			Account:      "conjur",
			ApplianceURL: "http://127.0.0.1:1/api",
			Environment:  EnvironmentSaaS,
		})
		require.NoError(t, err)
		assert.Equal(t, SelfHostedSurfaceUnknown, got)
	})

	t.Run("returns an error for an unreadable certificate", func(t *testing.T) {
		_, err := ProbeSelfHostedSurface(Config{
			Account:      "conjur",
			ApplianceURL: "https://127.0.0.1:1/api",
			Environment:  EnvironmentSaaS,
			SSLCertPath:  "/no/such/cert.pem",
		})
		require.Error(t, err)
	})
}

func TestCheckEdgeHealth(t *testing.T) {
	serve := func(t *testing.T, status int) (*httptest.Server, *[]string) {
		t.Helper()
		var paths []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			paths = append(paths, r.URL.Path)
			if r.URL.Path == "/health" {
				w.WriteHeader(status)
				return
			}
			http.NotFound(w, r)
		}))
		t.Cleanup(srv.Close)
		return srv, &paths
	}
	configFor := func(srv *httptest.Server, suffix string) Config {
		return Config{Account: "conjur", ApplianceURL: srv.URL + suffix, Environment: EnvironmentSaaS}
	}

	t.Run("is ok when /health answers 200, requested at the host root", func(t *testing.T) {
		srv, paths := serve(t, http.StatusOK)
		ok, err := CheckEdgeHealth(configFor(srv, "/api"))
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, []string{"/health"}, *paths, "must not request /api/health")
	})

	t.Run("ignores query strings and fragments in the appliance URL", func(t *testing.T) {
		srv, paths := serve(t, http.StatusOK)
		ok, err := CheckEdgeHealth(configFor(srv, "/api?x=1"))
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Equal(t, []string{"/health"}, *paths)
	})

	t.Run("is not ok when /health answers anything but 200", func(t *testing.T) {
		for _, status := range []int{http.StatusNotFound, http.StatusServiceUnavailable, http.StatusNoContent} {
			srv, _ := serve(t, status)
			ok, err := CheckEdgeHealth(configFor(srv, "/api"))
			require.NoError(t, err)
			assert.False(t, ok, "status %d", status)
		}
	})

	t.Run("is not ok when nothing answers", func(t *testing.T) {
		ok, err := CheckEdgeHealth(Config{Account: "conjur", ApplianceURL: "http://127.0.0.1:1/api", Environment: EnvironmentSaaS})
		require.NoError(t, err)
		assert.False(t, ok)
	})

	t.Run("returns an error for an unreadable certificate", func(t *testing.T) {
		_, err := CheckEdgeHealth(Config{
			Account:      "conjur",
			ApplianceURL: "https://127.0.0.1:1/api",
			Environment:  EnvironmentSaaS,
			SSLCertPath:  "/no/such/cert.pem",
		})
		require.Error(t, err)
	})
}

func TestServerVersionFromRoot(t *testing.T) {
	if isConjurCloudURL(os.Getenv("CONJUR_APPLIANCE_URL")) {
		t.Run("Server version not supported on Secrets Manager SaaS", func(t *testing.T) {
			utils, err := NewTestUtils(&Config{})
			assert.NoError(t, err)
			conjur := utils.Client()

			version, err := conjur.ServerVersionFromRoot()
			require.Error(t, err)
			assert.ErrorContains(t, err, "not supported in Idira Secrets Manager, SaaS")
			assert.Empty(t, version)
		})
		// Skip the rest of the tests when running against Secrets Manager SaaS
		return
	}

	t.Run("Gets server version from the root endpoint", func(t *testing.T) {
		utils, err := NewTestUtils(&Config{})
		assert.NoError(t, err)
		conjur := utils.Client()
		// Enterprise redirects '/' to the UI; ServerVersion() uses '/info' there instead.
		SkipIfEnterprise(t, conjur, "root endpoint doesn't report a version")

		version, err := conjur.ServerVersionFromRoot()
		require.NoError(t, err)

		assert.NotEmpty(t, version)
		assert.Regexp(t, versionRegex, version)
	})

	mockedTestCases := []struct {
		name                string
		rootResponse        string
		contentType         string
		expectErrorContains string
	}{
		{
			name:         "HTML Response",
			rootResponse: mockRootResponseHTML,
			contentType:  "text/html",
		},
		{
			name:         "JSON Response",
			rootResponse: mockRootResponseJSON,
			contentType:  "application/json",
		},
		{
			name:                "Empty Response",
			rootResponse:        "",
			contentType:         "application/json",
			expectErrorContains: "failed to parse JSON",
		},
		{
			name:                "Invalid JSON Response",
			rootResponse:        "Invalid response",
			contentType:         "application/json",
			expectErrorContains: "failed to parse JSON",
		},
		{
			name:                "JSON Missing Version Field",
			rootResponse:        `{"not_version": "1.0.0"}`,
			contentType:         "application/json",
			expectErrorContains: "version field not found",
		},
		{
			name:                "Invalid HTML Response",
			rootResponse:        "Invalid response",
			contentType:         "text/html",
			expectErrorContains: "version field not found",
		},
	}

	// Store the original mocked values
	originalMockRootResponse := mockRootResponse
	originalMockRootResponseContentType := mockRootResponseContentType

	t.Cleanup(func() {
		// Restore the original mocked values
		mockRootResponse = originalMockRootResponse
		mockRootResponseContentType = originalMockRootResponseContentType
	})

	for _, tc := range mockedTestCases {
		t.Run("Mocked: "+tc.name, func(t *testing.T) {
			mockRootResponse = tc.rootResponse
			mockRootResponseContentType = tc.contentType
			mockServer, mockClient, _ := createMockConjurClient(t)
			defer mockServer.Close()
			version, err := mockClient.ServerVersionFromRoot()

			if tc.expectErrorContains != "" {
				require.Error(t, err)
				assert.ErrorContains(t, err, tc.expectErrorContains)
				assert.Empty(t, version)
				return
			}

			require.NoError(t, err)

			assert.NotEmpty(t, version)
			assert.Regexp(t, versionRegex, version)
		})
	}
}
