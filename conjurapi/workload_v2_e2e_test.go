package conjurapi

import (
	"net/http"
	"testing"

	"github.com/cyberark/conjur-api-go/conjurapi/response"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// requireWorkloadStatus requires err to be a *response.ConjurError with the
// given HTTP status.
func requireWorkloadStatus(t *testing.T, err error, status int, msgAndArgs ...any) {
	t.Helper()
	var conjurErr *response.ConjurError
	require.ErrorAs(t, err, &conjurErr, msgAndArgs...)
	require.Equal(t, status, conjurErr.Code, msgAndArgs...)
}

// createTestWorkloadWithAPIKey creates a workload and adds an api_key authn
// descriptor to it, as the published API does it, and returns the API key.
// The key is never put in a message.
func createTestWorkloadWithAPIKey(t *testing.T, conjur *ClientV2, workload Workload) string {
	t.Helper()
	_, err := conjur.CreateWorkload(workload)
	require.NoError(t, err, "create the workload %s/%s", workload.Branch, workload.Name)
	added, err := conjur.AddAuthnDescriptor(workload.Branch+"/"+workload.Name, AuthnDescriptor{Type: "api_key"})
	require.NoError(t, err, "add an api_key descriptor to %s/%s", workload.Branch, workload.Name)
	key, _ := added.Data["value"].(string)
	require.True(t, key != "", "adding the api_key descriptor returns the key")
	return key
}

// TestClientV2_WorkloadListReplaceAndDescriptorDelete covers ListWorkloads,
// ReplaceWorkload, DeleteAuthnDescriptor and ListAuthnDescriptors against a real Conjur Cloud
// (SaaS) instance. Like TestClientV2_WorkloadLifecycle, it uses only api_key
// descriptors.
func TestClientV2_WorkloadListReplaceAndDescriptorDelete(t *testing.T) {
	utils, err := NewTestUtils(&Config{})
	require.NoError(t, err)

	conjur := utils.Client().V2()
	if !conjur.config.IsSaaS() {
		t.Skip("Skipping off Secrets Manager SaaS: the workload API is SaaS-only")
	}

	_, err = utils.Setup(workloadTestPolicy)
	require.NoError(t, err)

	branch := utils.PolicyBranch()
	const workloadName = "api-go-workload-replace-test"
	identifier := branch + "/" + workloadName

	// Leftovers from an interrupted run would fail the create.
	_, _ = conjur.DeleteWorkload(identifier)

	createTestWorkloadWithAPIKey(t, conjur, Workload{
		Branch:      branch,
		Name:        workloadName,
		Annotations: map[string]string{"team": "api-go-tests"},
	})
	t.Cleanup(func() {
		if _, err := conjur.DeleteWorkload(identifier); err != nil {
			t.Logf("failed to clean up workload %s: %s", identifier, err)
		}
	})

	t.Run("list pages through to the workload", func(t *testing.T) {
		first, err := conjur.ListWorkloads(&WorkloadFilter{Limit: 1})
		require.NoError(t, err)
		assert.Len(t, first.Workloads, 1, "limit=1 must return one workload")

		const pageSize = 100
		found := false
		for offset := 0; !found; offset += pageSize {
			page, err := conjur.ListWorkloads(&WorkloadFilter{Limit: pageSize, Offset: offset})
			require.NoError(t, err)
			for _, w := range page.Workloads {
				if w.Branch == branch && w.Name == workloadName {
					found = true
				}
			}
			if len(page.Workloads) < pageSize || offset+pageSize >= page.Count {
				break
			}
		}
		assert.True(t, found, "ListWorkloads did not return %s", identifier)
	})

	t.Run("replace clears the fields it leaves out", func(t *testing.T) {
		replaced, err := conjur.ReplaceWorkload(identifier, WorkloadFields{
			Annotations: map[string]string{"replaced": "yes"},
		})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"replaced": "yes"}, replaced.Annotations, "PUT must drop the annotations it didn't send")
	})

	t.Run("replace keeps the authn descriptors", func(t *testing.T) {
		replaced, err := conjur.ReplaceWorkload(identifier, WorkloadFields{
			Annotations: map[string]string{"replaced": "yes"},
		})
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"replaced": "yes"}, replaced.Annotations)

		descriptors, err := conjur.ListAuthnDescriptors(identifier)
		require.NoError(t, err)
		require.Len(t, descriptors.AuthnDescriptors, 1, "PUT must keep the workload's authn descriptors")
		assert.Equal(t, "api_key", descriptors.AuthnDescriptors[0].Type)
	})

	t.Run("delete the api_key descriptor", func(t *testing.T) {
		require.NoError(t, conjur.DeleteAuthnDescriptor(identifier, AuthnDescriptor{Type: "api_key"}))

		descriptors, err := conjur.ListAuthnDescriptors(identifier)
		require.NoError(t, err)
		assert.Empty(t, descriptors.AuthnDescriptors)
		assert.Zero(t, descriptors.Count)
	})

	t.Run("delete a missing descriptor is not found", func(t *testing.T) {
		err := conjur.DeleteAuthnDescriptor(identifier, AuthnDescriptor{Type: "jwt", ServiceID: "api-go-missing"})
		requireWorkloadStatus(t, err, http.StatusNotFound)
	})
}

// TestClientV2_WorkloadAuthnDescriptors covers a workload created without
// descriptors, and AddAuthnDescriptor, GetAuthnDescriptor and
// ReplaceAuthnDescriptor on it, against a real SaaS instance. It uses api_key
// and gcp, the two types that need no authenticator set up first (gcp's is
// "default" on every tenant).
func TestClientV2_WorkloadAuthnDescriptors(t *testing.T) {
	utils, err := NewTestUtils(&Config{})
	require.NoError(t, err)

	conjur := utils.Client().V2()
	if !conjur.config.IsSaaS() {
		t.Skip("Skipping off Secrets Manager SaaS: the workload API is SaaS-only")
	}

	_, err = utils.Setup(workloadTestPolicy)
	require.NoError(t, err)

	branch := utils.PolicyBranch()
	const workloadName = "api-go-workload-descriptors-test"
	identifier := branch + "/" + workloadName
	_, _ = conjur.DeleteWorkload(identifier)

	_, err = conjur.CreateWorkload(Workload{Branch: branch, Name: workloadName})
	require.NoError(t, err, "a workload can be created without descriptors")
	t.Cleanup(func() {
		if _, err := conjur.DeleteWorkload(identifier); err != nil {
			t.Logf("failed to clean up workload %s: %s", identifier, err)
		}
	})

	t.Run("a new workload has no descriptors", func(t *testing.T) {
		descriptors, err := conjur.ListAuthnDescriptors(identifier)
		require.NoError(t, err)
		assert.Empty(t, descriptors.AuthnDescriptors)
	})

	t.Run("add an api_key descriptor returns the key once", func(t *testing.T) {
		added, err := conjur.AddAuthnDescriptor(identifier, AuthnDescriptor{Type: "api_key"})
		require.NoError(t, err)
		assert.Equal(t, "api_key", added.Type)
		key, _ := added.Data["value"].(string)
		assert.NotEmpty(t, key, "the add response carries the API key")

		got, err := conjur.GetAuthnDescriptor(identifier, AuthnDescriptor{Type: "api_key"})
		require.NoError(t, err)
		assert.Equal(t, "api_key", got.Type)
		assert.NotContains(t, got.Data, "value", "a read never carries the API key")
	})

	t.Run("adding the same descriptor again conflicts", func(t *testing.T) {
		_, err := conjur.AddAuthnDescriptor(identifier, AuthnDescriptor{Type: "api_key"})
		requireWorkloadStatus(t, err, http.StatusConflict)
	})

	gcp := AuthnDescriptor{Type: "gcp", ServiceID: "default"}
	t.Run("add, get and replace a gcp descriptor", func(t *testing.T) {
		gcp.Data = map[string]any{"project_id": "api-go-project"}
		_, err := conjur.AddAuthnDescriptor(identifier, gcp)
		require.NoError(t, err)

		got, err := conjur.GetAuthnDescriptor(identifier, gcp)
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"project_id": "api-go-project"}, got.Data)

		replaced, err := conjur.ReplaceAuthnDescriptor(identifier, AuthnDescriptor{
			Type: "gcp", ServiceID: "default", Data: map[string]any{"instance_name": "api-go-vm"},
		})
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"instance_name": "api-go-vm"}, replaced.Data, "PUT must drop the data keys it didn't send")
	})

	t.Run("list has both", func(t *testing.T) {
		descriptors, err := conjur.ListAuthnDescriptors(identifier)
		require.NoError(t, err)
		assert.Equal(t, 2, descriptors.Count)
	})

	t.Run("get a missing descriptor is not found", func(t *testing.T) {
		err := conjur.DeleteAuthnDescriptor(identifier, gcp)
		require.NoError(t, err)
		_, err = conjur.GetAuthnDescriptor(identifier, gcp)
		requireWorkloadStatus(t, err, http.StatusNotFound)
	})

	t.Run("list workloads with a filter", func(t *testing.T) {
		page, err := conjur.ListWorkloads(&WorkloadFilter{Limit: 100, Filter: "name contains " + workloadName})
		require.NoError(t, err)
		require.Len(t, page.Workloads, 1)
		assert.Equal(t, workloadName, page.Workloads[0].Name)
	})
}
