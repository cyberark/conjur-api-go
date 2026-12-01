package conjurapi

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestClient(serverURL string) Client {
	return Client{
		config: Config{
			ApplianceURL: serverURL,
			Account:      "myTestAccount",
		},
	}
}

// newWorkloadMockServer returns a fully-authenticated SaaS-mode Client
// pointing at a mock server, so the workload wrapper methods can be exercised
// end to end rather than only through their *Request builders.
func newWorkloadMockServer(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	return newAuthenticatedMockServer(t, EnvironmentSaaS, handler)
}

func validWorkload() Workload {
	return Workload{
		Name:   "testWorkload",
		Branch: "data",
	}
}

func TestCreateWorkloadRequest_MinimalSuccess(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("Error wrong http method used")
		}
		if r.URL.Path != "/workloads" {
			t.Errorf("Error Url is not proper: %s, should be: %s", r.URL.Path, "localhost/workloads")
		}
		body, _ := io.ReadAll(r.Body)
		var workload Workload
		if err := json.Unmarshal(body, &workload); err != nil {
			t.Errorf("Unmarshal error: %s body=%s", err, string(body))
		}
		if workload.Name != "testWorkload" {
			t.Errorf("Unexpected name: %s", workload.Name)
		}
		if workload.Branch != "data" {
			t.Errorf("Unexpected branch: %s", workload.Branch)
		}
		if workload.Type != "other" {
			t.Errorf("Unexpected type: %s", workload.Type)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer ts.Close()

	c := newTestClient(ts.URL)

	req, err := c.V2().CreateWorkloadRequest(validWorkload())
	if err != nil {
		t.Errorf("Error Test failed %s", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Errorf("Request error: %s", err)
	}
	if resp.StatusCode != http.StatusCreated {
		t.Errorf("Expected 201, got %d", resp.StatusCode)
	}
}

// TestCreateWorkloadRequest_OmitsServerSuppliedFields pins the create body to
// the published API's create fields: the server-set identity_source and
// created_at that Workload carries for the read calls are never sent, even
// when a read-back Workload is passed in.
func TestCreateWorkloadRequest_OmitsServerSuppliedFields(t *testing.T) {
	c := newTestClient("http://conjur.test")

	readBack := validWorkload()
	readBack.IdentitySource = "sms"
	readBack.CreatedAt = "2026-08-31T07:44:09.424+00:00"
	for _, workload := range []Workload{validWorkload(), readBack} {
		req, err := c.V2().CreateWorkloadRequest(workload)
		require.NoError(t, err)

		body, _ := io.ReadAll(req.Body)
		assert.JSONEq(t, `{
			"name": "testWorkload",
			"branch": "data",
			"type": "other"
		}`, string(body))
	}
}

func TestCreateWorkloadRequest_KubernetesWithAnnotationsSuccess(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var workload Workload
		if err := json.Unmarshal(body, &workload); err != nil {
			t.Errorf("Unmarshal error: %s body=%s", err, string(body))
		}
		if workload.Name != "k8s-workload" {
			t.Errorf("Unexpected name: %s", workload.Name)
		}
		if workload.Type != "kubernetes" || workload.Subtype != "eks" {
			t.Errorf("Unexpected type/subtype: %s/%s", workload.Type, workload.Subtype)
		}
		expectedAnn := map[string]string{"my_devops_team": "CI_CD"}
		if !reflect.DeepEqual(workload.Annotations, expectedAnn) {
			t.Errorf("Unexpected annotations. got=%s want=%s", workload.Annotations, expectedAnn)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer ts.Close()

	c := newTestClient(ts.URL)
	workloadData := Workload{
		Name:    "k8s-workload",
		Branch:  "data",
		Type:    "kubernetes",
		Subtype: "eks",
		Annotations: map[string]string{
			"my_devops_team": "CI_CD",
		},
	}

	req, err := c.V2().CreateWorkloadRequest(workloadData)
	if err != nil {
		t.Errorf("Error Test failed %s", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Errorf("Request error: %s", err)
	}
	if resp.StatusCode != http.StatusCreated {
		t.Errorf("Expected 201, got %d", resp.StatusCode)
	}
}

func TestCreateWorkloadRequest_MissingNameValidationError422(t *testing.T) {
	c := newTestClient("http://conjur.test")

	workload := validWorkload()
	workload.Name = ""

	req, err := c.V2().CreateWorkloadRequest(workload)
	if err == nil {
		t.Errorf("Expected error for missing name, got nil (request=%v)", req)
	}
	if !strings.Contains(err.Error(), "Workload Name") {
		t.Errorf("Expected error to mention Workload Name, got %s", err)
	}
}

func TestCreateWorkloadRequest_MissingBranchValidationError422(t *testing.T) {
	c := newTestClient("http://conjur.test")

	workload := validWorkload()
	workload.Branch = ""

	req, err := c.V2().CreateWorkloadRequest(workload)
	if err == nil {
		t.Errorf("Expected error for missing branch, got nil (request=%v)", req)
	}
	if !strings.Contains(err.Error(), "Workload Branch") {
		t.Errorf("Expected error to mention Workload Branch, got %s", err)
	}
}

func TestCreateWorkloadRequest_DuplicateWorkload409(t *testing.T) {
	created := map[string]bool{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var workload Workload
		_ = json.Unmarshal(body, &workload)
		if created[workload.Name] {
			w.WriteHeader(http.StatusConflict)
			return
		}
		created[workload.Name] = true
		w.WriteHeader(http.StatusCreated)
	}))
	defer ts.Close()

	c := newTestClient(ts.URL)
	workload := validWorkload()

	// First create (201)
	req1, err := c.V2().CreateWorkloadRequest(workload)
	if err != nil {
		t.Errorf("Error Test failed %s", err)
	}
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Errorf("Request failed: %s", err)
	}
	if resp1.StatusCode != http.StatusCreated {
		t.Errorf("expected 201, got %d", resp1.StatusCode)
	}

	// Second create (409)
	req2, err := c.V2().CreateWorkloadRequest(workload)
	if err != nil {
		t.Errorf("Error Test failed %s", err)
	}
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Errorf("Request failed: %s", err)
	}
	if resp2.StatusCode != http.StatusConflict {
		t.Errorf("Expected 409, got %d", resp2.StatusCode)
	}
}

func TestCreateWorkloadRequest_ExpectedContentType(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer ts.Close()

	c := newTestClient(ts.URL)
	req, err := c.V2().CreateWorkloadRequest(validWorkload())
	if err != nil {
		t.Errorf("Error Test failed %s", err)
	}

	assert.Equal(t, "application/json", req.Header.Get("Content-Type"))

	resp, err := http.DefaultClient.Do(req)
	assert.NoError(t, err)
	assert.NotEqual(t, http.StatusBadRequest, resp.StatusCode)
}

func TestCreateWorkloadRequest_Unauthorized401(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Authorization"), "token") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer ts.Close()

	c := newTestClient(ts.URL)
	req, err := c.V2().CreateWorkloadRequest(validWorkload())
	if err != nil {
		t.Errorf("Error Test failed %s", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Errorf("Request failed: %s", err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("Expected 401, got %d", resp.StatusCode)
	}
}

func TestCreateWorkloadRequest_Forbidden403(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var workload Workload
		_ = json.Unmarshal(body, &workload)
		if workload.Branch == "forbidden/branch" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer ts.Close()

	c := newTestClient(ts.URL)
	workload := validWorkload()
	workload.Branch = "forbidden/branch"

	req, err := c.V2().CreateWorkloadRequest(workload)
	if err != nil {
		t.Errorf("Error Test failed %s", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Errorf("Request failed: %s", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("Expected 403, got %d", resp.StatusCode)
	}
}

// workloadRequestBuilders is every request builder that takes a workload
// identifier, so identifier handling can be asserted uniformly across them.
func workloadRequestBuilders(c *Client) map[string]func(string) (*http.Request, error) {
	return map[string]func(string) (*http.Request, error){
		"DeleteWorkloadRequest": func(id string) (*http.Request, error) {
			return c.V2().DeleteWorkloadRequest(id)
		},
		"GetWorkloadRequest": func(id string) (*http.Request, error) {
			return c.V2().GetWorkloadRequest(id)
		},
		"UpdateWorkloadRequest": func(id string) (*http.Request, error) {
			return c.V2().UpdateWorkloadRequest(id, WorkloadFields{})
		},
		"UpdateAuthnDescriptorRequest": func(id string) (*http.Request, error) {
			return c.V2().UpdateAuthnDescriptorRequest(id, AuthnDescriptor{
				Type: "jwt", ServiceID: "svc", Data: map[string]any{"claim": "value"},
			})
		},
		"ListAuthnDescriptorsRequest": func(id string) (*http.Request, error) {
			return c.V2().ListAuthnDescriptorsRequest(id)
		},
		"AddAuthnDescriptorRequest": func(id string) (*http.Request, error) {
			return c.V2().AddAuthnDescriptorRequest(id, AuthnDescriptor{Type: "api_key"})
		},
		"GetAuthnDescriptorRequest": func(id string) (*http.Request, error) {
			return c.V2().GetAuthnDescriptorRequest(id, AuthnDescriptor{Type: "api_key"})
		},
		"ReplaceAuthnDescriptorRequest": func(id string) (*http.Request, error) {
			return c.V2().ReplaceAuthnDescriptorRequest(id, AuthnDescriptor{Type: "gcp", ServiceID: "default", Data: map[string]any{"project_id": "p"}})
		},
	}
}

// TestWorkloadRequests_RejectInvalidIdentifiers asserts that every builder
// taking a workload identifier rejects one that is empty, "." or "..".
// url.PathEscape leaves all three untouched, so they would reach path.Join
// inside makeRouterURL, which resolves them - "." addressing the /workloads
// collection instead of a workload, and ".." escaping the prefix entirely.
func TestWorkloadRequests_RejectInvalidIdentifiers(t *testing.T) {
	c := newTestClient("http://conjur.test")

	identifiers := []string{"", ".", ".."}

	for name, build := range workloadRequestBuilders(&c) {
		t.Run(name, func(t *testing.T) {
			for _, identifier := range identifiers {
				if _, err := build(identifier); err == nil {
					t.Errorf("%s(%q): expected an error, got none", name, identifier)
				}
			}
		})
	}
}

// TestWorkloadRequests_FlattenTraversalIdentifiers asserts that an identifier
// shaped like path navigation is escaped into a single opaque segment rather
// than rejected or resolved. Because the identifier is escaped whole, every "/"
// in it becomes %2F, so path.Join sees no separators and has nothing to collapse
// or resolve - the traversal is inert without the client having to police it.
// Whether such an identifier names a real workload is the server's call.
func TestWorkloadRequests_FlattenTraversalIdentifiers(t *testing.T) {
	c := newTestClient("http://conjur.test")

	// Each identifier must stay wholly inside the /workloads/ prefix, as one
	// segment, with no unescaped "/" beyond the one the prefix ends with.
	identifiers := []string{"/", "data//w", "data/", "/data", "data/./apps", "foo/../../secrets/bar"}

	for name, build := range workloadRequestBuilders(&c) {
		t.Run(name, func(t *testing.T) {
			for _, identifier := range identifiers {
				req, err := build(identifier)
				if err != nil {
					t.Errorf("%s(%q): unexpected error: %s", name, identifier, err)
					continue
				}
				want := "/workloads/" + url.PathEscape(identifier)
				got := req.URL.EscapedPath()
				// The descriptor builders append their own real segments.
				if !strings.HasPrefix(got, want) {
					t.Errorf("%s(%q): escaped path %q does not start with %q",
						name, identifier, got, want)
				}
				if strings.Contains(strings.TrimPrefix(got, "/workloads/"+url.PathEscape(identifier)), "//") {
					t.Errorf("%s(%q): escaped path %q contains an empty segment",
						name, identifier, got)
				}
			}
		})
	}
}

func TestDeleteWorkloadRequest_Endpoint(t *testing.T) {
	c := newTestClient("http://conjur.test")

	req, err := c.V2().DeleteWorkloadRequest("data/apps/my-workload")
	if err != nil {
		t.Errorf("Error Test failed %s", err)
	}
	if req.Method != http.MethodDelete {
		t.Errorf("Expected DELETE, got %s", req.Method)
	}
	// Workloads created via POST /workloads are deleted via DELETE /workloads/<id>,
	// not /hosts/<id>. The identifier goes on the wire as one escaped segment,
	// which the server decodes back to the same branch path.
	if req.URL.EscapedPath() != "/workloads/data%2Fapps%2Fmy-workload" {
		t.Errorf("Unexpected escaped path: %s, want /workloads/data%%2Fapps%%2Fmy-workload", req.URL.EscapedPath())
	}
	if req.URL.Path != "/workloads/data/apps/my-workload" {
		t.Errorf("Unexpected path: %s, want /workloads/data/apps/my-workload", req.URL.Path)
	}
}

// TestDeleteWorkloadRequest_EscapesSpecialCharacters asserts that characters
// requiring URL escaping (space, '?', '#') are escaped rather than passed
// through raw and misparsed as query/fragment delimiters by http.NewRequest.
func TestDeleteWorkloadRequest_EscapesSpecialCharacters(t *testing.T) {
	c := newTestClient("http://conjur.test")

	req, err := c.V2().DeleteWorkloadRequest("data/apps/my workload?#")
	if err != nil {
		t.Errorf("Error Test failed %s", err)
	}
	if req.URL.Path != "/workloads/data/apps/my workload?#" {
		t.Errorf("Unexpected path: %s, want /workloads/data/apps/my workload?#", req.URL.Path)
	}
	if req.URL.RawQuery != "" {
		t.Errorf("Expected no query string, got %q", req.URL.RawQuery)
	}
	if req.URL.Fragment != "" {
		t.Errorf("Expected no fragment, got %q", req.URL.Fragment)
	}
}

// TestGetWorkloadRequest_Endpoint asserts that a branch-path identifier travels
// as one escaped segment (%2F for each "/"), which the server decodes back into
// the branch path. Asserting req.URL.Path alone cannot tell the two encodings
// apart, since %2F decodes to "/" - hence the EscapedPath assertion.
func TestGetWorkloadRequest_Endpoint(t *testing.T) {
	c := newTestClient("http://conjur.test")

	req, err := c.V2().GetWorkloadRequest("data/apps/my-workload")
	if err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
	if req.Method != http.MethodGet {
		t.Errorf("Expected GET, got %s", req.Method)
	}
	if req.URL.EscapedPath() != "/workloads/data%2Fapps%2Fmy-workload" {
		t.Errorf("Unexpected escaped path: %s, want /workloads/data%%2Fapps%%2Fmy-workload", req.URL.EscapedPath())
	}
	if req.URL.Path != "/workloads/data/apps/my-workload" {
		t.Errorf("Unexpected path: %s, want /workloads/data/apps/my-workload", req.URL.Path)
	}
	if req.URL.RawQuery != "" {
		t.Errorf("Expected no query string, got %q", req.URL.RawQuery)
	}
}

// TestGetWorkloadRequest_EscapesSpecialCharacters asserts the same escaping
// DeleteWorkloadRequest does: a space (and '?', '#') is escaped rather than
// passed through raw and misparsed as a query/fragment delimiter by
// http.NewRequest.
func TestGetWorkloadRequest_EscapesSpecialCharacters(t *testing.T) {
	c := newTestClient("http://conjur.test")

	req, err := c.V2().GetWorkloadRequest("data/apps/my workload?#")
	if err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
	if req.URL.Path != "/workloads/data/apps/my workload?#" {
		t.Errorf("Unexpected path: %s, want /workloads/data/apps/my workload?#", req.URL.Path)
	}
	if req.URL.EscapedPath() != "/workloads/data%2Fapps%2Fmy%20workload%3F%23" {
		t.Errorf("Unexpected escaped path: %s", req.URL.EscapedPath())
	}
	if req.URL.RawQuery != "" {
		t.Errorf("Expected no query string, got %q", req.URL.RawQuery)
	}
	if req.URL.Fragment != "" {
		t.Errorf("Expected no fragment, got %q", req.URL.Fragment)
	}
}

func TestDeleteWorkloadRequest_Unauthorized401(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Authorization"), "token") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()

	c := newTestClient(ts.URL)
	req, err := c.V2().DeleteWorkloadRequest("testWorkload")
	if err != nil {
		t.Errorf("Error Test failed %s", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Errorf("Request error: %s", err)
	}
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("Expected 401, got %d", resp.StatusCode)
	}
}

// TestNewWorkloadEndpoints_AcceptHeader centralizes Accept header validation
// for all workload v2 routes, so header changes only need updating here.
func TestNewWorkloadEndpoints_AcceptHeader(t *testing.T) {
	c := newTestClient("http://conjur.test")
	identifier := "data/us-east1/test/new-client"

	cases := []struct {
		name  string
		build func() (*http.Request, error)
	}{
		{"CreateWorkloadRequest", func() (*http.Request, error) {
			return c.V2().CreateWorkloadRequest(validWorkload())
		}},
		{"DeleteWorkloadRequest", func() (*http.Request, error) {
			return c.V2().DeleteWorkloadRequest(identifier)
		}},
		{"GetWorkloadRequest", func() (*http.Request, error) {
			return c.V2().GetWorkloadRequest(identifier)
		}},
		{"UpdateWorkloadRequest", func() (*http.Request, error) {
			return c.V2().UpdateWorkloadRequest(identifier, WorkloadFields{Annotations: map[string]string{"a": "b"}})
		}},
		{"UpdateAuthnDescriptorRequest", func() (*http.Request, error) {
			return c.V2().UpdateAuthnDescriptorRequest(identifier, AuthnDescriptor{
				Type: "jwt", ServiceID: "jwt_service", Data: map[string]any{"jenkins_pronoun": "CC"},
			})
		}},
		{"ListAuthnDescriptorsRequest", func() (*http.Request, error) {
			return c.V2().ListAuthnDescriptorsRequest(identifier)
		}},
		{"AddAuthnDescriptorRequest", func() (*http.Request, error) {
			return c.V2().AddAuthnDescriptorRequest(identifier, AuthnDescriptor{Type: "api_key"})
		}},
		{"GetAuthnDescriptorRequest", func() (*http.Request, error) {
			return c.V2().GetAuthnDescriptorRequest(identifier, AuthnDescriptor{Type: "api_key"})
		}},
		{"ReplaceAuthnDescriptorRequest", func() (*http.Request, error) {
			return c.V2().ReplaceAuthnDescriptorRequest(identifier, AuthnDescriptor{Type: "gcp", ServiceID: "default", Data: map[string]any{"project_id": "p"}})
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := tc.build()
			if err != nil {
				t.Fatalf("%s: unexpected error: %s", tc.name, err)
			}
			got := req.Header.Get(v2APIOutgoingHeaderID)
			if got != v2APIHeader {
				t.Errorf("%s: Accept header = %q, want %q", tc.name, got, v2APIHeader)
			}
		})
	}
}

// TestUpdateWorkloadRequest_EndpointAndBody asserts the PATCH endpoint and
// pins Annotations-only marshaling of WorkloadFields.
func TestUpdateWorkloadRequest_EndpointAndBody(t *testing.T) {
	c := newTestClient("http://conjur.test")

	update := WorkloadFields{
		Annotations: map[string]string{"team": "devops-updated"},
	}
	req, err := c.V2().UpdateWorkloadRequest("data/us-east1/test/new-client", update)
	if err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
	if req.Method != http.MethodPatch {
		t.Errorf("Expected PATCH, got %s", req.Method)
	}
	if req.URL.Path != "/workloads/data/us-east1/test/new-client" {
		t.Errorf("Unexpected path: %s", req.URL.Path)
	}
	body, _ := io.ReadAll(req.Body)
	assert.JSONEq(t, `{"annotations":{"team":"devops-updated"}}`, string(body))
}

// TestUpdateWorkloadRequest_EmptyFields asserts that an empty update is sent as
// an empty object rather than refused.
func TestUpdateWorkloadRequest_EmptyFields(t *testing.T) {
	c := newTestClient("http://conjur.test")

	req, err := c.V2().UpdateWorkloadRequest("data/w", WorkloadFields{})
	require.NoError(t, err, "an empty update is a no-op, not an error")
	body, _ := io.ReadAll(req.Body)
	assert.JSONEq(t, `{}`, string(body))
}

func TestUpdateAuthnDescriptorRequest_EndpointAndBody(t *testing.T) {
	c := newTestClient("http://conjur.test")

	req, err := c.V2().UpdateAuthnDescriptorRequest("data/us-east1/test/new-client", AuthnDescriptor{
		Type:      "jwt",
		ServiceID: "Test",
		Data: map[string]any{
			"jenkins_task_noun": "Build",
			"jenkins_pronoun":   "UpdatedCC",
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
	if req.Method != http.MethodPatch {
		t.Errorf("Expected PATCH, got %s", req.Method)
	}
	wantPath := "/workloads/data/us-east1/test/new-client/authn-descriptors/jwt/Test"
	if req.URL.Path != wantPath {
		t.Errorf("Unexpected path: %s, want %s", req.URL.Path, wantPath)
	}
	body, _ := io.ReadAll(req.Body)
	assert.JSONEq(t, `{"jenkins_task_noun":"Build","jenkins_pronoun":"UpdatedCC"}`, string(body))
}

// TestUpdateAuthnDescriptorRequest_RejectsDotDotTargets asserts that a ".."
// (or ".") authn type or service ID is rejected before path.Join can resolve
// it past the "/authn-descriptors" prefix onto an unrelated path. The
// identifier equivalent is covered by
// TestWorkloadRequests_RejectInvalidIdentifiers.
func TestUpdateAuthnDescriptorRequest_RejectsDotDotTargets(t *testing.T) {
	c := newTestClient("http://conjur.test")

	data := map[string]any{"claim": "value"}
	for _, descriptor := range []AuthnDescriptor{
		{Type: "..", ServiceID: "svc", Data: data},
		{Type: "jwt", ServiceID: "..", Data: data},
	} {
		_, err := c.V2().UpdateAuthnDescriptorRequest("data/w", descriptor)
		if err == nil {
			t.Errorf("Expected error for %+v, got none", descriptor)
		}
	}
}

// TestUpdateAuthnDescriptorRequest_NonFlatData asserts non-flat descriptor data.
func TestUpdateAuthnDescriptorRequest_NonFlatData(t *testing.T) {
	c := newTestClient("http://conjur.test")

	req, err := c.V2().UpdateAuthnDescriptorRequest("data/us-east1/test/new-client", AuthnDescriptor{
		Type:      "certificate",
		ServiceID: "svc-cert",
		Data: map[string]any{
			"san_uri": []string{"https://conjur.org"},
			"cn":      "web-service-123",
		},
	})
	if err != nil {
		t.Fatalf("unexpected error: %s", err)
	}
	body, _ := io.ReadAll(req.Body)
	assert.JSONEq(t, `{"san_uri":["https://conjur.org"],"cn":"web-service-123"}`, string(body))
}

// TestUpdateAuthnDescriptorRequest_MissingFieldsError asserts that each field
// needed to address and update a descriptor is required. Both a nil and a
// non-nil empty data map are rejected: an empty-map PATCH is a server-side
// no-op, not a way to clear a descriptor's data,
// so accepting it here would silently mislead callers.
func TestUpdateAuthnDescriptorRequest_MissingFieldsError(t *testing.T) {
	c := newTestClient("http://conjur.test")

	data := map[string]any{"claim": "value"}
	cases := []struct {
		descriptor  AuthnDescriptor
		wantMessage string
	}{
		{AuthnDescriptor{ServiceID: "svc", Data: data}, "authn descriptor type"},
		{AuthnDescriptor{Type: "jwt", Data: data}, "authn descriptor service ID"},
		{AuthnDescriptor{Type: "jwt", ServiceID: "svc"}, "authn descriptor data"},
		{AuthnDescriptor{Type: "jwt", ServiceID: "svc", Data: map[string]any{}}, "authn descriptor data"},
	}
	for _, tc := range cases {
		_, err := c.V2().UpdateAuthnDescriptorRequest("data/w", tc.descriptor)
		if err == nil || !strings.Contains(err.Error(), tc.wantMessage) {
			t.Errorf("%+v: expected error mentioning %q, got %v", tc.descriptor, tc.wantMessage, err)
		}
	}
}

// TestUpdateAuthnDescriptorRequest_UnmarshalableDataError asserts that a
// json.Marshal failure on the descriptor data is
// surfaced as an error rather than panicking or silently dropping data.
func TestUpdateAuthnDescriptorRequest_UnmarshalableDataError(t *testing.T) {
	c := newTestClient("http://conjur.test")

	_, err := c.V2().UpdateAuthnDescriptorRequest("data/w", AuthnDescriptor{
		Type:      "jwt",
		ServiceID: "svc",
		Data:      map[string]any{"bad": make(chan int)},
	})
	if err == nil {
		t.Errorf("Expected a JSON marshal error, got nil")
	}
}

func TestDeleteWorkloadRequest_Forbidden403(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "protected") {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()

	c := newTestClient(ts.URL)
	req, err := c.V2().DeleteWorkloadRequest("protectedWorkload")
	if err != nil {
		t.Errorf("Error Test failed %s", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Errorf("Request error: %s", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("Expected 403, got %d", resp.StatusCode)
	}
}

// ---- Tests against a mocked http server ----
//
// Tests above exercise *Request builders directly. Tests below exercise
// wrapper methods (GetWorkload, UpdateWorkload, UpdateAuthnDescriptor) through
// the full SubmitRequest -> authenticate -> parse-response path using
// newWorkloadMockServer's authenticated SaaS client, catching bugs in the
// IsSaaS gate or in response handling.

// getWorkloadResponseBody is a GET /workloads/<identifier> response body copied
// from a live Conjur Cloud tenant: the server adds identity_source and
// created_at to what was sent on create and returns annotations as {} rather
// than omitting it. It also still sends authentication_source and the authn
// descriptors, which the published API doesn't list; Workload leaves them out.
const getWorkloadResponseBody = `{
  "name": "scratch-workload",
  "branch": "data/test",
  "type": "other",
  "annotations": {},
  "authn_descriptors": [
    {
      "type": "jwt",
      "service_id": "scratch-workload-jwt",
      "data": { "aud": "a1", "sub": "v1" }
    },
    {
      "type": "api_key",
      "data": { "value": "2wq7pt1v9y4qz3f1h8kbv0" }
    }
  ],
  "authentication_source": "any",
  "identity_source": "sms",
  "created_at": "2026-08-31T07:44:09.424+00:00"
}`

func TestGetWorkload_EndToEnd(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("Expected GET, got %s", r.Method)
		}
		if r.URL.Path != "/workloads/data/test/scratch-workload" {
			t.Errorf("Unexpected path: %s", r.URL.Path)
		}
		if got := r.Header.Get(v2APIOutgoingHeaderID); got != v2APIHeader {
			t.Errorf("Accept header = %q, want %q", got, v2APIHeader)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(getWorkloadResponseBody))
	})

	workload, err := c.V2().GetWorkload("data/test/scratch-workload")
	require.NoError(t, err)

	assert.Equal(t, "scratch-workload", workload.Name)
	assert.Equal(t, "data/test", workload.Branch)
	assert.Equal(t, "other", workload.Type)
	// An empty annotations object must decode to an empty map, not stay nil,
	// so callers can tell "no annotations" from "field absent".
	assert.NotNil(t, workload.Annotations)
	assert.Empty(t, workload.Annotations)

	// The server-supplied attributes are the reason GetWorkload exists: none of
	// them can be known from the create request alone.
	assert.Equal(t, "sms", workload.IdentitySource)
	assert.Equal(t, "2026-08-31T07:44:09.424+00:00", workload.CreatedAt)
}

// TestGetWorkload_IdentifierEncodingEndToEnd asserts that the path the server
// actually receives is correct for both a branch-path identifier - "/"
// separators preserved - and one whose last segment contains a space, which
// must arrive escaped rather than truncating the path.
func TestGetWorkload_IdentifierEncodingEndToEnd(t *testing.T) {
	cases := []struct {
		identifier string
		wantPath   string
	}{
		{"data/test/scratch-workload", "/workloads/data/test/scratch-workload"},
		{"data/test/my workload", "/workloads/data/test/my workload"},
	}

	for _, tc := range cases {
		t.Run(tc.identifier, func(t *testing.T) {
			c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != tc.wantPath {
					t.Errorf("Unexpected path: %q, want %q", r.URL.Path, tc.wantPath)
				}
				w.WriteHeader(http.StatusOK)
				w.Write([]byte(`{"name":"w","branch":"data/test"}`))
			})

			_, err := c.V2().GetWorkload(tc.identifier)
			require.NoError(t, err)
		})
	}
}

// TestGetWorkload_NotFound404 asserts that a missing workload is surfaced as an
// error rather than as a zero-value Workload.
func TestGetWorkload_NotFound404(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})

	workload, err := c.V2().GetWorkload("data/test/no-such-workload")
	require.Error(t, err)
	assert.Nil(t, workload)
}

// TestGetWorkload_InvalidResponseBodyError asserts that a malformed response
// body is surfaced as an error, rather than returning a zero-value Workload
// silently.
func TestGetWorkload_InvalidResponseBodyError(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`not json`))
	})

	_, err := c.V2().GetWorkload("data/w")
	if err == nil {
		t.Errorf("Expected a JSON unmarshal error, got nil")
	}
}

func TestUpdateWorkload_EndToEnd(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch {
			t.Errorf("Expected PATCH, got %s", r.Method)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"name":"new-client","branch":"data/us-east1/test"}`))
	})

	workload, err := c.V2().UpdateWorkload("data/us-east1/test/new-client", WorkloadFields{Annotations: map[string]string{"team": "devops"}})
	require.NoError(t, err)
	assert.Equal(t, "new-client", workload.Name)
}

func TestCreateWorkload_EndToEnd(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("Expected POST, got %s", r.Method)
		}
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"name":"testWorkload","branch":"data"}`))
	})

	data, err := c.V2().CreateWorkload(validWorkload())
	require.NoError(t, err)
	assert.JSONEq(t, `{"name":"testWorkload","branch":"data"}`, string(data))
}

// TestCreateWorkload_ErrorResponse asserts that a non-2xx response is
// surfaced as an error through submitAndReadData rather than as a
// successful empty payload.
func TestCreateWorkload_ErrorResponse(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
	})

	_, err := c.V2().CreateWorkload(validWorkload())
	if err == nil {
		t.Errorf("Expected an error for a 409 response, got nil")
	}
}

// TestWorkloadWrappers_PropagateRequestBuildErrors asserts that every wrapper
// surfaces its *Request builder's validation error without ever issuing an
// HTTP request - the mock handler fails the test if it is reached.
func TestWorkloadWrappers_PropagateRequestBuildErrors(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("server should not be called for an invalid request: %s %s", r.Method, r.URL.Path)
	})

	namelessWorkload := validWorkload()
	namelessWorkload.Name = ""

	cases := []struct {
		name        string
		wantMessage string
		call        func() error
	}{
		{"CreateWorkload", "Workload Name", func() error {
			_, err := c.V2().CreateWorkload(namelessWorkload)
			return err
		}},
		{"DeleteWorkload", "Workload ID", func() error {
			_, err := c.V2().DeleteWorkload("")
			return err
		}},
		{"GetWorkload", "Workload ID", func() error {
			_, err := c.V2().GetWorkload("")
			return err
		}},
		{"UpdateWorkload", "Workload ID", func() error {
			_, err := c.V2().UpdateWorkload("", WorkloadFields{})
			return err
		}},
		{"UpdateAuthnDescriptor", "Workload ID", func() error {
			_, err := c.V2().UpdateAuthnDescriptor("", AuthnDescriptor{
				Type: "jwt", ServiceID: "svc", Data: map[string]any{"a": "b"},
			})
			return err
		}},
		{"ReplaceWorkload", "Workload ID", func() error {
			_, err := c.V2().ReplaceWorkload("", WorkloadFields{Annotations: map[string]string{"team": "witchers"}})
			return err
		}},
		{"DeleteAuthnDescriptor", "service ID", func() error {
			return c.V2().DeleteAuthnDescriptor("data/w", AuthnDescriptor{Type: "jwt"})
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.wantMessage)
		})
	}
}

func TestDeleteWorkload_EndToEnd(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			t.Errorf("Expected DELETE, got %s", r.Method)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	_, err := c.V2().DeleteWorkload("data/w")
	require.NoError(t, err)
}

// TestUpdateWorkload_InvalidResponseBodyError asserts that a malformed
// response body is surfaced as an error, rather than returning a zero-value
// Workload silently.
func TestUpdateWorkload_InvalidResponseBodyError(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`not json`))
	})

	_, err := c.V2().UpdateWorkload("data/w", WorkloadFields{Annotations: map[string]string{"a": "b"}})
	if err == nil {
		t.Errorf("Expected a JSON unmarshal error, got nil")
	}
}

// TestUpdateAuthnDescriptor_EndToEnd mocks both response shapes: the updated
// descriptor itself, as the server sends it now, and the {"authn_descriptor":
// {...}} envelope of servers from before the descriptors moved to their own
// sub-resource.
func TestUpdateAuthnDescriptor_EndToEnd(t *testing.T) {
	for name, body := range map[string]string{
		"descriptor": `{"type":"jwt","service_id":"Test","data":{"jenkins_pronoun":"CC"}}`,
		"wrapped":    `{"authn_descriptor":{"type":"jwt","service_id":"Test","data":{"jenkins_pronoun":"CC"}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPatch {
					t.Errorf("Expected PATCH, got %s", r.Method)
				}
				wantPath := "/workloads/data/w/authn-descriptors/jwt/Test"
				if r.URL.Path != wantPath {
					t.Errorf("Unexpected path: %s, want %s", r.URL.Path, wantPath)
				}
				w.WriteHeader(http.StatusOK)
				w.Write([]byte(body))
			})

			descriptor, err := c.V2().UpdateAuthnDescriptor("data/w", AuthnDescriptor{
				Type: "jwt", ServiceID: "Test", Data: map[string]any{"jenkins_pronoun": "CC"},
			})
			require.NoError(t, err)
			assert.Equal(t, "jwt", descriptor.Type)
			assert.Equal(t, "Test", descriptor.ServiceID)
			assert.Equal(t, "CC", descriptor.Data["jenkins_pronoun"])
		})
	}
}

// TestWorkloadWrapperMethods_RejectNonSaaS asserts that every new top-level
// wrapper method's IsSaaS guard actually rejects a non-SaaS client.
func TestWorkloadWrapperMethods_RejectNonSaaS(t *testing.T) {
	c := newTestClient("http://conjur.test")

	cases := []struct {
		name string
		call func() error
	}{
		{"CreateWorkload", func() error { _, err := c.V2().CreateWorkload(validWorkload()); return err }},
		{"DeleteWorkload", func() error { _, err := c.V2().DeleteWorkload("data/w"); return err }},
		{"GetWorkload", func() error { _, err := c.V2().GetWorkload("data/w"); return err }},
		{"UpdateWorkload", func() error { _, err := c.V2().UpdateWorkload("data/w", WorkloadFields{}); return err }},
		{"UpdateAuthnDescriptor", func() error {
			_, err := c.V2().UpdateAuthnDescriptor("data/w", AuthnDescriptor{
				Type: "jwt", ServiceID: "svc", Data: map[string]any{"a": "b"},
			})
			return err
		}},
		{"ListWorkloads", func() error { _, err := c.V2().ListWorkloads(nil); return err }},
		{"ReplaceWorkload", func() error {
			_, err := c.V2().ReplaceWorkload("data/w", WorkloadFields{Annotations: map[string]string{"team": "witchers"}})
			return err
		}},
		{"DeleteAuthnDescriptor", func() error {
			return c.V2().DeleteAuthnDescriptor("data/w", AuthnDescriptor{Type: "jwt", ServiceID: "svc"})
		}},
		{"ListAuthnDescriptors", func() error { _, err := c.V2().ListAuthnDescriptors("data/w"); return err }},
		{"AddAuthnDescriptor", func() error {
			_, err := c.V2().AddAuthnDescriptor("data/w", AuthnDescriptor{Type: "api_key"})
			return err
		}},
		{"GetAuthnDescriptor", func() error {
			_, err := c.V2().GetAuthnDescriptor("data/w", AuthnDescriptor{Type: "api_key"})
			return err
		}},
		{"ReplaceAuthnDescriptor", func() error {
			_, err := c.V2().ReplaceAuthnDescriptor("data/w", AuthnDescriptor{Type: "gcp", ServiceID: "default", Data: map[string]any{"project_id": "p"}})
			return err
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.call()
			if err == nil || !strings.Contains(err.Error(), "Workload API") {
				t.Errorf("%s: expected NotSupportedInConjurEnterprise error, got %v", tc.name, err)
			}
		})
	}
}

// ---- Real e2e tests against a live Conjur instance ----
//
// Tests below run against CONJUR_APPLIANCE_URL (see NewTestUtils), not a mock.
// They include a NotSupportedOnPrem gate test (skips on SaaS)
// and a Lifecycle test (skips off SaaS) covering the same routes as
// TestNewWorkloadEndpoints_AcceptHeader.

// workloadTestPolicy establishes the data/test branch for workload tests.
var workloadTestPolicy = `--- []`

// TestClientV2_WorkloadEndpointsNotSupportedOnPrem asserts the SaaS gate
// against a real Conjur Enterprise/OSS instance. Every workload method must
// refuse to talk to it rather than issuing a request that would 404.
func TestClientV2_WorkloadEndpointsNotSupportedOnPrem(t *testing.T) {
	utils, err := NewTestUtils(&Config{})
	require.NoError(t, err)

	conjur := utils.Client().V2()
	if conjur.config.IsSaaS() {
		t.Skip("Skipping on Secrets Manager SaaS: the workload API is supported there")
	}

	const identifier = "data/test/my-workload"

	var errs []error
	collect := func(err error) { errs = append(errs, err) }

	_, err = conjur.GetWorkload(identifier)
	collect(err)
	_, err = conjur.UpdateWorkload(identifier, WorkloadFields{})
	collect(err)
	_, err = conjur.UpdateAuthnDescriptor(identifier, AuthnDescriptor{
		Type: "jwt", ServiceID: "Test", Data: map[string]any{"a": "b"},
	})
	collect(err)

	for i, err := range errs {
		require.Error(t, err, "call %d should be rejected off SaaS", i)
		assert.Contains(t, err.Error(), "Workload API")
		assert.Contains(t, err.Error(), "is not supported in Idira Secrets Manager/Conjur OSS")
	}
}

// TestClientV2_WorkloadLifecycle exercises the workload v2 methods against a
// real Conjur Cloud (SaaS) instance: create, PATCH, and delete.
//
// This only uses an api_key descriptor. Data-bearing descriptor types (jwt,
// azure, certificate) require a real, already-configured authenticator
// service matching the descriptor's service_id, which this test doesn't
// provision; TestClientV2_WorkloadAuthnDescriptors covers gcp, and the mocked
// tests cover the rest (TestUpdateAuthnDescriptorRequest_*,
// TestUpdateAuthnDescriptor_EndToEnd).
func TestClientV2_WorkloadLifecycle(t *testing.T) {
	utils, err := NewTestUtils(&Config{})
	require.NoError(t, err)

	conjur := utils.Client().V2()
	if !conjur.config.IsSaaS() {
		t.Skip("Skipping off Secrets Manager SaaS: the workload API is SaaS-only")
	}

	_, err = utils.Setup(workloadTestPolicy)
	require.NoError(t, err)

	branch := utils.PolicyBranch()
	const workloadName = "api-go-workload-test"
	identifier := branch + "/" + workloadName

	// Leftovers from an interrupted run would fail the create.
	_, _ = conjur.DeleteWorkload(identifier)

	createTestWorkloadWithAPIKey(t, conjur, Workload{
		Branch: branch,
		Name:   workloadName,
		Annotations: map[string]string{
			"team": "api-go-tests",
		},
	})

	// Only fires if the delete subtest below didn't run (an earlier subtest
	// failed, or the test was interrupted).
	deleted := false
	t.Cleanup(func() {
		if deleted {
			return
		}
		if _, err := conjur.DeleteWorkload(identifier); err != nil {
			t.Logf("failed to clean up workload %s: %s", identifier, err)
		}
	})

	t.Run("read workload returns server-supplied attributes", func(t *testing.T) {
		read, err := conjur.GetWorkload(identifier)
		require.NoError(t, err)
		assert.Equal(t, workloadName, read.Name)
		assert.Equal(t, branch, read.Branch)
		assert.Equal(t, "api-go-tests", read.Annotations["team"])
		// Only the server can supply these, which is the point of the read.
		assert.NotEmpty(t, read.IdentitySource)
		assert.NotEmpty(t, read.CreatedAt)
	})

	t.Run("update workload leaves unspecified attributes unchanged", func(t *testing.T) {
		updated, err := conjur.UpdateWorkload(identifier, WorkloadFields{
			Annotations: map[string]string{"extra": "added-by-patch"},
		})
		require.NoError(t, err)
		assert.Equal(t, "added-by-patch", updated.Annotations["extra"])
		assert.Equal(t, "api-go-tests", updated.Annotations["team"], "PATCH must not clear an attribute it didn't mention")
	})

	t.Run("delete workload", func(t *testing.T) {
		_, err := conjur.DeleteWorkload(identifier)
		require.NoError(t, err)
		deleted = true

		_, err = conjur.GetWorkload(identifier)
		assert.Error(t, err, "reading a deleted workload must fail")
	})
}

func TestListWorkloadsRequest_EndpointAndPagination(t *testing.T) {
	c := newTestClient("http://conjur.test")

	req, err := c.V2().ListWorkloadsRequest(nil)
	require.NoError(t, err)
	assert.Equal(t, http.MethodGet, req.Method)
	assert.Equal(t, "/workloads", req.URL.Path)
	assert.Equal(t, "", req.URL.RawQuery)
	assert.Equal(t, v2APIHeader, req.Header.Get(v2APIOutgoingHeaderID))

	req, err = c.V2().ListWorkloadsRequest(&WorkloadFilter{Limit: 25, Offset: 50})
	require.NoError(t, err)
	assert.Equal(t, "limit=25&offset=50", req.URL.RawQuery)
}

func TestReplaceWorkloadRequest_PutEndpoint(t *testing.T) {
	c := newTestClient("http://conjur.test")

	req, err := c.V2().ReplaceWorkloadRequest("data/apps/my-workload", WorkloadFields{
		Annotations: map[string]string{"team": "witchers"},
	})
	require.NoError(t, err)
	assert.Equal(t, http.MethodPut, req.Method)
	// identifier travels as one escaped segment.
	assert.Equal(t, "/workloads/data%2Fapps%2Fmy-workload", req.URL.EscapedPath())
	assert.Equal(t, "application/json", req.Header.Get("Content-Type"))
	assert.Equal(t, v2APIHeader, req.Header.Get(v2APIOutgoingHeaderID))

	body, _ := io.ReadAll(req.Body)
	var sent map[string]any
	require.NoError(t, json.Unmarshal(body, &sent))
	assert.Contains(t, sent, "annotations")
	// name/branch/type are not part of WorkloadFields.
	for _, k := range []string{"name", "branch", "type"} {
		_, present := sent[k]
		assert.Falsef(t, present, "ReplaceWorkloadRequest must not send read-only field %q", k)
	}

	_, err = c.V2().ReplaceWorkloadRequest("", WorkloadFields{Annotations: map[string]string{"team": "witchers"}})
	assert.ErrorContains(t, err, "Workload ID")

	// Authn descriptors aren't part of WorkloadFields: they have their own
	// calls, and the server keeps a workload's on PUT.
	assert.NotContains(t, sent, "authn_descriptors")
}

// TestCreateWorkloadRequest_SubtypeOnlyWhenSet checks subtype is sent when set
// and left out otherwise, for the server to default (openshift on kubernetes)
// or to refuse on other types.
func TestCreateWorkloadRequest_SubtypeOnlyWhenSet(t *testing.T) {
	c := newTestClient("http://conjur.test")

	for subtype, want := range map[string]string{"": `{"name":"testWorkload","branch":"data","type":"kubernetes"}`, "aks": `{"name":"testWorkload","branch":"data","type":"kubernetes","subtype":"aks"}`} {
		workload := validWorkload()
		workload.Type, workload.Subtype = "kubernetes", subtype

		req, err := c.V2().CreateWorkloadRequest(workload)
		require.NoError(t, err)
		body, _ := io.ReadAll(req.Body)
		assert.JSONEq(t, want, string(body))
	}
}

func TestDeleteAuthnDescriptorRequest_Endpoint(t *testing.T) {
	c := newTestClient("http://conjur.test")

	req, err := c.V2().DeleteAuthnDescriptorRequest("data/apps/my-workload", AuthnDescriptor{Type: "jwt", ServiceID: "prod"})
	require.NoError(t, err)
	assert.Equal(t, http.MethodDelete, req.Method)
	// identifier is one escaped segment; the descriptor type/service_id are
	// separate real segments.
	assert.Equal(t, "/workloads/data%2Fapps%2Fmy-workload/authn-descriptors/jwt/prod", req.URL.EscapedPath())
	assert.Equal(t, v2APIHeader, req.Header.Get(v2APIOutgoingHeaderID))
}

func TestDeleteAuthnDescriptorRequest_Validation(t *testing.T) {
	c := newTestClient("http://conjur.test")

	// Missing service ID is rejected for a type that needs one.
	_, err := c.V2().DeleteAuthnDescriptorRequest("data/w", AuthnDescriptor{Type: "jwt"})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "service ID")

	// Missing type is rejected.
	_, err = c.V2().DeleteAuthnDescriptorRequest("data/w", AuthnDescriptor{ServiceID: "prod"})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "type")

	// Missing workload id is rejected.
	_, err = c.V2().DeleteAuthnDescriptorRequest("", AuthnDescriptor{Type: "jwt", ServiceID: "prod"})
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "Workload")
}

// TestDeleteAuthnDescriptorRequest_ApiKey checks api_key needs no service_id,
// the URL omits it, and one that has a service_id is rejected.
func TestDeleteAuthnDescriptorRequest_ApiKey(t *testing.T) {
	c := newTestClient("http://conjur.test")

	req, err := c.V2().DeleteAuthnDescriptorRequest("data/apps/my-workload", AuthnDescriptor{Type: "api_key"})
	require.NoError(t, err)
	assert.Equal(t, http.MethodDelete, req.Method)
	assert.Equal(t, "/workloads/data%2Fapps%2Fmy-workload/authn-descriptors/api_key", req.URL.EscapedPath())

	// The server answers 422 to /authn-descriptors/api_key/<service_id>, so
	// it fails before it is sent.
	_, err = c.V2().DeleteAuthnDescriptorRequest("data/apps/my-workload", AuthnDescriptor{Type: "api_key", ServiceID: "leftover"})
	assert.ErrorContains(t, err, "Must not specify a service ID for an api_key")
}

func TestListWorkloads_EndToEnd(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("Expected GET, got %s", r.Method)
		}
		if r.URL.Path != "/workloads" {
			t.Errorf("Unexpected path: %s", r.URL.Path)
		}
		if got := r.URL.RawQuery; got != "limit=2&offset=2" {
			t.Errorf("Unexpected query: %q", got)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"workloads":[{"name":"a","branch":"data"},{"name":"b","branch":"data/apps"}],"count":5}`))
	})

	list, err := c.V2().ListWorkloads(&WorkloadFilter{Limit: 2, Offset: 2})
	require.NoError(t, err)
	require.Len(t, list.Workloads, 2)
	assert.Equal(t, "a", list.Workloads[0].Name)
	assert.Equal(t, "data/apps", list.Workloads[1].Branch)
	// count is the grand total, not the page size.
	assert.Equal(t, 5, list.Count)
}

func TestReplaceWorkload_EndToEnd(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("Expected PUT, got %s", r.Method)
		}
		if r.URL.Path != "/workloads/data/w" {
			t.Errorf("Unexpected path: %s", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		var sent map[string]any
		if err := json.Unmarshal(body, &sent); err != nil {
			t.Errorf("request body is not JSON: %s", err)
		}
		if _, ok := sent["annotations"]; !ok {
			t.Errorf("request body has no annotations: %s", body)
		}
		if _, ok := sent["authn_descriptors"]; ok {
			t.Errorf("request body must not carry authn_descriptors: %s", body)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"name":"w","branch":"data","annotations":{"team":"devops"}}`))
	})

	workload, err := c.V2().ReplaceWorkload("data/w", WorkloadFields{
		Annotations: map[string]string{"team": "devops"},
	})
	require.NoError(t, err)
	assert.Equal(t, "w", workload.Name)
	assert.Equal(t, map[string]string{"team": "devops"}, workload.Annotations)
}

func TestReplaceWorkload_ErrorResponse(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnprocessableEntity)
	})

	workload, err := c.V2().ReplaceWorkload("data/w", WorkloadFields{Annotations: map[string]string{"team": "witchers"}})
	require.Error(t, err)
	assert.Nil(t, workload)
}

func TestDeleteAuthnDescriptor_EndToEnd(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			t.Errorf("Expected DELETE, got %s", r.Method)
		}
		wantPath := "/workloads/data/w/authn-descriptors/jwt/prod"
		if r.URL.Path != wantPath {
			t.Errorf("Unexpected path: %s, want %s", r.URL.Path, wantPath)
		}
		w.WriteHeader(http.StatusNoContent)
	})

	err := c.V2().DeleteAuthnDescriptor("data/w", AuthnDescriptor{Type: "jwt", ServiceID: "prod"})
	require.NoError(t, err)
}

func TestListAuthnDescriptorsRequest_Endpoint(t *testing.T) {
	c := newTestClient("http://conjur.test")

	req, err := c.V2().ListAuthnDescriptorsRequest("data/apps/my-workload")
	require.NoError(t, err)
	assert.Equal(t, http.MethodGet, req.Method)
	assert.Equal(t, "/workloads/data%2Fapps%2Fmy-workload/authn-descriptors", req.URL.EscapedPath())
	assert.Nil(t, req.Body)
}

func TestListAuthnDescriptors_EndToEnd(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("Expected GET, got %s", r.Method)
		}
		wantPath := "/workloads/data/w/authn-descriptors"
		if r.URL.Path != wantPath {
			t.Errorf("Unexpected path: %s, want %s", r.URL.Path, wantPath)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"authn_descriptors":[{"type":"api_key"},{"type":"jwt","service_id":"prod","data":{"sub":"app"}}],"count":2}`))
	})

	list, err := c.V2().ListAuthnDescriptors("data/w")
	require.NoError(t, err)
	assert.Equal(t, 2, list.Count)
	assert.Equal(t, []AuthnDescriptor{
		{Type: "api_key"},
		{Type: "jwt", ServiceID: "prod", Data: map[string]any{"sub": "app"}},
	}, list.AuthnDescriptors)
}

func TestListAuthnDescriptors_NotFound404(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})

	list, err := c.V2().ListAuthnDescriptors("data/test/no-such-workload")
	requireWorkloadStatus(t, err, http.StatusNotFound)
	assert.Nil(t, list)
}

func TestAddAuthnDescriptorRequest_EndpointAndBody(t *testing.T) {
	c := newTestClient("http://conjur.test")

	req, err := c.V2().AddAuthnDescriptorRequest("data/apps/my-workload", AuthnDescriptor{
		Type: "jwt", ServiceID: "prod", Data: map[string]any{"sub": "app"},
	})
	require.NoError(t, err)
	assert.Equal(t, http.MethodPost, req.Method)
	assert.Equal(t, "/workloads/data%2Fapps%2Fmy-workload/authn-descriptors", req.URL.EscapedPath())
	body, _ := io.ReadAll(req.Body)
	assert.JSONEq(t, `{"type":"jwt","service_id":"prod","data":{"sub":"app"}}`, string(body))

	req, err = c.V2().AddAuthnDescriptorRequest("data/apps/my-workload", AuthnDescriptor{Type: "api_key"})
	require.NoError(t, err)
	body, _ = io.ReadAll(req.Body)
	assert.JSONEq(t, `{"type":"api_key"}`, string(body))
}

func TestAddAuthnDescriptorRequest_Validation(t *testing.T) {
	c := newTestClient("http://conjur.test")

	_, err := c.V2().AddAuthnDescriptorRequest("data/w", AuthnDescriptor{ServiceID: "prod"})
	assert.ErrorContains(t, err, "type")
	_, err = c.V2().AddAuthnDescriptorRequest("data/w", AuthnDescriptor{Type: "jwt"})
	assert.ErrorContains(t, err, "service ID")
	_, err = c.V2().AddAuthnDescriptorRequest("data/w", AuthnDescriptor{Type: "api_key", ServiceID: "leftover"})
	assert.ErrorContains(t, err, "Must not specify a service ID for an api_key")
}

func TestAddAuthnDescriptor_EndToEnd(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("Expected POST, got %s", r.Method)
		}
		wantPath := "/workloads/data/w/authn-descriptors"
		if r.URL.Path != wantPath {
			t.Errorf("Unexpected path: %s, want %s", r.URL.Path, wantPath)
		}
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"type":"api_key","data":{"value":"generated-key"}}`))
	})

	descriptor, err := c.V2().AddAuthnDescriptor("data/w", AuthnDescriptor{Type: "api_key"})
	require.NoError(t, err)
	assert.Equal(t, "api_key", descriptor.Type)
	assert.Equal(t, "generated-key", descriptor.Data["value"], "the add response is the only one with the API key")
}

func TestAddAuthnDescriptor_Conflict409(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		w.Write([]byte(`{"error":{"code":"conflict","message":"Authn-descriptor 'data/w/api_key' already exists"}}`))
	})

	descriptor, err := c.V2().AddAuthnDescriptor("data/w", AuthnDescriptor{Type: "api_key"})
	requireWorkloadStatus(t, err, http.StatusConflict)
	assert.Nil(t, descriptor)
}

func TestGetAuthnDescriptorRequest_Endpoint(t *testing.T) {
	c := newTestClient("http://conjur.test")

	req, err := c.V2().GetAuthnDescriptorRequest("data/apps/my-workload", AuthnDescriptor{Type: "jwt", ServiceID: "prod"})
	require.NoError(t, err)
	assert.Equal(t, http.MethodGet, req.Method)
	assert.Equal(t, "/workloads/data%2Fapps%2Fmy-workload/authn-descriptors/jwt/prod", req.URL.EscapedPath())
	assert.Nil(t, req.Body)

	req, err = c.V2().GetAuthnDescriptorRequest("data/apps/my-workload", AuthnDescriptor{Type: "api_key"})
	require.NoError(t, err)
	assert.Equal(t, "/workloads/data%2Fapps%2Fmy-workload/authn-descriptors/api_key", req.URL.EscapedPath())

	_, err = c.V2().GetAuthnDescriptorRequest("data/w", AuthnDescriptor{Type: "jwt"})
	assert.ErrorContains(t, err, "service ID")
}

func TestGetAuthnDescriptor_EndToEnd(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("Expected GET, got %s", r.Method)
		}
		wantPath := "/workloads/data/w/authn-descriptors/gcp/default"
		if r.URL.Path != wantPath {
			t.Errorf("Unexpected path: %s, want %s", r.URL.Path, wantPath)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"type":"gcp","service_id":"default","data":{"project_id":"p"}}`))
	})

	descriptor, err := c.V2().GetAuthnDescriptor("data/w", AuthnDescriptor{Type: "gcp", ServiceID: "default"})
	require.NoError(t, err)
	assert.Equal(t, AuthnDescriptor{Type: "gcp", ServiceID: "default", Data: map[string]any{"project_id": "p"}}, *descriptor)
}

func TestReplaceAuthnDescriptorRequest_EndpointAndBody(t *testing.T) {
	c := newTestClient("http://conjur.test")

	req, err := c.V2().ReplaceAuthnDescriptorRequest("data/apps/my-workload", AuthnDescriptor{
		Type: "gcp", ServiceID: "default", Data: map[string]any{"instance_name": "vm"},
	})
	require.NoError(t, err)
	assert.Equal(t, http.MethodPut, req.Method)
	assert.Equal(t, "/workloads/data%2Fapps%2Fmy-workload/authn-descriptors/gcp/default", req.URL.EscapedPath())
	body, _ := io.ReadAll(req.Body)
	assert.JSONEq(t, `{"instance_name":"vm"}`, string(body), "only the data is sent")

	// A nil data map replaces the data with an empty one, rather than sending null.
	req, err = c.V2().ReplaceAuthnDescriptorRequest("data/w", AuthnDescriptor{Type: "jwt", ServiceID: "prod"})
	require.NoError(t, err)
	body, _ = io.ReadAll(req.Body)
	assert.JSONEq(t, `{}`, string(body))
}

func TestReplaceAuthnDescriptor_EndToEnd(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			t.Errorf("Expected PUT, got %s", r.Method)
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"type":"gcp","service_id":"default","data":{"instance_name":"vm"}}`))
	})

	descriptor, err := c.V2().ReplaceAuthnDescriptor("data/w", AuthnDescriptor{
		Type: "gcp", ServiceID: "default", Data: map[string]any{"instance_name": "vm"},
	})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"instance_name": "vm"}, descriptor.Data)
}

func TestListWorkloadsRequest_Filter(t *testing.T) {
	c := newTestClient("http://conjur.test")

	req, err := c.V2().ListWorkloadsRequest(&WorkloadFilter{Limit: 5, Filter: "type eq kubernetes and name startswith app"})
	require.NoError(t, err)
	assert.Equal(t, "5", req.URL.Query().Get("limit"))
	assert.Equal(t, "type eq kubernetes and name startswith app", req.URL.Query().Get("filter"))
	_, hasOffset := req.URL.Query()["offset"]
	assert.False(t, hasOffset, "a zero offset isn't sent")
}

func TestDeleteAuthnDescriptor_ErrorResponse(t *testing.T) {
	c := newWorkloadMockServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})

	err := c.V2().DeleteAuthnDescriptor("data/w", AuthnDescriptor{Type: "jwt", ServiceID: "prod"})
	require.Error(t, err)
}
