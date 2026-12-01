package conjurapi

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// authnDescriptorsSegment is the workload sub-resource that holds its authn
// descriptors. The server moved it from "authn_descriptors" to
// "authn-descriptors" and no longer answers the old path.
const authnDescriptorsSegment = "authn-descriptors"

// apiKeyDescriptorType is the one authn descriptor type without a service ID:
// its routes end in /authn-descriptors/api_key.
const apiKeyDescriptorType = "api_key"

// AuthnDescriptor describes an authenticator for a workload. Data is a
// raw map (structure varies by Type) sent flat to the server without
// a wrapper key: {"type": "jwt", "data": {"claim": "value"}}.
type AuthnDescriptor struct {
	Type      string         `json:"type"`
	ServiceID string         `json:"service_id,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
}

// Workload is a workload as CreateWorkload sends it and the read calls return
// it, with the fields of the published API.
//
//   - Type defaults to "other" on create.
//   - Subtype applies only to the "kubernetes" type (gke, openshift, eks or
//     aks); the server defaults it to openshift there.
//   - IdentitySource and CreatedAt are set by the server and returned by the
//     read calls; CreateWorkload doesn't send them.
//
// A workload's authn descriptors aren't part of it: add them with
// AddAuthnDescriptor and read them with ListAuthnDescriptors.
type Workload struct {
	Name           string            `json:"name"`
	Branch         string            `json:"branch"`
	Type           string            `json:"type,omitempty"`
	Subtype        string            `json:"subtype,omitempty"`
	Annotations    map[string]string `json:"annotations,omitempty"`
	IdentitySource string            `json:"identity_source,omitempty"`
	CreatedAt      string            `json:"created_at,omitempty"`
}

// WorkloadFields is the request body for UpdateWorkload (PATCH) and
// ReplaceWorkload (PUT): a workload's annotations, the only fields the
// published API lets either change. PATCH merges them into the stored ones, so
// an annotation can't be removed that way; PUT replaces them all. A workload's
// authn descriptors have their own calls: AddAuthnDescriptor,
// ReplaceAuthnDescriptor, UpdateAuthnDescriptor and DeleteAuthnDescriptor.
type WorkloadFields struct {
	Annotations map[string]string `json:"annotations,omitempty"`
}

// WorkloadListResponse is the paginated list envelope returned by GET /workloads.
type WorkloadListResponse struct {
	Workloads []Workload `json:"workloads"`
	Count     int        `json:"count"` // grand total, not the page size
}

// WorkloadFilter carries pagination and filter parameters for ListWorkloads.
// Filter is the server's filter expression on name and type, for example
// "type eq kubernetes and name startswith app". Clauses are combined with
// "and" only; the server refuses "or" and parentheses.
type WorkloadFilter struct {
	Limit  int
	Offset int
	Filter string
}

// authnDescriptorResponse is the response to
// PATCH /workloads/<identifier>/authn-descriptors/<type>/<serviceID>: the
// updated descriptor. Servers from before the descriptors moved to their own
// sub-resource wrap it in {"authn_descriptor": {...}}, which is read too.
type authnDescriptorResponse struct {
	AuthnDescriptor
	Wrapped *AuthnDescriptor `json:"authn_descriptor,omitempty"`
}

func (r authnDescriptorResponse) descriptor() *AuthnDescriptor {
	if r.Wrapped != nil {
		return r.Wrapped
	}
	return &r.AuthnDescriptor
}

// AuthnDescriptorListResponse is the list returned by
// GET /workloads/<identifier>/authn-descriptors. The server caps how many
// descriptors a workload can have, so it isn't paged.
type AuthnDescriptorListResponse struct {
	AuthnDescriptors []AuthnDescriptor `json:"authn_descriptors"`
	Count            int               `json:"count"`
}

func (c *ClientV2) CreateWorkload(workload Workload) ([]byte, error) {
	req, err := c.CreateWorkloadRequest(workload)
	if err != nil {
		return nil, err
	}

	return submitAndReadData(c, req)
}

// DeleteWorkload deletes a workload.
func (c *ClientV2) DeleteWorkload(workloadID string) ([]byte, error) {
	req, err := c.DeleteWorkloadRequest(workloadID)
	if err != nil {
		return nil, err
	}

	return submitAndReadData(c, req)
}

// CreateWorkloadRequest builds a request to create a workload. A new workload
// has no authn descriptors, so it can't authenticate until one is added with
// AddAuthnDescriptor. The server-set IdentitySource and CreatedAt aren't sent.
func (c *ClientV2) CreateWorkloadRequest(workload Workload) (*http.Request, error) {
	if err := workload.Validate(); err != nil {
		return nil, err
	}

	// Default type
	if workload.Type == "" {
		workload.Type = "other"
	}
	workload.IdentitySource, workload.CreatedAt = "", ""

	return newV2JSONRequest(http.MethodPost, c.workloadsURL(), workload, v2APIHeader)
}

// DeleteWorkloadRequest builds a request to delete a workload.
func (c *ClientV2) DeleteWorkloadRequest(identifier string) (*http.Request, error) {
	reqURL, err := c.workloadURL(identifier)
	if err != nil {
		return nil, err
	}
	return newV2Request(http.MethodDelete, reqURL, v2APIHeader)
}

// GetWorkload reads a workload and returns it as the server has it, including
// the attributes the server fills in itself.
func (c *ClientV2) GetWorkload(identifier string) (*Workload, error) {
	req, err := c.GetWorkloadRequest(identifier)
	if err != nil {
		return nil, err
	}

	return submitAndUnmarshal[Workload](c, req)
}

// GetWorkloadRequest builds a request to read a single workload
// (GET /workloads/<identifier>).
func (c *ClientV2) GetWorkloadRequest(identifier string) (*http.Request, error) {
	reqURL, err := c.workloadURL(identifier)
	if err != nil {
		return nil, err
	}
	return newV2Request(http.MethodGet, reqURL, v2APIHeader)
}

// ListWorkloads returns a page of workloads; filter may be nil for the default page.
func (c *ClientV2) ListWorkloads(filter *WorkloadFilter) (*WorkloadListResponse, error) {
	req, err := c.ListWorkloadsRequest(filter)
	if err != nil {
		return nil, err
	}

	return submitAndUnmarshal[WorkloadListResponse](c, req)
}

// ListWorkloadsRequest builds a request to list workloads.
func (c *ClientV2) ListWorkloadsRequest(filter *WorkloadFilter) (*http.Request, error) {
	return newV2Request(http.MethodGet, withQuery(c.workloadsURL(), filter.query()), v2APIHeader)
}

// UpdateWorkload patches attributes; unset ones remain unchanged.
func (c *ClientV2) UpdateWorkload(identifier string, update WorkloadFields) (*Workload, error) {
	req, err := c.UpdateWorkloadRequest(identifier, update)
	if err != nil {
		return nil, err
	}

	return submitAndUnmarshal[Workload](c, req)
}

// UpdateWorkloadRequest builds a request to partially update a workload
// (PATCH). Attributes left unset on update are left unchanged by the server.
func (c *ClientV2) UpdateWorkloadRequest(identifier string, update WorkloadFields) (*http.Request, error) {
	reqURL, err := c.workloadURL(identifier)
	if err != nil {
		return nil, err
	}
	return newV2JSONRequest(http.MethodPatch, reqURL, update, v2APIHeader)
}

// ReplaceWorkload replaces a workload's annotations (PUT); the ones left out of
// update are removed. Its authn descriptors, group memberships and the
// permissions on it are kept.
func (c *ClientV2) ReplaceWorkload(identifier string, update WorkloadFields) (*Workload, error) {
	req, err := c.ReplaceWorkloadRequest(identifier, update)
	if err != nil {
		return nil, err
	}

	return submitAndUnmarshal[Workload](c, req)
}

// ReplaceWorkloadRequest builds a request to replace a workload (PUT).
func (c *ClientV2) ReplaceWorkloadRequest(identifier string, update WorkloadFields) (*http.Request, error) {
	reqURL, err := c.workloadURL(identifier)
	if err != nil {
		return nil, err
	}
	return newV2JSONRequest(http.MethodPut, reqURL, update, v2APIHeader)
}

// ListAuthnDescriptors returns a workload's authn descriptors. An api_key
// descriptor never carries the key.
func (c *ClientV2) ListAuthnDescriptors(identifier string) (*AuthnDescriptorListResponse, error) {
	req, err := c.ListAuthnDescriptorsRequest(identifier)
	if err != nil {
		return nil, err
	}

	return submitAndUnmarshal[AuthnDescriptorListResponse](c, req)
}

// ListAuthnDescriptorsRequest builds a request to list a workload's authn
// descriptors (GET /workloads/<identifier>/authn-descriptors).
func (c *ClientV2) ListAuthnDescriptorsRequest(identifier string) (*http.Request, error) {
	reqURL, err := c.workloadURL(identifier, authnDescriptorsSegment)
	if err != nil {
		return nil, err
	}
	return newV2Request(http.MethodGet, reqURL, v2APIHeader)
}

// AddAuthnDescriptor adds one authn descriptor to a workload and returns it as
// the server stored it. For an api_key descriptor, Data["value"] holds the new
// API key: this is the only response that carries it.
func (c *ClientV2) AddAuthnDescriptor(identifier string, descriptor AuthnDescriptor) (*AuthnDescriptor, error) {
	req, err := c.AddAuthnDescriptorRequest(identifier, descriptor)
	if err != nil {
		return nil, err
	}

	return submitAndUnmarshal[AuthnDescriptor](c, req)
}

// AddAuthnDescriptorRequest builds a request to add one authn descriptor
// (POST /workloads/<identifier>/authn-descriptors). The whole descriptor -
// type, service_id and data - is the body.
func (c *ClientV2) AddAuthnDescriptorRequest(identifier string, descriptor AuthnDescriptor) (*http.Request, error) {
	if err := descriptor.validateAsTarget(); err != nil {
		return nil, err
	}

	reqURL, err := c.workloadURL(identifier, authnDescriptorsSegment)
	if err != nil {
		return nil, err
	}
	return newV2JSONRequest(http.MethodPost, reqURL, descriptor, v2APIHeader)
}

// GetAuthnDescriptor reads one authn descriptor, addressed by Type and
// ServiceID. An api_key descriptor never carries the key.
func (c *ClientV2) GetAuthnDescriptor(identifier string, descriptor AuthnDescriptor) (*AuthnDescriptor, error) {
	req, err := c.GetAuthnDescriptorRequest(identifier, descriptor)
	if err != nil {
		return nil, err
	}

	return submitAndUnmarshal[AuthnDescriptor](c, req)
}

// GetAuthnDescriptorRequest builds a request to read one authn descriptor
// (GET /workloads/<identifier>/authn-descriptors/<type>[/<serviceID>]).
func (c *ClientV2) GetAuthnDescriptorRequest(identifier string, descriptor AuthnDescriptor) (*http.Request, error) {
	reqURL, err := c.authnDescriptorURL(identifier, descriptor)
	if err != nil {
		return nil, err
	}
	return newV2Request(http.MethodGet, reqURL, v2APIHeader)
}

// ReplaceAuthnDescriptor replaces the data of one authn descriptor and returns
// it. Unlike UpdateAuthnDescriptor, data keys left out are removed. api_key and
// aws_iam descriptors have no data to replace.
func (c *ClientV2) ReplaceAuthnDescriptor(identifier string, descriptor AuthnDescriptor) (*AuthnDescriptor, error) {
	req, err := c.ReplaceAuthnDescriptorRequest(identifier, descriptor)
	if err != nil {
		return nil, err
	}

	return submitAndUnmarshal[AuthnDescriptor](c, req)
}

// ReplaceAuthnDescriptorRequest builds a request to replace one authn
// descriptor's data (PUT /workloads/<identifier>/authn-descriptors/<type>/<serviceID>).
// Only descriptor.Data is sent; a nil map is sent as {}.
func (c *ClientV2) ReplaceAuthnDescriptorRequest(identifier string, descriptor AuthnDescriptor) (*http.Request, error) {
	reqURL, err := c.authnDescriptorURL(identifier, descriptor)
	if err != nil {
		return nil, err
	}

	data := descriptor.Data
	if data == nil {
		data = map[string]any{}
	}
	return newV2JSONRequest(http.MethodPut, reqURL, data, v2APIHeader)
}

// UpdateAuthnDescriptor updates the data of a single authn descriptor on a
// workload and returns the updated descriptor. descriptor.Type and
// descriptor.ServiceID address the descriptor in the URL; only
// descriptor.Data is sent as the request body, and the server merges it into
// the existing map rather than replacing it.
func (c *ClientV2) UpdateAuthnDescriptor(identifier string, descriptor AuthnDescriptor) (*AuthnDescriptor, error) {
	req, err := c.UpdateAuthnDescriptorRequest(identifier, descriptor)
	if err != nil {
		return nil, err
	}

	resp, err := submitAndUnmarshal[authnDescriptorResponse](c, req)
	if err != nil {
		return nil, err
	}
	return resp.descriptor(), nil
}

// UpdateAuthnDescriptorRequest builds a request to update a single authn
// descriptor's data (PATCH /workloads/<identifier>/authn-descriptors/<type>/<serviceID>).
// The server merges data into the existing map rather than replacing it.
func (c *ClientV2) UpdateAuthnDescriptorRequest(identifier string, descriptor AuthnDescriptor) (*http.Request, error) {
	if err := descriptor.validateAsUpdateTarget(); err != nil {
		return nil, err
	}

	reqURL, err := c.workloadURL(identifier, authnDescriptorsSegment, descriptor.Type, descriptor.ServiceID)
	if err != nil {
		return nil, err
	}
	return newV2JSONRequest(http.MethodPatch, reqURL, descriptor.Data, v2APIHeader)
}

// DeleteAuthnDescriptor removes one authn descriptor, addressed by Type and ServiceID, from a workload.
func (c *ClientV2) DeleteAuthnDescriptor(identifier string, descriptor AuthnDescriptor) error {
	req, err := c.DeleteAuthnDescriptorRequest(identifier, descriptor)
	if err != nil {
		return err
	}

	return submitAndEmpty(c, req)
}

// DeleteAuthnDescriptorRequest builds a request to delete one authn descriptor.
func (c *ClientV2) DeleteAuthnDescriptorRequest(identifier string, descriptor AuthnDescriptor) (*http.Request, error) {
	reqURL, err := c.authnDescriptorURL(identifier, descriptor)
	if err != nil {
		return nil, err
	}
	return newV2Request(http.MethodDelete, reqURL, v2APIHeader)
}

// authnDescriptorURL builds /workloads/<identifier>/authn-descriptors/<type>[/<serviceID>]
// for one descriptor, after validateAsTarget. api_key has no service_id, so
// that segment is left out rather than empty.
func (c *ClientV2) authnDescriptorURL(identifier string, descriptor AuthnDescriptor) (string, error) {
	if err := descriptor.validateAsTarget(); err != nil {
		return "", err
	}

	extra := []string{authnDescriptorsSegment, descriptor.Type}
	if descriptor.ServiceID != "" {
		extra = append(extra, descriptor.ServiceID)
	}
	return c.workloadURL(identifier, extra...)
}

// query returns the list query for f; a nil filter asks for the default page.
func (f *WorkloadFilter) query() url.Values {
	if f == nil {
		return v2ListQuery(0, 0, "")
	}
	return v2ListQuery(f.Limit, f.Offset, f.Filter)
}

func (w Workload) Validate() error {
	var errs []error
	if w.Branch == "" {
		errs = append(errs, fmt.Errorf("Missing required attribute Workload Branch"))
	}
	if w.Name == "" {
		errs = append(errs, fmt.Errorf("Missing required attribute Workload Name"))
	}
	return errors.Join(errs...)
}

// validateAsUpdateTarget checks the fields needed to address an existing
// descriptor and update it. ServiceID is optional when creating a descriptor
// (api_key has none) but required here, since it is a URL path component.
func (d AuthnDescriptor) validateAsUpdateTarget() error {
	var errs []error
	if d.Type == "" {
		errs = append(errs, fmt.Errorf("Must specify an authn descriptor type"))
	}
	if d.ServiceID == "" {
		errs = append(errs, fmt.Errorf("Must specify an authn descriptor service ID"))
	}
	// An empty-map PATCH is a server-side no-op, not a way to clear a
	// descriptor's data, so accepting it here would mislead callers.
	if len(d.Data) == 0 {
		errs = append(errs, fmt.Errorf("Must specify authn descriptor data"))
	}
	return errors.Join(errs...)
}

// validateAsTarget checks what identifies one descriptor - for adding it, or
// for addressing it to read, replace or delete: Type, and ServiceID for every
// type but api_key. api_key has no ServiceID, so one set there is rejected
// rather than sent as an extra URL segment or a body field.
func (d AuthnDescriptor) validateAsTarget() error {
	var errs []error
	if d.Type == "" {
		errs = append(errs, fmt.Errorf("Must specify an authn descriptor type"))
	}
	if d.Type != apiKeyDescriptorType && d.ServiceID == "" {
		errs = append(errs, fmt.Errorf("Must specify an authn descriptor service ID"))
	}
	if d.Type == apiKeyDescriptorType && d.ServiceID != "" {
		errs = append(errs, fmt.Errorf("Must not specify a service ID for an api_key authn descriptor"))
	}
	return errors.Join(errs...)
}

// workloadURL builds /workloads/<identifier>[/extra...]. identifier is
// escaped as a single path segment, so any "/" in it - including the one
// separating branch from name - becomes %2F rather than a real separator.
// The server percent-decodes and reads everything after /workloads/ as one
// identifier, so this reaches the same resource while keeping caller input
// out of reach of path.Join's "." and ".." resolution. extra components are
// escaped here too, so callers must not pre-escape them.
func (c *ClientV2) workloadURL(identifier string, extra ...string) (string, error) {
	if identifier == "" {
		return "", fmt.Errorf("Must specify a Workload ID")
	}

	segments, err := escapePathSegments("Workload URL", append([]string{identifier}, extra...))
	if err != nil {
		return "", err
	}
	return makeRouterURL(c.config.ApplianceURL, append([]string{"workloads"}, segments...)...).String(), nil
}

// workloadsURL addresses the /workloads collection rather than a single
// workload.
func (c *ClientV2) workloadsURL() string {
	return makeRouterURL(c.config.ApplianceURL, "workloads").String()
}
