package conjurapi

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"
)

type Subject struct {
	Id   string `json:"id"`
	Kind string `json:"kind"`
}

type Permission struct {
	Subject    Subject  `json:"subject,omitempty"`
	Privileges []string `json:"privileges,omitempty"`
	Href       string   `json:"href,omitempty"`
}

type PermissionResponse struct {
	Permission []Permission `json:"permissions,omitempty"`
	Count      int          `json:"count"`
}

type StaticSecret struct {
	Branch      string            `json:"branch"`
	Name        string            `json:"name"`
	MimeType    string            `json:"mime_type,omitempty"`
	Value       string            `json:"value,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Permissions []Permission      `json:"permissions,omitempty"`
}

type StaticSecretResponse struct {
	StaticSecret
	Permissions Permission `json:"permissions"`
}

// StaticSecretReplacement is the body of a static secret replace (PUT). The
// server replaces the whole secret: the annotations and MIME type it isn't
// sent are removed. Value is written only when it isn't empty; the server
// treats an empty value as no value.
type StaticSecretReplacement struct {
	Value       string            `json:"value,omitempty"`
	MimeType    string            `json:"mime_type,omitempty"`
	Annotations map[string]string `json:"annotations"`
}

func (c *ClientV2) CreateStaticSecretRequest(secret StaticSecret) (*http.Request, error) {
	err := secret.Validate()
	if err != nil {
		return nil, err
	}

	secretURL := makeRouterURL(c.config.ApplianceURL, "secrets/static").String()

	return newV2JSONRequest(http.MethodPost, secretURL, secret, v2APIHeader)
}

func (c *ClientV2) CreateStaticSecret(secret StaticSecret) (*StaticSecretResponse, error) {
	req, err := c.CreateStaticSecretRequest(secret)
	if err != nil {
		return nil, err
	}

	return submitAndUnmarshal[StaticSecretResponse](c, req)
}

func (c *ClientV2) GetStaticSecretDetailsRequest(identifier string) (*http.Request, error) {
	if identifier == "" {
		return nil, fmt.Errorf("Must specify an Identifier")
	}

	path := fmt.Sprintf("secrets/static/%s", identifier)

	secretURL := makeRouterURL(c.config.ApplianceURL, path).String()

	return newV2Request(http.MethodGet, secretURL, v2APIHeader)
}

func (c *ClientV2) GetStaticSecretDetails(identifier string) (*StaticSecretResponse, error) {
	req, err := c.GetStaticSecretDetailsRequest(identifier)
	if err != nil {
		return nil, err
	}

	return submitAndUnmarshal[StaticSecretResponse](c, req)
}

func (c *ClientV2) GetStaticSecretPermissionsRequest(identifier string) (*http.Request, error) {
	if identifier == "" {
		return nil, fmt.Errorf("Must specify an Identifier")
	}

	path := fmt.Sprintf("secrets/static/%s/permissions", identifier)

	secretURL := makeRouterURL(c.config.ApplianceURL, path).String()

	return newV2Request(http.MethodGet, secretURL, v2APIHeader)
}

func (c *ClientV2) GetStaticSecretPermissions(identifier string) (*PermissionResponse, error) {
	req, err := c.GetStaticSecretPermissionsRequest(identifier)
	if err != nil {
		return nil, err
	}

	return submitAndUnmarshal[PermissionResponse](c, req)
}

// ReplaceStaticSecret replaces a static secret (PUT /secrets/static/<id>) and
// returns it. identifier is the secret's full ID, such as data/app/db.
//
// It is a replace: annotations and a MIME type left out of replacement are
// removed. To change only the value, send the secret's current annotations
// and MIME type with it. A non-empty value needs update on the secret and on
// its branch; without a value, update on either is enough.
func (c *ClientV2) ReplaceStaticSecret(identifier string, replacement StaticSecretReplacement) (*StaticSecretResponse, error) {
	req, err := c.ReplaceStaticSecretRequest(identifier, replacement)
	if err != nil {
		return nil, err
	}

	return submitAndUnmarshal[StaticSecretResponse](c, req)
}

// ReplaceStaticSecretRequest builds the ReplaceStaticSecret request. Each
// segment of identifier is escaped, so a name can't reach another route. A nil
// Annotations is sent as {}, so the request always says what to keep.
func (c *ClientV2) ReplaceStaticSecretRequest(identifier string, replacement StaticSecretReplacement) (*http.Request, error) {
	if identifier == "" {
		return nil, fmt.Errorf("Must specify an Identifier")
	}
	if !utf8.ValidString(replacement.Value) {
		// The value travels inside JSON, which would replace every invalid
		// UTF-8 byte with U+FFFD and store a corrupted value.
		return nil, fmt.Errorf("secret value must be valid UTF-8")
	}

	segments, err := escapePathSegments("Static secret identifier", strings.Split(identifier, "/"))
	if err != nil {
		return nil, err
	}
	secretURL := makeRouterURL(c.config.ApplianceURL, append([]string{"secrets", "static"}, segments...)...).String()

	if replacement.Annotations == nil {
		replacement.Annotations = map[string]string{}
	}
	return newV2JSONRequest(http.MethodPut, secretURL, replacement, v2APIHeader)
}

func (s StaticSecret) Validate() error {
	var errs []error
	if s.Branch == "" {
		errs = append(errs, fmt.Errorf("Missing required StaticSecret attribute Branch"))
	}
	if s.Name == "" {
		errs = append(errs, fmt.Errorf("Missing required StaticSecret attribute Name"))
	}
	if len(errs) > 0 {
		return errors.Join(errs...)
	}
	return nil
}
