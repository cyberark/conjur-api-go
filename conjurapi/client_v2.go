package conjurapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"

	"github.com/cyberark/conjur-api-go/conjurapi/contract"
	"github.com/cyberark/conjur-api-go/conjurapi/response"
)

// MinVersion is the first self-hosted version supporting the V2 APIs.
const MinVersion = contract.V2MinVersion

type ClientV2 struct {
	*Client
}

// submitAndUnmarshal submits req and unmarshals the JSON response body into T.
func submitAndUnmarshal[T any](c *ClientV2, req *http.Request) (*T, error) {
	resp, err := c.SubmitRequest(req)
	if err != nil {
		return nil, err
	}

	var parsedResp T
	if err := response.JSONResponse(resp, &parsedResp); err != nil {
		return nil, err
	}
	return &parsedResp, nil
}

// submitAndReadData submits req and returns the raw response body, for routes
// whose payload the caller wants unparsed.
func submitAndReadData(c *ClientV2, req *http.Request) ([]byte, error) {
	resp, err := c.SubmitRequest(req)
	if err != nil {
		return nil, err
	}

	return response.DataResponse(resp)
}

// submitAndEmpty submits req for routes that answer without a body, such as a
// 204 on delete.
func submitAndEmpty(c *ClientV2, req *http.Request) error {
	resp, err := c.SubmitRequest(req)
	if err != nil {
		return err
	}

	return response.EmptyResponse(resp)
}

// newV2Request builds a bodiless HTTP request for a v2 API route.
func newV2Request(method, requestURL, acceptHeader string) (*http.Request, error) {
	request, err := http.NewRequest(method, requestURL, nil)
	if err != nil {
		return nil, err
	}

	request.Header.Add(v2APIOutgoingHeaderID, acceptHeader)
	return request, nil
}

// newV2JSONRequest builds an HTTP request with a JSON-encoded body for a v2
// API route.
func newV2JSONRequest(method, requestURL string, payload any, acceptHeader string) (*http.Request, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	request, err := http.NewRequest(method, requestURL, bytes.NewBuffer(body))
	if err != nil {
		return nil, err
	}

	request.Header.Add("Content-Type", "application/json")
	request.Header.Add(v2APIOutgoingHeaderID, acceptHeader)
	return request, nil
}

// newV2RawRequest builds an HTTP request with a raw body and the given
// Content-Type for a v2 API route.
func newV2RawRequest(method, requestURL string, body []byte, contentType, acceptHeader string) (*http.Request, error) {
	request, err := http.NewRequest(method, requestURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}

	request.Header.Add("Content-Type", contentType)
	request.Header.Add(v2APIOutgoingHeaderID, acceptHeader)
	return request, nil
}

// v2ListQuery holds the paging and filter query of a V2 list route. limit and
// offset are sent only when positive and filter only when set, so the zero
// value asks for the server's default page. filter is passed through as is
// ("<field> <op> <value>", joined with " and "); the server checks it.
func v2ListQuery(limit, offset int, filter string) url.Values {
	query := url.Values{}
	if limit > 0 {
		query.Add("limit", strconv.Itoa(limit))
	}
	if offset > 0 {
		query.Add("offset", strconv.Itoa(offset))
	}
	if filter != "" {
		query.Add("filter", filter)
	}
	return query
}

// withQuery appends query to baseURL, leaving baseURL alone when it's empty.
func withQuery(baseURL string, query url.Values) string {
	if encoded := query.Encode(); encoded != "" {
		return baseURL + "?" + encoded
	}
	return baseURL
}
