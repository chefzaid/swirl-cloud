package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Resource represents a canonical Swirl Cloud /v1 control-plane resource.
type Resource struct {
	ID           string                 `json:"id"`
	OrgID        string                 `json:"org_id"`
	ProjectID    string                 `json:"project_id"`
	Kind         string                 `json:"kind"`
	Name         string                 `json:"name"`
	Size         string                 `json:"size"`
	Region       string                 `json:"region"`
	DesiredState string                 `json:"desired_state"`
	ActualState  string                 `json:"actual_state"`
	MonthlyEur   float64                `json:"monthly_eur"`
	Spec         map[string]any         `json:"spec"`
	Tags         map[string]string      `json:"tags"`
	Endpoints    map[string]any         `json:"endpoints"`
	CreatedAt    string                 `json:"created_at"`
	UpdatedAt    string                 `json:"updated_at"`
	DeletedAt    *string                `json:"deleted_at,omitempty"`
}

// APIError wraps non-2xx responses from the Swirl Cloud /v1 API.
type APIError struct {
	StatusCode int
	Body       string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("swirl-cloud API error (%d): %s", e.StatusCode, e.Body)
}

// Client is a typed HTTP client for the Swirl Cloud control-plane /v1 API.
type Client struct {
	Endpoint   string
	Token      string
	Org        string
	Project    string
	HTTPClient *http.Client
}

// New constructs a Swirl Cloud API client.
func New(endpoint, token, org, project string) *Client {
	return &Client{
		Endpoint: strings.TrimRight(endpoint, "/"),
		Token:    token,
		Org:      org,
		Project:  project,
		HTTPClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

func (c *Client) do(ctx context.Context, method, path string, reqBody any, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Endpoint+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &APIError{StatusCode: resp.StatusCode, Body: strings.TrimSpace(string(respBytes))}
	}
	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode response: %w", err)
		}
	}
	return nil
}

// CreateResource creates a Swirl Cloud resource and triggers immediate reconciliation.
func (c *Client) CreateResource(ctx context.Context, org, project string, payload map[string]any) (*Resource, error) {
	var wrapper struct {
		Resource Resource `json:"resource"`
	}
	path := fmt.Sprintf("/v1/projects/%s/%s/resources", org, project)
	if err := c.do(ctx, http.MethodPost, path, payload, &wrapper); err != nil {
		return nil, err
	}
	// Best-effort reconcile so synchronous OpenTofu applies converge promptly.
	_ = c.Reconcile(ctx, org, project)
	res, err := c.GetResource(ctx, org, project, wrapper.Resource.ID)
	if err != nil {
		return &wrapper.Resource, nil
	}
	return res, nil
}

// GetResource fetches a single Swirl Cloud resource by ID.
func (c *Client) GetResource(ctx context.Context, org, project, id string) (*Resource, error) {
	var wrapper struct {
		Resource Resource `json:"resource"`
	}
	path := fmt.Sprintf("/v1/projects/%s/%s/resources/%s", org, project, id)
	if err := c.do(ctx, http.MethodGet, path, nil, &wrapper); err != nil {
		return nil, err
	}
	return &wrapper.Resource, nil
}

// ResizeResource resizes a resource to a new fixed-price catalogue size.
func (c *Client) ResizeResource(ctx context.Context, org, project, id, newSize string) (*Resource, error) {
	var wrapper struct {
		Resource Resource `json:"resource"`
	}
	path := fmt.Sprintf("/v1/projects/%s/%s/resources/%s/resize", org, project, id)
	if err := c.do(ctx, http.MethodPost, path, map[string]any{"size": newSize}, &wrapper); err != nil {
		return nil, err
	}
	_ = c.Reconcile(ctx, org, project)
	return &wrapper.Resource, nil
}

// ScalePostgresReplicas updates in-cluster read replicas for a PostgreSQL resource.
func (c *Client) ScalePostgresReplicas(ctx context.Context, org, project, id string, count int64) (*Resource, error) {
	var wrapper struct {
		Resource Resource `json:"resource"`
	}
	path := fmt.Sprintf("/v1/projects/%s/%s/resources/%s/replicas", org, project, id)
	if err := c.do(ctx, http.MethodPost, path, map[string]any{"count": count}, &wrapper); err != nil {
		return nil, err
	}
	_ = c.Reconcile(ctx, org, project)
	return &wrapper.Resource, nil
}

// DeleteResource soft-deletes a resource and reconciles its deletion job.
func (c *Client) DeleteResource(ctx context.Context, org, project, id string) error {
	path := fmt.Sprintf("/v1/projects/%s/%s/resources/%s", org, project, id)
	if err := c.do(ctx, http.MethodDelete, path, nil, nil); err != nil {
		if apiErr, ok := err.(*APIError); ok && apiErr.StatusCode == http.StatusNotFound {
			return nil
		}
		return err
	}
	_ = c.Reconcile(ctx, org, project)
	return nil
}

// Reconcile drains queued durable jobs on the control plane.
func (c *Client) Reconcile(ctx context.Context, org, project string) error {
	path := fmt.Sprintf("/v1/projects/%s/%s/reconcile", org, project)
	for i := 0; i < 10; i++ {
		var out struct {
			Processed int `json:"processed"`
		}
		if err := c.do(ctx, http.MethodPost, path, map[string]any{}, &out); err != nil {
			return err
		}
		if out.Processed == 0 {
			return nil
		}
	}
	return nil
}

// GetCapabilities fetches driver capabilities from /v1/driver/capabilities.
func (c *Client) GetCapabilities(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	if err := c.do(ctx, http.MethodGet, "/v1/driver/capabilities", nil, &out); err != nil {
		return nil, err
	}
	return out, nil
}
