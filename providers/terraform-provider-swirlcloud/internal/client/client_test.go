package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClientCRUDAndReconcile(t *testing.T) {
	var createdID = "pg_abc123"
	var currentSize = "pg-hobby-1"
	var readReplicas int64 = 0
	var deleted = false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-test" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/projects/acme/prod/resources":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resource": Resource{
					ID: createdID, OrgID: "acme", ProjectID: "prod", Kind: "postgres",
					Name: "orders", Size: currentSize, Region: "eu-west-1", ActualState: "running", MonthlyEur: 16.0,
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/projects/acme/prod/reconcile":
			_ = json.NewEncoder(w).Encode(map[string]any{"processed": 0})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/projects/acme/prod/resources/"+createdID:
			if deleted {
				http.Error(w, "not found", http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resource": Resource{
					ID: createdID, OrgID: "acme", ProjectID: "prod", Kind: "postgres",
					Name: "orders", Size: currentSize, Region: "eu-west-1", ActualState: "running", MonthlyEur: 16.0,
					Spec: map[string]any{"readReplicas": readReplicas},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/projects/acme/prod/resources/"+createdID+"/resize":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			currentSize = body["size"]
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resource": Resource{ID: createdID, Size: currentSize, ActualState: "running"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/projects/acme/prod/resources/"+createdID+"/replicas":
			var body map[string]int64
			_ = json.NewDecoder(r.Body).Decode(&body)
			readReplicas = body["count"]
			_ = json.NewEncoder(w).Encode(map[string]any{
				"resource": Resource{ID: createdID, Size: currentSize, ActualState: "running"},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/projects/acme/prod/resources/"+createdID:
			deleted = true
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := New(srv.URL, "tok-test", "acme", "prod")
	ctx := context.Background()

	res, err := c.CreateResource(ctx, "acme", "prod", map[string]any{"kind": "postgres", "name": "orders", "size": "pg-hobby-1"})
	if err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if res.ID != createdID {
		t.Fatalf("expected %s got %s", createdID, res.ID)
	}

	resized, err := c.ResizeResource(ctx, "acme", "prod", createdID, "pg-standard-2")
	if err != nil || resized.Size != "pg-standard-2" {
		t.Fatalf("resize failed: %v %+v", err, resized)
	}

	if _, err := c.ScalePostgresReplicas(ctx, "acme", "prod", createdID, 2); err != nil {
		t.Fatalf("scale replicas failed: %v", err)
	}
	if readReplicas != 2 {
		t.Fatalf("expected 2 replicas got %d", readReplicas)
	}

	if err := c.DeleteResource(ctx, "acme", "prod", createdID); err != nil {
		t.Fatalf("delete failed: %v", err)
	}
}
