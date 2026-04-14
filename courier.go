// Package courier provides a client for the Vylth Courier webhook dispatch service.
package courier

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Client is a Courier SDK client.
type Client struct {
	baseURL string
	apiKey  string
	http    *http.Client
}

// New creates a new Courier client.
// baseURL: e.g. "https://api.courier.vylth.com"
// apiKey: X-Courier-API-Key value
func New(baseURL, apiKey string) *Client {
	return &Client{
		baseURL: baseURL,
		apiKey:  apiKey,
		http: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

type dispatchRequest struct {
	Event      string                 `json:"event"`
	Product    string                 `json:"product"`
	MerchantID string                 `json:"merchant_id"`
	Timestamp  string                 `json:"timestamp"`
	Data       map[string]interface{} `json:"data"`
}

// Dispatch fires a webhook event for a merchant.
// Courier handles signing, delivery, and retry.
func (c *Client) Dispatch(ctx context.Context, eventType, product, merchantID string, data map[string]interface{}) error {
	payload := dispatchRequest{
		Event:      eventType,
		Product:    product,
		MerchantID: merchantID,
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		Data:       data,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("courier: marshal payload: %w", err)
	}

	url := c.baseURL + "/api/v1/dispatch"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("courier: build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Courier-API-Key", c.apiKey)

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("courier: dispatch request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("courier: dispatch returned %d: %s", resp.StatusCode, string(respBody))
	}

	return nil
}

// VerifyIncoming verifies an inbound X-Courier-Signature on a received webhook.
// signature is the full header value, e.g. "sha256=<hex>".
// secret is the endpoint's shared secret.
func VerifyIncoming(body []byte, signature, secret string) bool {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(signature))
}
