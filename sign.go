package mpcsdk

import (
	"context"
	"fmt"
	"time"
)

// SubmitSign accepts a frozen sign plan for asynchronous execution.

func (c *Client) SubmitSign(ctx context.Context, req SubmitSignRequest) (*OperationHandle, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.OperationID == "" {
		return nil, fmt.Errorf("%w: operation_id required", ErrInvalidRequest)
	}
	if req.KeyRef == "" {
		return nil, fmt.Errorf("%w: key_ref required", ErrInvalidRequest)
	}
	if len(req.Plan) == 0 {
		return nil, fmt.Errorf("%w: plan required", ErrInvalidRequest)
	}
	if err := c.requireHost(); err != nil {
		return nil, err
	}
	return c.host.Accept(ctx, req)
}

// Wait polls an accepted operation until terminal state or ctx deadline.
func (c *Client) Wait(ctx context.Context, req WaitRequest) (*SignResult, error) {
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		res, err := c.GetOperation(ctx, req)
		if err != nil {
			return nil, err
		}
		switch res.Status {
		case "succeeded", "failed", "cancelled":
			return res, nil
		case "queued", "running", "reconciling":
		default:
			return nil, fmt.Errorf("unknown operation state %q", res.Status)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}

// GetOperation returns the latest durable result without scheduling work.
func (c *Client) GetOperation(ctx context.Context, req WaitRequest) (*SignResult, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if req.OperationID == "" {
		return nil, fmt.Errorf("%w: operation_id required", ErrInvalidRequest)
	}
	if err := c.requireHost(); err != nil {
		return nil, err
	}
	return c.host.QueryOperation(ctx, req.OperationID)
}

// SignPlan is a convenience SubmitSign + Wait.
func (c *Client) SignPlan(ctx context.Context, req SubmitSignRequest) (*SignResult, error) {
	handle, err := c.SubmitSign(ctx, req)
	if err != nil {
		return nil, err
	}
	return c.Wait(ctx, WaitRequest{OperationID: handle.OperationID})
}
