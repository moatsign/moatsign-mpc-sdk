package mpcsdk

import (
	"fmt"

	"github.com/moatsign/moatsign-mpc-sdk/protocol"
)

// Client is a tenant-bound MoatSign MPC coordinator.
type Client struct {
	tenantID    protocol.TenantID
	environment protocol.Environment
	host        Host
}

// Open returns a client bound to cfg.TenantID.
func Open(cfg Config) (*Client, error) {
	if err := protocol.ValidateTenantID(cfg.TenantID); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrTenantRequired, err)
	}
	env := cfg.Environment
	if env == "" {
		env = "local"
	}
	if cfg.Host != nil {
		t, e := cfg.Host.Scope()
		if t != cfg.TenantID || e != env {
			return nil, fmt.Errorf("%w: host scope mismatch", ErrInvalidRequest)
		}
	}
	return &Client{
		tenantID:    cfg.TenantID,
		environment: env,
		host:        cfg.Host,
	}, nil
}

// TenantID returns the bound tenant.
func (c *Client) TenantID() protocol.TenantID {
	return c.tenantID
}

// Environment returns the bound environment.
func (c *Client) Environment() protocol.Environment {
	return c.environment
}

// Close leaves the application-owned host available to other clients.
func (c *Client) Close() error {
	return nil
}

func (c *Client) requireHost() error {
	if c.host == nil {
		return fmt.Errorf("%w: configure an authenticated host", ErrInvalidRequest)
	}
	return nil
}
