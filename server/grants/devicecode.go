package grants

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/dexidp/dex/server/connectors"
	"github.com/dexidp/dex/server/oauth2"
	"github.com/dexidp/dex/server/tokens"
	"github.com/dexidp/dex/storage"
)

// deviceCode serves the RFC 8628 device_code grant: the device polls for the
// token minted and stored by the browser callback once the user authorizes it.
// It issues nothing itself — a Minter returning the stored token — and drives the
// authorization_pending / slow_down polling protocol.
type deviceCode struct {
	storage storage.Storage
	now     func() time.Time
	logger  *slog.Logger
}

func (g *deviceCode) GrantType() string {
	return oauth2.GrantTypeDeviceCode
}

// Polls must identify the same public client or authenticate the same
// confidential client that requested the code (RFC 8628 section 3.4).
func (g *deviceCode) RequiresClientAuth() bool {
	return true
}

func (g *deviceCode) ScopePolicy() ScopePolicy {
	return ScopePolicy{}
}

func (g *deviceCode) ConnectorID(ctx context.Context, req *Request, client storage.Client) (string, *oauth2.Error) {
	return "", nil
}

func (g *deviceCode) Authorize(ctx context.Context, req *Request, client storage.Client, conn connectors.Connector) (Responder, error) {
	if req.DeviceCode == "" {
		return nil, &oauth2.Error{Type: oauth2.InvalidRequest, Description: "No device code received", Status: http.StatusBadRequest}
	}

	key := storage.DeviceTokenKey(client.ID, req.DeviceCode)
	var resp tokens.Response
	var pending *oauth2.Error
	// Verification and consumption share the same atomic update. A storage
	// backend may retry the updater, so only use the last committed result.
	err := g.storage.UpdateDeviceToken(ctx, key, func(old storage.DeviceToken) (storage.DeviceToken, error) {
		pending = nil
		now := g.now()
		if old.DeviceCode != key {
			return old, storage.ErrNotFound
		}
		if !now.Before(old.Expiry) {
			return old, &oauth2.Error{Type: oauth2.DeviceTokenExpired, Status: http.StatusBadRequest}
		}
		switch old.Status {
		case oauth2.DeviceTokenAuthorizing:
			// Leave the callback's in-progress write undisturbed.
			return old, &oauth2.Error{Type: oauth2.DeviceTokenPending, Status: http.StatusBadRequest}
		case oauth2.DeviceTokenPending:
			pending = &oauth2.Error{Type: oauth2.DeviceTokenPending, Status: http.StatusBadRequest}
			if now.Before(old.LastRequestTime.Add(time.Second * time.Duration(old.PollIntervalSeconds))) {
				pending.Type = oauth2.DeviceTokenSlowDown
				old.PollIntervalSeconds += 5
			} else {
				old.PollIntervalSeconds = 5
			}
			old.LastRequestTime = now
		case oauth2.DeviceTokenComplete:
			if oerr := verifyPKCE(req.CodeVerifier, old.PKCE); oerr != nil {
				return old, oerr
			}
			if err := json.Unmarshal([]byte(old.Token), &resp); err != nil {
				return old, err
			}
			old.Status = oauth2.DeviceTokenConsumed
			old.Token = ""
		default:
			return old, storage.ErrNotFound
		}
		return old, nil
	})
	if errors.Is(err, storage.ErrNotFound) {
		return nil, &oauth2.Error{Type: oauth2.InvalidGrant, Description: "Invalid device code.", Status: http.StatusBadRequest}
	}
	if err != nil {
		var oerr *oauth2.Error
		if errors.As(err, &oerr) {
			return nil, oerr
		}
		g.logger.ErrorContext(ctx, "failed to update device token", "err", err)
		return nil, &oauth2.Error{Type: oauth2.ServerError, Status: http.StatusInternalServerError}
	}
	if pending != nil {
		return nil, pending
	}
	return resp, nil
}
