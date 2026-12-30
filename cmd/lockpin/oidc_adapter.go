// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net/http"
	"time"

	"github.com/sphildreth/lockpin/internal/oidc"
	"github.com/sphildreth/lockpin/internal/storage"
)

type oidcWebAdapter struct {
	provider *oidc.Provider
	keys     *oidc.KeyManager
}

func (a *oidcWebAdapter) HandleDiscovery(w http.ResponseWriter, r *http.Request) {
	a.provider.HandleDiscovery(w, r)
}
func (a *oidcWebAdapter) HandleJWKS(w http.ResponseWriter, r *http.Request) {
	a.provider.HandleJWKS(w, r)
}
func (a *oidcWebAdapter) HandleAuthorize(w http.ResponseWriter, r *http.Request) {
	a.provider.HandleAuthorize(w, r)
}
func (a *oidcWebAdapter) HandleAuthorizeResume(w http.ResponseWriter, r *http.Request) {
	a.provider.HandleAuthorizeResume(w, r)
}
func (a *oidcWebAdapter) HandleToken(w http.ResponseWriter, r *http.Request) {
	a.provider.HandleToken(w, r)
}
func (a *oidcWebAdapter) HandleUserInfo(w http.ResponseWriter, r *http.Request) {
	a.provider.HandleUserInfo(w, r)
}
func (a *oidcWebAdapter) HandleEndSession(w http.ResponseWriter, r *http.Request) {
	a.provider.HandleEndSession(w, r)
}
func (a *oidcWebAdapter) RotateSigningKey(ctx context.Context, alg string, verifyGrace time.Duration, actorID, clientIP string) (storage.SigningKey, error) {
	return a.keys.RotateKey(ctx, alg, verifyGrace, actorID, clientIP)
}
func (a *oidcWebAdapter) ActiveSigningAlgorithms() []string {
	return a.keys.ActiveAlgorithms()
}
func (a *oidcWebAdapter) ReloadSigningKeys(ctx context.Context) error {
	return a.keys.Reload(ctx, time.Now().UTC())
}
func (a *oidcWebAdapter) InvalidateKeys() {
	a.keys.InvalidateKeys()
}
func (a *oidcWebAdapter) SetEvacuationEpoch(epoch int64) {
	a.keys.SetEvacuationEpoch(epoch)
}
