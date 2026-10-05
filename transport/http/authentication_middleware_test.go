/*
 *   Copyright (c) 2026 Intel Corporation
 *   All rights reserved.
 *   SPDX-License-Identifier: BSD-3-Clause
 */

package http

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/shaj13/go-guardian/v2/auth"
	jwtStrategy "github.com/shaj13/go-guardian/v2/auth/strategies/jwt"
	"intel/kbs/v1/constant"
	"intel/kbs/v1/model"
)

func TestAuthMiddlewareRejectsStaleUserSessions(t *testing.T) {
	userID := uuid.New()
	tests := []struct {
		name             string
		tokenPermissions []string
		currentPerms     []string
		tokenVersion     *uint64
		currentVersion   uint64
		wantStatus       int
	}{
		{
			name:             "current permissions and session",
			tokenPermissions: []string{constant.UserSearch},
			currentPerms:     []string{constant.UserSearch},
			tokenVersion:     uint64Pointer(5),
			currentVersion:   5,
			wantStatus:       http.StatusNoContent,
		},
		{
			name:             "revoked permission",
			tokenPermissions: []string{constant.UserSearch, constant.UserDelete},
			currentPerms:     []string{constant.UserSearch},
			tokenVersion:     uint64Pointer(5),
			currentVersion:   5,
			wantStatus:       http.StatusUnauthorized,
		},
		{
			name:             "rotated password or changed session version",
			tokenPermissions: []string{constant.UserSearch},
			currentPerms:     []string{constant.UserSearch},
			tokenVersion:     uint64Pointer(4),
			currentVersion:   5,
			wantStatus:       http.StatusUnauthorized,
		},
		{
			name:             "pre-upgrade token without session version",
			tokenPermissions: []string{constant.UserSearch},
			currentPerms:     []string{constant.UserSearch},
			currentVersion:   0,
			wantStatus:       http.StatusUnauthorized,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			jwtAuthz := *jwtAuth
			jwtAuthz.UserStateFunc = func(id uuid.UUID) (*model.UserInfo, error) {
				if id != userID {
					t.Fatalf("unexpected user ID %s", id)
				}
				return &model.UserInfo{
					ID:          userID,
					Permissions: test.currentPerms,
					AuthVersion: test.currentVersion,
				}, nil
			}

			extensions := auth.Extensions{}
			if test.tokenVersion != nil {
				extensions[model.JWTAuthVersionExtension] = []string{strconv.FormatUint(*test.tokenVersion, 10)}
			}
			info := auth.NewUserInfo("session-user", userID.String(), nil, extensions)
			scopes := jwtStrategy.SetNamedScopes(test.tokenPermissions...)
			tokenExp := time.Duration(constant.DefaultTokenExpiration) * time.Minute
			accessToken, err := jwtStrategy.IssueAccessToken(info, jwtAuthz.JwtSecretKeeper, scopes, jwtStrategy.SetExpDuration(tokenExp))
			if err != nil {
				t.Fatalf("issue access token: %v", err)
			}

			next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusNoContent)
			})
			req := httptest.NewRequest(http.MethodGet, "/kbs/v1/users", nil)
			req.Header.Set("Authorization", "Bearer "+accessToken)
			recorder := httptest.NewRecorder()
			authMiddleware(next, &jwtAuthz).ServeHTTP(recorder, req)

			if recorder.Code != test.wantStatus {
				t.Fatalf("got status %d, want %d", recorder.Code, test.wantStatus)
			}
		})
	}
}

func uint64Pointer(value uint64) *uint64 {
	return &value
}
