/*
 *   Copyright (c) 2024 Intel Corporation
 *   All rights reserved.
 *   SPDX-License-Identifier: BSD-3-Clause
 */

package http

import (
	"context"
	"net/http"
	"strconv"

	"github.com/google/uuid"
	"github.com/shaj13/go-guardian/v2/auth"
	"github.com/shaj13/go-guardian/v2/auth/strategies/token"
	log "github.com/sirupsen/logrus"
	"intel/kbs/v1/constant"
	"intel/kbs/v1/model"
)

func authMiddleware(next http.Handler, authz *model.JwtAuthz) http.HandlerFunc {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		strategy := authz.AuthZStrategy
		user, err := strategy.Authenticate(r.Context(), r)
		if err != nil {
			log.WithError(err).Error("Request unauthorized")
			code := http.StatusUnauthorized
			http.Error(w, http.StatusText(code), code)
			return
		}
		if authz.UserStateFunc != nil {
			userID, parseErr := uuid.Parse(user.GetID())
			if parseErr != nil {
				log.WithError(parseErr).Error("Request unauthorized: invalid JWT subject")
				http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
				return
			}
			currentUser, lookupErr := authz.UserStateFunc(userID)
			if lookupErr != nil {
				log.WithError(lookupErr).WithField("user_id", userID.String()).Error("Request failed: unable to validate JWT user state")
				http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
				return
			}
			if currentUser == nil {
				log.WithField("user_id", userID.String()).Error("Request unauthorized: user no longer exists")
				http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
				return
			}
			if user.GetExtensions().Get(model.JWTAuthVersionExtension) != strconv.FormatUint(currentUser.AuthVersion, 10) {
				log.WithField("user_id", userID.String()).Error("Request unauthorized: JWT session has been revoked")
				http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
				return
			}

			tokenScopes := token.GetNamedScopes(user)
			if len(tokenScopes) == 0 {
				log.WithField("user_id", userID.String()).Error("Request unauthorized: JWT has no permission scopes")
				http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
				return
			}
			currentPermissions := make(map[string]struct{}, len(currentUser.Permissions))
			for _, permission := range currentUser.Permissions {
				currentPermissions[permission] = struct{}{}
			}
			for _, scope := range tokenScopes {
				if _, allowed := currentPermissions[scope]; !allowed {
					log.WithField("user_id", userID.String()).Error("Request unauthorized: JWT contains a revoked permission")
					http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
					return
				}
			}
		} else if authz.UserExistsFunc != nil {
			// Keep compatibility for handlers configured with an existence-only callback.
			userID, parseErr := uuid.Parse(user.GetID())
			if parseErr != nil {
				log.WithError(parseErr).Error("Request unauthorized: invalid user ID claim")
				code := http.StatusUnauthorized
				http.Error(w, http.StatusText(code), code)
				return
			}
			userExists, lookupErr := authz.UserExistsFunc(userID)
			if lookupErr != nil {
				log.WithError(lookupErr).WithField("user_id", userID.String()).Error("Request failed: unable to validate JWT subject")
				code := http.StatusServiceUnavailable
				http.Error(w, http.StatusText(code), code)
				return
			}
			if !userExists {
				log.WithField("user_id", userID.String()).Error("Request unauthorized: user no longer exists")
				code := http.StatusUnauthorized
				http.Error(w, http.StatusText(code), code)
				return
			}
		}
		r = auth.RequestWithUser(user, r)
		ctx := r.Context()
		ctx = context.WithValue(ctx, constant.LogUserID, user.GetID())
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
