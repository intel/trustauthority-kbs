/*
 *   Copyright (c) 2024 Intel Corporation
 *   All rights reserved.
 *   SPDX-License-Identifier: BSD-3-Clause
 */

package model

import (
	"github.com/google/uuid"
	"github.com/shaj13/go-guardian/v2/auth"
	jwtStrategy "github.com/shaj13/go-guardian/v2/auth/strategies/jwt"
)

type JwtAuthz struct {
	JwtSecretKeeper jwtStrategy.SecretsKeeper
	AuthZStrategy   auth.Strategy
	UserExistsFunc  func(uuid.UUID) (bool, error)
	UserStateFunc   func(uuid.UUID) (*UserInfo, error)
}

const JWTAuthVersionExtension = "kbs_auth_version"

type AuthTokenRequest struct {
	// User account username for which authentication token is required
	// required: true
	// example: testUser
	Username string `json:"username"`
	// User account password for which authentication token is required
	// required: true
	// example: testPassword
	Password string `json:"password"`
	// ClientIP is populated by the transport layer and used for login throttling.
	ClientIP string `json:"-"`
}
