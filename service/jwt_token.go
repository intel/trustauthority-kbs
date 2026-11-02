/*
 *   Copyright (c) 2024 Intel Corporation
 *   All rights reserved.
 *   SPDX-License-Identifier: BSD-3-Clause
 */

package service

import (
	"context"
	"crypto/rand"
	"math/big"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"intel/kbs/v1/defender"
	"intel/kbs/v1/model"

	"github.com/shaj13/go-guardian/v2/auth"
	"github.com/shaj13/go-guardian/v2/auth/strategies/jwt"
	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/bcrypt"
)

var defend *defender.Defender

const invalidCredentialsMessage = "Invalid username or password"

func InitDefender(maxAttempts, intervalMins, lockoutDurationMins int) {
	log = logrus.WithField("user", "system")
	defend = defender.New(maxAttempts,
		time.Duration(intervalMins)*time.Minute,
		time.Duration(lockoutDurationMins)*time.Minute)

	defend.Cleanup()
}

func (mw loggingMiddleware) CreateAuthToken(ctx context.Context, request model.AuthTokenRequest, jwtAuth *model.JwtAuthz) (string, error) {
	log = logrus.WithField("user", request.Username)
	var err error
	defer func(begin time.Time) {
		log.Tracef("CreateAuthToken took %s since %s", time.Since(begin), begin)
		if err != nil {
			log.WithError(err)
		}
	}(time.Now())
	resp, err := mw.next.CreateAuthToken(ctx, request, jwtAuth)
	return resp, err
}

func (svc service) CreateAuthToken(ctx context.Context, request model.AuthTokenRequest, jwtAuth *model.JwtAuthz) (string, error) {
	clientIP := normalizeTokenClientIP(request.ClientIP)

	// check if username and password are provided
	if request.Username == "" || request.Password == "" {
		log.Error("Username or password cannot be empty")
		return "", &HandledError{Code: http.StatusBadRequest, Message: "Username and password of a valid user must be provided to get the token"}
	}

	// check if this client is banned or allowed to retrieve a token
	if client, ok := defend.Client(clientIP); ok && client.Banned() && !client.BanExpired() {
		log.Error("client is banned due to exceeded number of invalid attempts to get authorization token")
		return "", &HandledError{Code: http.StatusTooManyRequests, Message: "maximum login attempts exceeded for this client. Banned"}
	}

	// check if user exists
	users, err := svc.repository.UserStore.Search(&model.UserFilterCriteria{Username: request.Username})
	if len(users) == 0 || err != nil {
		log.WithError(err).Error("Error search for a user with given filter criteria")
		// increment the count in case of invalid user, returns true if the client is banned after maxAttempt login
		if defend.Inc(clientIP) {
			log.Error("client is banned due to exceeded number of invalid attempts to get authorization token")
			return "", &HandledError{Code: http.StatusTooManyRequests, Message: "maximum login attempts exceeded for this client. Banned"}
		}
		// introducing random delay to prevent authentication timing vulnerability in case of invalid user.
		secureRandomDelay()
		return "", &HandledError{Code: http.StatusUnauthorized, Message: invalidCredentialsMessage}
	}

	// match the password against the store passwordHash
	err = bcrypt.CompareHashAndPassword(users[0].PasswordHash, []byte(request.Password))
	if err != nil {
		log.WithError(err).Error("Password does not match for the given user")
		// increment the count in case of invalid password, returns true if the client is banned after maxAttempt login
		if defend.Inc(clientIP) {
			log.Error("client is banned due to exceeded number of invalid attempts to get authorization token")
			return "", &HandledError{Code: http.StatusTooManyRequests, Message: "maximum login attempts exceeded for this client. Banned"}
		}
		return "", &HandledError{Code: http.StatusUnauthorized, Message: invalidCredentialsMessage}
	}

	// generate token
	u := auth.NewUserInfo(request.Username, users[0].ID.String(), nil, auth.Extensions{
		model.JWTAuthVersionExtension: {strconv.FormatUint(users[0].AuthVersion, 10)},
	})
	ns := jwt.SetNamedScopes(users[0].Permissions...)
	tokenExp := time.Duration(svc.config.BearerTokenValidityInMinutes) * time.Minute
	exp := jwt.SetExpDuration(tokenExp)
	token, err := jwt.IssueAccessToken(u, jwtAuth.JwtSecretKeeper, ns, exp)
	if err != nil {
		log.WithError(err).Error("Error while generating a token")
		return "", &HandledError{Code: http.StatusInternalServerError, Message: "Error while generating a token"}
	}

	// If we found the client earlier in the defend list, we should now remove as client is authorized
	if client, ok := defend.Client(clientIP); ok {
		defend.RemoveClient(client.Key())
	}
	return token, nil
}

func normalizeTokenClientIP(ip string) string {
	trimmed := strings.TrimSpace(ip)
	if trimmed == "" {
		return "unknown-client"
	}
	if host, _, err := net.SplitHostPort(trimmed); err == nil {
		return host
	}
	return trimmed
}

// secureRandomDelay introduces a cryptographically secure random delay between min and max durations.
// this change was introduced to fix authentication timing vulnerability.
func secureRandomDelay() {
	// the minTim and maxTime is calculated based on the average difference between a valid request and invalid request
	minTime := 170 * time.Millisecond
	maxTime := 210 * time.Millisecond
	// Generate a random number in the range [0, max-min)
	randomDelay, err := rand.Int(rand.Reader, big.NewInt(int64(maxTime-minTime)))
	if err != nil {
		// fall back to default delay
		time.Sleep(time.Duration(170 * time.Millisecond))
	}
	// adding minTime to the random delay to ensure that the final delay is between range[min,max]
	delay := time.Duration(randomDelay.Int64()) + minTime
	time.Sleep(delay)
}
