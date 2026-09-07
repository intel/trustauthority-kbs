/*
 *   Copyright (c) 2024 Intel Corporation
 *   All rights reserved.
 *   SPDX-License-Identifier: BSD-3-Clause
 */

package service

import (
	"context"
	"intel/kbs/v1/config"
	"intel/kbs/v1/constant"
	"intel/kbs/v1/mocks"
	"intel/kbs/v1/model"
	"intel/kbs/v1/repository"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/onsi/gomega"
	jwtStrategy "github.com/shaj13/go-guardian/v2/auth/strategies/jwt"
	"github.com/stretchr/testify/mock"
	"golang.org/x/crypto/bcrypt"
)

var mockUserStore *mocks.MockUserStore = mocks.NewFakeUserStore()
var svcJWTTestInstance Service = service{
	itaClient: itaClientConnector,
	repository: &repository.Repository{
		UserStore:              mockUserStore,
		KeyStore:               keyStore,
		KeyTransferPolicyStore: keyTransPolicyStore,
	},
	remoteManager: kRemoteManager,
	config:        &config.Configuration{BearerTokenValidityInMinutes: 5},
}
var keeper = jwtStrategy.StaticSecret{
	ID:        "secret-id",
	Secret:    []byte("testSecret@#12"),
	Algorithm: jwtStrategy.HS384,
}

var jwtAuthz, _ = SetupAuthZ(&keeper)

func TestAuthTokenCreate(t *testing.T) {
	InitDefender(constant.DefaultAuthDefendMaxAttempts, constant.DefaultAuthDefendIntervalMins, constant.DefaultAuthDefendLockoutMins)
	g := gomega.NewGomegaWithT(t)

	svc := LoggingMiddleware()(svcJWTTestInstance)
	g.Expect(svc).NotTo(gomega.BeNil())

	var users []model.UserInfo
	request := model.AuthTokenRequest{
		Username: "userAdmin",
		Password: "userAdminPassword",
	}

	mockUserStore.On("Search", mock.Anything).Return(users, nil).Once()
	_, err := svc.CreateAuthToken(context.Background(), request, jwtAuthz)
	g.Expect(err).NotTo(gomega.HaveOccurred())
}

func TestAuthTokenCreateWithEmptyRequest(t *testing.T) {
	g := gomega.NewGomegaWithT(t)

	svc := LoggingMiddleware()(svcJWTTestInstance)
	g.Expect(svc).NotTo(gomega.BeNil())

	request := model.AuthTokenRequest{}

	mockUserStore.On("Search", mock.Anything).Return(nil, nil).Once()
	_, err := svc.CreateAuthToken(context.Background(), request, jwtAuthz)
	g.Expect(err).To(gomega.HaveOccurred())
}

func TestAuthTokenCreateInvalidUsername(t *testing.T) {
	g := gomega.NewGomegaWithT(t)

	svc := LoggingMiddleware()(svcJWTTestInstance)
	g.Expect(svc).NotTo(gomega.BeNil())

	request := model.AuthTokenRequest{
		Username: "userAdmin1",
		Password: "userAdminPassword",
	}

	mockUserStore.On("Search", mock.Anything).Return(nil, nil).Once()
	_, err := svc.CreateAuthToken(context.Background(), request, jwtAuthz)
	g.Expect(err).To(gomega.HaveOccurred())
}

func TestAuthTokenCreateWithPasswordMismatch(t *testing.T) {
	g := gomega.NewGomegaWithT(t)

	svc := LoggingMiddleware()(svcJWTTestInstance)
	g.Expect(svc).NotTo(gomega.BeNil())

	request := model.AuthTokenRequest{
		Username: "userAdmin",
		Password: "invalidPassword",
	}

	mockUserStore.On("Search", mock.Anything).Return(nil, nil).Once()
	_, err := svc.CreateAuthToken(context.Background(), request, jwtAuthz)
	g.Expect(err).To(gomega.HaveOccurred())
}

func TestAuthTokenCreateWithInvalidJwtAuthz(t *testing.T) {
	g := gomega.NewGomegaWithT(t)

	svc := LoggingMiddleware()(svcJWTTestInstance)
	g.Expect(svc).NotTo(gomega.BeNil())

	jwtAuthz, _ := SetupAuthZ(&jwtStrategy.StaticSecret{
		Secret:    nil,
		ID:        "",
		Algorithm: "",
	})
	request := model.AuthTokenRequest{
		Username: "userAdmin",
		Password: "userAdminPassword",
	}

	mockUserStore.On("Search", mock.Anything).Return(nil, nil).Once()
	_, err := svc.CreateAuthToken(context.Background(), request, jwtAuthz)
	g.Expect(err).To(gomega.HaveOccurred())
}

func TestCreateAuthTokenRateLimitsByClientIPAcrossUsernames(t *testing.T) {
	InitDefender(constant.DefaultAuthDefendMaxAttempts, constant.DefaultAuthDefendIntervalMins, constant.DefaultAuthDefendLockoutMins)
	g := gomega.NewGomegaWithT(t)

	adminHash, err := bcrypt.GenerateFromPassword([]byte("adminPassword"), bcrypt.DefaultCost)
	g.Expect(err).NotTo(gomega.HaveOccurred())
	keyHash, err := bcrypt.GenerateFromPassword([]byte("keyRetrievePassword"), bcrypt.DefaultCost)
	g.Expect(err).NotTo(gomega.HaveOccurred())

	userStore := &mocks.MockUserStore{UserStore: map[uuid.UUID]*model.UserInfo{
		uuid.MustParse("ee37c360-7eae-4250-a677-6ee12adce8e2"): {
			ID:           uuid.MustParse("ee37c360-7eae-4250-a677-6ee12adce8e2"),
			Username:     "adminUser",
			PasswordHash: adminHash,
		},
		uuid.MustParse("ed37c360-7eae-4250-a677-6ee12adce8e3"): {
			ID:           uuid.MustParse("ed37c360-7eae-4250-a677-6ee12adce8e3"),
			Username:     "keyRetrieveUser",
			PasswordHash: keyHash,
		},
	}}

	svc := LoggingMiddleware()(service{
		repository: &repository.Repository{UserStore: userStore},
		config:     &config.Configuration{BearerTokenValidityInMinutes: 5},
	})

	for i := 0; i < constant.DefaultAuthDefendMaxAttempts+1; i++ {
		_, err := svc.CreateAuthToken(context.Background(), model.AuthTokenRequest{
			Username: "adminUser",
			Password: "wrong-password",
			ClientIP: "203.0.113.7",
		}, jwtAuthz)
		if i < constant.DefaultAuthDefendMaxAttempts {
			g.Expect(err).To(gomega.HaveOccurred())
		} else {
			g.Expect(err).To(gomega.HaveOccurred())
			g.Expect(err.(interface{ StatusCode() int }).StatusCode()).To(gomega.Equal(http.StatusTooManyRequests))
		}
	}

	_, err = svc.CreateAuthToken(context.Background(), model.AuthTokenRequest{
		Username: "keyRetrieveUser",
		Password: "keyRetrievePassword",
		ClientIP: "203.0.113.7",
	}, jwtAuthz)
	g.Expect(err).To(gomega.HaveOccurred())
	g.Expect(err.(interface{ StatusCode() int }).StatusCode()).To(gomega.Equal(http.StatusTooManyRequests))
}

func TestCreateAuthTokenRateLimitsInvalidUsernamesByClientIP(t *testing.T) {
	InitDefender(constant.DefaultAuthDefendMaxAttempts, constant.DefaultAuthDefendIntervalMins, constant.DefaultAuthDefendLockoutMins)
	g := gomega.NewGomegaWithT(t)

	svc := LoggingMiddleware()(svcJWTTestInstance)
	request := model.AuthTokenRequest{Username: "ghost-user", Password: "wrong-password", ClientIP: "203.0.113.11"}
	for i := 0; i < constant.DefaultAuthDefendMaxAttempts+1; i++ {
		mockUserStore.On("Search", mock.Anything).Return([]model.UserInfo{}, nil).Once()
		_, err := svc.CreateAuthToken(context.Background(), request, jwtAuthz)
		if i < constant.DefaultAuthDefendMaxAttempts {
			g.Expect(err).To(gomega.HaveOccurred())
		} else {
			g.Expect(err).To(gomega.HaveOccurred())
			g.Expect(err.(interface{ StatusCode() int }).StatusCode()).To(gomega.Equal(http.StatusTooManyRequests))
		}
	}
}

func TestCreateAuthTokenClearsClientIPBanOnSuccessfulLogin(t *testing.T) {
	InitDefender(constant.DefaultAuthDefendMaxAttempts, constant.DefaultAuthDefendIntervalMins, constant.DefaultAuthDefendLockoutMins)
	g := gomega.NewGomegaWithT(t)

	hash, err := bcrypt.GenerateFromPassword([]byte("adminPassword"), bcrypt.DefaultCost)
	g.Expect(err).NotTo(gomega.HaveOccurred())

	userStore := &mocks.MockUserStore{UserStore: map[uuid.UUID]*model.UserInfo{
		uuid.MustParse("ee37c360-7eae-4250-a677-6ee12adce8e2"): {
			ID:           uuid.MustParse("ee37c360-7eae-4250-a677-6ee12adce8e2"),
			Username:     "adminUser",
			PasswordHash: hash,
		},
	}}

	svc := LoggingMiddleware()(service{
		repository: &repository.Repository{UserStore: userStore},
		config:     &config.Configuration{BearerTokenValidityInMinutes: 5},
	})

	for i := 0; i < constant.DefaultAuthDefendMaxAttempts; i++ {
		_, err := svc.CreateAuthToken(context.Background(), model.AuthTokenRequest{
			Username: "adminUser",
			Password: "wrong-password",
			ClientIP: "203.0.113.54",
		}, jwtAuthz)
		g.Expect(err).To(gomega.HaveOccurred())
	}

	_, err = svc.CreateAuthToken(context.Background(), model.AuthTokenRequest{
		Username: "adminUser",
		Password: "adminPassword",
		ClientIP: "203.0.113.54",
	}, jwtAuthz)
	g.Expect(err).NotTo(gomega.HaveOccurred())

	_, err = svc.CreateAuthToken(context.Background(), model.AuthTokenRequest{
		Username: "adminUser",
		Password: "wrong-password",
		ClientIP: "203.0.113.54",
	}, jwtAuthz)
	g.Expect(err).To(gomega.HaveOccurred())
	g.Expect(err.(interface{ StatusCode() int }).StatusCode()).To(gomega.Equal(http.StatusUnauthorized))
}
