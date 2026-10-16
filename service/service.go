/*
 *   Copyright (c) 2024 Intel Corporation
 *   All rights reserved.
 *   SPDX-License-Identifier: BSD-3-Clause
 */

package service

import (
	"context"
	"fmt"
	"time"

	"intel/kbs/v1/config"
	"intel/kbs/v1/constant"
	"intel/kbs/v1/keymanager"
	"intel/kbs/v1/model"
	"intel/kbs/v1/repository"
	"intel/kbs/v1/version"

	"github.com/intel/trustauthority-client/go-connector"
	jwtStrategy "github.com/shaj13/go-guardian/v2/auth/strategies/jwt"
	"github.com/shaj13/go-guardian/v2/auth/strategies/token"
	"github.com/shaj13/libcache"

	"github.com/google/uuid"
)

type Service interface {
	CreateKey(context.Context, model.KeyRequest) (*model.KeyResponse, error)
	SearchKeys(context.Context, *model.KeyFilterCriteria) ([]*model.KeyResponse, error)
	DeleteKey(context.Context, uuid.UUID) (interface{}, error)
	UpdateKey(context.Context, model.KeyUpdateRequest) (*model.KeyResponse, error)
	RetrieveKey(context.Context, uuid.UUID) (interface{}, error)
	CreateKeyTransferPolicy(context.Context, model.KeyTransferPolicy) (*model.KeyTransferPolicy, error)
	SearchKeyTransferPolicies(context.Context, *model.KeyTransferPolicyFilterCriteria) ([]model.KeyTransferPolicy, error)
	DeleteKeyTransferPolicy(context.Context, uuid.UUID) (interface{}, error)
	RetrieveKeyTransferPolicy(context.Context, uuid.UUID) (interface{}, error)
	TransferKey(context.Context, TransferKeyRequest) (*TransferKeyResponse, error)
	TransferKeyWithEvidence(context.Context, TransferKeyRequest) (*TransferKeyResponse, error)
	CreateUser(context.Context, *model.User) (*model.UserResponse, error)
	UpdateUser(context.Context, *model.UpdateUserRequest) (*model.UserResponse, error)
	SearchUser(context.Context, *model.UserFilterCriteria) ([]model.UserResponse, error)
	DeleteUser(context.Context, uuid.UUID) (interface{}, error)
	RetrieveUser(context.Context, uuid.UUID) (interface{}, error)
	GetVersion(context.Context) (*version.ServiceVersion, error)
	CreateAuthToken(context.Context, model.AuthTokenRequest, *model.JwtAuthz) (string, error)
	VerifyRCARAttestation(context.Context, *model.RCARAttestationRequest) (string, error)
	GetRCARResource(context.Context, string, *model.ResourceAddress) (*model.JWEFlattened, error)
	SetResourcePolicy(context.Context, model.ResourcePolicy) error
}

type service struct {
	itaClient     connector.Connector
	repository    *repository.Repository
	remoteManager *keymanager.RemoteManager
	config        *config.Configuration
}

func NewService(itaClient connector.Connector, repo *repository.Repository, remoteManager *keymanager.RemoteManager, configuration *config.Configuration) (Service, error) {

	var svc Service
	{
		svc = service{
			itaClient:     itaClient,
			repository:    repo,
			remoteManager: remoteManager,
			config:        configuration,
		}
	}

	svc = LoggingMiddleware()(svc)
	return svc, nil
}

type HandledError struct {
	Code    int
	Message string
}

func (e HandledError) StatusCode() int {
	return e.Code
}

func (e HandledError) Error() string {
	return fmt.Sprintf("%d: %s", e.Code, e.Message)
}

func SetupAuthZ(jwtKeeper *jwtStrategy.StaticSecret) (*model.JwtAuthz, error) {
	cache := libcache.FIFO.New(0)
	cache.SetTTL(time.Minute * 5)

	apiPathPrefix := "^/" + constant.ServiceName + "/" + constant.ApiVersion
	keyIDPath := apiPathPrefix + "/keys/" + constant.UUIDReg + "$"
	policyIDPath := apiPathPrefix + "/key-transfer-policies/" + constant.UUIDReg + "$"
	userIDPath := apiPathPrefix + "/users/" + constant.UUIDReg + "$"

	opt := token.SetScopes(token.NewScope(constant.KeyTransferPolicyCreate, apiPathPrefix+"/key-transfer-policies$", "POST"),
		token.NewScope(constant.KeyTransferPolicySearch, apiPathPrefix+"/key-transfer-policies(?:/"+constant.UUIDReg+")?$", "GET"),
		token.NewScope(constant.KeyTransferPolicyDelete, policyIDPath, "DELETE"),
		token.NewScope(constant.ResourcePolicySet, "^/kbs/v0/resource-policy$", "POST"),
		token.NewScope(constant.KeyCreate, apiPathPrefix+"/keys$", "POST"),
		token.NewScope(constant.KeySearch, apiPathPrefix+"/keys(?:/"+constant.UUIDReg+")?$", "GET"),
		token.NewScope(constant.KeyDelete, keyIDPath, "DELETE"),
		token.NewScope(constant.KeyUpdate, keyIDPath, "PUT"),
		token.NewScope(constant.KeyTransfer, keyIDPath, "POST"),
		token.NewScope(constant.UserCreate, apiPathPrefix+"/users$", "POST"),
		token.NewScope(constant.UserSearch, apiPathPrefix+"/users(?:/"+constant.UUIDReg+")?$", "GET"),
		token.NewScope(constant.UserUpdate, userIDPath, "PUT"),
		token.NewScope(constant.UserDelete, userIDPath, "DELETE"))
	strategy := jwtStrategy.New(cache, jwtKeeper, opt)

	jwtAuth := model.JwtAuthz{
		JwtSecretKeeper: jwtKeeper,
		AuthZStrategy:   strategy,
	}
	return &jwtAuth, nil
}
