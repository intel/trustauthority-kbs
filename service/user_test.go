/*
 *   Copyright (c) 2024 Intel Corporation
 *   All rights reserved.
 *   SPDX-License-Identifier: BSD-3-Clause
 */

package service

import (
	"context"
	"encoding/json"
	"intel/kbs/v1/constant"
	"intel/kbs/v1/mocks"
	"intel/kbs/v1/model"
	"intel/kbs/v1/repository"
	"net/http"
	"testing"

	"github.com/google/uuid"
	"github.com/onsi/gomega"
	"github.com/shaj13/go-guardian/v2/auth"
	"github.com/shaj13/go-guardian/v2/auth/strategies/token"
	"github.com/sirupsen/logrus"
)

func callerCtx(id uuid.UUID, permissions ...string) context.Context {
	info := auth.NewUserInfo("caller", id.String(), nil, nil)
	token.WithNamedScopes(info, permissions...)
	return auth.CtxWithUser(context.Background(), info)
}

var adminCtx = callerCtx(uuid.New(), constant.AdminPermissions...)

var userID uuid.UUID
var userStore *mocks.MockUserStore = mocks.NewFakeUserStore()
var svcUserTestInstance Service = service{
	itaClient: itaClientConnector,
	repository: &repository.Repository{
		UserStore:              userStore,
		KeyStore:               keyStore,
		KeyTransferPolicyStore: keyTransPolicyStore,
	},
	remoteManager: kRemoteManager,
	config:        nil,
}

func TestUserCreate(t *testing.T) {
	g := gomega.NewGomegaWithT(t)

	svc := LoggingMiddleware()(svcUserTestInstance)
	g.Expect(svc).NotTo(gomega.BeNil())

	var request *model.User
	userJson := `{
			"username": "keysAdmin", 
			"password" : "keysAdminPassword", 
			"permissions" : ["keys:create"]
        }`

	json.Unmarshal([]byte(userJson), &request)
	response, err := svc.CreateUser(adminCtx, request)
	g.Expect(err).NotTo(gomega.HaveOccurred())
	userID = response.ID
}

func TestUserCreateExistingUsername(t *testing.T) {
	g := gomega.NewGomegaWithT(t)

	svc := LoggingMiddleware()(svcUserTestInstance)
	g.Expect(svc).NotTo(gomega.BeNil())

	var request *model.User
	userJson := `{
			"username": "keyManager"
        }`

	json.Unmarshal([]byte(userJson), &request)
	_, err := svc.CreateUser(context.Background(), request)
	g.Expect(err).To(gomega.HaveOccurred())
}

func TestUserUpdate(t *testing.T) {
	g := gomega.NewGomegaWithT(t)

	svc := LoggingMiddleware()(svcUserTestInstance)
	g.Expect(svc).NotTo(gomega.BeNil())

	request := model.UpdateUserRequest{
		ID: userID,
		UpdateUser: &model.User{
			Username:    "updatedKeyUsername",
			Password:    "updatedKeyPassword",
			Permissions: []string{"keys:update"},
		},
	}

	_, err := svc.UpdateUser(adminCtx, &request)
	g.Expect(err).NotTo(gomega.HaveOccurred())
}

func TestUserUpdateIncrementsAuthVersion(t *testing.T) {
	userID := uuid.New()
	store := &mocks.MockUserStore{UserStore: map[uuid.UUID]*model.UserInfo{
		userID: {
			ID:          userID,
			Username:    "session-user",
			Permissions: []string{"keys:transfer"},
		},
	}}
	log = logrus.WithField("user", "session-test")
	svc := LoggingMiddleware()(service{
		repository: &repository.Repository{UserStore: store},
	})
	g := gomega.NewGomegaWithT(t)

	permissionUpdate := &model.UpdateUserRequest{
		ID: userID,
		UpdateUser: &model.User{
			Permissions: []string{"keys:search"},
		},
	}
	_, err := svc.UpdateUser(adminCtx, permissionUpdate)
	g.Expect(err).NotTo(gomega.HaveOccurred())
	g.Expect(store.UserStore[userID].AuthVersion).To(gomega.Equal(uint64(1)))

	passwordUpdate := &model.UpdateUserRequest{
		ID: userID,
		UpdateUser: &model.User{
			Password: "new-password",
		},
	}
	_, err = svc.UpdateUser(adminCtx, passwordUpdate)
	g.Expect(err).NotTo(gomega.HaveOccurred())
	g.Expect(store.UserStore[userID].AuthVersion).To(gomega.Equal(uint64(2)))
}

func TestUserUpdateExistingUsername(t *testing.T) {
	g := gomega.NewGomegaWithT(t)

	svc := LoggingMiddleware()(svcUserTestInstance)
	g.Expect(svc).NotTo(gomega.BeNil())

	request := model.UpdateUserRequest{
		ID: userID,
		UpdateUser: &model.User{
			Username: "keyManager",
		},
	}

	_, err := svc.UpdateUser(context.Background(), &request)
	g.Expect(err).To(gomega.HaveOccurred())
}

func TestUserUpdateInvalidId(t *testing.T) {
	g := gomega.NewGomegaWithT(t)

	svc := LoggingMiddleware()(svcUserTestInstance)
	g.Expect(svc).NotTo(gomega.BeNil())

	request := model.UpdateUserRequest{
		ID: uuid.New(),
	}

	_, err := svc.UpdateUser(context.Background(), &request)
	g.Expect(err).To(gomega.HaveOccurred())
}

func TestUserSearch(t *testing.T) {
	g := gomega.NewGomegaWithT(t)
	svc := LoggingMiddleware()(svcUserTestInstance)
	g.Expect(svc).NotTo(gomega.BeNil())

	request := model.UserFilterCriteria{}
	_, err := svc.SearchUser(context.Background(), &request)
	g.Expect(err).NotTo(gomega.HaveOccurred())

	request = model.UserFilterCriteria{
		Username: "keyAdmin",
	}
	_, err = svc.SearchUser(context.Background(), &request)
	g.Expect(err).NotTo(gomega.HaveOccurred())
}

func TestUserRetrieve(t *testing.T) {
	g := gomega.NewGomegaWithT(t)
	svc := LoggingMiddleware()(svcUserTestInstance)
	g.Expect(svc).NotTo(gomega.BeNil())
	_, err := svc.RetrieveUser(context.Background(), userID)
	g.Expect(err).NotTo(gomega.HaveOccurred())
}

func TestUserRetrieveInvalidId(t *testing.T) {
	g := gomega.NewGomegaWithT(t)
	svc := LoggingMiddleware()(svcUserTestInstance)
	g.Expect(svc).NotTo(gomega.BeNil())
	tmpId := uuid.New()
	_, err := svc.RetrieveUser(context.Background(), tmpId)
	g.Expect(err).To(gomega.HaveOccurred())
}

func TestUserDelete(t *testing.T) {
	g := gomega.NewGomegaWithT(t)
	svc := LoggingMiddleware()(svcUserTestInstance)
	g.Expect(svc).NotTo(gomega.BeNil())
	_, err := svc.DeleteUser(adminCtx, userID)
	g.Expect(err).NotTo(gomega.HaveOccurred())
}

// TestUserManagementCannotEscalatePrivilege covers each escalation path: self-grant on
// update, minting a privileged account on create, and taking over a more privileged account.
func TestUserManagementCannotEscalatePrivilege(t *testing.T) {
	attackerID := uuid.New()
	adminID := uuid.New()
	newStore := func() *mocks.MockUserStore {
		return &mocks.MockUserStore{UserStore: map[uuid.UUID]*model.UserInfo{
			attackerID: {ID: attackerID, Username: "attacker", Permissions: []string{constant.UserUpdate, constant.UserCreate, constant.UserDelete}},
			adminID:    {ID: adminID, Username: "admin", Permissions: constant.AdminPermissions},
		}}
	}
	attackerCtx := callerCtx(attackerID, constant.UserUpdate, constant.UserCreate, constant.UserDelete)
	log = logrus.WithField("user", "escalation-test")

	tests := []struct {
		name string
		call func(Service) error
	}{
		{
			name: "users:update cannot grant itself keys:transfer",
			call: func(svc Service) error {
				_, err := svc.UpdateUser(attackerCtx, &model.UpdateUserRequest{
					ID:         attackerID,
					UpdateUser: &model.User{Permissions: []string{constant.UserUpdate, constant.KeyTransfer}},
				})
				return err
			},
		},
		{
			name: "users:create cannot mint an account with keys:transfer",
			call: func(svc Service) error {
				_, err := svc.CreateUser(attackerCtx, &model.User{
					Username: "minted", Password: "mintedPassword", Permissions: []string{constant.KeyTransfer},
				})
				return err
			},
		},
		{
			name: "users:update cannot reset the admin password",
			call: func(svc Service) error {
				_, err := svc.UpdateUser(attackerCtx, &model.UpdateUserRequest{
					ID:         adminID,
					UpdateUser: &model.User{Password: "attackerChosenPassword"},
				})
				return err
			},
		},
		{
			name: "users:delete cannot delete the admin",
			call: func(svc Service) error {
				_, err := svc.DeleteUser(attackerCtx, adminID)
				return err
			},
		},
		{
			name: "unauthenticated context fails closed",
			call: func(svc Service) error {
				_, err := svc.CreateUser(context.Background(), &model.User{
					Username: "anon", Password: "anonPassword", Permissions: []string{constant.KeySearch},
				})
				return err
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			g := gomega.NewGomegaWithT(t)
			store := newStore()
			adminBefore := *store.UserStore[adminID]

			err := test.call(service{repository: &repository.Repository{UserStore: store}})

			g.Expect(err).To(gomega.HaveOccurred())
			handled, ok := err.(*HandledError)
			g.Expect(ok).To(gomega.BeTrue())
			g.Expect(handled.Code).To(gomega.Equal(http.StatusForbidden))
			g.Expect(store.UserStore[attackerID].Permissions).NotTo(gomega.ContainElement(constant.KeyTransfer))
			g.Expect(store.UserStore).To(gomega.HaveKey(adminID))
			g.Expect(store.UserStore[adminID].PasswordHash).To(gomega.Equal(adminBefore.PasswordHash))
			g.Expect(store.UserStore).To(gomega.HaveLen(2))
		})
	}
}

// TestUserManagementWithinCallerPermissions verifies legitimate delegation still works.
func TestUserManagementWithinCallerPermissions(t *testing.T) {
	g := gomega.NewGomegaWithT(t)
	managerID := uuid.New()
	store := &mocks.MockUserStore{UserStore: map[uuid.UUID]*model.UserInfo{}}
	managerCtx := callerCtx(managerID, constant.UserCreate, constant.UserUpdate, constant.KeySearch, constant.KeyCreate)
	log = logrus.WithField("user", "delegation-test")
	svc := service{repository: &repository.Repository{UserStore: store}}

	created, err := svc.CreateUser(managerCtx, &model.User{
		Username: "reader", Password: "readerPassword", Permissions: []string{constant.KeySearch},
	})
	g.Expect(err).NotTo(gomega.HaveOccurred())

	_, err = svc.UpdateUser(managerCtx, &model.UpdateUserRequest{
		ID:         created.ID,
		UpdateUser: &model.User{Permissions: []string{constant.KeySearch, constant.KeyCreate}},
	})
	g.Expect(err).NotTo(gomega.HaveOccurred())
	g.Expect(store.UserStore[created.ID].Permissions).To(gomega.ConsistOf(constant.KeySearch, constant.KeyCreate))
}

func TestUserDeleteInvalidId(t *testing.T) {
	g := gomega.NewGomegaWithT(t)
	svc := LoggingMiddleware()(svcUserTestInstance)
	g.Expect(svc).NotTo(gomega.BeNil())
	tmpId := uuid.New()
	_, err := svc.DeleteUser(context.Background(), tmpId)
	g.Expect(err).To(gomega.HaveOccurred())
}
