/*
 *   Copyright (c) 2024 Intel Corporation
 *   All rights reserved.
 *   SPDX-License-Identifier: BSD-3-Clause
 */

package http

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"

	"intel/kbs/v1/constant"
	"intel/kbs/v1/model"
	"intel/kbs/v1/service"

	"github.com/go-kit/kit/endpoint"
	httpTransport "github.com/go-kit/kit/transport/http"
	"github.com/gorilla/mux"
	log "github.com/sirupsen/logrus"
)

func setCreateAuthTokenHandler(svc service.Service, router *mux.Router, options []httpTransport.ServerOption, jwtAuth *model.JwtAuthz) error {

	createAuthTokenHandler := httpTransport.NewServer(
		makeCreateAuthTokenHttpEndpoint(svc, jwtAuth),
		decodeCreateAuthTokenHttpRequest,
		encodeCreateAuthTokenHttpResponse,
		options...,
	)

	router.Handle("/token", createAuthTokenHandler).Methods(http.MethodPost)

	return nil
}

func makeCreateAuthTokenHttpEndpoint(svc service.Service, jwtAuth *model.JwtAuthz) endpoint.Endpoint {
	return func(ctx context.Context, request interface{}) (interface{}, error) {
		req := request.(model.AuthTokenRequest)
		return svc.CreateAuthToken(ctx, req, jwtAuth)
	}
}

func decodeCreateAuthTokenHttpRequest(_ context.Context, r *http.Request) (interface{}, error) {

	var req model.AuthTokenRequest

	if r.Header.Get(constant.HTTPHeaderKeyContentType) != constant.HTTPHeaderValueApplicationJson {
		log.Error(ErrInvalidAcceptHeader.Error())
		return nil, ErrInvalidContentTypeHeader
	}
	if r.Header.Get(constant.HTTPHeaderKeyAccept) != constant.HTTPHeaderValueApplicationJwt {
		log.Error(ErrInvalidAcceptHeader.Error())
		return nil, ErrInvalidAcceptHeader
	}
	if r.ContentLength == 0 {
		log.Error(ErrEmptyRequestBody.Error())
		return nil, ErrEmptyRequestBody
	}

	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		log.WithError(err).Error(ErrJsonDecodeFailed.Error())
		return nil, ErrJsonDecodeFailed
	}

	req.ClientIP = normalizeClientIP(r)
	return req, nil
}

func normalizeClientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	if xrip := strings.TrimSpace(r.Header.Get("X-Real-IP")); xrip != "" {
		return xrip
	}
	if host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr)); err == nil {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func encodeCreateAuthTokenHttpResponse(ctx context.Context, w http.ResponseWriter, response interface{}) error {
	resp := response.(string)
	w.Header().Add("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
	_, err := w.Write([]byte(resp))
	if err != nil {
		return err
	}
	return nil
}
