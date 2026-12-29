// Copyright (C) 2026 Christian Rößner
//
// SPDX-License-Identifier: AGPL-3.0-only
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, version 3 of the License.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package nauthilus

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"

	"github.com/croessner/nauthilus-director/internal/config"
	authv1 "github.com/croessner/nauthilus-director/internal/nauthilus/grpcapi/auth/v1"
	commonv1 "github.com/croessner/nauthilus-director/internal/nauthilus/grpcapi/common/v1"
	"github.com/croessner/nauthilus-director/internal/observability"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
)

const authorizationMetadataKey = "authorization"

// networkGRPCAuthService adapts the generated protobuf client to the local authority seam.
type networkGRPCAuthService struct {
	client           authv1.AuthServiceClient
	authorization    string
	tokenSource      callerTokenSource
	authorityContext AuthorityContext
}

// NewGRPCClientFromAuthority creates a gRPC authority client from typed config.
func NewGRPCClientFromAuthority(authority config.AuthorityConfig, authorityContext AuthorityContext) (*GRPCClient, error) {
	service, err := newNetworkGRPCAuthService(authority, authorityContext)
	if err != nil {
		return nil, err
	}

	return NewGRPCClient(service)
}

// newNetworkGRPCAuthService creates the generated client adapter with production dial options.
func newNetworkGRPCAuthService(
	authority config.AuthorityConfig,
	authorityContext AuthorityContext,
) (*networkGRPCAuthService, error) {
	return newNetworkGRPCAuthServiceWithDialOptions(authority, authorityContext, nil)
}

// grpcRoundRobinServiceConfig spreads calls over every address the resolver returns. With a dns:/// target
// on a headless service each call goes to the next ready authority pod instead of staying on the first one;
// with a single virtual address it behaves like the default pick_first. The authority ages connections, so
// the client re-resolves and finds new pods.
const grpcRoundRobinServiceConfig = `{"loadBalancingConfig":[{"round_robin":{}}]}`

// newNetworkGRPCAuthServiceWithDialOptions creates the adapter with optional test dial options.
func newNetworkGRPCAuthServiceWithDialOptions(
	authority config.AuthorityConfig,
	authorityContext AuthorityContext,
	extraDialOptions []grpc.DialOption,
) (*networkGRPCAuthService, error) {
	address := strings.TrimSpace(authority.GRPC.Address)
	if address == "" {
		return nil, configError("grpc address is required")
	}

	transport, err := grpcTransportCredentials(authority.GRPC.TLS)
	if err != nil {
		return nil, err
	}

	authorization, tokenSource, err := grpcCallerAuthorization(authority)
	if err != nil {
		return nil, err
	}

	dialOptions := []grpc.DialOption{
		grpc.WithTransportCredentials(transport),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxHTTPResponseBytes)),
		grpc.WithDefaultServiceConfig(grpcRoundRobinServiceConfig),
	}
	if configuredAuthority := strings.TrimSpace(authority.GRPC.Authority); configuredAuthority != "" {
		dialOptions = append(dialOptions, grpc.WithAuthority(configuredAuthority))
	}

	dialOptions = append(dialOptions, extraDialOptions...)

	connection, err := grpc.NewClient(address, dialOptions...)
	if err != nil {
		return nil, transportError(operationConfigure, err)
	}

	return &networkGRPCAuthService{
		client:           authv1.NewAuthServiceClient(connection),
		authorization:    authorization,
		tokenSource:      tokenSource,
		authorityContext: authorityContext.Normalize(),
	}, nil
}

// Authenticate maps an internal auth request to the protobuf AuthService request.
func (s *networkGRPCAuthService) Authenticate(ctx context.Context, request *GRPCAuthRequest) (*GRPCAuthResponse, error) {
	callCtx, err := s.authorizedContext(ctx)
	if err != nil {
		return nil, err
	}

	response, err := s.client.Authenticate(callCtx, newProtoAuthRequest(request))
	if err != nil {
		return nil, err
	}

	return grpcAuthResponseFromProto(response), nil
}

// LookupIdentity maps an internal lookup request to the protobuf AuthService request.
func (s *networkGRPCAuthService) LookupIdentity(
	ctx context.Context,
	request *GRPCLookupIdentityRequest,
) (*GRPCAuthResponse, error) {
	callCtx, err := s.authorizedContext(ctx)
	if err != nil {
		return nil, err
	}

	response, err := s.client.LookupIdentity(callCtx, newProtoLookupIdentityRequest(request))
	if err != nil {
		return nil, err
	}

	return grpcAuthResponseFromProto(response), nil
}

// ListAccounts maps an internal listing request to the protobuf AuthService request.
func (s *networkGRPCAuthService) ListAccounts(
	ctx context.Context,
	request *GRPCListAccountsRequest,
) (*GRPCListAccountsResponse, error) {
	callCtx, err := s.authorizedContext(ctx)
	if err != nil {
		return nil, err
	}

	response, err := s.client.ListAccounts(callCtx, newProtoListAccountsRequest(request))
	if err != nil {
		return nil, err
	}

	return grpcListAccountsResponseFromProto(response), nil
}

// authorizedContext adds configured caller authentication metadata to one RPC context.
func (s *networkGRPCAuthService) authorizedContext(ctx context.Context) (context.Context, error) {
	callCtx := ctx
	if pairs := s.authorityContext.grpcMetadataAppendPairs(); len(pairs) > 0 {
		callCtx = metadata.AppendToOutgoingContext(callCtx, pairs...)
	}

	if s.tokenSource != nil {
		token, err := s.tokenSource.BearerToken(ctx)
		if err != nil {
			return ctx, err
		}

		return observability.ContextWithGRPCTraceContext(metadata.AppendToOutgoingContext(callCtx, authorizationMetadataKey, "Bearer "+token)), nil
	}

	if s.authorization == "" {
		return observability.ContextWithGRPCTraceContext(callCtx), nil
	}

	return observability.ContextWithGRPCTraceContext(metadata.AppendToOutgoingContext(callCtx, authorizationMetadataKey, s.authorization)), nil
}

// grpcTransportCredentials builds the authority transport security policy.
func grpcTransportCredentials(tlsConfig config.AuthorityTLSConfig) (credentials.TransportCredentials, error) {
	if !tlsConfig.Enabled {
		return insecure.NewCredentials(), nil
	}

	configuredTLS, err := authorityTLSConfig(tlsConfig, "grpc")
	if err != nil {
		return nil, err
	}

	return credentials.NewTLS(configuredTLS), nil
}

// grpcCallerAuthorization builds the selected static or OIDC caller auth source.
func grpcCallerAuthorization(authority config.AuthorityConfig) (string, callerTokenSource, error) {
	callerAuth := authority.GRPC.CallerAuth
	enabledMethods := 0

	for _, enabled := range []bool{callerAuth.Basic.Enabled, callerAuth.Bearer.Enabled, callerAuth.OIDC.Enabled} {
		if enabled {
			enabledMethods++
		}
	}

	if enabledMethods > 1 {
		return "", nil, configError("only one grpc caller auth method may be enabled")
	}

	if callerAuth.Basic.Enabled {
		username := strings.TrimSpace(callerAuth.Basic.Username)

		password, err := config.ReadSecretFile(config.SecretFileOptions{
			Field:    "auth.authorities.grpc.caller_auth.basic.password_file",
			Path:     callerAuth.Basic.PasswordFile,
			MaxBytes: config.MaxSecretFileBytes,
		})
		if err != nil {
			return "", nil, configError("failed to read grpc basic caller auth password_file")
		}

		if username == "" || password == "" {
			return "", nil, configError("grpc basic caller auth requires username and password")
		}

		return "Basic " + base64.StdEncoding.EncodeToString([]byte(username+":"+password)), nil, nil
	}

	if callerAuth.Bearer.Enabled {
		token, err := config.ReadSecretFile(config.SecretFileOptions{
			Field:    "auth.authorities.grpc.caller_auth.bearer.token_file",
			Path:     callerAuth.Bearer.TokenFile,
			MaxBytes: config.MaxSecretFileBytes,
		})
		if err != nil {
			return "", nil, configError("failed to read grpc bearer caller auth token_file")
		}

		token = strings.TrimSpace(token)
		if token == "" {
			return "", nil, configError("grpc bearer caller auth requires token")
		}

		return "Bearer " + token, nil, nil
	}

	if callerAuth.OIDC.Enabled {
		tokenSource, err := newOIDCTokenSourceFromAuthority(authority, http.DefaultClient)
		if err != nil {
			return "", nil, err
		}

		return "", tokenSource, nil
	}

	return "", nil, nil
}

// newProtoAuthRequest maps internal credential auth input into the generated protobuf request.
func newProtoAuthRequest(request *GRPCAuthRequest) *authv1.AuthRequest {
	if request == nil {
		return &authv1.AuthRequest{}
	}

	return &authv1.AuthRequest{
		Username:           request.Username,
		Password:           request.Password.Value(),
		ClientIp:           request.ClientIP,
		ClientPort:         request.ClientPort,
		ClientHostname:     request.ClientHostname,
		ClientId:           request.ClientID,
		ExternalSessionId:  request.ExternalSessionID,
		UserAgent:          request.UserAgent,
		LocalIp:            request.LocalIP,
		LocalPort:          request.LocalPort,
		Protocol:           request.Protocol,
		Method:             request.Method,
		Ssl:                request.TLS,
		SslSessionId:       request.TLSSessionID,
		SslClientVerify:    request.TLSClientVerify,
		SslClientDn:        request.TLSClientDN,
		SslClientCn:        request.TLSClientCN,
		SslIssuer:          request.TLSIssuer,
		SslClientNotbefore: request.TLSClientNotBefore,
		SslClientNotafter:  request.TLSClientNotAfter,
		SslSubjectDn:       request.TLSSubjectDN,
		SslIssuerDn:        request.TLSIssuerDN,
		SslClientSubjectDn: request.TLSClientSubjectDN,
		SslClientIssuerDn:  request.TLSClientIssuerDN,
		SslProtocol:        request.TLSProtocol,
		SslCipher:          request.TLSCipher,
		SslSerial:          request.TLSSerial,
		SslFingerprint:     request.TLSFingerprint,
		OidcCid:            request.OIDCCID,
		AuthLoginAttempt:   request.AuthLoginAttempt,
		FurtherProtocols:   request.FurtherProtocols,
	}
}

// newProtoLookupIdentityRequest maps internal lookup input into the generated protobuf request.
func newProtoLookupIdentityRequest(request *GRPCLookupIdentityRequest) *authv1.LookupIdentityRequest {
	if request == nil {
		return &authv1.LookupIdentityRequest{}
	}

	return &authv1.LookupIdentityRequest{
		Username:           request.Username,
		ClientIp:           request.ClientIP,
		ClientPort:         request.ClientPort,
		ClientHostname:     request.ClientHostname,
		ClientId:           request.ClientID,
		ExternalSessionId:  request.ExternalSessionID,
		UserAgent:          request.UserAgent,
		LocalIp:            request.LocalIP,
		LocalPort:          request.LocalPort,
		Protocol:           request.Protocol,
		Method:             request.Method,
		Ssl:                request.TLS,
		SslSessionId:       request.TLSSessionID,
		SslClientVerify:    request.TLSClientVerify,
		SslClientDn:        request.TLSClientDN,
		SslClientCn:        request.TLSClientCN,
		SslIssuer:          request.TLSIssuer,
		SslClientNotbefore: request.TLSClientNotBefore,
		SslClientNotafter:  request.TLSClientNotAfter,
		SslSubjectDn:       request.TLSSubjectDN,
		SslIssuerDn:        request.TLSIssuerDN,
		SslClientSubjectDn: request.TLSClientSubjectDN,
		SslClientIssuerDn:  request.TLSClientIssuerDN,
		SslProtocol:        request.TLSProtocol,
		SslCipher:          request.TLSCipher,
		SslSerial:          request.TLSSerial,
		SslFingerprint:     request.TLSFingerprint,
		OidcCid:            request.OIDCCID,
	}
}

// newProtoListAccountsRequest maps internal list input into the generated protobuf request.
func newProtoListAccountsRequest(request *GRPCListAccountsRequest) *authv1.ListAccountsRequest {
	if request == nil {
		return &authv1.ListAccountsRequest{}
	}

	return &authv1.ListAccountsRequest{
		Username:          request.Username,
		ClientIp:          request.ClientIP,
		ClientPort:        request.ClientPort,
		ClientHostname:    request.ClientHostname,
		ClientId:          request.ClientID,
		ExternalSessionId: request.ExternalSessionID,
		UserAgent:         request.UserAgent,
		LocalIp:           request.LocalIP,
		LocalPort:         request.LocalPort,
		Protocol:          request.Protocol,
		Method:            request.Method,
		OidcCid:           request.OIDCCID,
	}
}

// grpcAuthResponseFromProto maps generated protobuf auth data into the local seam DTO.
func grpcAuthResponseFromProto(response *authv1.AuthResponse) *GRPCAuthResponse {
	if response == nil {
		return nil
	}

	backendRefName := ""
	if response.BackendRef != nil {
		backendRefName = response.BackendRef.Name
	}

	return &GRPCAuthResponse{
		OK:             response.Ok,
		Decision:       GRPCDecision(response.Decision),
		Session:        response.Session,
		AccountField:   response.AccountField,
		TOTPSecret:     response.TotpSecretField,
		Backend:        response.Backend,
		Attributes:     grpcAttributesFromProto(response.Attributes),
		StatusMessage:  response.StatusMessage,
		Error:          response.Error,
		BackendRefName: backendRefName,

		UniqueUserIDField: response.UniqueUserIdField,
		AcceptedProtocols: response.AcceptedProtocols,
		NoStore:           response.NoStore,
	}
}

// grpcListAccountsResponseFromProto maps generated list data into the local seam DTO.
func grpcListAccountsResponseFromProto(response *authv1.ListAccountsResponse) *GRPCListAccountsResponse {
	if response == nil {
		return nil
	}

	return &GRPCListAccountsResponse{
		Accounts: response.Accounts,
		Decision: GRPCDecisionOK,
		Session:  response.Session,
	}
}

// grpcAttributesFromProto converts generated attribute maps into plain string slices.
func grpcAttributesFromProto(attributes map[string]*commonv1.AttributeValues) map[string][]string {
	if attributes == nil {
		return nil
	}

	converted := make(map[string][]string, len(attributes))
	for key, values := range attributes {
		if values == nil {
			converted[key] = nil

			continue
		}

		converted[key] = append([]string(nil), values.Values...)
	}

	return converted
}
