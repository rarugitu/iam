package oidc

import "net/http"

// providerMetadata is the discovery document (OIDC Discovery §3, RFC 8414,
// RFC 9207). It advertises exactly what iam implements (PRD §5.4); fields
// whose default is already right (request_parameter_supported: false,
// claims_parameter_supported: false) are left out.
type providerMetadata struct {
	Issuer                 string   `json:"issuer"`
	AuthorizationEndpoint  string   `json:"authorization_endpoint"`
	TokenEndpoint          string   `json:"token_endpoint"`
	UserinfoEndpoint       string   `json:"userinfo_endpoint"`
	JWKSURI                string   `json:"jwks_uri"`
	EndSessionEndpoint     string   `json:"end_session_endpoint"`
	ScopesSupported        []string `json:"scopes_supported"`
	ResponseTypesSupported []string `json:"response_types_supported"`
	// Stated explicitly: it defaults to ["query", "fragment"] when omitted
	// (OIDC Discovery §3, RFC 8414 §2), and iam answers only in the query.
	ResponseModesSupported            []string `json:"response_modes_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	SubjectTypesSupported             []string `json:"subject_types_supported"`
	IDTokenSigningAlgValuesSupported  []string `json:"id_token_signing_alg_values_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	ClaimsSupported                   []string `json:"claims_supported"`
	// Stated explicitly: it defaults to true when omitted (PRD §5.4).
	RequestURIParameterSupported bool `json:"request_uri_parameter_supported"`
	// RFC 9207: /authorize responses carry iss.
	AuthorizationResponseISSParameterSupported bool `json:"authorization_response_iss_parameter_supported"`
}

func metadata(issuer string) providerMetadata {
	return providerMetadata{
		Issuer:                            issuer,
		AuthorizationEndpoint:             issuer + "/authorize",
		TokenEndpoint:                     issuer + "/token",
		UserinfoEndpoint:                  issuer + "/userinfo",
		JWKSURI:                           issuer + "/jwks.json",
		EndSessionEndpoint:                issuer + "/logout",
		ScopesSupported:                   []string{"openid", "profile"},
		ResponseTypesSupported:            []string{"code"},
		ResponseModesSupported:            []string{"query"},
		GrantTypesSupported:               []string{"authorization_code"},
		SubjectTypesSupported:             []string{"public"},
		IDTokenSigningAlgValuesSupported:  []string{"RS256"},
		TokenEndpointAuthMethodsSupported: []string{"none"},
		CodeChallengeMethodsSupported:     []string{"S256"},
		ClaimsSupported: []string{
			"sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "preferred_username", "roles",
		},
		RequestURIParameterSupported:               false,
		AuthorizationResponseISSParameterSupported: true,
	}
}

// Discovery serves /.well-known/openid-configuration (PRD §5.4).
func (o *OIDC) Discovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, o.discovery)
}
