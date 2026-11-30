-- Per-application ID token signing algorithm, the client metadata
-- id_token_signed_response_alg (OpenID Connect Dynamic Client Registration
-- 1.0, section 2): 'ES256' or 'RS256'. Empty means the instance default
-- (oidc.signing_algorithm), so existing applications keep their algorithm.
-- Back-channel logout tokens sent to the application use it too.
ALTER TABLE providers ADD COLUMN id_token_signed_response_alg TEXT NOT NULL DEFAULT '';
