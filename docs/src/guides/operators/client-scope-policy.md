# Per-client scope policy

## Per-client scope policy

Every client registered on or after v0.6.0 declares an
`allowed_scopes` policy. Requests at `/oauth2/authorize` for scopes
outside the policy are rejected with `invalid_scope`. The default
for new clients is `openid profile email`. Empty means "permit any"
for backwards compatibility with clients registered before the
feature existed.

The policy is editable from `/admin/clients/{id}/edit`. Tightening
takes effect immediately; loosening too. There is no token-issuance
window for a previously-issued code to slip through with a now-
forbidden scope.


