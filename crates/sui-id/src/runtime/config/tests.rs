use super::*;
use anyhow::Context;

#[test]
fn sample_validates() {
    Config::sample().validate().expect("sample is valid");
}

#[test]
fn negative_lifetime_is_rejected() {
    let mut c = Config::sample();
    c.tokens.access_lifetime_secs = 0;
    assert!(c.validate().is_err());
}

#[test]
fn refresh_must_exceed_access() {
    let mut c = Config::sample();
    c.tokens.access_lifetime_secs = 100;
    c.tokens.refresh_lifetime_secs = 50;
    assert!(c.validate().is_err());
}

#[test]
fn issuer_must_be_absolute() {
    let mut c = Config::sample();
    c.server.issuer = "/not-absolute".into();
    assert!(c.validate().is_err());
}

/// RFC 098 dispatch 12a: a `[tokens]` table that sets one lifetime keeps the
/// documented defaults for the other two. Before per-field defaults this
/// failed with `missing field`, including the configuration reference's own
/// production example.
#[test]
fn partial_tokens_table_keeps_the_other_defaults() {
    let toml = r#"
[server]
listen_addr = "127.0.0.1:8801"
issuer = "https://id.example.com"

[storage]
db_path = "./sui-id.sqlite"
key_file = "./sui-id.key"

[tokens]
refresh_lifetime_secs = 86400
"#;
    let cfg: Config = toml::from_str(toml).expect("a partial [tokens] table parses");
    assert_eq!(cfg.tokens.refresh_lifetime_secs, 86400);
    assert_eq!(cfg.tokens.access_lifetime_secs, 900);
    assert_eq!(cfg.tokens.id_token_lifetime_secs, 900);
    cfg.validate().expect("and validates");
}

fn a_user_source() -> UserSourceConfig {
    UserSourceConfig {
        kind: "ldap".into(),
        slug: "corp".into(),
        url: "ldaps://ldap.example.com".into(),
        bind_dn: "cn=svc,dc=example,dc=com".into(),
        bind_password_env: "SUI_ID_LDAP_BIND_PASSWORD".into(),
        user_search_base: "dc=example,dc=com".into(),
        user_search_filter: "(uid={username})".into(),
        stable_id_attribute: "entryUUID".into(),
        display_name_attribute: None,
        email_attribute: None,
        connect_timeout_secs: default_connect_timeout(),
        search_timeout_secs: default_search_timeout(),
    }
}

/// A `0` would make the timeout apply at once, refusing every directory
/// sign-in -- caught at `config check` (`Config::validate`) as well as at
/// `serve` (`validate_and_resolve_password`, which cannot be reached
/// without an env var this test does not set, so it is exercised
/// directly).
#[test]
fn a_connect_timeout_of_zero_is_refused() {
    let mut c = Config::sample();
    let mut source = a_user_source();
    source.connect_timeout_secs = 0;
    c.user_sources.push(source.clone());
    let err = c.validate().expect_err("config check must refuse it");
    assert!(err.to_string().contains("connect_timeout_secs"), "{err}");

    let err = source
        .validate_timeouts()
        .expect_err("serve's own check must refuse it too");
    assert!(err.to_string().contains("connect_timeout_secs"), "{err}");
}

#[test]
fn a_search_timeout_of_zero_is_refused() {
    let mut c = Config::sample();
    let mut source = a_user_source();
    source.search_timeout_secs = 0;
    c.user_sources.push(source.clone());
    let err = c.validate().expect_err("config check must refuse it");
    assert!(err.to_string().contains("search_timeout_secs"), "{err}");

    let err = source
        .validate_timeouts()
        .expect_err("serve's own check must refuse it too");
    assert!(err.to_string().contains("search_timeout_secs"), "{err}");
}

#[test]
fn the_default_timeouts_are_accepted() {
    let mut c = Config::sample();
    c.user_sources.push(a_user_source());
    c.validate().expect("the defaults are at least 1");
}

fn a_federation_provider() -> FederationProviderConfig {
    FederationProviderConfig {
        slug: "idp".into(),
        display_name: "IdP".into(),
        issuer: "https://idp.example.com".into(),
        client_id: "client".into(),
        client_secret_env: String::new(),
        scopes: "openid email".into(),
        provision_mode: "link_only".into(),
        enabled: true,
        allowed_origins: Vec::new(),
        id_token_algs: default_id_token_algs(),
    }
}

/// RFC 134 D3: "Cap the set at 8 ... Reject a longer list at config load
/// with a clear error, not at first sign-in."
#[test]
fn nine_allowed_origins_fails_at_load_not_first_sign_in() {
    let mut c = Config::sample();
    let mut provider = a_federation_provider();
    // RFC 096-B2 S2a: the issuer's own origin must be one of the set --
    // included here (plus 8 others, 9 total) to isolate the count rule
    // this test is actually about from the newer "issuer included" one.
    provider.allowed_origins = std::iter::once("https://idp.example.com".to_string())
        .chain((0..8).map(|i| format!("https://origin-{i}.example.com")))
        .collect();
    c.federation_providers.push(provider);
    let err = c.validate().expect_err("9 origins must be rejected");
    let msg = err.to_string();
    assert!(msg.contains('9'), "{msg}");
    assert!(
        msg.contains("idp"),
        "{msg}: must name the offending provider"
    );
}

#[test]
fn eight_allowed_origins_is_accepted() {
    let mut c = Config::sample();
    let mut provider = a_federation_provider();
    // RFC 096-B2 S2a: the issuer's own origin must be one of the set --
    // included here (plus 7 others, 8 total) to isolate the count rule
    // this test is actually about from the newer "issuer included" one.
    provider.allowed_origins = std::iter::once("https://idp.example.com".to_string())
        .chain((0..7).map(|i| format!("https://origin-{i}.example.com")))
        .collect();
    c.federation_providers.push(provider);
    c.validate().expect("8 origins is within RFC 096's cap");
}

#[test]
fn a_non_https_allowed_origin_is_rejected_at_load() {
    let mut c = Config::sample();
    let mut provider = a_federation_provider();
    provider.allowed_origins = vec!["http://origin.example.com".into()];
    c.federation_providers.push(provider);
    assert!(c.validate().is_err());
}

#[test]
fn an_unparseable_allowed_origin_is_rejected_at_load() {
    let mut c = Config::sample();
    let mut provider = a_federation_provider();
    provider.allowed_origins = vec!["not a url".into()];
    c.federation_providers.push(provider);
    assert!(c.validate().is_err());
}

/// RFC 096 Provider trust configuration, `id_token_algs` row. Each refusal below
/// is one row of RFC 096's Provider trust configuration: refuse to start,
/// never fall back to the default.
fn config_with_algs(algs: &[&str]) -> Config {
    let mut c = Config::sample();
    let mut provider = a_federation_provider();
    provider.id_token_algs = algs.iter().map(|s| s.to_string()).collect();
    c.federation_providers.push(provider);
    c
}

fn rejected_message(algs: &[&str]) -> String {
    config_with_algs(algs)
        .validate()
        .expect_err("must be refused at load")
        .to_string()
}

#[test]
fn an_empty_id_token_algs_list_is_refused_and_says_omit_for_rs256() {
    let msg = rejected_message(&[]);
    assert!(msg.contains("idp"), "{msg}: must name the provider");
    assert!(msg.contains("configuration error"), "{msg}");
    assert!(
        msg.contains("RS256"),
        "{msg}: must say omitting the key gives RS256"
    );
}

#[test]
fn more_than_four_id_token_algs_is_refused_with_count_and_maximum() {
    let msg = rejected_message(&["RS256", "PS256", "ES256", "EdDSA", "RS256"]);
    assert!(msg.contains("idp"), "{msg}");
    assert!(msg.contains("5 entries"), "{msg}");
    assert!(msg.contains("maximum of 4"), "{msg}");
}

#[test]
fn a_permitted_outside_entry_is_refused_with_the_value_and_the_four_permitted() {
    for bad in ["RS384", "ES384", "rs256", "RSA"] {
        let msg = rejected_message(&[bad]);
        assert!(msg.contains(&format!("{bad:?}")), "{msg}: must quote {bad}");
        assert!(msg.contains("RS256, PS256, ES256, EdDSA"), "{msg}");
    }
}

#[test]
fn every_hs_algorithm_is_refused_and_the_reason_is_given() {
    for hs in ["HS256", "HS384", "HS512"] {
        let msg = rejected_message(&[hs]);
        assert!(msg.contains(hs), "{msg}");
        assert!(msg.contains("symmetric"), "{msg}: must say why");
        assert!(msg.contains("algorithm-confusion"), "{msg}: must say why");
        assert!(msg.contains("RS256, PS256, ES256, EdDSA"), "{msg}");
    }
}

#[test]
fn none_is_refused_and_the_reason_is_given() {
    let msg = rejected_message(&["none"]);
    assert!(msg.contains("\"none\""), "{msg}");
    assert!(
        msg.contains("unsigned"),
        "{msg}: must say an unsigned token is never acceptable"
    );
}

#[test]
fn a_duplicate_entry_is_refused_and_named() {
    let msg = rejected_message(&["RS256", "RS256"]);
    assert!(msg.contains("\"RS256\" twice"), "{msg}");
    assert!(msg.contains("set"), "{msg}: must say it is a set");
}

#[test]
fn the_default_applies_when_the_key_is_omitted() {
    let body = r#"
slug = "idp"
display_name = "IdP"
issuer = "https://idp.example.com"
client_id = "client"
"#;
    let provider: FederationProviderConfig = toml::from_str(body).expect("parses without the key");
    assert_eq!(provider.id_token_algs, vec!["RS256".to_string()]);
    let mut c = Config::sample();
    c.federation_providers.push(provider);
    c.validate()
        .expect("omitted key is the valid RS256 default");
}

#[test]
fn a_singleton_rs256_list_is_accepted() {
    config_with_algs(&["RS256"])
        .validate()
        .expect("singleton RS256 is valid");
}

#[test]
fn a_four_element_list_is_accepted() {
    config_with_algs(&["RS256", "PS256", "ES256", "EdDSA"])
        .validate()
        .expect("all four permitted algorithms together are valid");
}

// ── RFC 096-B2 S2a: newly enforced rules, via `FederationTrustPolicy`
// (`Config::validate` wires every one of these up; `federation_policy`'s
// own test module is the exhaustive per-rule suite for each) ───────────

#[test]
fn a_noncanonical_issuer_is_refused_at_load() {
    let mut c = Config::sample();
    let mut provider = a_federation_provider();
    provider.issuer = "https://Idp.example.com".into(); // mixed-case host
    c.federation_providers.push(provider);
    let msg = c
        .validate()
        .expect_err("mixed-case issuer host")
        .to_string();
    assert!(msg.contains("idp"), "{msg}: must name the provider");
    assert!(msg.contains("issuer"), "{msg}");
}

/// RFC 096-B2 S6b: the issuer host rule, wired through the same
/// `Config::validate` path as every other `FederationTrustPolicy` rule --
/// an operator who points `issuer` at an internal IdP by its loopback or
/// `.internal` name learns this at startup, not only when a user tries to
/// sign in.
#[test]
fn an_issuer_host_the_host_rule_refuses_is_refused_at_load() {
    let mut c = Config::sample();
    let mut provider = a_federation_provider();
    provider.issuer = "https://idp.internal".into();
    c.federation_providers.push(provider);
    let msg = c
        .validate()
        .expect_err("an .internal issuer host must refuse to start")
        .to_string();
    assert!(msg.contains("idp"), "{msg}: must name the provider");
    assert!(msg.contains("issuer host rule"), "{msg}");
}

#[test]
fn an_empty_client_id_is_refused_at_load() {
    let mut c = Config::sample();
    let mut provider = a_federation_provider();
    provider.client_id = String::new();
    c.federation_providers.push(provider);
    let msg = c.validate().expect_err("empty client_id").to_string();
    assert!(msg.contains("idp"), "{msg}: must name the provider");
    assert!(msg.contains("client_id"), "{msg}");
}

#[test]
fn scopes_missing_openid_is_refused_at_load() {
    let mut c = Config::sample();
    let mut provider = a_federation_provider();
    provider.scopes = "email profile".into();
    c.federation_providers.push(provider);
    let msg = c.validate().expect_err("scopes without openid").to_string();
    assert!(msg.contains("idp"), "{msg}: must name the provider");
    assert!(msg.contains("scopes"), "{msg}");
}

#[test]
fn an_unknown_provision_mode_is_refused_at_load_not_silently_link_only() {
    let mut c = Config::sample();
    let mut provider = a_federation_provider();
    provider.provision_mode = "provision_on_every_login".into(); // not a real value
    c.federation_providers.push(provider);
    let msg = c
        .validate()
        .expect_err("unknown provision_mode must refuse, not silently become link_only")
        .to_string();
    assert!(msg.contains("idp"), "{msg}: must name the provider");
    assert!(msg.contains("provision_mode"), "{msg}");
}

#[test]
fn an_explicit_origin_set_missing_the_issuers_own_origin_is_refused_at_load() {
    let mut c = Config::sample();
    let mut provider = a_federation_provider();
    // The issuer is https://idp.example.com; this set never names it.
    provider.allowed_origins = vec!["https://other.example.com".into()];
    c.federation_providers.push(provider);
    let msg = c
        .validate()
        .expect_err("an explicit origin set missing the issuer's own origin must refuse")
        .to_string();
    assert!(msg.contains("idp"), "{msg}: must name the provider");
    assert!(msg.contains("issuer"), "{msg}");
}

/// S5b review: a slug is a URL path segment, so it is held to what the
/// configuration reference documents: lowercase alphanumeric with optional
/// hyphens. The login page's button links to it.
#[test]
fn a_slug_that_is_not_url_safe_is_refused_at_load() {
    for bad in [
        "",
        "has space",
        "a/b",
        "q?x",
        "dot.dot",
        "Google",
        "under_score",
        &"x".repeat(65),
    ] {
        let mut c = Config::sample();
        let mut provider = a_federation_provider();
        provider.slug = bad.to_string();
        c.federation_providers.push(provider);
        let msg = c.validate().expect_err(bad).to_string();
        assert!(msg.contains("slug"), "{bad:?}: {msg}");
    }
    for good in ["google", "entra-id", "idp2", "x"] {
        let mut c = Config::sample();
        let mut provider = a_federation_provider();
        provider.slug = good.to_string();
        c.federation_providers.push(provider);
        assert!(c.validate().is_ok(), "{good:?} must be accepted");
    }
}

/// S5b review: two blocks may not share a slug; the second would fail to
/// be created at startup, with nothing saying why.
#[test]
fn a_slug_used_by_two_blocks_is_refused_at_load() {
    let mut c = Config::sample();
    c.federation_providers.push(a_federation_provider());
    c.federation_providers.push(a_federation_provider());
    let msg = c.validate().expect_err("duplicate slug").to_string();
    assert!(msg.contains("more than one"), "{msg}");
}

// ── RFC 147 §3: a missing config file names the three parts ────────────────

#[test]
fn a_missing_config_file_names_how_to_create_one() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("sui-id.toml");
    let err = Config::load(&path).expect_err("no such file");
    let msg = format!("{err:#}");
    assert!(
        msg.contains(&format!("no configuration found at {}", path.display())),
        "part 1 (what, and its path): {msg}"
    );
    assert!(
        msg.contains("sui-id init") && msg.contains("a local trial"),
        "part 2 (how to make a local trial): {msg}"
    );
    assert!(
        msg.contains("sui-id init --production") && msg.contains("a production template"),
        "part 2 (how to make a production template): {msg}"
    );
    assert!(
        msg.contains("docs/src/reference/configuration.md"),
        "part 3 (the reference): {msg}"
    );
    assert!(
        msg.contains(env!("CARGO_PKG_VERSION")),
        "the reference URL must name this binary's own version: {msg}"
    );
    assert!(
        !msg.contains("os error"),
        "the bare OS error must be gone: {msg}"
    );
}

/// A file that exists but cannot be read, or does not parse, keeps its
/// own message — a different problem from "does not exist".
#[test]
fn a_config_file_that_fails_to_parse_keeps_its_own_message() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("sui-id.toml");
    std::fs::write(&path, "not valid toml === [[[").expect("write");
    let err = Config::load(&path).expect_err("malformed");
    let msg = format!("{err:#}");
    assert!(msg.contains("failed to parse config"), "{msg}");
    assert!(
        !msg.contains("Create one to start from"),
        "the not-found guidance must not appear for a parse failure: {msg}"
    );
}

// ── RFC 005 P2: a user_source's TLS and anonymous-bind checks ──────────────

fn a_ldap_user_source() -> UserSourceConfig {
    UserSourceConfig {
        kind: "ldap".into(),
        slug: "corp".into(),
        url: "ldaps://ldap.example.test:636".into(),
        bind_dn: "cn=svc,dc=example,dc=test".into(),
        bind_password_env: "SUI_ID_TEST_LDAP_BIND_PASSWORD".into(),
        user_search_base: "dc=example,dc=test".into(),
        user_search_filter: "(uid={username})".into(),
        stable_id_attribute: "entryUUID".into(),
        display_name_attribute: None,
        email_attribute: None,
        connect_timeout_secs: 5,
        search_timeout_secs: 10,
    }
}

#[test]
fn a_cleartext_ldap_url_is_refused_before_touching_the_environment() {
    let mut cfg = a_ldap_user_source();
    cfg.url = "ldap://ldap.example.test:389".into();
    let err = cfg
        .validate_and_resolve_password()
        .expect_err("cleartext must be refused");
    assert!(format!("{err:#}").contains("ldaps://"), "{err:#}");
}

#[test]
fn an_empty_bind_dn_is_refused_before_touching_the_environment() {
    let mut cfg = a_ldap_user_source();
    cfg.bind_dn = String::new();
    let err = cfg
        .validate_and_resolve_password()
        .expect_err("anonymous bind must be refused");
    assert!(format!("{err:#}").contains("anonymous bind"), "{err:#}");
}

// ── RFC 147 §4: the production template names every key the sample does ───

fn collect_toml_keys(value: &toml::Value, out: &mut std::collections::BTreeSet<String>) {
    if let toml::Value::Table(t) = value {
        for (k, v) in t {
            out.insert(k.clone());
            collect_toml_keys(v, out);
        }
    }
}

#[test]
fn the_example_template_names_every_key_the_sample_serializes() {
    let sample_toml =
        toml::to_string_pretty(&Config::sample()).expect("serialize the sample config");
    let sample_value: toml::Value = toml::from_str(&sample_toml).expect("parse the sample");
    let mut keys = std::collections::BTreeSet::new();
    collect_toml_keys(&sample_value, &mut keys);

    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    // The workspace root, two levels up from this crate's own manifest.
    let template_path = std::path::Path::new(manifest_dir).join("sui-id.example.toml");
    let template = std::fs::read_to_string(&template_path)
        .with_context(|| template_path.display().to_string())
        .expect("read sui-id.example.toml");

    let lines: Vec<&str> = template.lines().map(str::trim_start).collect();
    let mut missing = vec![];
    for key in &keys {
        // A scalar/array key (`key = …`), a table header (`[key]`), or
        // an array-of-tables header (`[[key]]`) -- each either set or
        // commented (`#key = …`, this file's own convention, no space
        // after `#`). Matched at the start of a line, never as a bare
        // substring: an indented worked example inside some other
        // key's own comment block (`#   trusted_proxies = [...]`, two
        // of which already sit right above the real key) repeats
        // `trusted_proxies = ` verbatim -- a plain `contains` would
        // keep calling the key present after its one real line was
        // deleted, as long as its own examples stayed.
        let needles = [
            format!("{key} ="),
            format!("#{key} ="),
            format!("[{key}]"),
            format!("#[{key}]"),
            format!("[[{key}]]"),
            format!("#[[{key}]]"),
        ];
        let present = lines.iter().any(|line| {
            needles
                .iter()
                .any(|needle| line.starts_with(needle.as_str()))
        });
        if !present {
            missing.push(key.clone());
        }
    }
    assert!(
        missing.is_empty(),
        "sui-id.example.toml is missing these keys (set or commented): {missing:?}"
    );

    // The template must still parse once its comments are stripped of
    // nothing -- i.e. it is valid TOML as shipped, same check RFC 147
    // §4 names, confirming the file itself (not just its key names)
    // still works as a config.
    let cfg: Config =
        toml::from_str(&template).expect("sui-id.example.toml must parse as a Config");
    cfg.validate()
        .expect("the template's own values must validate");
}

// RFC 006: `ServerConfig::metrics_placement` is the
// one function that decides where `/metrics` is served. One test per
// placement it can return, plus every way two addresses can overlap.

#[test]
fn disabled_is_off_whatever_the_address_is() {
    for addr in ["", "garbage", "127.0.0.1:9090"] {
        let mut c = Config::sample();
        c.server.metrics_enabled = false;
        c.server.metrics_listen_addr = addr.into();
        assert_eq!(
            c.server.metrics_placement().expect("disabled never errors"),
            MetricsPlacement::Off,
            "addr={addr:?}"
        );
        c.validate()
            .expect("a disabled, unused address must not block load");
    }
}

#[test]
fn enabled_with_an_empty_address_is_the_main_listener() {
    let mut c = Config::sample();
    c.server.metrics_enabled = true;
    c.server.metrics_listen_addr = "".into();
    assert_eq!(
        c.server
            .metrics_placement()
            .expect("empty address is valid"),
        MetricsPlacement::MainListener
    );
}

#[test]
fn enabled_with_a_distinct_address_is_its_own_listener() {
    let mut c = Config::sample();
    c.server.metrics_enabled = true;
    c.server.metrics_listen_addr = "127.0.0.1:9090".into();
    assert_eq!(
        c.server
            .metrics_placement()
            .expect("a distinct address is valid"),
        MetricsPlacement::OwnListener("127.0.0.1:9090".parse().unwrap())
    );
}

#[test]
fn enabled_with_an_ipv6_address_is_its_own_listener() {
    let mut c = Config::sample();
    c.server.metrics_enabled = true;
    c.server.metrics_listen_addr = "[::1]:9090".into();
    assert_eq!(
        c.server
            .metrics_placement()
            .expect("an ipv6 address is valid"),
        MetricsPlacement::OwnListener("[::1]:9090".parse().unwrap())
    );
}

#[test]
fn a_hostname_is_refused_not_only_an_ip() {
    let mut c = Config::sample();
    c.server.metrics_enabled = true;
    for bad in ["localhost:18812", "127.0.0.1", " "] {
        c.server.metrics_listen_addr = bad.into();
        let msg = c.server.metrics_placement().expect_err(bad).to_string();
        assert!(
            msg.contains("server.metrics_listen_addr must be an IP address and a port"),
            "{bad:?}: {msg}"
        );
        assert!(msg.contains(&format!("{bad:?}")), "{bad:?}: {msg}");
    }
}

#[test]
fn the_same_address_as_the_main_listener_overlaps() {
    let mut c = Config::sample();
    c.server.metrics_enabled = true;
    c.server.metrics_listen_addr = c.server.listen_addr.clone();
    let msg = c
        .server
        .metrics_placement()
        .expect_err("identical address must overlap")
        .to_string();
    assert!(msg.contains("overlaps server.listen_addr"), "{msg}");
}

#[test]
fn the_same_port_on_an_unspecified_main_address_overlaps() {
    let mut c = Config::sample();
    c.server.metrics_enabled = true;
    c.server.listen_addr = "0.0.0.0:8801".into();
    c.server.metrics_listen_addr = "127.0.0.1:8801".into();
    assert!(
        c.server
            .metrics_placement()
            .expect_err("0.0.0.0 is unspecified; same port overlaps")
            .to_string()
            .contains("overlaps")
    );

    let mut c = Config::sample();
    c.server.metrics_enabled = true;
    c.server.listen_addr = "[::]:8801".into();
    c.server.metrics_listen_addr = "[::1]:8801".into();
    assert!(
        c.server
            .metrics_placement()
            .expect_err("[::] is unspecified; same port overlaps")
            .to_string()
            .contains("overlaps")
    );
}

/// The sibling of `the_same_port_on_an_unspecified_main_address_overlaps`,
/// isolating `m.is_unspecified()` (the *metrics* address) on its own: the
/// main address here is specific, not unspecified, so only this half of
/// the overlap check's `||` can be what fires.
#[test]
fn the_same_port_on_an_unspecified_metrics_address_overlaps() {
    let mut c = Config::sample();
    c.server.metrics_enabled = true;
    c.server.listen_addr = "127.0.0.1:8801".into();
    c.server.metrics_listen_addr = "0.0.0.0:8801".into();
    assert!(
        c.server
            .metrics_placement()
            .expect_err("0.0.0.0 is unspecified; same port overlaps")
            .to_string()
            .contains("overlaps")
    );

    let mut c = Config::sample();
    c.server.metrics_enabled = true;
    c.server.listen_addr = "[::1]:8801".into();
    c.server.metrics_listen_addr = "[::]:8801".into();
    assert!(
        c.server
            .metrics_placement()
            .expect_err("[::] is unspecified; same port overlaps")
            .to_string()
            .contains("overlaps")
    );
}

#[test]
fn an_ipv4_mapped_ipv6_address_overlaps_its_ipv4_form() {
    let mut c = Config::sample();
    c.server.metrics_enabled = true;
    c.server.listen_addr = "127.0.0.1:8801".into();
    c.server.metrics_listen_addr = "[::ffff:127.0.0.1]:8801".into();
    let msg = c
        .server
        .metrics_placement()
        .expect_err("an IPv4-mapped IPv6 address canonicalises to the same IP")
        .to_string();
    assert!(msg.contains("overlaps"), "{msg}");
}

#[test]
fn port_zero_never_overlaps() {
    // metrics.port() != 0 guards the overlap check: a request for an
    // ephemeral port is never flagged as an overlap, even against a main
    // listener whose own port happens to be 0 too, on the same IP (without
    // the guard, 0 == 0 and the IPs match, so this would wrongly overlap).
    let mut c = Config::sample();
    c.server.metrics_enabled = true;
    c.server.listen_addr = "127.0.0.1:0".into();
    c.server.metrics_listen_addr = "127.0.0.1:0".into();
    assert_eq!(
        c.server.metrics_placement().expect("port 0 never overlaps"),
        MetricsPlacement::OwnListener("127.0.0.1:0".parse().unwrap())
    );

    let mut c = Config::sample();
    c.server.metrics_enabled = true;
    c.server.metrics_listen_addr = "127.0.0.1:0".into();
    assert_eq!(
        c.server
            .metrics_placement()
            .expect("port 0 never overlaps the main listener's real port either"),
        MetricsPlacement::OwnListener("127.0.0.1:0".parse().unwrap())
    );
}

#[test]
fn a_different_port_on_the_same_ip_does_not_overlap() {
    let mut c = Config::sample();
    c.server.metrics_enabled = true;
    c.server.metrics_listen_addr = "127.0.0.1:9090".into();
    assert_eq!(
        c.server
            .metrics_placement()
            .expect("distinct ports do not overlap"),
        MetricsPlacement::OwnListener("127.0.0.1:9090".parse().unwrap())
    );
}

#[test]
fn an_unused_malformed_address_does_not_stop_an_upgrade() {
    let mut c = Config::sample();
    c.server.metrics_enabled = false;
    c.server.metrics_listen_addr = "not-an-address".into();
    c.validate()
        .expect("metrics_enabled = false must not validate the unused address");
}

#[test]
fn a_malformed_address_stops_load_when_enabled() {
    let mut c = Config::sample();
    c.server.metrics_enabled = true;
    c.server.metrics_listen_addr = "not-an-address".into();
    assert!(c.validate().is_err());
}
