use super::{escape_filter_value, is_unauthenticated_bind};

#[test]
fn plain_username_passes_through() {
    assert_eq!(escape_filter_value("alice"), "alice");
}

#[test]
fn metacharacters_are_escaped() {
    // RFC 4515 §3: special characters must be percent-escaped as \XX
    assert_eq!(escape_filter_value("a*(b)c\\d"), "a\\2a\\28b\\29c\\5cd");
}

#[test]
fn nul_byte_is_escaped() {
    assert_eq!(escape_filter_value("a\0b"), "a\\00b");
}

#[test]
fn an_empty_password_is_an_unauthenticated_bind() {
    // RFC 4513 §5.1.2: a non-empty name with an empty password. `user_bind`
    // refuses to send one -- no live connection needed to check the rule
    // itself.
    assert!(is_unauthenticated_bind(""));
}

#[test]
fn a_non_empty_password_is_not_an_unauthenticated_bind() {
    assert!(!is_unauthenticated_bind("s3cret"));
}

#[test]
fn injection_attempt_is_neutered() {
    // A classic LDAP injection: closing the filter and adding an OR clause.
    let malicious = "alice)(|(objectClass=*)";
    let escaped = escape_filter_value(malicious);
    // The ( ) * characters must all be escaped.
    assert!(!escaped.contains('('));
    assert!(!escaped.contains(')'));
    assert!(!escaped.contains('*'));
    // Reconstruct with the filter template to confirm it is safe.
    let filter = format!("(uid={})", escaped);
    assert_eq!(filter, "(uid=alice\\29\\28|\\28objectClass=\\2a\\29)");
}

/// A one-shot, plain-TCP (no TLS) stand-in LDAP server, driven directly
/// against `authenticate_on`/`authenticate_stable_id_on` -- bypassing
/// `require_ldaps`/`connect`'s TLS requirement, which a plain loopback
/// socket cannot satisfy. Exists to prove `search_timeout_secs` bounds a
/// whole search, not just the gap between replies.
#[allow(clippy::expect_used)]
mod directory_stand_in {
    use super::super::*;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[derive(Clone, Copy)]
    enum Reply {
        /// Accepts the connection and answers nothing, ever.
        Silent,
        /// Answers every bind; a search gets an empty result (a miss).
        Miss,
        /// Answers every bind; a search never finishes -- one entry every
        /// 300ms, forever, with no final `SearchResultDone`.
        Drip,
        /// Like `Miss`, except only the first bind (the service bind) is
        /// answered; every bind after that -- the decoy or user bind that
        /// follows the search -- gets no answer.
        MissWithSilentUserBind,
        /// The search finds one entry (unlike `Miss`), and the second bind
        /// -- the user bind against that entry's own dn, not a decoy's --
        /// is answered `invalidCredentials` (rc 49), not success.
        HitThenWrongPassword,
    }

    fn cfg() -> LdapUserSourceConfig {
        LdapUserSourceConfig {
            slug: "stand-in".into(),
            url: "ldaps://stand-in".into(),
            bind_dn: "cn=service".into(),
            bind_password: "service-password".into(),
            user_search_base: "dc=example,dc=test".into(),
            user_search_filter: "(uid={username})".into(),
            stable_id_attribute: "entryUUID".into(),
            display_name_attribute: None,
            email_attribute: None,
            connect_timeout_secs: 5,
            search_timeout_secs: 1,
        }
    }

    // LDAP application tags (RFC 4511 §4.2, §4.5.1): bind/search request
    // and response, enough of each to identify and answer them.
    const BIND_REQUEST: u8 = 0x60;
    const SEARCH_REQUEST: u8 = 0x63;

    fn bind_response(message_id: u8, result_code: u8) -> Vec<u8> {
        // LDAPMessage { messageID, BindResponse { resultCode,
        // matchedDN: "", diagnosticMessage: "" } }
        vec![
            0x30,
            0x0c,
            2,
            1,
            message_id,
            0x61,
            7,
            0x0a,
            1,
            result_code,
            4,
            0,
            4,
            0,
        ]
    }

    fn search_result_done(message_id: u8) -> Vec<u8> {
        // Same shape as `bind_response`, tagged as SearchResultDone/success.
        vec![
            0x30, 0x0c, 2, 1, message_id, 0x65, 7, 0x0a, 1, 0, 4, 0, 4, 0,
        ]
    }

    fn search_result_entry(message_id: u8) -> Vec<u8> {
        // LDAPMessage { messageID, SearchResultEntry { objectName: "cn=x",
        // attributes: [] } } -- a dummy entry; `Drip` never follows it with
        // a `SearchResultDone`, so it is never actually parsed as a result.
        vec![
            0x30, 0x0d, 2, 1, message_id, 0x64, 8, 4, 4, b'c', b'n', b'=', b'x', 0x30, 0,
        ]
    }

    /// Starts the stand-in and returns a connection to it, plus the tag
    /// byte of every request it has received so far (shared, so a test
    /// can inspect it after the exchange).
    async fn start(reply: Reply) -> (Ldap, Arc<Mutex<Vec<u8>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a loopback port");
        let port = listener.local_addr().expect("local addr").port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_in_task = seen.clone();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 4096];
            let mut binds_seen = 0u32;
            loop {
                let n = match socket.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => n,
                };
                // Enough of an LDAPMessage header to read the message id
                // (byte 4) and the operation's tag (byte 5).
                assert!(n > 5, "request too short to be an LDAPMessage");
                let (message_id, tag) = (buf[4], buf[5]);
                seen_in_task.lock().expect("lock").push(tag);
                if matches!(reply, Reply::Silent) {
                    continue;
                }
                match tag {
                    BIND_REQUEST => {
                        binds_seen += 1;
                        if matches!(reply, Reply::MissWithSilentUserBind) && binds_seen > 1 {
                            continue;
                        }
                        let rc = if matches!(reply, Reply::HitThenWrongPassword) && binds_seen == 2
                        {
                            49 // invalidCredentials: the user bind against the found entry.
                        } else {
                            0
                        };
                        if socket
                            .write_all(&bind_response(message_id, rc))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    SEARCH_REQUEST if matches!(reply, Reply::Drip) => loop {
                        if socket
                            .write_all(&search_result_entry(message_id))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(300)).await;
                    },
                    SEARCH_REQUEST if matches!(reply, Reply::HitThenWrongPassword) => {
                        if socket
                            .write_all(&search_result_entry(message_id))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        if socket
                            .write_all(&search_result_done(message_id))
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                    SEARCH_REQUEST
                        if socket
                            .write_all(&search_result_done(message_id))
                            .await
                            .is_err() =>
                    {
                        return;
                    }
                    _ => {}
                }
            }
        });
        let (conn, ldap) = ldap3::LdapConnAsync::new(&format!("ldap://127.0.0.1:{port}"))
            .await
            .expect("connect to the stand-in");
        ldap3::drive!(conn);
        (ldap, seen)
    }

    /// An outer bound on the whole test, so a regression hangs the test
    /// runner's own timeout rather than the test suite.
    async fn authenticate_bounded(
        src: &LdapUserSource,
        ldap: Ldap,
        password: &str,
    ) -> Result<Option<ExternalUserRecord>, UserSourceError> {
        tokio::time::timeout(
            Duration::from_secs(8),
            src.authenticate_on(ldap, "bob", password),
        )
        .await
        .expect("must not hang -- the test's own outer bound")
    }

    // Never answers even the service bind, so this is bounded by
    // `with_search_timeout` on that bind --
    // `a_directory_that_never_stops_sending_entries_is_also_refused_within_the_timeout`
    // below is what exercises `first_entry`'s own whole-search bound.
    #[tokio::test]
    async fn a_silent_directory_is_refused_within_the_timeout() {
        let (ldap, _seen) = start(Reply::Silent).await;
        let src = LdapUserSource::new(cfg());
        let started = Instant::now();
        let result = authenticate_bounded(&src, ldap, "x").await;
        assert!(
            matches!(result, Err(UserSourceError::Transport(_))),
            "{result:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "took {:?}, not bounded by search_timeout_secs",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn a_directory_that_never_stops_sending_entries_is_also_refused_within_the_timeout() {
        let (ldap, _seen) = start(Reply::Drip).await;
        let src = LdapUserSource::new(cfg());
        let started = Instant::now();
        let result = authenticate_bounded(&src, ldap, "x").await;
        assert!(
            matches!(result, Err(UserSourceError::Transport(_))),
            "{result:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "took {:?} -- a per-reply timeout alone never trips on a \
             directory that keeps sending entries",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn a_user_bind_that_never_answers_is_also_refused_within_the_timeout() {
        let (ldap, seen) = start(Reply::MissWithSilentUserBind).await;
        let src = LdapUserSource::new(cfg());
        let started = Instant::now();
        let result = authenticate_bounded(&src, ldap, "x").await;
        assert!(
            matches!(result, Err(UserSourceError::Transport(_))),
            "{result:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "took {:?}, not bounded by with_search_timeout on the decoy bind",
            started.elapsed()
        );
        assert_eq!(
            *seen.lock().expect("lock"),
            vec![BIND_REQUEST, SEARCH_REQUEST, BIND_REQUEST],
            "must reach the stalled decoy bind, not stop earlier"
        );
    }

    #[tokio::test]
    async fn a_miss_sends_a_service_bind_a_search_and_a_decoy_bind() {
        let (ldap, seen) = start(Reply::Miss).await;
        let src = LdapUserSource::new(cfg());
        let result = src.authenticate_on(ldap, "bob", "x").await;
        assert!(matches!(result, Ok(None)), "{result:?}");
        assert_eq!(
            *seen.lock().expect("lock"),
            vec![BIND_REQUEST, SEARCH_REQUEST, BIND_REQUEST],
            "service bind, search, decoy bind"
        );
    }

    #[tokio::test]
    async fn an_empty_password_sends_no_decoy_bind() {
        let (ldap, seen) = start(Reply::Miss).await;
        let src = LdapUserSource::new(cfg());
        let result = src.authenticate_on(ldap, "bob", "").await;
        assert!(matches!(result, Ok(None)), "{result:?}");
        assert_eq!(
            *seen.lock().expect("lock"),
            vec![BIND_REQUEST, SEARCH_REQUEST],
            "user_bind must refuse the empty password before sending anything"
        );
    }

    // `cfg()`'s `stable_id_attribute` is not "dn", and this id does not
    // parse as a DN under `user_search_base`, so only one search runs
    // (`by_attribute`'s); the `dn_is_under_base` branch never fires.
    const A_STABLE_ID: &str = "not-a-dn-shaped-id";

    #[tokio::test]
    async fn a_stable_id_miss_sends_a_service_bind_a_search_and_a_decoy_bind() {
        let (ldap, seen) = start(Reply::Miss).await;
        let src = LdapUserSource::new(cfg());
        let result = src.authenticate_stable_id_on(ldap, A_STABLE_ID, "x").await;
        assert!(matches!(result, Ok(None)), "{result:?}");
        assert_eq!(
            *seen.lock().expect("lock"),
            vec![BIND_REQUEST, SEARCH_REQUEST, BIND_REQUEST],
            "service bind, search, decoy bind"
        );
    }

    #[tokio::test]
    async fn a_stable_id_empty_password_sends_no_decoy_bind() {
        let (ldap, seen) = start(Reply::Miss).await;
        let src = LdapUserSource::new(cfg());
        let result = src.authenticate_stable_id_on(ldap, A_STABLE_ID, "").await;
        assert!(matches!(result, Ok(None)), "{result:?}");
        assert_eq!(
            *seen.lock().expect("lock"),
            vec![BIND_REQUEST, SEARCH_REQUEST],
            "user_bind must refuse the empty password before sending anything"
        );
    }

    #[tokio::test]
    async fn a_found_entrys_wrong_password_bind_reads_the_same_as_a_miss() {
        let (ldap, seen) = start(Reply::HitThenWrongPassword).await;
        let src = LdapUserSource::new(cfg());
        let result = src.authenticate_on(ldap, "bob", "wrong").await;
        assert!(matches!(result, Ok(None)), "{result:?}");
        assert_eq!(
            *seen.lock().expect("lock"),
            vec![BIND_REQUEST, SEARCH_REQUEST, BIND_REQUEST],
            "service bind, search (a hit this time), and the user bind against \
             the found entry's own dn -- answered rc 49 (invalidCredentials), \
             read by user_bind as `false` the same as any other non-zero rc"
        );
    }
}
