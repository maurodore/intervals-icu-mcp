//! Outbound HTTP policy shared by REST, the Connector, OAuth and JWKS.

use std::env;

use anyhow::{Context, Result, anyhow, ensure};
use axum::http::Uri;
use reqwest::{Client, ClientBuilder, NoProxy, Proxy, Url, redirect::Policy, retry};

const INVALID: &str = "Invalid INTERVALS_PROXY: use system, direct or an HTTP(S) proxy URL";

pub(crate) fn builder() -> Result<ClientBuilder> {
    // Unit tests replace HTTPS origins with loopback HTTP fixtures. Never send
    // those requests or their synthetic credentials to an inherited proxy.
    let client = if cfg!(test) {
        Client::builder().no_proxy()
    } else {
        from_env()?
    };
    Ok(client.redirect(Policy::none()).retry(retry::never()))
}

fn from_env() -> Result<ClientBuilder> {
    let client = Client::builder().https_only(true);
    match env::var("INTERVALS_PROXY").as_deref() {
        Ok("system") | Err(env::VarError::NotPresent) => Ok(client),
        Ok("direct") => Ok(client.no_proxy()),
        Ok(value) => Ok(client.proxy(explicit_proxy(value)?.no_proxy(NoProxy::from_env()))),
        Err(_) => Err(anyhow!(INVALID)),
    }
}

// Validate the authority before URL normalization can discard paths or repair
// missing hosts. Never include proxy credentials or a parser error in diagnostics.
fn explicit_proxy(value: &str) -> Result<Proxy> {
    let (scheme, authority) = value.split_once("://").context(INVALID)?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    ensure!(
        (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
            && !authority.contains(['/', '\\', '?', '#'])
            && !value.contains(char::is_whitespace),
        INVALID
    );
    let url = Url::parse(value).map_err(|_| anyhow!(INVALID))?;
    // hyper-util reparses the normalized URL as an HTTP URI. If parsing fails,
    // its proxy matcher silently selects a direct connection instead.
    ensure!(
        url.port() != Some(0) && url.path() == "/" && url.as_str().parse::<Uri>().is_ok(),
        INVALID
    );
    Proxy::https(url).map_err(|_| anyhow!(INVALID))
}

#[cfg(test)]
mod tests {
    use std::{env, net::SocketAddr, process::Stdio, time::Duration};
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, BufReader},
        net::{TcpListener, TcpStream},
        process::Command,
        time::timeout,
    };

    #[test]
    fn explicit_proxy_accepts_only_http_origins_and_redacts_errors() {
        for valid in [
            "http://proxy.invalid:8080",
            "https://user:pass@proxy.invalid/",
            "HTTPS://user:p%40ss@proxy.invalid:443",
            "http://[::1]:8080",
        ] {
            assert!(super::explicit_proxy(valid).is_ok());
        }
        for invalid in [
            "",
            "custom",
            "socks5://proxy.invalid:1080",
            "http://",
            "http:///proxy.invalid",
            "http://${PROXY_HOST}:8080",
            "http://{proxy}.invalid:8080",
            "http://pro\"xy.invalid:8080",
            "http://pro`xy.invalid:8080",
            "http:foo://bar",
            "http:foo?arg://bar",
            "http://proxy.invalid:0",
            "http://proxy.invalid/path",
            "http://proxy.invalid/..",
            "https://proxy.invalid/?private",
            "https://proxy.invalid#private",
            "http://user:private@proxy.invalid:bad",
        ] {
            let error = super::explicit_proxy(invalid).expect_err("accepted invalid proxy");
            assert_eq!(error.to_string(), super::INVALID);
            assert!(error.source().is_none());
        }
    }

    async fn assert_tunnel(socket: TcpStream, target: SocketAddr, authenticated: bool) {
        let mut lines = BufReader::new(socket).lines();
        let request = lines.next_line().await.unwrap().unwrap();
        assert_eq!(request, format!("CONNECT {target} HTTP/1.1"));
        let mut proxy_auth = None;
        loop {
            let line = lines.next_line().await.unwrap().unwrap();
            if line.is_empty() {
                break;
            }
            assert!(!line.contains("synthetic-grant"));
            let (name, value) = line.split_once(':').unwrap();
            assert!(!name.eq_ignore_ascii_case("authorization"));
            if name.eq_ignore_ascii_case("proxy-authorization") {
                proxy_auth = Some(value.trim().to_owned());
            }
        }
        assert_eq!(
            proxy_auth.as_deref(),
            authenticated.then_some("Basic dXNlcjpwYXNz")
        );
    }

    // Run each policy in a fresh process. Changing proxy variables in the parent
    // would race every other HTTP test. Both possible destinations are loopback.
    #[tokio::test]
    async fn proxy_routing() {
        const PORT: &str = "INTERVALS_TEST_ORIGIN_PORT";
        if let Ok(port) = env::var(PORT) {
            let port = port.parse::<u16>().unwrap();
            let client = super::from_env().unwrap().build().unwrap();
            // Neither fixture completes TLS; we only inspect the initial connection.
            let _ = client
                .get(format!("https://127.0.0.1:{port}/private"))
                .bearer_auth("synthetic-grant")
                .send()
                .await;
            return;
        }

        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = origin.local_addr().unwrap();
        let url = format!("http://{}", proxy.local_addr().unwrap());
        let authenticated = format!("http://user:pass@{}", proxy.local_addr().unwrap());
        for (policy, bypass, proxied) in [
            (None, false, true),
            (Some("system"), false, true),
            (Some("system"), true, false),
            (Some("direct"), false, false),
            (Some(url.as_str()), false, true),
            (Some(url.as_str()), true, false),
            (Some(authenticated.as_str()), false, true),
        ] {
            let exceptions = if bypass {
                "127.0.0.1"
            } else {
                "unused.invalid"
            };
            let mut command = Command::new(env::current_exe().unwrap());
            command
                .args(["--exact", "outbound::tests::proxy_routing"])
                .env_clear()
                .stdout(Stdio::null())
                .env(PORT, target.port().to_string())
                .env("HTTPS_PROXY", &url)
                .env("ALL_PROXY", format!("http://{target}"))
                .env("NO_PROXY", exceptions)
                .kill_on_drop(true);
            #[cfg(windows)]
            command.env("SystemRoot", env::var_os("SystemRoot").unwrap());
            if let Some(value) = policy {
                command.env("INTERVALS_PROXY", value);
                // Point the ambient proxy at the wrong listener to verify precedence.
                if value.starts_with("http://") {
                    command.env("HTTPS_PROXY", format!("http://{target}"));
                }
            }
            let mut child = command.spawn().unwrap();
            timeout(Duration::from_secs(10), async {
                tokio::select! {
                    Ok((socket, _)) = proxy.accept() => {
                        assert!(proxied, "unexpected proxy: {policy:?}, bypass={bypass}");
                        assert_tunnel(socket, target, policy == Some(authenticated.as_str())).await;
                    }
                    Ok((mut socket, _)) = origin.accept() => {
                        assert!(!proxied, "unexpected direct connection: {policy:?}");
                        assert_eq!(socket.read_u8().await.unwrap(), 0x16, "expected TLS, not CONNECT");
                    }
                    status = child.wait() => panic!("no connection: {status:?}"),
                }
                assert!(child.wait().await.unwrap().success());
            }).await.unwrap();
        }
    }
}
