//! A small, strict reader for the URLs the protocol handles: the relay's base
//! URL, the URL a workstation dials, and the web form of the pairing link.
//!
//! It reads `scheme://host[:port]` followed by an optional path, query and
//! fragment, and refuses everything it is not sure about. It is not a general
//! URL parser: the point is that every implementation can apply the same few
//! rules and get the same answer.

/// Why a URL was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UrlError {
    /// The scheme is missing or not one the caller allows.
    Scheme,
    /// A character that is not printable ASCII, or one of the characters a
    /// URL may not hold.
    Characters,
    /// A user name or password before the host.
    UserInfo,
    /// The host is missing or is not a DNS name, an IPv4 address or a
    /// bracketed IPv6 address.
    Host,
    /// The port is not a number from 1 to 65535.
    Port,
}

/// A URL split into the parts the protocol uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Url<'a> {
    /// The scheme, as written. Schemes are matched in lower case only.
    pub scheme: &'a str,
    /// The host in lower case. An IPv6 address keeps its square brackets.
    pub host: String,
    /// The port, when the URL names one.
    pub port: Option<u16>,
    /// Everything after the host and port, up to the first `?` or `#`.
    pub path: &'a str,
    /// True when a `?` follows the path.
    pub has_query: bool,
    /// True when a `#` follows.
    pub has_fragment: bool,
    /// True when the host is `localhost`, an address in `127.0.0.0/8`, or the
    /// IPv6 loopback address.
    pub loopback: bool,
}

impl Url<'_> {
    /// The default port of the scheme: 443 for `https` and `wss`, 80 for
    /// `http` and `ws`.
    pub fn default_port(&self) -> u16 {
        match self.scheme {
            "https" | "wss" => 443,
            _ => 80,
        }
    }
}

/// Characters that are printable ASCII and still never appear raw in a URL.
const FORBIDDEN: &[u8] = b"\"<>\\^`{|}";

/// Reads a URL whose scheme is one of `schemes`.
pub(crate) fn parse<'a>(text: &'a str, schemes: &[&str]) -> Result<Url<'a>, UrlError> {
    let (scheme, rest) = text.split_once("://").ok_or(UrlError::Scheme)?;
    if !schemes.contains(&scheme) {
        return Err(UrlError::Scheme);
    }
    if !text.bytes().all(|b| (0x21..=0x7e).contains(&b) && !FORBIDDEN.contains(&b)) {
        return Err(UrlError::Characters);
    }
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, after) = rest.split_at(authority_end);
    if authority.contains('@') {
        return Err(UrlError::UserInfo);
    }
    let (host, port) = split_host_port(authority)?;
    let loopback = check_host(host)?;
    let port = match port {
        None => None,
        Some(digits) => Some(parse_port(digits)?),
    };
    let path_end = after.find(['?', '#']).unwrap_or(after.len());
    let (path, tail) = after.split_at(path_end);
    Ok(Url {
        scheme,
        host: host.to_ascii_lowercase(),
        port,
        path,
        has_query: tail.starts_with('?'),
        has_fragment: tail.contains('#'),
        loopback,
    })
}

/// Splits `host[:port]`. An IPv6 address must be in square brackets.
fn split_host_port(authority: &str) -> Result<(&str, Option<&str>), UrlError> {
    if authority.starts_with('[') {
        let end = authority.find(']').ok_or(UrlError::Host)?;
        let (host, after) = authority.split_at(end + 1);
        return match after.strip_prefix(':') {
            Some(port) => Ok((host, Some(port))),
            None if after.is_empty() => Ok((host, None)),
            None => Err(UrlError::Host),
        };
    }
    match authority.split_once(':') {
        Some((host, port)) => Ok((host, Some(port))),
        None => Ok((authority, None)),
    }
}

fn parse_port(digits: &str) -> Result<u16, UrlError> {
    if digits.is_empty() || digits.len() > 5 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UrlError::Port);
    }
    match digits.parse::<u16>() {
        Ok(port) if port != 0 => Ok(port),
        _ => Err(UrlError::Port),
    }
}

/// Checks a host and says whether it is a loopback host.
fn check_host(host: &str) -> Result<bool, UrlError> {
    if let Some(inner) = host.strip_prefix('[') {
        let inner = inner.strip_suffix(']').ok_or(UrlError::Host)?;
        let address: std::net::Ipv6Addr = inner.parse().map_err(|_| UrlError::Host)?;
        return Ok(address.is_loopback());
    }
    if host.is_empty() || host.len() > 253 {
        return Err(UrlError::Host);
    }
    let mut last = "";
    for label in host.split('.') {
        let ok = !label.is_empty()
            && label.len() <= 63
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-');
        if !ok {
            return Err(UrlError::Host);
        }
        last = label;
    }
    // A name whose last label is a number is an IPv4 address to every URL
    // library, in spellings they do not agree on (`127.1`, `0x7f.0.0.1`).
    // Only the plain form of four decimal numbers is accepted.
    let lower = last.to_ascii_lowercase();
    let numeric = lower.bytes().all(|b| b.is_ascii_digit())
        || lower.strip_prefix("0x").is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()));
    if numeric {
        let address: std::net::Ipv4Addr = host.parse().map_err(|_| UrlError::Host)?;
        return Ok(address.is_loopback());
    }
    Ok(host.eq_ignore_ascii_case("localhost"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HTTP: &[&str] = &["https", "http"];

    #[test]
    fn splits_a_url_into_its_parts() {
        let url = parse("https://Relay.Example:8443/base/path?x=1#frag", HTTP).unwrap();
        assert_eq!(
            (url.scheme, url.host.as_str(), url.port, url.path),
            ("https", "relay.example", Some(8443), "/base/path")
        );
        assert!(url.has_query && url.has_fragment && !url.loopback);
        assert_eq!(url.default_port(), 443);

        let url = parse("http://127.0.0.1:8787", HTTP).unwrap();
        assert_eq!((url.host.as_str(), url.port, url.path), ("127.0.0.1", Some(8787), ""));
        assert!(url.loopback && !url.has_query && !url.has_fragment);
        assert_eq!(url.default_port(), 80);

        let url = parse("http://[::1]:8787/", HTTP).unwrap();
        assert_eq!((url.host.as_str(), url.port, url.path), ("[::1]", Some(8787), "/"));
        assert!(url.loopback);

        let url = parse("https://relay.example#frag", HTTP).unwrap();
        assert!(url.has_fragment && !url.has_query);
    }

    #[test]
    fn loopback_is_localhost_127_slash_8_and_ipv6_one() {
        for host in ["localhost", "LOCALHOST", "127.0.0.1", "127.255.255.254", "[::1]", "[0:0:0:0:0:0:0:1]"] {
            assert!(parse(&format!("http://{host}"), HTTP).unwrap().loopback, "{host}");
        }
        for host in [
            "relay.example",
            "localhost.example",
            "a.localhost",
            "128.0.0.1",
            "10.0.0.1",
            "[::2]",
            "[fe80::1]",
            "0.0.0.0",
        ] {
            assert!(!parse(&format!("http://{host}"), HTTP).unwrap().loopback, "{host}");
        }
    }

    #[test]
    fn refuses_what_it_is_not_sure_about() {
        let cases = [
            ("relay.example", UrlError::Scheme),
            ("ftp://relay.example", UrlError::Scheme),
            ("HTTPS://relay.example", UrlError::Scheme),
            ("https:/relay.example", UrlError::Scheme),
            ("https://", UrlError::Host),
            ("https:///path", UrlError::Host),
            ("https://:443", UrlError::Host),
            ("https://user@relay.example", UrlError::UserInfo),
            ("https://user:pw@relay.example", UrlError::UserInfo),
            ("https://relay.example@other.example", UrlError::UserInfo),
            ("https://relay..example", UrlError::Host),
            ("https://.relay.example", UrlError::Host),
            ("https://relay.example.", UrlError::Host),
            ("https://-relay.example", UrlError::Host),
            ("https://relay_1.example", UrlError::Host),
            ("https://relay.example:", UrlError::Port),
            ("https://relay.example:0", UrlError::Port),
            ("https://relay.example:65536", UrlError::Port),
            ("https://relay.example:80a", UrlError::Port),
            ("https://relay.example:+80", UrlError::Port),
            ("https://[::1", UrlError::Host),
            ("https://[::1]x", UrlError::Host),
            ("https://[not-an-address]", UrlError::Host),
            ("https://[fe80::1%25eth0]", UrlError::Host),
            ("https://::1", UrlError::Host),
            // Spellings of an IPv4 address that URL libraries read differently.
            ("http://127.1", UrlError::Host),
            ("http://0x7f.0.0.1", UrlError::Host),
            ("http://2130706433", UrlError::Host),
            ("http://127.0.0.01", UrlError::Host),
            ("http://999.0.0.1", UrlError::Host),
            ("https://relay.example/a b", UrlError::Characters),
            ("https://relay.example/\u{e9}", UrlError::Characters),
            ("https://relay.example\\@other.example", UrlError::Characters),
            ("https://relay.example/\n", UrlError::Characters),
        ];
        for (text, expected) in cases {
            assert_eq!(parse(text, HTTP), Err(expected), "{text:?}");
        }
    }
}
