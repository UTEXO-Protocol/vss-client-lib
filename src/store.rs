//! [`VssStore`]: the vss-server adapter of [`KvStore`].

use std::num::NonZeroU16;
use std::time::Duration;

use prost::Message;
use secp256k1::SecretKey;
use sha2::{Digest, Sha256};

use crate::http::body_cap;
use crate::proto::*;
use crate::{
    Error, HttpRequest, HttpTransport, KvStore, MAX_BLOB_LEN, MAX_GET_RESPONSE, MAX_KEY_LEN,
    MAX_LIST_KEYS, MAX_LIST_PAGES, MAX_LIST_RESPONSE, MAX_OTHER_RESPONSE, MAX_VERSION, StoreFuture,
    StoredValue, auth_token,
};

/// The timeout of each request.
#[derive(Clone, Copy, Debug)]
pub struct Timeouts {
    pub read: Duration,
    pub write: Duration,
    /// A write gets one more millisecond per this many value bytes. 0 adds nothing.
    pub write_bytes_per_ms: u32,
    pub other: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            read: Duration::from_secs(300),
            write: Duration::from_secs(60),
            write_bytes_per_ms: 64,
            other: Duration::from_secs(60),
        }
    }
}

impl Timeouts {
    /// Give every request `limit`.
    pub fn fixed(limit: Duration) -> Self {
        Self {
            read: limit,
            write: limit,
            write_bytes_per_ms: 0,
            other: limit,
        }
    }
}

/// A [`KvStore`] that keeps `namespace/key` in one vss-server store.
pub struct VssStore<T: HttpTransport> {
    url: String,
    store_id: String,
    secret: SecretKey,
    transport: T,
    timeouts: Timeouts,
    page_size: Option<i32>,
    plain_http: bool,
}

/// Return the object key `namespace/key`, or refuse it.
pub fn vss_key(ns: &str, key: &str) -> Result<String, Error> {
    if ns.is_empty() || ns.contains('/') || key.is_empty() || ns.len() + 1 + key.len() > MAX_KEY_LEN
    {
        return Err(Error::InvalidRequest {
            details: "invalid namespace or key".to_string(),
        });
    }
    Ok(format!("{ns}/{key}"))
}

fn invalid(status: u16, details: impl Into<String>) -> Error {
    Error::InvalidResponse {
        status,
        details: details.into(),
    }
}

fn too_large(details: &str) -> Error {
    Error::TooLarge {
        details: details.to_string(),
    }
}

/// `Ok(None)` is a decoded `NoSuchKey`.
type Reply = Result<Option<Vec<u8>>, Error>;

impl<T: HttpTransport> VssStore<T> {
    pub fn new(server_url: String, store_id: String, secret: SecretKey, transport: T) -> Self {
        Self {
            url: server_url,
            store_id,
            secret,
            transport,
            timeouts: Timeouts::default(),
            page_size: None,
            plain_http: false,
        }
    }

    pub fn with_timeouts(mut self, timeouts: Timeouts) -> Self {
        self.timeouts = timeouts;
        self
    }

    pub fn with_list_page_size(mut self, size: NonZeroU16) -> Self {
        self.page_size = Some(i32::from(size.get()));
        self
    }

    /// Allow plain HTTP to any host. Use it only for a test host.
    pub fn allow_plain_http(mut self) -> Self {
        self.plain_http = true;
        self
    }

    async fn post(&self, endpoint: &str, body: Vec<u8>, timeout: Duration, max: usize) -> Reply {
        let url = format!("{}/{endpoint}", self.url.trim_end_matches('/'));
        let allowed = url::Url::parse(&url).is_ok_and(|u| match u.scheme() {
            "https" => true,
            "http" => {
                // Without "//", fetch resolves the URL against the page URL.
                url.get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
                    && (self.plain_http
                        || match u.host() {
                            Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
                            Some(url::Host::Ipv4(a)) => a.is_loopback(),
                            Some(url::Host::Ipv6(a)) => a.is_loopback(),
                            None => false,
                        })
            }
            _ => false,
        });
        if !allowed {
            // The URL can hold a credential.
            return Err(Error::InvalidRequest {
                details: "server URL is not https and not loopback".into(),
            });
        }
        let authorization = auth_token(&self.secret, self.transport.unix_secs()?);
        let token = authorization.clone();
        let request = HttpRequest {
            url,
            authorization,
            body,
            timeout,
            max_response_len: max,
        };
        let resp = self.transport.post(request).await?;
        let status = resp.status;
        if resp.body.len() > body_cap(status, max) {
            return Err(too_large("response too large"));
        }
        if status == 200 {
            return Ok(Some(resp.body));
        }
        let err = ErrorResponse::decode(&resp.body[..])
            .map_err(|e| invalid(status, format!("HTTP {status}, decode error: {e}")))?;
        // A server message never carries the token out.
        let msg = err.message.replace(&token, "[token]");
        Err(match ErrorCode::from_i32(err.error_code) {
            Some(ErrorCode::NoSuchKeyException) => return Ok(None),
            Some(ErrorCode::ConflictException) => Error::Conflict { details: msg },
            Some(ErrorCode::AuthException) => Error::Auth { details: msg },
            Some(ErrorCode::InvalidRequestException) => Error::InvalidRequest { details: msg },
            Some(ErrorCode::InternalServerException) => Error::Server { details: msg },
            _ => invalid(
                status,
                format!("Unknown error code {}: {msg}", err.error_code),
            ),
        })
    }

    /// Post a write or a remove. Its `200` body must decode as an empty message.
    async fn post_ok(&self, endpoint: &str, body: Vec<u8>, timeout: Duration) -> Result<(), Error> {
        let body = self
            .post(endpoint, body, timeout, MAX_OTHER_RESPONSE)
            .await?
            .ok_or_else(|| invalid(404, "Unknown error code 4"))?;
        decode::<()>(&body)
    }

    /// Read key versions under `prefix`, page by page. Give each page to `take`, and stop when
    /// it returns `Some`.
    async fn scan<R>(
        &self,
        prefix: &str,
        page_size: Option<i32>,
        timeout: Duration,
        mut take: impl FnMut(Vec<KeyValue>) -> Option<R>,
    ) -> Result<Option<R>, Error> {
        let mut count = 0usize;
        let mut page_token = None;
        for _ in 0..MAX_LIST_PAGES {
            let body = ListKeyVersionsRequest {
                store_id: self.store_id.clone(),
                key_prefix: Some(prefix.to_string()),
                page_size,
                page_token,
            }
            .encode_to_vec();
            let body = self
                .post("listKeyVersions", body, timeout, MAX_LIST_RESPONSE)
                .await?
                .ok_or_else(|| invalid(404, "Unknown error code 4"))?;
            // Count before decoding, so a decoded page holds at most MAX_LIST_KEYS entries.
            count += crate::proto::count_list_entries(&body)
                .ok_or_else(|| invalid(200, "Decode response: invalid list page"))?;
            if count > MAX_LIST_KEYS {
                return Err(too_large("store list has too many keys"));
            }
            let page = decode::<ListKeyVersionsResponse>(&body)?;
            if let Some(r) = take(page.key_versions) {
                return Ok(Some(r));
            }
            match page.next_page_token.filter(|t| !t.is_empty()) {
                Some(token) => page_token = Some(token),
                None => return Ok(None),
            }
        }
        Err(too_large("store list has too many pages"))
    }

    fn check_version(version: i64) -> Result<i64, Error> {
        if version < 1 {
            return Err(Error::InvalidRequest {
                details: "invalid expected version".to_string(),
            });
        }
        if version >= MAX_VERSION {
            return Err(Error::InvalidRequest {
                details: "store version overflow".to_string(),
            });
        }
        Ok(version + 1)
    }
}

/// The maximum page size of vss-server.
const VERSION_PAGE_SIZE: i32 = 100;

fn decode<M: Message + Default>(body: &[u8]) -> Result<M, Error> {
    M::decode(body).map_err(|e| invalid(200, format!("Decode response: {e}")))
}

impl<T: HttpTransport> KvStore for VssStore<T> {
    fn read<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
    ) -> StoreFuture<'a, Option<StoredValue>> {
        Box::pin(async move {
            let key = vss_key(namespace, key)?;
            let body = GetObjectRequest {
                store_id: self.store_id.clone(),
                key: key.clone(),
            }
            .encode_to_vec();
            let Some(body) = self
                .post("getObject", body, self.timeouts.read, MAX_GET_RESPONSE)
                .await?
            else {
                return Ok(None);
            };
            match decode::<GetObjectResponse>(&body)?.value {
                Some(kv)
                    if kv.key == key
                        && (1..=MAX_VERSION).contains(&kv.version)
                        && kv.value.len() <= MAX_BLOB_LEN =>
                {
                    Ok(Some(StoredValue {
                        value: kv.value,
                        version: kv.version,
                    }))
                }
                _ => Err(invalid(200, "VSS returned an invalid object")),
            }
        })
    }

    fn write<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        value: Vec<u8>,
        expected_version: Option<i64>,
    ) -> StoreFuture<'a, i64> {
        Box::pin(async move {
            let key = vss_key(namespace, key)?;
            let new = match expected_version {
                Some(v) => Self::check_version(v)?,
                None => 1,
            };
            if value.len() > MAX_BLOB_LEN {
                return Err(too_large(&format!(
                    "value is larger than {MAX_BLOB_LEN} bytes"
                )));
            }
            let len = value.len();
            let body = PutObjectRequest {
                store_id: self.store_id.clone(),
                global_version: None,
                transaction_items: vec![KeyValue {
                    key,
                    version: expected_version.unwrap_or(0),
                    value,
                }],
                delete_items: vec![],
            }
            .encode_to_vec();
            let t = &self.timeouts;
            let timeout = match t.write_bytes_per_ms {
                0 => t.write,
                n => t.write + Duration::from_millis(len.div_ceil(n as usize) as u64),
            };
            self.post_ok("putObjects", body, timeout).await?;
            Ok(new)
        })
    }

    fn remove<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        version: Option<i64>,
    ) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            let key = vss_key(namespace, key)?;
            let other = self.timeouts.other;
            match version {
                Some(v) => {
                    // A removal creates no successor, so MAX_VERSION is valid.
                    if !(1..=MAX_VERSION).contains(&v) {
                        return Err(Error::InvalidRequest {
                            details: "invalid expected version".to_string(),
                        });
                    }
                    let body = PutObjectRequest {
                        store_id: self.store_id.clone(),
                        global_version: None,
                        transaction_items: vec![],
                        delete_items: vec![KeyValue {
                            key,
                            version: v,
                            value: vec![],
                        }],
                    };
                    self.post_ok("putObjects", body.encode_to_vec(), other)
                        .await
                }
                None => {
                    let body = DeleteObjectRequest {
                        store_id: self.store_id.clone(),
                        key_value: Some(KeyValue {
                            key,
                            version: -1,
                            value: vec![],
                        }),
                    };
                    self.post_ok("deleteObject", body.encode_to_vec(), other)
                        .await
                }
            }
        })
    }

    fn list<'a>(&'a self, namespace: &'a str) -> StoreFuture<'a, Vec<String>> {
        Box::pin(async move {
            let prefix = vss_key(namespace, "x")?;
            let prefix = &prefix[..prefix.len() - 1];
            let mut keys = vec![];
            self.scan(prefix, self.page_size, self.timeouts.other, |page| {
                let names = page.iter().filter_map(|kv| kv.key.strip_prefix(prefix));
                keys.extend(names.map(str::to_string));
                None::<()>
            })
            .await?;
            Ok(keys)
        })
    }

    fn version<'a>(&'a self, namespace: &'a str, key: &'a str) -> StoreFuture<'a, Option<i64>> {
        Box::pin(async move {
            let full = vss_key(namespace, key)?;
            // Some servers match a prefix with LIKE, where `\`, `_` and `%` are pattern characters.
            // Others match it literally. No escape is right on both, so read the value.
            let found = if full.contains(['\\', '_', '%']) {
                self.read(namespace, key).await?.map(|v| v.version)
            } else {
                // Servers sort differently. Only a full page can have more entries after it.
                let take = |page: Vec<KeyValue>| {
                    let full_page = page.len() >= VERSION_PAGE_SIZE as usize;
                    match page.into_iter().find(|kv| kv.key == full) {
                        Some(kv) => Some(Some(kv.version)),
                        None if full_page => None,
                        None => Some(None),
                    }
                };
                self.scan(&full, Some(VERSION_PAGE_SIZE), self.timeouts.read, take)
                    .await?
                    .flatten()
            };
            match found {
                Some(v) if !(1..=MAX_VERSION).contains(&v) => {
                    Err(invalid(200, "VSS returned an invalid object"))
                }
                v => Ok(v),
            }
        })
    }
    fn signing_key_digest(&self) -> Option<[u8; 32]> {
        Some(Sha256::digest(self.secret.secret_bytes()).into())
    }
}

impl<T: HttpTransport> Drop for VssStore<T> {
    fn drop(&mut self) {
        self.secret.non_secure_erase();
    }
}
