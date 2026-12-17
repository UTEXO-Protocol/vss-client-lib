//! The HTTP transport that a [`crate::VssStore`] posts through.

use std::time::Duration;

use crate::{Error, StoreFuture};

/// One POST to vss-server.
pub struct HttpRequest {
    pub url: String,
    pub authorization: String,
    pub body: Vec<u8>,
    pub timeout: Duration,
    /// The body of a 200 is cut after this many bytes plus one.
    /// Any other body is cut at the smaller of this and [`crate::MAX_OTHER_RESPONSE`].
    pub max_response_len: usize,
}

/// A status and a body, cut at the request's limit.
pub struct HttpResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Posts a request and gives the time. A transport follows no redirect and never retries.
pub trait HttpTransport {
    /// Post the request. Read the body as a stream and cut it at its limit.
    fn post(&self, request: HttpRequest) -> StoreFuture<'_, HttpResponse>;
    /// Return the current Unix time in seconds.
    fn unix_secs(&self) -> Result<u64, Error>;
}

pub(crate) fn body_cap(status: u16, max: usize) -> usize {
    if status == 200 {
        max
    } else {
        max.min(crate::MAX_OTHER_RESPONSE)
    }
}

/// Browser fetch.
#[cfg(feature = "fetch")]
pub struct FetchTransport;

#[cfg(feature = "fetch")]
impl HttpTransport for FetchTransport {
    fn post(&self, request: HttpRequest) -> StoreFuture<'_, HttpResponse> {
        Box::pin(async move {
            use wasm_bindgen::JsCast;
            let js_err = |e: wasm_bindgen::JsValue| Error::Network {
                details: format!("Read body error: {e:?}"),
            };
            let http_err = |e: gloo_net::Error| Error::Network {
                details: format!("HTTP error: {e}"),
            };
            let ms = u32::try_from(request.timeout.as_millis()).unwrap_or(u32::MAX);
            let signal = web_sys::AbortSignal::timeout_with_u32(ms);
            let resp = gloo_net::http::Request::post(&request.url)
                .header("content-type", "application/octet-stream")
                .header("Authorization", &request.authorization)
                .redirect(web_sys::RequestRedirect::Error)
                .abort_signal(Some(&signal))
                .body(js_sys::Uint8Array::from(&request.body[..]))
                .map_err(http_err)?
                .send()
                .await
                .map_err(http_err)?;
            let status = resp.status();
            let limit = body_cap(status, request.max_response_len);
            let mut body = vec![];
            if let Some(stream) = resp.body() {
                let reader: web_sys::ReadableStreamDefaultReader =
                    stream.get_reader().unchecked_into();
                while body.len() <= limit {
                    let chunk = wasm_bindgen_futures::JsFuture::from(reader.read())
                        .await
                        .map_err(js_err)?;
                    if js_sys::Reflect::get(&chunk, &"done".into())
                        .map_err(js_err)?
                        .is_truthy()
                    {
                        break;
                    }
                    let value = js_sys::Uint8Array::new(
                        &js_sys::Reflect::get(&chunk, &"value".into()).map_err(js_err)?,
                    );
                    let take = (value.length() as usize).min(limit + 1 - body.len()) as u32;
                    body.extend(value.subarray(0, take).to_vec());
                }
                let _ = reader.cancel();
            }
            Ok(HttpResponse { status, body })
        })
    }

    fn unix_secs(&self) -> Result<u64, Error> {
        Ok((js_sys::Date::now() / 1000.0) as u64)
    }
}

/// reqwest, blocking. Run its futures with [`crate::block_on`], outside any async runtime.
/// A plain http request goes direct, never through a proxy.
#[cfg(feature = "native")]
pub struct NativeTransport {
    client: reqwest::blocking::Client,
    direct: std::sync::OnceLock<reqwest::blocking::Client>,
}

/// Build a client that follows no redirect.
#[cfg(feature = "native")]
fn client(proxy: bool) -> Result<reqwest::blocking::Client, Error> {
    let builder = reqwest::blocking::Client::builder().redirect(reqwest::redirect::Policy::none());
    let builder = if proxy { builder } else { builder.no_proxy() };
    builder.build().map_err(|e| Error::Network {
        details: format!("HTTP error: {e}"),
    })
}

#[cfg(feature = "native")]
impl NativeTransport {
    pub fn new() -> Result<Self, Error> {
        Ok(Self {
            client: client(true)?,
            direct: std::sync::OnceLock::new(),
        })
    }
}

#[cfg(feature = "native")]
impl HttpTransport for NativeTransport {
    fn post(&self, request: HttpRequest) -> StoreFuture<'_, HttpResponse> {
        Box::pin(async move {
            use std::io::Read;
            let plain = url::Url::parse(&request.url).is_ok_and(|u| u.scheme() == "http");
            let client = match self.direct.get() {
                Some(c) if plain => c,
                None if plain => {
                    let c = client(false)?;
                    self.direct.get_or_init(|| c)
                }
                _ => &self.client,
            };
            let resp = client
                .post(&request.url)
                .header("content-type", "application/octet-stream")
                .header("Authorization", &request.authorization)
                .timeout(request.timeout)
                .body(request.body)
                .send()
                .map_err(|e| Error::Network {
                    // The URL can hold a credential.
                    details: format!("HTTP error: {}", e.without_url()),
                })?;
            let status = resp.status().as_u16();
            let limit = body_cap(status, request.max_response_len);
            let mut body = vec![];
            resp.take(limit as u64 + 1)
                .read_to_end(&mut body)
                .map_err(|e| Error::Network {
                    details: match e.downcast::<reqwest::Error>() {
                        Ok(e) => format!("Read body error: {}", e.without_url()),
                        Err(e) => format!("Read body error: {e}"),
                    },
                })?;
            Ok(HttpResponse { status, body })
        })
    }

    fn unix_secs(&self) -> Result<u64, Error> {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .map_err(|e| Error::Network {
                details: format!("clock error: {e}"),
            })
    }
}
