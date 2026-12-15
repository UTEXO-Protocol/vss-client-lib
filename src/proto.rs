//! The vss-server protobuf messages.

use prost::encoding::{DecodeContext, WireType, decode_key, skip_field};

#[derive(Clone, PartialEq, prost::Message)]
pub struct GetObjectRequest {
    #[prost(string, tag = "1")]
    pub store_id: String,
    #[prost(string, tag = "2")]
    pub key: String,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct GetObjectResponse {
    #[prost(message, optional, tag = "2")]
    pub value: Option<KeyValue>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct PutObjectRequest {
    #[prost(string, tag = "1")]
    pub store_id: String,
    #[prost(int64, optional, tag = "2")]
    pub global_version: Option<i64>,
    #[prost(message, repeated, tag = "3")]
    pub transaction_items: Vec<KeyValue>,
    #[prost(message, repeated, tag = "4")]
    pub delete_items: Vec<KeyValue>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct PutObjectResponse {}

#[derive(Clone, PartialEq, prost::Message)]
pub struct KeyValue {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(int64, tag = "2")]
    pub version: i64,
    #[prost(bytes = "vec", tag = "3")]
    pub value: Vec<u8>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct DeleteObjectRequest {
    #[prost(string, tag = "1")]
    pub store_id: String,
    #[prost(message, optional, tag = "2")]
    pub key_value: Option<KeyValue>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct DeleteObjectResponse {}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ListKeyVersionsRequest {
    #[prost(string, tag = "1")]
    pub store_id: String,
    #[prost(string, optional, tag = "2")]
    pub key_prefix: Option<String>,
    #[prost(int32, optional, tag = "3")]
    pub page_size: Option<i32>,
    #[prost(string, optional, tag = "4")]
    pub page_token: Option<String>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ListKeyVersionsResponse {
    #[prost(message, repeated, tag = "1")]
    pub key_versions: Vec<KeyValue>,
    #[prost(string, optional, tag = "2")]
    pub next_page_token: Option<String>,
    #[prost(int64, optional, tag = "3")]
    pub global_version: Option<i64>,
}

#[derive(Clone, PartialEq, prost::Message)]
pub struct ErrorResponse {
    #[prost(enumeration = "ErrorCode", tag = "1")]
    pub error_code: i32,
    #[prost(string, tag = "2")]
    pub message: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, prost::Enumeration)]
#[repr(i32)]
pub enum ErrorCode {
    Unknown = 0,
    ConflictException = 1,
    InvalidRequestException = 2,
    InternalServerException = 3,
    NoSuchKeyException = 4,
    AuthException = 5,
}

/// Count the `key_versions` entries of an encoded list page without decoding it.
/// Return `None` when the body does not parse.
pub(crate) fn count_list_entries(mut body: &[u8]) -> Option<usize> {
    let mut count = 0;
    while !body.is_empty() {
        let (tag, wire) = decode_key(&mut body).ok()?;
        skip_field(wire, tag, &mut body, DecodeContext::default()).ok()?;
        if tag == 1 && wire == WireType::LengthDelimited {
            count += 1;
        }
    }
    Some(count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prost::Message;

    #[test]
    fn count_matches_decode() {
        let page = ListKeyVersionsResponse {
            key_versions: (0..5)
                .map(|i| KeyValue {
                    key: format!("k{i}"),
                    version: i,
                    value: vec![],
                })
                .collect(),
            next_page_token: Some("t".into()),
            global_version: Some(3),
        };
        assert_eq!(count_list_entries(&page.encode_to_vec()), Some(5));
        assert_eq!(count_list_entries(&[]), Some(0));
        assert_eq!(count_list_entries(&[0x0a, 0x05, 0x00]), None);
        assert_eq!(count_list_entries(&[0x0b]), None);
        // A complete group under tag 1 is not an entry.
        assert_eq!(count_list_entries(&[0x0b, 0x0c]), Some(0));
    }
}
