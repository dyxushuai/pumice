//! Lightweight SigV4 S3/R2 client for cold-node CAS and CacheKey artifact hydration.

pub mod client;
pub mod sigv4;

pub use client::{ObjectMeta, S3Client, S3Config};
pub use sigv4::{SigV4Credentials, format_amz_date, sha256_hex, sign_request};
