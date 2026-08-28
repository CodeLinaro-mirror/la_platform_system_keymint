// Copyright 2026, The Android Open Source Project
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! ML-KEM unit tests.
//!
//! Negative test cases (such as invalid PKCS#8 lengths and invalid algorithm OIDs) are only tested
//! for ML-KEM-768 as the underlying ASN.1 decoding and validation logic is shared across variants.
use super::*;
use alloc::vec;

/// Private key seed for ML-KEM-768.
const PKCS8_SEED_768_DATA: &str = concat!(
    "3054",               // SEQUENCE len 84 {
    "020100",             // INTEGER 0 (Version)
    "300b",               // SEQUENCE len 11 (privateKeyAlgorithm) {
    "0609",               // OBJECT_IDENTIFIER len 9
    "608648016503040402", //
    // }
    "0442", // OCTET STRING len 66
    "8040", // tag 0 primitive len 64
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f" // 64 bytes of seed data
);

/// Private key seed for ML-KEM-1024.
const PKCS8_SEED_1024_DATA: &str = concat!(
    "3054",               // SEQUENCE len 84 {
    "020100",             // INTEGER 0 (Version)
    "300b",               // SEQUENCE len 11 (privateKeyAlgorithm) {
    "0609",               // OBJECT_IDENTIFIER len 9
    "608648016503040403", //
    // }
    "0442", // OCTET STRING len 66
    "8040", // tag 0 primitive len 64
    "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f" // 64 bytes of seed data
);

const SEED: [u8; SEED_SIZE] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
];

#[test]
fn parse_pkcs8_seed_768() {
    let key_data = hex::decode(PKCS8_SEED_768_DATA).unwrap();
    let key = import_pkcs8_key(&key_data).expect("PKCS8 768 parse failed");
    assert_eq!(
        key,
        KeyMaterial::MlKem(MlKemVariant::MlKem768, OpaqueOr::Explicit(Key::MlKem768(SEED)))
    );
}

#[test]
fn parse_pkcs8_seed_1024() {
    let key_data = hex::decode(PKCS8_SEED_1024_DATA).unwrap();
    let key = import_pkcs8_key(&key_data).expect("PKCS8 1024 parse failed");
    assert_eq!(
        key,
        KeyMaterial::MlKem(MlKemVariant::MlKem1024, OpaqueOr::Explicit(Key::MlKem1024(SEED)))
    );
}

#[test]
fn parse_pkcs8_seed_invalid_len() {
    let mut key_data = hex::decode(PKCS8_SEED_768_DATA).unwrap();
    key_data.push(0x00); // Add illegal byte
    assert!(import_pkcs8_key(&key_data).is_err());
}

#[test]
fn parse_pkcs8_seed_wrong_algorithm() {
    let mut key_data = hex::decode(PKCS8_SEED_768_DATA).unwrap();
    // Index 16 is within the algorithm OID bytes (offset 8..17); mutating it invalidates the algorithm.
    if let Some(oid_byte) = key_data.get_mut(16) {
        *oid_byte = 0x99;
    }
    assert!(import_pkcs8_key(&key_data).is_err());
}

#[test]
fn import_raw_seed_768() {
    let key = import_raw_key(&SEED, MlKemVariant::MlKem768).unwrap();
    assert_eq!(
        key,
        KeyMaterial::MlKem(MlKemVariant::MlKem768, OpaqueOr::Explicit(Key::MlKem768(SEED)))
    );
}

#[test]
fn import_raw_seed_1024() {
    let key = import_raw_key(&SEED, MlKemVariant::MlKem1024).unwrap();
    assert_eq!(
        key,
        KeyMaterial::MlKem(MlKemVariant::MlKem1024, OpaqueOr::Explicit(Key::MlKem1024(SEED)))
    );
}

#[test]
fn import_raw_seed_too_short() {
    let short_seed = vec![0u8; 63];
    assert!(import_raw_key(&short_seed, MlKemVariant::MlKem768).is_err());
}

#[test]
fn import_raw_seed_too_long() {
    let long_seed = vec![0u8; 65];
    assert!(import_raw_key(&long_seed, MlKemVariant::MlKem768).is_err());
}
