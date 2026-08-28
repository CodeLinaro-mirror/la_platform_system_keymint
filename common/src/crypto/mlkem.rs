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

//! Functionality related to ML-KEM support

use super::{KeyMaterial, OpaqueOr};
use crate::{km_err, Error, FallibleAllocExt};
use alloc::vec::Vec;
use der::asn1::BitStringRef;
use kmr_wire::keymint::MlKemVariant;
use spki::{AlgorithmIdentifier, SubjectPublicKeyInfo, SubjectPublicKeyInfoRef};

#[cfg(test)]
mod tests;

/// OID value for ML-KEM-768 (see RFC 9935)
pub const OID_768: pkcs8::ObjectIdentifier =
    pkcs8::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.2");

/// OID value for ML-KEM-1024 (see RFC 9935)
pub const OID_1024: pkcs8::ObjectIdentifier =
    pkcs8::ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.3");

/// Size of private key seed in bytes for all variants
pub const SEED_SIZE: usize = 64;

/// Size of ML-KEM-768 private key in bytes
pub const PRIVATE_KEY_768_SIZE: usize = 2400;

/// Size of ML-KEM-1024 private key in bytes
pub const PRIVATE_KEY_1024_SIZE: usize = 3168;

/// Return the OID value corresponding to ML-KEM variant
pub fn variant_to_oid(variant: MlKemVariant) -> pkcs8::ObjectIdentifier {
    match variant {
        MlKemVariant::MlKem768 => OID_768,
        MlKemVariant::MlKem1024 => OID_1024,
    }
}

/// ML-KEM private key material
#[derive(Clone, PartialEq, Eq)]
pub enum Key {
    /// ML-KEM-768 private key in seed form
    MlKem768([u8; SEED_SIZE]),
    /// ML-KEM-1024 private key in seed form
    MlKem1024([u8; SEED_SIZE]),
}

impl OpaqueOr<Key> {
    /// Encode the public key information into `buf` as an ASN.1 DER encodable
    /// `SubjectPublicKeyInfo`, as described in RFC 5280 section 4.1.
    ///
    /// ```asn1
    /// SubjectPublicKeyInfo ::= SEQUENCE {
    ///     algorithm AlgorithmIdentifier,
    ///     subjectPublicKey BIT STRING
    /// }
    ///
    /// AlgorithmIdentifier ::= SEQUENCE {
    ///     algorithm OBJECT IDENTIFIER,
    ///     parameters ANY DEFINED BY algorithm OPTIONAL
    /// }
    /// ```
    ///
    /// The contents are described in RFC 9935 s2 and s4.
    /// - The `AlgorithmIdentifier` has an `algorithm` OID of 2.16.840.1.101.3.4.4.{2,3}.
    /// - The `parameters` "MUST be absent".
    /// - The `subjectPublicKey` contains the public key.
    pub fn subject_public_key_info<'a>(
        &'a self,
        buf: &'a mut Vec<u8>,
        variant: MlKemVariant,
        mlkem: &dyn super::MlKem,
    ) -> Result<SubjectPublicKeyInfoRef<'a>, Error> {
        buf.try_extend_from_slice(&mlkem.subject_public_key(self)?)?;
        Ok(SubjectPublicKeyInfo {
            algorithm: AlgorithmIdentifier { oid: variant_to_oid(variant), parameters: None },
            subject_public_key: BitStringRef::new(0, buf).unwrap(),
        })
    }
}

impl Key {
    /// Return the private key material (seed)
    pub fn private_key_bytes(&self) -> &[u8] {
        match self {
            Key::MlKem768(key) => key,
            Key::MlKem1024(key) => key,
        }
    }

    /// Return the ML-KEM variant
    pub fn variant(&self) -> MlKemVariant {
        match self {
            Key::MlKem768(_) => MlKemVariant::MlKem768,
            Key::MlKem1024(_) => MlKemVariant::MlKem1024,
        }
    }
}

/// Import a raw ML-KEM key
pub fn import_raw_key(data: &[u8], variant: MlKemVariant) -> Result<KeyMaterial, Error> {
    let seed = <[u8; SEED_SIZE]>::try_from(data)
        .map_err(|_e| km_err!(UnsupportedKeySize, "ML-KEM key seeds must be 64 bytes"))?;
    let key = match variant {
        MlKemVariant::MlKem768 => Key::MlKem768(seed),
        MlKemVariant::MlKem1024 => Key::MlKem1024(seed),
    };
    Ok(KeyMaterial::MlKem(variant, OpaqueOr::Explicit(key)))
}

// ML-KEM-768 PKCS#8 private key seed prefix
const PKCS8_SEED_768_PREFIX: [u8; 22] = [
    0x30, 0x54, // SEQUENCE len 84 {
    0x02, 0x01, 0x00, // INTEGER 0 (Version)
    0x30, 0x0b, // SEQUENCE len 11 (privateKeyAlgorithm) {
    0x06, 0x09, // OBJECT_IDENTIFIER len 9
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04,
    0x02, //  2.16.840.1.101.3.4.4.2 (ML-KEM-768)
    // }
    0x04, 0x42, // OCTET STRING len 66
    0x80, 0x40, // tag 0 primitive len 64
          // followed by 64 bytes of seed data
];

// ML-KEM-1024 PKCS#8 private key seed prefix.
const PKCS8_SEED_1024_PREFIX: [u8; 22] = [
    0x30, 0x54, // SEQUENCE len 84 {
    0x02, 0x01, 0x00, // INTEGER 0 (Version)
    0x30, 0x0b, // SEQUENCE len 11 (privateKeyAlgorithm) {
    0x06, 0x09, // OBJECT_IDENTIFIER len 9
    0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04,
    0x03, //  2.16.840.1.101.3.4.4.3 (ML-KEM-1024)
    // }
    0x04, 0x42, // OCTET STRING len 66
    0x80, 0x40, // tag 0 primitive len 64
          // followed by 64 bytes of seed data
];

/// Import an ML-KEM key in PKCS#8 format.  Only the `seed` version of the `CHOICE` is supported.
pub fn import_pkcs8_key(data: &[u8]) -> Result<KeyMaterial, Error> {
    // The PKCS#8 private key format in RFC 9935 section 6 includes an ASN.1 `CHOICE` with three
    // possibilities: seed, expandedKey, or both.
    //
    // We only support the seed format, and as the inner seed has a fixed length (64-bytes) there is
    // no need to do ASN.1 parsing; we can just check for the expected length and prefix.
    if data.len() == PKCS8_SEED_768_PREFIX.len() + SEED_SIZE
        && data[..PKCS8_SEED_768_PREFIX.len()] == PKCS8_SEED_768_PREFIX
    {
        let seed = <[u8; SEED_SIZE]>::try_from(&data[PKCS8_SEED_768_PREFIX.len()..])
            .map_err(|_e| km_err!(UnsupportedKeySize, "ML-KEM key seeds must be 64 bytes"))?;
        Ok(KeyMaterial::MlKem(MlKemVariant::MlKem768, OpaqueOr::Explicit(Key::MlKem768(seed))))
    } else if data.len() == PKCS8_SEED_1024_PREFIX.len() + SEED_SIZE
        && data[..PKCS8_SEED_1024_PREFIX.len()] == PKCS8_SEED_1024_PREFIX
    {
        let seed = <[u8; SEED_SIZE]>::try_from(&data[PKCS8_SEED_1024_PREFIX.len()..])
            .map_err(|_e| km_err!(UnsupportedKeySize, "ML-KEM key seeds must be 64 bytes"))?;
        Ok(KeyMaterial::MlKem(MlKemVariant::MlKem1024, OpaqueOr::Explicit(Key::MlKem1024(seed))))
    } else {
        Err(km_err!(InvalidArgument, "PKCS#8 ML-KEM seed data not recognized"))
    }
}
