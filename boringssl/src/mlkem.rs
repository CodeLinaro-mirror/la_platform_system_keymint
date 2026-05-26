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

//! BoringSSL-based implementation of ML-KEM functionality

use crate::{initialized_boxed_struct, initialized_struct, FfiMutSlice, FfiSlice};
use alloc::boxed::Box;
use alloc::vec::Vec;
use kmr_common::crypto::{self, mlkem::Key, AccumulatingOperation, MlKem, OpaqueOr};
use kmr_common::{explicit, km_err, vec_try, Error, FallibleAllocExt};

/// Number of bytes in an encoded ML-KEM-768 public key
const PUBLIC_KEY_BYTES_768: usize = bssl_sys::MLKEM768_PUBLIC_KEY_BYTES as usize;

/// Number of bytes in an encoded ML-KEM-768 ciphertext
const CIPHERTEXT_BYTES_768: usize = bssl_sys::MLKEM768_CIPHERTEXT_BYTES as usize;

/// Number of bytes in an encoded ML-KEM-1024 public key
const PUBLIC_KEY_BYTES_1024: usize = bssl_sys::MLKEM1024_PUBLIC_KEY_BYTES as usize;

/// Number of bytes in an encoded ML-KEM-1024 ciphertext
const CIPHERTEXT_BYTES_1024: usize = bssl_sys::MLKEM1024_CIPHERTEXT_BYTES as usize;

/// Number of bytes in a derived shared secret
const SHARED_SECRET_BYTES: usize = bssl_sys::MLKEM_SHARED_SECRET_BYTES as usize;

/// Generates an allocation error
macro_rules! alloc_err {
    { $text:literal } => { kmr_common::km_err_new!($crate::ErrorKind::Alloc($text)) }
}

/// [`kmr_common::crypto::MlKem`] implementation based on BoringSSL
pub struct BoringMlKem;

enum BoringPrivateKey {
    MlKem768(Box<bssl_sys::MLKEM768_private_key>),
    MlKem1024(Box<bssl_sys::MLKEM1024_private_key>),
}

impl TryFrom<&Key> for BoringPrivateKey {
    type Error = Error;

    fn try_from(key: &Key) -> Result<Self, Error> {
        match key {
            // Safety: `priv_key` is the correct size via the type system and is always fully
            // written on success. `seed` is valid for the duration of the FFI call.
            Key::MlKem768(seed) => unsafe {
                initialized_boxed_struct(|priv_key| {
                    let ok = bssl_sys::MLKEM768_private_key_from_seed(
                        priv_key,
                        seed.as_ffi_ptr(),
                        seed.len(),
                    );
                    if ok == 1 {
                        Ok(())
                    } else {
                        Err(alloc_err!("ML-KEM-768 private key"))
                    }
                })
            }
            .map(Self::MlKem768),

            // Safety: `priv_key` is the correct size via the type system and is always fully
            // written on success. `seed` is valid for the duration of the FFI call.
            Key::MlKem1024(seed) => unsafe {
                initialized_boxed_struct(|priv_key| {
                    let ok = bssl_sys::MLKEM1024_private_key_from_seed(
                        priv_key,
                        seed.as_ffi_ptr(),
                        seed.len(),
                    );
                    if ok == 1 {
                        Ok(())
                    } else {
                        Err(alloc_err!("ML-KEM-1024 private key"))
                    }
                })
            }
            .map(Self::MlKem1024),
        }
    }
}

impl BoringPrivateKey {
    fn to_public_key(&self) -> Result<BoringPublicKey, Error> {
        match self {
            // Safety: `pub_key` is a valid, newly-allocated structure. `priv_key` contains
            // valid key material. Both raw pointers are valid for the duration of the FFI call.
            Self::MlKem768(priv_key) => unsafe {
                initialized_boxed_struct(|pub_key| {
                    bssl_sys::MLKEM768_public_from_private(pub_key, priv_key.as_ref());
                    Ok(())
                })
            }
            .map(BoringPublicKey::MlKem768),
            // Safety: `pub_key` is a valid, newly-allocated structure. `priv_key` contains
            // valid key material. Both raw pointers are valid for the duration of the FFI call.
            Self::MlKem1024(priv_key) => unsafe {
                initialized_boxed_struct(|pub_key| {
                    bssl_sys::MLKEM1024_public_from_private(pub_key, priv_key.as_ref());
                    Ok(())
                })
            }
            .map(BoringPublicKey::MlKem1024),
        }
    }
}

enum BoringPublicKey {
    MlKem768(Box<bssl_sys::MLKEM768_public_key>),
    MlKem1024(Box<bssl_sys::MLKEM1024_public_key>),
}

impl BoringPublicKey {
    fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        match self {
            // Safety: `cbb` is the correct size via the type system and is always fully written
            // on success. `buf` is valid for the duration of the call and the use of `cbb`
            // below. `cbb` refers to `buf` which is valid for the duration of the FFI
            // call. `pub_key` is also valid for the duration of the call.
            Self::MlKem768(pub_key) => unsafe {
                let mut buf = vec_try![0; PUBLIC_KEY_BYTES_768]?;
                let mut cbb = initialized_struct(|cbb| {
                    let ok = bssl_sys::CBB_init_fixed(cbb, buf.as_mut_ptr(), buf.len());
                    if ok == 1 {
                        Ok(())
                    } else {
                        Err(alloc_err!("ML-KEM-768 public key"))
                    }
                })?;
                let ok = bssl_sys::MLKEM768_marshal_public_key(&mut cbb, &**pub_key);
                if ok == 1 {
                    Ok(buf)
                } else {
                    Err(alloc_err!("ML-KEM-768 public key"))
                }
            },
            // Safety: `cbb` is the correct size via the type system and is always fully written
            // on success. `buf` is valid for the duration of the call and the use of `cbb`
            // below. `cbb` refers to `buf` which is valid for the duration of the FFI
            // call. `pub_key` is also valid for the duration of the call.
            Self::MlKem1024(pub_key) => unsafe {
                let mut buf = vec_try![0; PUBLIC_KEY_BYTES_1024]?;
                let mut cbb = initialized_struct(|cbb| {
                    let ok = bssl_sys::CBB_init_fixed(cbb, buf.as_mut_ptr(), buf.len());
                    if ok == 1 {
                        Ok(())
                    } else {
                        Err(alloc_err!("ML-KEM-1024 public key"))
                    }
                })?;
                let ok = bssl_sys::MLKEM1024_marshal_public_key(&mut cbb, &**pub_key);
                if ok == 1 {
                    Ok(buf)
                } else {
                    Err(alloc_err!("ML-KEM-1024 public key"))
                }
            },
        }
    }
}

impl MlKem for BoringMlKem {
    fn subject_public_key(&self, key: &OpaqueOr<Key>) -> Result<Vec<u8>, Error> {
        let key = explicit!(key)?;
        let bssl_key = BoringPrivateKey::try_from(key)?;
        bssl_key.to_public_key()?.to_bytes()
    }

    fn begin_decapsulate(
        &self,
        key: OpaqueOr<Key>,
    ) -> Result<Box<dyn AccumulatingOperation>, Error> {
        let key = explicit!(key)?;
        let bssl_key = BoringPrivateKey::try_from(&key)?;
        let op = BoringMlKemDecapsulateOperation { private_key: bssl_key, ciphertext: Vec::new() };
        Ok(Box::new(op))
    }
}

/// ML-KEM decapsulation operation based on BoringSSL.
struct BoringMlKemDecapsulateOperation {
    private_key: BoringPrivateKey,
    ciphertext: Vec<u8>,
}

impl crypto::AccumulatingOperation for BoringMlKemDecapsulateOperation {
    fn max_input_size(&self) -> Option<usize> {
        match &self.private_key {
            BoringPrivateKey::MlKem768(_) => Some(CIPHERTEXT_BYTES_768),
            BoringPrivateKey::MlKem1024(_) => Some(CIPHERTEXT_BYTES_1024),
        }
    }

    fn min_input_size(&self) -> Option<usize> {
        match &self.private_key {
            BoringPrivateKey::MlKem768(_) => Some(CIPHERTEXT_BYTES_768),
            BoringPrivateKey::MlKem1024(_) => Some(CIPHERTEXT_BYTES_1024),
        }
    }

    fn update(&mut self, data: &[u8]) -> Result<(), Error> {
        self.ciphertext.try_extend_from_slice(data)?;
        Ok(())
    }

    fn finish(self: Box<Self>) -> Result<Vec<u8>, Error> {
        let mut shared_secret = [0u8; SHARED_SECRET_BYTES];
        match self.private_key {
            BoringPrivateKey::MlKem768(priv_key) => {
                if self.ciphertext.len() != CIPHERTEXT_BYTES_768 {
                    return Err(km_err!(
                        InvalidInputLength,
                        "expected ciphertext of {} bytes, got {}",
                        CIPHERTEXT_BYTES_768,
                        self.ciphertext.len()
                    ));
                }
                // Safety: FFI outputs are allocated correctly. FFI inputs are valid for the
                // duration of the call.
                let ok = unsafe {
                    bssl_sys::MLKEM768_decap(
                        shared_secret.as_mut_ffi_ptr(),
                        self.ciphertext.as_ffi_ptr(),
                        self.ciphertext.len(),
                        &*priv_key,
                    )
                };
                if ok == 1 {
                    Ok(shared_secret.to_vec())
                } else {
                    Err(alloc_err!("ML-KEM-768 decap"))
                }
            }
            BoringPrivateKey::MlKem1024(priv_key) => {
                if self.ciphertext.len() != CIPHERTEXT_BYTES_1024 {
                    return Err(km_err!(
                        InvalidInputLength,
                        "expected ciphertext of {} bytes, got {}",
                        CIPHERTEXT_BYTES_1024,
                        self.ciphertext.len()
                    ));
                }
                // Safety: FFI outputs are allocated correctly. FFI inputs are valid for the
                // duration of the call.
                let ok = unsafe {
                    bssl_sys::MLKEM1024_decap(
                        shared_secret.as_mut_ffi_ptr(),
                        self.ciphertext.as_ffi_ptr(),
                        self.ciphertext.len(),
                        &*priv_key,
                    )
                };
                if ok == 1 {
                    Ok(shared_secret.to_vec())
                } else {
                    Err(alloc_err!("ML-KEM-1024 decap"))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_boringssl_mlkem_public_key_derivation() {
        let seed = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29,
            0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
            0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
        ];

        let key_768 = Key::MlKem768(seed);
        let bssl_key = BoringPrivateKey::try_from(&key_768).unwrap();
        let pub_key = bssl_key.to_public_key().unwrap();
        let pub_key_bytes = pub_key.to_bytes().unwrap();
        assert_eq!(pub_key_bytes.len(), PUBLIC_KEY_BYTES_768);

        let key_1024 = Key::MlKem1024(seed);
        let bssl_key = BoringPrivateKey::try_from(&key_1024).unwrap();
        let pub_key = bssl_key.to_public_key().unwrap();
        let pub_key_bytes = pub_key.to_bytes().unwrap();
        assert_eq!(pub_key_bytes.len(), PUBLIC_KEY_BYTES_1024);
    }

    #[test]
    fn test_boringssl_mlkem_decapsulate_too_short_ciphertext() {
        let seed = [0u8; 64];
        let mlkem = BoringMlKem;

        let mut op = mlkem.begin_decapsulate(OpaqueOr::Explicit(Key::MlKem768(seed))).unwrap();
        assert_eq!(op.min_input_size(), Some(CIPHERTEXT_BYTES_768));
        assert_eq!(op.max_input_size(), Some(CIPHERTEXT_BYTES_768));
        op.update(&[0u8; 100]).unwrap();
        op.update(&[0u8; 200]).unwrap();
        let result = op.finish();
        assert!(result.is_err());

        let mut op_1024 =
            mlkem.begin_decapsulate(OpaqueOr::Explicit(Key::MlKem1024(seed))).unwrap();
        assert_eq!(op_1024.min_input_size(), Some(CIPHERTEXT_BYTES_1024));
        assert_eq!(op_1024.max_input_size(), Some(CIPHERTEXT_BYTES_1024));
        op_1024.update(&[0u8; 100]).unwrap();
        op_1024.update(&[0u8; 200]).unwrap();
        let result = op_1024.finish();
        assert!(result.is_err());
    }

    #[test]
    fn test_boringssl_mlkem_decapsulate_too_long_ciphertext() {
        let seed = [0u8; 64];
        let mlkem = BoringMlKem;

        let mut op = mlkem.begin_decapsulate(OpaqueOr::Explicit(Key::MlKem768(seed))).unwrap();
        assert_eq!(op.min_input_size(), Some(CIPHERTEXT_BYTES_768));
        assert_eq!(op.max_input_size(), Some(CIPHERTEXT_BYTES_768));
        op.update(&[0u8; CIPHERTEXT_BYTES_768]).unwrap();
        op.update(&[0u8; 1]).unwrap();
        let result = op.finish();
        assert!(result.is_err());

        let mut op_1024 =
            mlkem.begin_decapsulate(OpaqueOr::Explicit(Key::MlKem1024(seed))).unwrap();
        assert_eq!(op_1024.min_input_size(), Some(CIPHERTEXT_BYTES_1024));
        assert_eq!(op_1024.max_input_size(), Some(CIPHERTEXT_BYTES_1024));
        op_1024.update(&[0u8; CIPHERTEXT_BYTES_1024]).unwrap();
        op_1024.update(&[0u8; 1]).unwrap();
        let result = op_1024.finish();
        assert!(result.is_err());
    }

    fn encapsulate_768(pub_key: &BoringPublicKey) -> (Vec<u8>, [u8; SHARED_SECRET_BYTES]) {
        let mut ciphertext = [0u8; CIPHERTEXT_BYTES_768];
        let mut shared_secret = [0u8; SHARED_SECRET_BYTES];
        // Safety: FFI inputs are allocated correctly. Public key struct is valid for the
        // duration of the FFI call.
        unsafe {
            if let BoringPublicKey::MlKem768(pk) = pub_key {
                bssl_sys::MLKEM768_encap(
                    ciphertext.as_mut_ffi_ptr(),
                    shared_secret.as_mut_ffi_ptr(),
                    pk.as_ref(),
                );
            } else {
                panic!("expected MlKem768 public key");
            }
        }
        (ciphertext.to_vec(), shared_secret)
    }

    fn encapsulate_1024(pub_key: &BoringPublicKey) -> (Vec<u8>, [u8; SHARED_SECRET_BYTES]) {
        let mut ciphertext = [0u8; CIPHERTEXT_BYTES_1024];
        let mut shared_secret = [0u8; SHARED_SECRET_BYTES];
        // Safety: FFI inputs are allocated correctly. Public key struct is valid for the
        // duration of the FFI call.
        unsafe {
            if let BoringPublicKey::MlKem1024(pk) = pub_key {
                bssl_sys::MLKEM1024_encap(
                    ciphertext.as_mut_ffi_ptr(),
                    shared_secret.as_mut_ffi_ptr(),
                    pk.as_ref(),
                );
            } else {
                panic!("expected MlKem1024 public key");
            }
        }
        (ciphertext.to_vec(), shared_secret)
    }

    #[test]
    fn test_boringssl_mlkem_decapsulate_success() {
        let seed = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29,
            0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
            0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f,
        ];

        // ML-KEM-768
        let key_768 = Key::MlKem768(seed);
        let bssl_key = BoringPrivateKey::try_from(&key_768).unwrap();
        let pub_key = bssl_key.to_public_key().unwrap();
        let (ciphertext_768, expected_shared_secret_768) = encapsulate_768(&pub_key);

        let mlkem = BoringMlKem;
        let mut op = mlkem.begin_decapsulate(OpaqueOr::Explicit(key_768)).unwrap();
        op.update(&ciphertext_768).unwrap();
        let recovered_shared_secret = op.finish().unwrap();
        assert_eq!(
            recovered_shared_secret, expected_shared_secret_768,
            "shared secret mismatch for ML-KEM-768"
        );

        // ML-KEM-1024
        let key_1024 = Key::MlKem1024(seed);
        let bssl_key = BoringPrivateKey::try_from(&key_1024).unwrap();
        let pub_key = bssl_key.to_public_key().unwrap();
        let (ciphertext_1024, expected_shared_secret_1024) = encapsulate_1024(&pub_key);

        let mut op = mlkem.begin_decapsulate(OpaqueOr::Explicit(key_1024)).unwrap();
        op.update(&ciphertext_1024).unwrap();
        let recovered_shared_secret = op.finish().unwrap();
        assert_eq!(
            recovered_shared_secret, expected_shared_secret_1024,
            "shared secret mismatch for ML-KEM-1024"
        );
    }
}
