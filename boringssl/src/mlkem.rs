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
