//! Mandatory `Argon2id` password hashing and verification (Hexagonal Port + Adapter).

use argon2::password_hash::rand_core::OsRng;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};

use crate::error::CryptoError;

/// Hexagonal port for password hashing and verification.
pub trait PasswordHasherPort: Send + Sync {
    /// Hashes a plaintext password into a PHC-encoded string.
    fn hash_password(&self, password: &str) -> Result<String, CryptoError>;

    /// Verifies a plaintext password against a stored PHC-encoded hash.
    fn verify_password(&self, password: &str, phc_hash: &str) -> Result<bool, CryptoError>;
}

/// Configuration parameters for `Argon2id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Argon2idParams {
    /// Memory cost in KiB (default: 19 MiB = 19,456 KiB per OWASP).
    pub memory_kib: u32,
    /// Number of iterations / time cost (default: 2).
    pub iterations: u32,
    /// Degree of parallelism (default: 1).
    pub parallelism: u32,
}

impl Default for Argon2idParams {
    fn default() -> Self {
        Self {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
        }
    }
}

/// `Argon2id` adapter implementing [`PasswordHasherPort`].
///
/// Strictly enforces `Algorithm::Argon2id` and `Version::V0x13` on both
/// hashing and verification (rejects downgrade attempts to `argon2i`/`argon2d`).
#[derive(Debug, Clone, Copy)]
pub struct Argon2idHasher {
    params: Argon2idParams,
}

impl Argon2idHasher {
    /// Creates an `Argon2idHasher` with OWASP-recommended production defaults.
    pub const fn new() -> Self {
        Self {
            params: Argon2idParams {
                memory_kib: 19_456,
                iterations: 2,
                parallelism: 1,
            },
        }
    }

    /// Creates an `Argon2idHasher` with custom parameters.
    pub const fn with_params(params: Argon2idParams) -> Self {
        Self { params }
    }

    fn build_instance(&self) -> Result<Argon2<'static>, CryptoError> {
        let params = Params::new(
            self.params.memory_kib,
            self.params.iterations,
            self.params.parallelism,
            None,
        )
        .map_err(|err| CryptoError::PasswordHashError(err.to_string()))?;

        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

impl Default for Argon2idHasher {
    fn default() -> Self {
        Self::new()
    }
}

impl PasswordHasherPort for Argon2idHasher {
    fn hash_password(&self, password: &str) -> Result<String, CryptoError> {
        let argon2 = self.build_instance()?;
        let salt = SaltString::generate(&mut OsRng);

        argon2
            .hash_password(password.as_bytes(), &salt)
            .map(|hash| hash.to_string())
            .map_err(|err| CryptoError::PasswordHashError(err.to_string()))
    }

    fn verify_password(&self, password: &str, phc_hash: &str) -> Result<bool, CryptoError> {
        let parsed = PasswordHash::new(phc_hash)
            .map_err(|err| CryptoError::PasswordHashError(err.to_string()))?;

        if parsed.algorithm != Algorithm::Argon2id.ident() {
            return Err(CryptoError::UnsupportedPasswordAlgorithm);
        }

        let argon2 = self.build_instance()?;
        match argon2.verify_password(password.as_bytes(), &parsed) {
            Ok(()) => Ok(true),
            Err(argon2::password_hash::Error::Password) => Ok(false),
            Err(err) => Err(CryptoError::PasswordHashError(err.to_string())),
        }
    }
}
