use std::fmt;
use std::sync::Arc;

use tfhe::prelude::{FheDecrypt, FheTryEncrypt};
use tfhe::{
    ClientKey, ConfigBuilder, FheUint64, PublicKey, ServerKey, generate_keys, set_server_key,
};

pub const MODULUS_DESCRIPTION: &str = "2^64";

#[derive(Clone)]
pub struct GeneratedKeys {
    pub client_key: ClientKey,
    pub server_key: ServerKey,
    pub public_key: PublicKey,
}

impl GeneratedKeys {
    pub fn generate() -> Self {
        let config = ConfigBuilder::default().build();
        let (client_key, server_key) = generate_keys(config);
        let public_key = PublicKey::new(&client_key);
        Self {
            client_key,
            server_key,
            public_key,
        }
    }
}

pub struct HomomorphicEngine {
    server_key: Arc<ServerKey>,
}

impl HomomorphicEngine {
    pub fn with_server(server_key: ServerKey) -> Self {
        set_server_key(server_key.clone());
        Self {
            server_key: Arc::new(server_key),
        }
    }

    fn ensure_server_key(&self) {
        set_server_key((*self.server_key).clone());
    }

    pub fn add(&self, left: &Ciphertext, right: &Ciphertext) -> Ciphertext {
        self.ensure_server_key();
        Ciphertext::from(&left.inner + &right.inner)
    }

    pub fn sub(&self, left: &Ciphertext, right: &Ciphertext) -> Ciphertext {
        self.ensure_server_key();
        Ciphertext::from(&left.inner - &right.inner)
    }

    pub fn mul(&self, left: &Ciphertext, right: &Ciphertext) -> Ciphertext {
        self.ensure_server_key();
        Ciphertext::from(&left.inner * &right.inner)
    }

    pub fn div(&self, left: &Ciphertext, right: &Ciphertext) -> Ciphertext {
        self.ensure_server_key();
        Ciphertext::from(&left.inner / &right.inner)
    }
}

#[derive(Clone)]
pub struct Ciphertext {
    inner: FheUint64,
}

impl Ciphertext {
    pub fn as_ref(&self) -> &FheUint64 {
        &self.inner
    }
}

impl From<FheUint64> for Ciphertext {
    fn from(inner: FheUint64) -> Self {
        Self { inner }
    }
}

impl From<Ciphertext> for FheUint64 {
    fn from(value: Ciphertext) -> Self {
        value.inner
    }
}

impl fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ciphertext(FheUint64)")
    }
}

pub fn encrypt_with_public(value: u64, public_key: &PublicKey) -> Ciphertext {
    Ciphertext::from(
        FheUint64::try_encrypt(value, public_key).expect("public key encryption must succeed"),
    )
}

pub fn decrypt_with_client(cipher: &Ciphertext, client_key: &ClientKey) -> u64 {
    cipher.inner.decrypt(client_key)
}
