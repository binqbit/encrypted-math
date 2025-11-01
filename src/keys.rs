use serde::{Deserialize, Serialize};
use std::error::Error;
use std::fs;
use std::path::Path;
use tfhe::{ClientKey, PublicKey, ServerKey};

#[derive(Serialize, Deserialize)]
struct PrivateKeyMaterial {
    client_key: ClientKey,
}

#[derive(Serialize, Deserialize)]
struct ServerKeyMaterial {
    server_key: ServerKey,
}

#[derive(Serialize, Deserialize)]
struct PublicKeyMaterial {
    public_key: PublicKey,
}

pub fn save_private_key(path: &Path, key: &ClientKey) -> Result<(), Box<dyn Error>> {
    let material = PrivateKeyMaterial {
        client_key: key.clone(),
    };
    let bytes = bincode::serialize(&material)?;
    write_binary(path, &bytes)
}

pub fn save_server_key(path: &Path, key: &ServerKey) -> Result<(), Box<dyn Error>> {
    let material = ServerKeyMaterial {
        server_key: key.clone(),
    };
    let bytes = bincode::serialize(&material)?;
    write_binary(path, &bytes)
}

pub fn save_public_key(path: &Path, key: &PublicKey) -> Result<(), Box<dyn Error>> {
    let material = PublicKeyMaterial {
        public_key: key.clone(),
    };
    let bytes = bincode::serialize(&material)?;
    write_binary(path, &bytes)
}

pub fn load_private_key(path: &Path) -> Result<ClientKey, Box<dyn Error>> {
    let bytes = fs::read(path)?;
    let material: PrivateKeyMaterial = bincode::deserialize(&bytes)?;
    Ok(material.client_key)
}

pub fn load_server_key(path: &Path) -> Result<ServerKey, Box<dyn Error>> {
    let bytes = fs::read(path)?;
    let material: ServerKeyMaterial = bincode::deserialize(&bytes)?;
    Ok(material.server_key)
}

pub fn load_public_key(path: &Path) -> Result<PublicKey, Box<dyn Error>> {
    let bytes = fs::read(path)?;
    let material: PublicKeyMaterial = bincode::deserialize(&bytes)?;
    Ok(material.public_key)
}

fn write_binary(path: &Path, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(path, bytes)?;
    Ok(())
}
