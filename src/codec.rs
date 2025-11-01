use crate::homomorphic::{Ciphertext, decrypt_with_client, encrypt_with_public};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use std::error::Error;
use std::fs;
use std::path::Path;
use tfhe::{ClientKey, FheUint64, PublicKey};

pub fn encode_value(public_key: &PublicKey, value: u64) -> Result<String, Box<dyn Error>> {
    let ciphertext = encrypt_with_public(value, public_key);
    encode_ciphertext(&ciphertext)
}

pub fn decode_value(private_key: &ClientKey, value: &str) -> Result<u64, Box<dyn Error>> {
    let input = read_input(value)?;
    if let Some(rest) = input.strip_prefix("enc:") {
        let ciphertext = decode_ciphertext(rest.trim())?;
        Ok(decrypt_with_client(&ciphertext, private_key))
    } else {
        Ok(input.parse::<u64>()?)
    }
}

pub fn encode_ciphertext(cipher: &Ciphertext) -> Result<String, Box<dyn Error>> {
    let bytes = bincode::serialize(cipher.as_ref())?;
    Ok(format!("enc:{}", BASE64.encode(bytes)))
}

pub fn decode_ciphertext(data: &str) -> Result<Ciphertext, Box<dyn Error>> {
    let decoded = BASE64.decode(data.trim())?;
    let raw: FheUint64 = bincode::deserialize(&decoded)?;
    Ok(Ciphertext::from(raw))
}

fn read_input(value: &str) -> Result<String, Box<dyn Error>> {
    let trimmed = value.trim();
    let path = Path::new(trimmed);
    if path.exists() && path.is_file() {
        Ok(fs::read_to_string(path)?.trim().to_owned())
    } else {
        Ok(trimmed.to_owned())
    }
}
