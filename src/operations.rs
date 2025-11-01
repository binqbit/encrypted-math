use crate::codec::{decode_ciphertext, encode_ciphertext};
use crate::homomorphic::{Ciphertext, HomomorphicEngine, encrypt_with_public};
use std::error::Error;
use std::fs;
use std::path::Path;
use tfhe::{PublicKey, ServerKey};

pub fn sum_values(
    server_key: &ServerKey,
    public_key: Option<&PublicKey>,
    a: &str,
    b: &str,
) -> Result<String, Box<dyn Error>> {
    apply_binary_operation(BinaryOperation::Add, server_key, public_key, a, b)
}

pub fn sub_values(
    server_key: &ServerKey,
    public_key: Option<&PublicKey>,
    a: &str,
    b: &str,
) -> Result<String, Box<dyn Error>> {
    apply_binary_operation(BinaryOperation::Sub, server_key, public_key, a, b)
}

pub fn mul_values(
    server_key: &ServerKey,
    public_key: Option<&PublicKey>,
    a: &str,
    b: &str,
) -> Result<String, Box<dyn Error>> {
    apply_binary_operation(BinaryOperation::Mul, server_key, public_key, a, b)
}

pub fn div_values(
    server_key: &ServerKey,
    public_key: Option<&PublicKey>,
    a: &str,
    b: &str,
) -> Result<String, Box<dyn Error>> {
    apply_binary_operation(BinaryOperation::Div, server_key, public_key, a, b)
}

fn apply_binary_operation(
    operation: BinaryOperation,
    server_key: &ServerKey,
    public_key: Option<&PublicKey>,
    a: &str,
    b: &str,
) -> Result<String, Box<dyn Error>> {
    let engine = HomomorphicEngine::with_server(server_key.clone());
    let operand_a = parse_operand_input(a)?;
    let operand_b = parse_operand_input(b)?;
    let ct_a = operand_to_ciphertext(operand_a, public_key)?;
    let ct_b = operand_to_ciphertext(operand_b, public_key)?;
    let result = operation.apply(&engine, &ct_a, &ct_b);
    encode_ciphertext(&result)
}

fn operand_to_ciphertext(
    operand: OperandInput,
    public_key: Option<&PublicKey>,
) -> Result<Ciphertext, Box<dyn Error>> {
    match operand {
        OperandInput::Plain(value) => {
            let public_key =
                public_key.ok_or("Plain operands require --public-key alongside --server-key")?;
            Ok(encrypt_with_public(value, public_key))
        }
        OperandInput::Encoded(data) => decode_ciphertext(&data),
    }
}

fn parse_operand_input(value: &str) -> Result<OperandInput, Box<dyn Error>> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err("Operand is empty".into());
    }

    let path = Path::new(trimmed);
    let source = if path.exists() && path.is_file() {
        fs::read_to_string(path)?.trim().to_owned()
    } else {
        trimmed.to_owned()
    };

    if let Some(rest) = source.strip_prefix("enc:") {
        Ok(OperandInput::Encoded(rest.trim().to_owned()))
    } else {
        match source.parse::<u64>() {
            Ok(number) => Ok(OperandInput::Plain(number)),
            Err(_) => Err(format!(
                "Value '{source}' is neither an integer nor an encoded ciphertext"
            )
            .into()),
        }
    }
}

enum OperandInput {
    Plain(u64),
    Encoded(String),
}

enum BinaryOperation {
    Add,
    Sub,
    Mul,
    Div,
}

impl BinaryOperation {
    fn apply(
        &self,
        engine: &HomomorphicEngine,
        left: &Ciphertext,
        right: &Ciphertext,
    ) -> Ciphertext {
        match self {
            BinaryOperation::Add => engine.add(left, right),
            BinaryOperation::Sub => engine.sub(left, right),
            BinaryOperation::Mul => engine.mul(left, right),
            BinaryOperation::Div => engine.div(left, right),
        }
    }
}
