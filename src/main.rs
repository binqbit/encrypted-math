mod codec;
mod homomorphic;
mod keys;
mod operations;

use clap::{Parser, Subcommand};
use codec::{decode_value, encode_value};
use homomorphic::{GeneratedKeys, MODULUS_DESCRIPTION};
use keys::{
    load_private_key, load_public_key, load_server_key, save_private_key, save_public_key,
    save_server_key,
};
use operations::{div_values, mul_values, sub_values, sum_values};
use std::error::Error;
use std::path::{Path, PathBuf};
use tfhe::{PublicKey, ServerKey};

fn main() {
    if let Err(err) = run() {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Keygen {
            public_out,
            private_out,
            server_out,
        } => handle_keygen(public_out, private_out, server_out),
        Command::Decode {
            value,
            private_key,
            out,
        } => handle_decode(value, private_key, out),
        Command::Sum {
            operand_a,
            operand_b,
            public_key,
            server_key,
            out,
        } => handle_arithmetic(
            ArithmeticOp::Sum,
            operand_a,
            operand_b,
            public_key,
            server_key,
            out,
        ),
        Command::Sub {
            operand_a,
            operand_b,
            public_key,
            server_key,
            out,
        } => handle_arithmetic(
            ArithmeticOp::Sub,
            operand_a,
            operand_b,
            public_key,
            server_key,
            out,
        ),
        Command::Mul {
            operand_a,
            operand_b,
            public_key,
            server_key,
            out,
        } => handle_arithmetic(
            ArithmeticOp::Mul,
            operand_a,
            operand_b,
            public_key,
            server_key,
            out,
        ),
        Command::Div {
            operand_a,
            operand_b,
            public_key,
            server_key,
            out,
        } => handle_arithmetic(
            ArithmeticOp::Div,
            operand_a,
            operand_b,
            public_key,
            server_key,
            out,
        ),
        Command::Encode {
            value,
            public_key,
            out,
        } => handle_encode(value, public_key, out),
    }
}

#[derive(Parser)]
#[command(
    name = "encrypted-math",
    about = "Homomorphic number encoding and basic arithmetic using TFHE-rs"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Generate a new key set and save keys to disk.
    Keygen {
        #[arg(long, short = 'p', value_name = "PATH")]
        public_out: PathBuf,
        #[arg(long, short = 'c', value_name = "PATH")]
        private_out: PathBuf,
        #[arg(long, short = 's', value_name = "PATH")]
        server_out: PathBuf,
    },
    /// Encrypt a number with the provided public key.
    Encode {
        #[arg(value_name = "VALUE")]
        value: u64,
        #[arg(short = 'k', long, value_name = "PATH")]
        public_key: PathBuf,
        #[arg(long, short = 'o', value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Decrypt an encoded value using a private key.
    Decode {
        #[arg(value_name = "VALUE_OR_PATH")]
        value: String,
        #[arg(short = 'k', long, value_name = "PATH")]
        private_key: PathBuf,
        #[arg(long, short = 'o', value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Add two numbers homomorphically using the operation key.
    Sum {
        #[arg(value_name = "OPERAND_A")]
        operand_a: String,
        #[arg(value_name = "OPERAND_B")]
        operand_b: String,
        #[arg(long, short = 'p', value_name = "PATH")]
        public_key: Option<PathBuf>,
        #[arg(long, short = 's', value_name = "PATH")]
        server_key: PathBuf,
        #[arg(long, short = 'o', value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Subtract two numbers homomorphically using the operation key.
    Sub {
        #[arg(value_name = "OPERAND_A")]
        operand_a: String,
        #[arg(value_name = "OPERAND_B")]
        operand_b: String,
        #[arg(long, short = 'p', value_name = "PATH")]
        public_key: Option<PathBuf>,
        #[arg(long, short = 's', value_name = "PATH")]
        server_key: PathBuf,
        #[arg(long, short = 'o', value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Multiply two numbers homomorphically using the operation key.
    Mul {
        #[arg(value_name = "OPERAND_A")]
        operand_a: String,
        #[arg(value_name = "OPERAND_B")]
        operand_b: String,
        #[arg(long, short = 'p', value_name = "PATH")]
        public_key: Option<PathBuf>,
        #[arg(long, short = 's', value_name = "PATH")]
        server_key: PathBuf,
        #[arg(long, short = 'o', value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Divide two numbers homomorphically using the operation key.
    Div {
        #[arg(value_name = "OPERAND_A")]
        operand_a: String,
        #[arg(value_name = "OPERAND_B")]
        operand_b: String,
        #[arg(long, short = 'p', value_name = "PATH")]
        public_key: Option<PathBuf>,
        #[arg(long, short = 's', value_name = "PATH")]
        server_key: PathBuf,
        #[arg(long, short = 'o', value_name = "PATH")]
        out: Option<PathBuf>,
    },
}

fn handle_keygen(
    public_out: PathBuf,
    private_out: PathBuf,
    server_out: PathBuf,
) -> Result<(), Box<dyn Error>> {
    let keys = GeneratedKeys::generate();
    save_public_key(public_out.as_path(), &keys.public_key)?;
    println!("Public key saved to {}", public_out.display());
    save_private_key(private_out.as_path(), &keys.client_key)?;
    println!("Private key saved to {}", private_out.display());
    save_server_key(server_out.as_path(), &keys.server_key)?;
    println!("Server key saved to {}", server_out.display());
    println!("Homomorphic modulus: {}", MODULUS_DESCRIPTION);
    Ok(())
}

fn handle_encode(
    value: u64,
    public_key_path: PathBuf,
    out: Option<PathBuf>,
) -> Result<(), Box<dyn Error>> {
    let public_key = load_public_key(public_key_path.as_path())?;
    let encoded = encode_value(&public_key, value)?;
    if let Some(path) = out {
        write_to_path(path.as_path(), &encoded)?;
        println!("Encoded value written to {}", path.display());
    } else {
        println!("{encoded}");
    }
    Ok(())
}

fn handle_decode(
    value: String,
    private_key_path: PathBuf,
    out: Option<PathBuf>,
) -> Result<(), Box<dyn Error>> {
    let private_key = load_private_key(private_key_path.as_path())?;
    let decrypted = decode_value(&private_key, &value)?;
    println!("Decoded value (mod {}): {}", MODULUS_DESCRIPTION, decrypted);
    if let Some(path) = out {
        write_to_path(path.as_path(), &decrypted.to_string())?;
        println!("Decrypted value written to {}", path.display());
    }
    Ok(())
}

fn handle_arithmetic(
    op: ArithmeticOp,
    operand_a: String,
    operand_b: String,
    public_key_path: Option<PathBuf>,
    server_key_path: PathBuf,
    out: Option<PathBuf>,
) -> Result<(), Box<dyn Error>> {
    let server_key = load_server_key(server_key_path.as_path())?;
    let public_key = match public_key_path {
        Some(path) => Some(load_public_key(path.as_path())?),
        None => None,
    };

    let encoded = op.perform(&server_key, public_key.as_ref(), &operand_a, &operand_b)?;
    if let Some(path) = out {
        write_to_path(path.as_path(), &encoded)?;
        println!(
            "Encoded {} written to {}",
            op.noun_lowercase(),
            path.display()
        );
    } else {
        println!("{} (encoded): {encoded}", op.display_name());
        println!(
            "Use `encrypted-math decode --private-key <PRIVATE_KEY> --value <ENCODED_VALUE>` to reveal the plaintext result."
        );
    }
    Ok(())
}

enum ArithmeticOp {
    Sum,
    Sub,
    Mul,
    Div,
}

impl ArithmeticOp {
    fn perform(
        &self,
        server_key: &ServerKey,
        public_key: Option<&PublicKey>,
        operand_a: &str,
        operand_b: &str,
    ) -> Result<String, Box<dyn Error>> {
        match self {
            ArithmeticOp::Sum => sum_values(server_key, public_key, operand_a, operand_b),
            ArithmeticOp::Sub => sub_values(server_key, public_key, operand_a, operand_b),
            ArithmeticOp::Mul => mul_values(server_key, public_key, operand_a, operand_b),
            ArithmeticOp::Div => div_values(server_key, public_key, operand_a, operand_b),
        }
    }

    fn display_name(&self) -> &'static str {
        match self {
            ArithmeticOp::Sum => "Sum",
            ArithmeticOp::Sub => "Difference",
            ArithmeticOp::Mul => "Product",
            ArithmeticOp::Div => "Quotient",
        }
    }

    fn noun_lowercase(&self) -> &'static str {
        match self {
            ArithmeticOp::Sum => "sum",
            ArithmeticOp::Sub => "difference",
            ArithmeticOp::Mul => "product",
            ArithmeticOp::Div => "quotient",
        }
    }
}

fn write_to_path(path: &Path, contents: &str) -> Result<(), Box<dyn Error>> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, contents.as_bytes())?;
    Ok(())
}
