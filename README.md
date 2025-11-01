# encrypted-math

Homomorphic toy example that uses [TFHE-rs](https://github.com/zama-ai/tfhe-rs) high-level `FheUint64` type to encode 64-bit integers, combine them with basic arithmetic, and decrypt the result - all driven from a simple CLI.

> Note: This is an educational sample. Arithmetic takes place modulo `2^64` (wrap-around `u64`). Review TFHE docs and tune the config for production needs.

## Install

```bash
cargo build --release
```

The binary lives at `target/release/encrypted-math`.

## Commands

Run `encrypted-math --help` for the full clap-generated help. The short version (commands listed in the order they typically run):

### `keygen`

Generate a new key set (public, private, server) and write each to disk. The TFHE configuration enabling `FheUint64` lives in `src/homomorphic.rs`; tweak it there if you need different precision or security settings.

```bash
encrypted-math keygen --public-out keys/public.bin --private-out keys/private.bin --server-out keys/server.bin
```

### `encode`

Encrypt a literal number with the public key. The ciphertext prints as `enc:<base64>` and can be pasted straight into `sum`, `sub`, `mul`, or `div`.

```bash
encrypted-math encode 42 -k keys/public.bin
encrypted-math encode 5 -k keys/public.bin --out encrypted/val.enc
```

### `decode`

Reveal a plaintext from an encoded value (inline or via file) using the private key.

```bash
encrypted-math decode enc:AAAA... -k keys/private.bin
encrypted-math decode encrypted/sum.enc -k keys/private.bin --out decoded/sum.txt
# => Decoded value (mod 2^64): 3
```

### Command layout

The CLI follows a consistent pattern:

```
encrypted-math <COMMAND> [OPTIONS] [ARGS]
```

Arithmetic commands all share this shape:

```
encrypted-math <operation> <OPERAND_A> <OPERAND_B> \
  --server-key <SERVER_KEY> \
  [--public-key <PUBLIC_KEY>] \
  [--out <OUTPUT_FILE>]
```

- `<operation>`: one of `sum`, `sub`, `mul`, or `div`.
- `OPERAND_A` / `OPERAND_B`: accept a decimal `u64`, an inline ciphertext starting with `enc:`, or a path to a file containing one of those forms (leading/trailing whitespace is ignored).
- `--server-key`: always required; points at the key that authorizes homomorphic computation.
- `--public-key`: required whenever at least one operand is still plaintext so it can be encrypted on the fly. Skip it only if both operands are ciphertext.
- `--out`: optional path to persist the resulting ciphertext. Without it, the command prints an `enc:<base64>` string and reminds you to run `decode`.
- All arithmetic wraps modulo `2^64`. Division obeys the same wrapping semantics as Rust's `u64` division; ensure the divisor is non-zero before encrypting.

### `sum`

Add two operands homomorphically. The command format is:

```
encrypted-math sum <OPERAND_A> <OPERAND_B> --server-key <SERVER_KEY> [--public-key <PUBLIC_KEY>] [--out <OUTPUT_FILE>]
```

- **Computation:** `OPERAND_A + OPERAND_B (mod 2^64)`.
- **When to use:** Anytime you need a wrapped sum without decrypting or revealing operands.
- **Mixing operands:** Combine ciphertext files, inline ciphertexts, or literal numbers. Supply `--public-key` if either operand is plaintext.

```bash
encrypted-math sum encrypted/val.enc 5 \
  --server-key keys/server.bin \
  --public-key keys/public.bin \
  --out encrypted/sum.enc
# => Encoded sum written to encrypted/sum.enc
```

### `sub`

Compute a wrapped difference. Command format:

```
encrypted-math sub <OPERAND_A> <OPERAND_B> --server-key <SERVER_KEY> [--public-key <PUBLIC_KEY>] [--out <OUTPUT_FILE>]
```

- **Computation:** `OPERAND_A - OPERAND_B (mod 2^64)`.
- **Operand order:** The first argument is the minuend, the second is the subtrahend; the result wraps if it underflows.

```bash
encrypted-math sub enc:AAAA... encrypted/minuend.enc \
  --server-key keys/server.bin \
  --public-key keys/public.bin
# => Difference (encoded): enc:CCCC...
```

### `mul`

Multiply operands without decrypting. Command format:

```
encrypted-math mul <OPERAND_A> <OPERAND_B> --server-key <SERVER_KEY> [--public-key <PUBLIC_KEY>] [--out <OUTPUT_FILE>]
```

- **Computation:** `OPERAND_A * OPERAND_B (mod 2^64)`.
- **Performance note:** Homomorphic multiplication is heavier than addition/subtraction; expect longer runtimes and larger ciphertexts.

```bash
encrypted-math mul encrypted/val.enc 5 --server-key keys/server.bin --public-key keys/public.bin
# => Product (encoded): enc:DDDD...
```

### `div`

Perform wrapped division. Command format:

```
encrypted-math div <OPERAND_A> <OPERAND_B> --server-key <SERVER_KEY> [--public-key <PUBLIC_KEY>] [--out <OUTPUT_FILE>]
```

- **Computation:** `OPERAND_A / OPERAND_B (mod 2^64)` using wrapping `u64` semantics.
- **Safety:** Verify the divisor is non-zero before encrypting; encrypting zero and dividing will cause a runtime error.

```bash
encrypted-math div encrypted/val.enc 5 --server-key keys/server.bin --public-key keys/public.bin
# => Quotient (encoded): enc:EEEE...
```

## Key Roles

- **Public key (`keys/public.bin`)**  
  Used to encrypt clear `u64` values. Share this with anyone who needs to produce ciphertexts for you (`encode`, or when preparing plaintext operands for `sum`, `sub`, `mul`, `div`). It cannot decrypt data.

- **Server key (`keys/server.bin`)**  
  Enables homomorphic computation over ciphertexts. Provide this to the service that performs arithmetic (`sum`, `sub`, `mul`, `div`). Supply a public key alongside it when any operand is plaintext so the tool can encrypt before combining.

- **Private key (`keys/private.bin`)**  
  Kept secret. Required only to decrypt ciphertexts via the `decode` command. Never distribute this key to untrusted parties.

## Serialization format

- Private keys: `bincode(PrivateKeyMaterial)` at the path passed to `--private-out`.
- Server keys: `bincode(ServerKeyMaterial)` at the path passed to `--server-out`.
- Public keys: `bincode(PublicKeyMaterial)` at the path passed to `--public-out`.
- Ciphertexts: `enc:` prefix + base64-encoded `bincode(tfhe::FheUint64)`.

Keep key files secret; ciphertexts can be shared.
