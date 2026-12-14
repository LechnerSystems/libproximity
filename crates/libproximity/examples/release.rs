// Copyright (c) 2026 Julian Lechner
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Release key and release signature.
//!
//! ```text
//! cargo run --example release --features pairing -- keygen <public-key-out> <secret-key-out>
//! cargo run --example release --features pairing -- sign <checksums> <signature-out>
//! cargo run --example release --features pairing -- verify <checksums> <signature> <public-key>
//! ```
//!
//! `keygen` writes the public key as bytes and the secret key as one line of hex text. It never overwrites
//! a file. `sign` reads the secret key from the environment variable `LP_RELEASE_KEY`, so it does not show
//! up in the command line or in a log.

use std::error::Error;
use std::fs::{self, OpenOptions};
use std::io::Write;

use libproximity::pairing::identity::{self, IdentityKey, IdentitySecret};
use libproximity::release::{self, ReleaseSignature};
use zeroize::Zeroizing;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["keygen", public_out, secret_out] => {
            let (key, secret) = identity::generate()?;
            create(public_out)?.write_all(key.as_bytes())?;
            create(secret_out)?.write_all(to_hex(&secret.export()).as_bytes())?;
        }
        ["sign", checksums, signature_out] => {
            let hex = Zeroizing::new(std::env::var("LP_RELEASE_KEY").map_err(|_| "LP_RELEASE_KEY is not set")?);
            let secret = IdentitySecret::from_bytes(&from_hex(hex.trim()).ok_or("LP_RELEASE_KEY is not hex text")?)?;
            fs::write(signature_out, release::sign(&fs::read(checksums)?, &secret)?.as_bytes())?;
        }
        ["verify", checksums, signature, public_key] => {
            let key = IdentityKey::from_bytes(&fs::read(public_key)?)?;
            release::verify(&fs::read(checksums)?, &ReleaseSignature::from_bytes(&fs::read(signature)?)?, &key)?;
            println!("signature valid");
        }
        _ => return Err("usage: release keygen <public-key-out> <secret-key-out> | sign <checksums> <signature-out> | verify <checksums> <signature> <public-key>".into()),
    }
    Ok(())
}

fn create(path: &str) -> std::io::Result<fs::File> {
    OpenOptions::new().write(true).create_new(true).open(path)
}

fn to_hex(bytes: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn from_hex(hex: &str) -> Option<Zeroizing<Vec<u8>>> {
    if !hex.len().is_multiple_of(2) || !hex.is_ascii() {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect::<Option<Vec<u8>>>()
        .map(Zeroizing::new)
}
