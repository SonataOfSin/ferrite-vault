use std::env;
use std::fs;
use std::io::{self, Read};
use std::process::ExitCode;

use ferrite_vault::chacha20poly1305::{aead_open, aead_seal};
use ferrite_vault::sha256::{zeroize_bytes, Sha256};
use ferrite_vault::vault::{
    hex_encode, inspect_vault, open_vault, seal_vault, DEFAULT_PBKDF2_ITERATIONS,
};

fn print_usage() {
    eprintln!(
        "Usage:\n  \
         ferrite-vault verify-vectors\n  \
         ferrite-vault seal <in_file> <out.fvlt> --passphrase-env <VAR> [--iterations <N>]\n  \
         ferrite-vault seal <in_file> <out.fvlt> --passphrase-stdin [--iterations <N>]\n  \
         ferrite-vault open <in.fvlt> <out_file> --passphrase-env <VAR>\n  \
         ferrite-vault open <in.fvlt> <out_file> --passphrase-stdin\n  \
         ferrite-vault inspect <in.fvlt>\n\n\
         Note: Direct `--passphrase <secret>` CLI flags are intentionally omitted so secrets\n\
         do not appear in Linux `/proc/<pid>/cmdline` process listings."
    );
}

fn read_passphrase(args: &[String]) -> Result<Vec<u8>, String> {
    if args.iter().any(|a| a == "--passphrase") {
        return Err(
            "refusing `--passphrase` on argv (exposes secret in /proc/<pid>/cmdline); use `--passphrase-env VAR` or `--passphrase-stdin`".to_string(),
        );
    }
    if let Some(pos) = args.iter().position(|a| a == "--passphrase-env") {
        let var_name = args.get(pos + 1).ok_or_else(|| {
            "missing environment variable name after --passphrase-env".to_string()
        })?;
        let val = env::var(var_name)
            .map_err(|_| format!("environment variable '{var_name}' is not set"))?;
        if val.is_empty() {
            return Err(format!("environment variable '{var_name}' is empty"));
        }
        return Ok(val.into_bytes());
    }
    if args.iter().any(|a| a == "--passphrase-stdin") {
        let mut buf = String::new();
        io::stdin()
            .read_to_string(&mut buf)
            .map_err(|e| format!("failed reading stdin: {e}"))?;
        let trimmed = buf.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            return Err("empty passphrase read from stdin".to_string());
        }
        return Ok(trimmed.as_bytes().to_vec());
    }
    Err("specify either `--passphrase-env <VAR>` or `--passphrase-stdin`".to_string())
}

fn parse_iterations(args: &[String]) -> Result<u32, String> {
    if let Some(pos) = args.iter().position(|a| a == "--iterations") {
        let raw = args
            .get(pos + 1)
            .ok_or_else(|| "missing integer after --iterations".to_string())?;
        raw.parse::<u32>()
            .map_err(|_| format!("invalid iteration count: {raw}"))
    } else {
        Ok(DEFAULT_PBKDF2_ITERATIONS)
    }
}

fn run_self_test() -> Result<(), String> {
    let sha = hex_encode(&Sha256::digest(b"abc"));
    if sha != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
        return Err("FIPS 180-4 SHA-256 vector mismatch".to_string());
    }

    let key: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
    let nonce = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    let aad = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    let msg = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let (ct, tag) = aead_seal(&key, &nonce, &aad, msg);
    if hex_encode(&tag) != "1ae10b594f09e26a7e902ecbd0600691" {
        return Err("RFC 8439 Section 2.8.2 AEAD tag mismatch".to_string());
    }
    let opened = aead_open(&key, &nonce, &aad, &ct, &tag)
        .map_err(|_| "RFC 8439 AEAD open failed".to_string())?;
    if opened != msg {
        return Err("RFC 8439 AEAD plaintext mismatch".to_string());
    }

    let blob = seal_vault(b"ferrite-header-aad-check", b"lab-key-2026", 15_000)
        .map_err(|e| e.to_string())?;
    let mut tampered = blob.clone();
    tampered[20] ^= 0x80; // flip salt bit inside authenticated header
    if open_vault(&tampered, b"lab-key-2026").is_ok() {
        return Err("tampered vault header was unexpectedly accepted".to_string());
    }

    println!("FIPS 180-4 SHA-256 vector          : OK");
    println!("RFC 8439 ChaCha20-Poly1305 AEAD    : OK (tag 1ae10b594f09e26a7e902ecbd0600691)");
    println!("Container header AAD tamper check  : OK (rejected modified header before decrypt)");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }

    match args[0].as_str() {
        "verify-vectors" => {
            if let Err(err) = run_self_test() {
                eprintln!("self-test failed: {err}");
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        "inspect" => {
            let Some(path) = args.get(1) else {
                print_usage();
                return ExitCode::from(2);
            };
            let blob = match fs::read(path) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("error reading {path}: {e}");
                    return ExitCode::from(1);
                }
            };
            match inspect_vault(&blob) {
                Ok(hdr) => {
                    println!("Container        : {path}");
                    println!("Format version   : {}", hdr.version);
                    println!(
                        "KDF              : PBKDF2-HMAC-SHA256 ({} iterations)",
                        hdr.iterations
                    );
                    println!("Salt (16 B)      : {}", hex_encode(&hdr.salt));
                    println!("Nonce (12 B)     : {}", hex_encode(&hdr.nonce));
                    println!("Ciphertext bytes : {}", hdr.ciphertext_len);
                    println!("Poly1305 tag     : {}", hex_encode(&hdr.tag));
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "seal" => {
            if args.len() < 4 {
                print_usage();
                return ExitCode::from(2);
            }
            let in_path = &args[1];
            let out_path = &args[2];
            let mut pass = match read_passphrase(&args[3..]) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            let iterations = match parse_iterations(&args[3..]) {
                Ok(it) => it,
                Err(e) => {
                    zeroize_bytes(&mut pass);
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            let mut plaintext = match fs::read(in_path) {
                Ok(b) => b,
                Err(e) => {
                    zeroize_bytes(&mut pass);
                    eprintln!("error reading {in_path}: {e}");
                    return ExitCode::from(1);
                }
            };

            let sealed = seal_vault(&plaintext, &pass, iterations);
            zeroize_bytes(&mut plaintext);
            zeroize_bytes(&mut pass);

            match sealed {
                Ok(blob) => {
                    if let Err(e) = fs::write(out_path, &blob) {
                        eprintln!("error writing {out_path}: {e}");
                        return ExitCode::from(1);
                    }
                    println!("Sealed {} bytes -> {out_path}", blob.len());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "open" => {
            if args.len() < 4 {
                print_usage();
                return ExitCode::from(2);
            }
            let in_path = &args[1];
            let out_path = &args[2];
            let mut pass = match read_passphrase(&args[3..]) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(2);
                }
            };
            let blob = match fs::read(in_path) {
                Ok(b) => b,
                Err(e) => {
                    zeroize_bytes(&mut pass);
                    eprintln!("error reading {in_path}: {e}");
                    return ExitCode::from(1);
                }
            };
            let opened = open_vault(&blob, &pass);
            zeroize_bytes(&mut pass);

            match opened {
                Ok(mut pt) => {
                    let res = fs::write(out_path, &pt);
                    let len = pt.len();
                    zeroize_bytes(&mut pt);
                    if let Err(e) = res {
                        eprintln!("error writing {out_path}: {e}");
                        return ExitCode::from(1);
                    }
                    println!("Verified and decrypted {len} bytes -> {out_path}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        _ => {
            print_usage();
            ExitCode::from(2)
        }
    }
}
