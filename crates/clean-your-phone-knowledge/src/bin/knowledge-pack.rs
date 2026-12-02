use std::{
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::{Parser, Subcommand};
use clean_your_phone_knowledge::{KnowledgePack, parse_pack};
use serde::Serialize;
use sha2::{Digest, Sha256};

const MAX_PACK_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Parser)]
#[command(
    name = "knowledge-pack",
    version,
    about = "Offline validation and fingerprinting for data-only CleanYourPhone knowledge packs"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Parse and validate a pack against the current knowledge schema.
    Validate {
        #[arg(value_name = "PACK_JSON")]
        input: PathBuf,
    },
    /// Print the SHA-256 digest of the exact pack bytes without modifying the file.
    Digest {
        #[arg(value_name = "PACK_JSON")]
        input: PathBuf,
    },
}

#[derive(Debug, Serialize)]
struct ValidationSummary {
    status: &'static str,
    schema_version: u32,
    source_id: String,
    pack_id: String,
    pack_version: String,
    profile_count: usize,
    package_count: usize,
    payload_sha256: String,
}

#[derive(Debug, Serialize)]
struct DigestSummary {
    byte_count: usize,
    sha256: String,
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("knowledge-pack: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Command::Validate { input } => {
            let bytes = read_bounded(&input)?;
            let text = std::str::from_utf8(&bytes)?;
            let pack = parse_pack(text)?;
            let summary = summarize(&pack, &bytes);
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
        Command::Digest { input } => {
            let bytes = read_bounded(&input)?;
            let summary = DigestSummary {
                byte_count: bytes.len(),
                sha256: sha256_hex(&bytes),
            };
            println!("{}", serde_json::to_string_pretty(&summary)?);
        }
    }
    Ok(())
}

fn read_bounded(path: &Path) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    if file.metadata()?.len() > MAX_PACK_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "pack exceeds the 16 MiB authoring-tool limit",
        ));
    }
    read_bounded_reader(file)
}

fn read_bounded_reader(reader: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut limited = reader.take(MAX_PACK_BYTES + 1);
    limited.read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_PACK_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "pack exceeds the 16 MiB authoring-tool limit",
        ));
    }
    Ok(bytes)
}

fn summarize(pack: &KnowledgePack, exact_bytes: &[u8]) -> ValidationSummary {
    ValidationSummary {
        status: "schema_valid_untrusted",
        schema_version: pack.schema_version,
        source_id: pack.source.source_id.clone(),
        pack_id: pack.pack_id.clone(),
        pack_version: pack.pack_version.clone(),
        profile_count: pack.profiles.len(),
        package_count: pack.packages.len(),
        payload_sha256: sha256_hex(exact_bytes),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(bytes);
    let mut output = String::with_capacity(digest.len() * 2);
    for byte in digest {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn bundled_baseline_is_accepted_by_the_authoring_validator() {
        let pack = parse_pack(include_str!("../../data/baseline.v1.json"))
            .expect("bundled baseline should satisfy the current schema");
        let summary = summarize(&pack, b"fixture");
        assert_eq!(summary.status, "schema_valid_untrusted");
        assert_eq!(summary.source_id, pack.source.source_id);
        assert_eq!(summary.package_count, pack.packages.len());
        assert_eq!(summary.profile_count, pack.profiles.len());
    }

    #[test]
    fn bounded_reader_rejects_oversized_input() {
        let input = Cursor::new(vec![b'x'; (MAX_PACK_BYTES + 1) as usize]);
        let error = read_bounded_reader(input).expect_err("oversized input must be rejected");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn digest_is_stable_for_exact_bytes() {
        assert_eq!(
            sha256_hex(b"CleanYourPhone"),
            "2216938c05294a9f5dc5840b14aac60efe5c220209d2dfe5ec1bf873e519317d"
        );
    }
}
