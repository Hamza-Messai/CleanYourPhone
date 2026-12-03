use std::{
    fs::File,
    io::{self, Read, Write},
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
    /// Build a deterministic, schema-normalized JSON export without overwriting output.
    Build {
        #[arg(value_name = "PACK_JSON")]
        input: PathBuf,
        #[arg(short, long, value_name = "OUTPUT_JSON")]
        output: PathBuf,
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

#[derive(Debug, Serialize)]
struct BuildSummary {
    status: &'static str,
    byte_count: usize,
    sha256: String,
    profile_count: usize,
    package_count: usize,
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
        Command::Build { input, output } => {
            let bytes = read_bounded(&input)?;
            let text = std::str::from_utf8(&bytes)?;
            let pack = parse_pack(text)?;
            let output_bytes = deterministic_export(pack)?;
            write_new_file(&output, &output_bytes)?;
            let summary = BuildSummary {
                status: "canonical_export_untrusted",
                byte_count: output_bytes.len(),
                sha256: sha256_hex(&output_bytes),
                profile_count: serde_json::from_slice::<KnowledgePack>(&output_bytes)?.profiles.len(),
                package_count: serde_json::from_slice::<KnowledgePack>(&output_bytes)?.packages.len(),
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

fn deterministic_export(mut pack: KnowledgePack) -> Result<Vec<u8>, serde_json::Error> {
    pack.profiles.sort_by(|left, right| left.profile_id.cmp(&right.profile_id));
    for profile in &mut pack.profiles {
        profile.model_aliases.sort();
        profile.product_names.sort();
        profile.device_codenames.sort();
        profile.fingerprint_prefixes.sort();
    }

    pack.packages.sort_by(|left, right| left.package_name.cmp(&right.package_name));
    for package in &mut pack.packages {
        package.dependencies.sort();
        package.provided_services.sort();
        package.required_services.sort();
        package.compatibility.manufacturers.sort();
        package.compatibility.device_codenames.sort();
        package.compatibility.fingerprint_prefixes.sort();
        package.evidence.sort_by(|left, right| {
            (&left.source_id, &left.record_id, &left.source_version)
                .cmp(&(&right.source_id, &right.record_id, &right.source_version))
        });
    }

    let mut output = serde_json::to_vec_pretty(&pack)?;
    output.push(b'\\n');
    Ok(output)
}

/// Creates a new export only. Existing files and symlink targets are never overwritten.
fn write_new_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() as u64 > MAX_PACK_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "canonical export exceeds the 16 MiB authoring-tool limit",
        ));
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)?;
    if let Err(error) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    Ok(())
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
    fn deterministic_export_is_independent_of_set_order() {
        let original = parse_pack(include_str!("../../data/baseline.v1.json")).unwrap();
        let mut reordered = original.clone();
        reordered.profiles.reverse();
        reordered.packages.reverse();
        for profile in &mut reordered.profiles {
            profile.model_aliases.reverse();
            profile.product_names.reverse();
            profile.device_codenames.reverse();
            profile.fingerprint_prefixes.reverse();
        }
        for package in &mut reordered.packages {
            package.dependencies.reverse();
            package.provided_services.reverse();
            package.required_services.reverse();
            package.compatibility.manufacturers.reverse();
            package.compatibility.device_codenames.reverse();
            package.compatibility.fingerprint_prefixes.reverse();
            package.evidence.reverse();
        }

        assert_eq!(
            deterministic_export(original).unwrap(),
            deterministic_export(reordered).unwrap()
        );
    }

    #[test]
    fn deterministic_export_downgrades_self_asserted_trust() {
        let mut value: serde_json::Value =
            serde_json::from_str(include_str!("../../data/baseline.v1.json")).unwrap();
        value["source"]["trust"] = serde_json::Value::String("official_reviewed".into());
        value["source"]["validation"] = serde_json::Value::String("signature_valid".into());
        let imported = parse_pack(&value.to_string()).unwrap();
        let exported = deterministic_export(imported).unwrap();
        let json: serde_json::Value = serde_json::from_slice(&exported).unwrap();
        assert_eq!(json["source"]["trust"], "unverified");
        assert_eq!(json["source"]["validation"], "schema_valid");
    }

    #[test]
    fn digest_is_stable_for_exact_bytes() {
        assert_eq!(
            sha256_hex(b"CleanYourPhone"),
            "2216938c05294a9f5dc5840b14aac60efe5c220209d2dfe5ec1bf873e519317d"
        );
    }
}
