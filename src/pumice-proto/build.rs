use std::env;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto_file = "../../proto/pumice/v1/sandbox.proto";
    let proto_dir = "../../proto";

    println!("cargo:rerun-if-changed={proto_file}");
    println!("cargo:rerun-if-env-changed=CARGO_FEATURE_GRPC");

    if env::var_os("CARGO_FEATURE_GRPC").is_some() {
        let out_dir = PathBuf::from(env::var("OUT_DIR")?);
        let descriptor_path = out_dir.join("pumice_v1_descriptor.bin");

        tonic_prost_build::configure()
            .file_descriptor_set_path(&descriptor_path)
            .compile_protos(&[proto_file], &[proto_dir])?;
    }

    Ok(())
}
