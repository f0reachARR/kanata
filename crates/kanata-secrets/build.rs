//! Generates the gRPC code of the broker interface (with protox, so protoc is not needed).

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto = "../../proto/kanata/broker/v1/broker.proto";
    println!("cargo:rerun-if-changed={proto}");
    let descriptors = protox::compile([proto], ["../../proto"])?;
    tonic_prost_build::configure()
        .build_server(true)
        .compile_fds(descriptors)?;
    Ok(())
}
