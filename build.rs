fn main() {
    prost_build::Config::new()
        .compile_protos(&["proto/rudp.proto"], &["proto/"])
        .expect("failed to compile protobuf");
}
