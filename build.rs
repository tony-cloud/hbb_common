fn register_transport_v1_cfg() {
    let Some(cargo) = std::env::var_os("CARGO") else {
        return;
    };
    let Ok(output) = std::process::Command::new(cargo).arg("-V").output() else {
        return;
    };
    let version = String::from_utf8_lossy(&output.stdout);
    let cargo_version = version.split_whitespace().nth(1).and_then(|version| {
        let mut parts = version.split('.');
        let major = parts.next()?.parse::<u32>().ok()?;
        let minor = parts.next()?.parse::<u32>().ok()?;
        Some((major, minor))
    });
    if output.status.success() && cargo_version.is_some_and(|version| version >= (1, 80)) {
        println!("cargo:rustc-check-cfg=cfg(feature, values(\"transport-v1\"))");
    }
}

fn main() {
    register_transport_v1_cfg();
    let out_dir = format!("{}/protos", std::env::var("OUT_DIR").unwrap());

    std::fs::create_dir_all(&out_dir).unwrap();

    protobuf_codegen::Codegen::new()
        .pure()
        .out_dir(out_dir)
        .inputs(["protos/rendezvous.proto"])
        .include("protos")
        .customize(protobuf_codegen::Customize::default().tokio_bytes(true))
        .run()
        .expect("Codegen failed.");
}
