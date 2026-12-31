fn main() {
    assert_eq!(std::env::var("CARGO_CFG_TARGET_OS").unwrap(), "macos");
    println!("cargo:rerun-if-changed=peer.c");
    cc::Build::new()
        .file("peer.c")
        .warnings_into_errors(true)
        .compile("flow_redirector_peer");
    println!("cargo:rustc-link-lib=framework=Security");
    println!("cargo:rustc-link-lib=framework=CoreFoundation");
}
