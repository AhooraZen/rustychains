use std::env;
use std::fs;
use std::path::PathBuf;

fn expected_elf_machine(target_arch: &str) -> Option<(u16, u8)> {
    // (e_machine, EI_CLASS: 1=32-bit, 2=64-bit)
    match target_arch {
        "x86_64" => Some((62, 2)),   // EM_X86_64
        "aarch64" => Some((183, 2)), // EM_AARCH64
        "arm" => Some((40, 1)),      // EM_ARM
        "x86" => Some((3, 1)),       // EM_386
        "riscv64" => Some((243, 2)), // EM_RISCV
        _ => None,
    }
}

fn validate_elf_for_target(bytes: &[u8], so_path: &str, target_arch: &str, target_endian: &str) {
    if bytes.len() < 20 || &bytes[0..4] != b"\x7fELF" {
        panic!("RUSTYCHAINS_PRELOAD_SO={so_path} is not a valid ELF shared object");
    }
    let ei_class = bytes[4];
    let min_hdr_len = if ei_class == 2 { 64 } else { 52 };
    if bytes.len() < min_hdr_len {
        panic!(
            "RUSTYCHAINS_PRELOAD_SO={so_path} has truncated ELF header ({} < {min_hdr_len} bytes)",
            bytes.len()
        );
    }
    let ei_data = bytes[5]; // 1 = little-endian, 2 = big-endian
    match (target_endian, ei_data) {
        ("little", 1) | ("big", 2) | ("", 1 | 2) => {}
        _ => panic!(
            "RUSTYCHAINS_PRELOAD_SO={so_path} endianness mismatch: \
             got EI_DATA={ei_data}, expected target_endian={target_endian}"
        ),
    }
    let (e_type, e_machine) = match ei_data {
        1 => (
            u16::from_le_bytes([bytes[16], bytes[17]]),
            u16::from_le_bytes([bytes[18], bytes[19]]),
        ),
        2 => (
            u16::from_be_bytes([bytes[16], bytes[17]]),
            u16::from_be_bytes([bytes[18], bytes[19]]),
        ),
        other => panic!("RUSTYCHAINS_PRELOAD_SO={so_path} has invalid ELF endianness {other}"),
    };
    if e_type != 3 {
        panic!(
            "RUSTYCHAINS_PRELOAD_SO={so_path} is not an ELF shared object (expected ET_DYN=3, got e_type={e_type})"
        );
    }
    if let Some((want_machine, want_class)) = expected_elf_machine(target_arch)
        && (e_machine != want_machine || ei_class != want_class)
    {
        panic!(
            "RUSTYCHAINS_PRELOAD_SO={so_path} architecture mismatch: \
             got ELF class={ei_class} e_machine={e_machine}, \
             expected class={want_class} e_machine={want_machine} for target_arch={target_arch}"
        );
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=RUSTYCHAINS_PRELOAD_SO");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR set by cargo"));
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_endian = env::var("CARGO_CFG_TARGET_ENDIAN").unwrap_or_default();
    let target = env::var("TARGET").unwrap_or_else(|_| target_arch.clone());
    let profile = env::var("PROFILE").unwrap_or_default();
    let dst = out_dir.join("librustychains_preload.so");

    if let Ok(so_path) = env::var("RUSTYCHAINS_PRELOAD_SO")
        && !so_path.is_empty()
    {
        println!("cargo:rerun-if-changed={so_path}");
        let bytes = fs::read(&so_path)
            .unwrap_or_else(|e| panic!("failed to read RUSTYCHAINS_PRELOAD_SO={so_path}: {e}"));
        validate_elf_for_target(&bytes, &so_path, &target_arch, &target_endian);
        fs::write(&dst, bytes).expect("failed to write embedded preload so");
    } else {
        if profile == "release" {
            println!(
                "cargo:warning=RUSTYCHAINS_PRELOAD_SO is not set for release build ({target}); \
                 Engine 3 (preload) will be unavailable. Build `rustychains-preload` for `{target}` \
                 first and pass RUSTYCHAINS_PRELOAD_SO=<path>."
            );
        }
        fs::write(&dst, []).expect("failed to write empty preload placeholder");
    }
}
