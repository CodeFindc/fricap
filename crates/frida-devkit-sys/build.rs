use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=FRIDA_DEVKIT_ARM64");
    println!("cargo:rerun-if-env-changed=FRIDA_DEVKIT_X86_64");
    println!("cargo:rerun-if-env-changed=FRIDA_DEVKIT_DIR");

    let enabled = env::var("CARGO_FEATURE_FRIDA_DEVKIT").is_ok();
    if !enabled {
        return;
    }

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();

    let devkit_dir = if let Ok(explicit) = env::var("FRIDA_DEVKIT_DIR") {
        PathBuf::from(explicit)
    } else if target_os == "android" && target_arch == "aarch64" {
        PathBuf::from(
            env::var("FRIDA_DEVKIT_ARM64")
                .expect("FRIDA_DEVKIT_ARM64 must point to extracted frida-core-devkit android-arm64 dir"),
        )
    } else if target_os == "android" && target_arch == "x86_64" {
        PathBuf::from(
            env::var("FRIDA_DEVKIT_X86_64")
                .expect("FRIDA_DEVKIT_X86_64 must point to extracted frida-core-devkit android-x86_64 dir"),
        )
    } else {
        panic!(
            "frida-devkit feature requires FRIDA_DEVKIT_DIR on non-android target ({target_os}/{target_arch})"
        );
    };

    let archive = devkit_dir.join("libfrida-core.a");
    assert!(
        archive.exists(),
        "libfrida-core.a not found at {}",
        archive.display()
    );

    println!("cargo:rustc-link-search=native={}", devkit_dir.display());
    println!("cargo:rustc-link-lib=static=frida-core");

    if target_os == "android" {
        // System libraries required by static libfrida-core.a (GLib/GIO/Gum/QuickJS).
        println!("cargo:rustc-link-lib=log");
        println!("cargo:rustc-link-lib=z");
        println!("cargo:rustc-link-lib=dl");
        println!("cargo:rustc-link-lib=m");
        println!("cargo:rustc-link-lib=c");

        // Link NDK's compiler-rt builtins (provides `__clear_cache` required by frida-gum).
        // Because rustc invokes clang with `-nodefaultlibs`, builtins aren't pulled in automatically.
        let rt_arch = match target_arch.as_str() {
            "aarch64" => "aarch64",
            "x86_64" => "x86_64",
            "arm" => "arm",
            "x86" => "i686",
            other => other,
        };
        if let Ok(ndk_home) = env::var("ANDROID_NDK_HOME").or_else(|_| env::var("ANDROID_NDK_ROOT")) {
            let clang_root = PathBuf::from(&ndk_home)
                .join("toolchains")
                .join("llvm")
                .join("prebuilt");
            if let Ok(hosts) = std::fs::read_dir(&clang_root) {
                'outer: for host in hosts.flatten() {
                    let lib_clang = host.path().join("lib").join("clang");
                    if let Ok(vers) = std::fs::read_dir(&lib_clang) {
                        for ver in vers.flatten() {
                            let linux_dir = ver.path().join("lib").join("linux");
                            let candidate =
                                linux_dir.join(format!("libclang_rt.builtins-{rt_arch}-android.a"));
                            if candidate.exists() {
                                println!("cargo:rustc-link-search=native={}", linux_dir.display());
                                println!(
                                    "cargo:rustc-link-lib=static=clang_rt.builtins-{rt_arch}-android"
                                );
                                break 'outer;
                            }
                        }
                    }
                }
            }
        } else {
            // CI fallback: ask the target clang directly for compiler-rt builtins path
            let cc_env = format!(
                "CARGO_TARGET_{}_LINKER",
                env::var("TARGET")
                    .unwrap_or_default()
                    .to_ascii_uppercase()
                    .replace('-', "_")
            );
            if let Ok(cc) = env::var(cc_env) {
                if let Ok(out) = std::process::Command::new(cc)
                    .arg("-print-libgcc-file-name")
                    .output()
                {
                    let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
                    if let (Some(dir), Some(stem)) = (p.parent(), p.file_stem()) {
                        let name = stem.to_string_lossy();
                        let stripped = name.strip_prefix("lib").unwrap_or(&name);
                        println!("cargo:rustc-link-search=native={}", dir.display());
                        println!("cargo:rustc-link-lib=static={stripped}");
                    }
                }
            }
        }
    } else if target_os == "linux" {
        println!("cargo:rustc-link-lib=pthread");
        println!("cargo:rustc-link-lib=dl");
        println!("cargo:rustc-link-lib=m");
        println!("cargo:rustc-link-lib=rt");
        println!("cargo:rustc-link-lib=resolv");
    }
}
