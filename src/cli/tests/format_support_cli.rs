//! ELF and MCUboot signing is experimental, and `wsc` says so: `sign` warns,
//! and `verify` refuses these formats by name.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const LIMITS: [&str; 2] = [
    "`wsc verify` does not check these signatures",
    "MCUboot bootloader does not accept the mcuboot one",
];
const NOT_SUPPORTED: &str = "Verifying elf and mcuboot signatures is not supported";

const WASM: &[u8] = &[
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic, version
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type section
    0x03, 0x02, 0x01, 0x00, // function section
    0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // code section
];

fn wsc(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wsc")).args(args).output().unwrap()
}

fn stderr(o: &Output) -> String {
    // clap and the terminal may wrap; compare on single spaces.
    String::from_utf8_lossy(&o.stderr).split_whitespace().collect::<Vec<_>>().join(" ")
}

fn elf() -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[..7].copy_from_slice(&[0x7f, 0x45, 0x4c, 0x46, 2, 1, 1]);
    b[16] = 2; // ET_EXEC
    b[18] = 0xb7; // EM_AARCH64
    b[20] = 1;
    b[52] = 64; // e_ehsize
    b.extend([0x5a; 64]);
    b
}

fn mcuboot() -> Vec<u8> {
    let mut b = vec![0u8; 64];
    b[..4].copy_from_slice(&[0x3d, 0xb8, 0xf3, 0x96]);
    b[8] = 32; // ih_hdr_size
    b[12] = 32; // ih_img_size
    b
}

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("wsc-format-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let d = Dir(dir);
        let o = wsc(&["keygen", "-k", &d.path("sk"), "-K", &d.path("pk")]);
        assert!(o.status.success(), "{}", stderr(&o));
        d
    }

    fn path(&self, f: &str) -> String {
        self.0.join(f).to_str().unwrap().into()
    }

    /// Signs `input` as `format`; the signed file is at `path("out")`.
    fn sign(&self, format: &str, input: &[u8]) -> Output {
        std::fs::write(self.path("in"), input).unwrap();
        wsc(&["sign", "--format", format, "-i", &self.path("in"), "-o", &self.path("out"), "-k", &self.path("sk")])
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn signing_elf_or_mcuboot_warns_and_still_signs() {
    for (format, input) in [("elf", elf()), ("mcuboot", mcuboot())] {
        let d = Dir::new(&format!("sign-{format}"));
        let o = d.sign(format, &input);
        assert!(o.status.success(), "{format}: {}", stderr(&o));
        assert!(Path::new(&d.path("out")).exists());
        for limit in LIMITS {
            assert!(stderr(&o).contains(limit), "{format}: {}", stderr(&o));
        }
    }
}

#[test]
fn verify_refuses_elf_and_mcuboot_by_name() {
    for (format, input) in [("elf", elf()), ("mcuboot", mcuboot())] {
        let d = Dir::new(&format!("verify-{format}"));
        assert!(d.sign(format, &input).status.success());
        for mode in [vec!["-K".to_string(), d.path("pk")], vec!["--keyless".into()]] {
            let mut args = vec!["verify", "--format", format, "-i"];
            let out = d.path("out");
            args.push(&out);
            args.extend(mode.iter().map(String::as_str));
            let o = wsc(&args);
            assert_eq!(o.status.code(), Some(1), "{format} {mode:?}");
            assert!(stderr(&o).contains(NOT_SUPPORTED), "{format} {mode:?}: {}", stderr(&o));
        }
    }
}

#[test]
fn wasm_signs_without_the_warning_and_verifies() {
    let d = Dir::new("wasm");
    let o = d.sign("wasm", WASM);
    assert!(o.status.success(), "{}", stderr(&o));
    assert!(!stderr(&o).contains("experimental"), "{}", stderr(&o));
    for format in [&["--format", "wasm"][..], &[]] {
        let (out, pk) = (d.path("out"), d.path("pk"));
        let o = wsc(&[&["verify", "-i", &out, "-K", &pk], format].concat());
        assert!(o.status.success(), "{format:?}: {}", stderr(&o));
    }
    let o = wsc(&["verify", "--format", "nonsense", "-i", &d.path("out"), "-K", &d.path("pk")]);
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("Unknown format"), "{}", stderr(&o));
}

#[test]
fn help_states_the_limits() {
    let help = |cmd: &str| {
        let o = wsc(&[cmd, "--help"]);
        String::from_utf8_lossy(&o.stdout).split_whitespace().collect::<Vec<_>>().join(" ")
    };
    for limit in LIMITS {
        assert!(help("sign").contains(limit), "{}", help("sign"));
    }
    assert!(help("verify").contains("Only wasm can be verified"), "{}", help("verify"));
}
