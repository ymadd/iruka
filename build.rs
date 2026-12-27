fn main() {
    // cargo compares timestamps. Run touch after restoring an older copy
    println!("cargo::rerun-if-changed=tools/link.py");
    println!("cargo::rerun-if-changed=tools/fap.ld");
}
