use composefs::fsverity::Sha256HashValue;
use composefs::repository::Repository;

fn main() {
    // Compile-time anchor verifying pinned composefs =0.10.1 Repository API linkage.
    let _ = std::any::type_name::<Repository<Sha256HashValue>>();
    eprintln!("loam-init: Spike 0 verified initrd entrypoint not yet implemented");
    std::process::exit(1);
}
