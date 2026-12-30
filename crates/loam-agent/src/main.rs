use composefs::fsverity::Sha256HashValue;
use composefs::repository::Repository;

fn main() {
    let _ = std::any::type_name::<Repository<Sha256HashValue>>();
    eprintln!("loam-agent: KVM builder appliance RPC daemon not yet implemented");
    std::process::exit(1);
}
