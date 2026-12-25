//! History that a shared repository took before it had a rule, for tests of
//! what it does with that now.

use std::fs;
use std::path::Path;

/// Copies every object of `from` that `to` lacks, as a push of then left them
/// there: one that is refused today sends nothing.
pub fn objects(from: &Path, to: &Path) {
    let (from, to) = (from.join(".sc/objects"), to.join(".sc/objects"));
    for shard in fs::read_dir(from).unwrap() {
        let shard = shard.unwrap();
        let there = to.join(shard.file_name());
        fs::create_dir_all(&there).unwrap();
        for o in fs::read_dir(shard.path()).unwrap() {
            let o = o.unwrap();
            let at = there.join(o.file_name());
            if !at.exists() {
                fs::copy(o.path(), at).unwrap();
            }
        }
    }
}
