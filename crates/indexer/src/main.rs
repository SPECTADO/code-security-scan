//! `css-indexer [ROOT]`: writes the `index.v1` NDJSON records of ROOT (default `/work/src`) to
//! stdout (docs/design/stage2.md § 8). Exit codes: 0 success (problems with single files are
//! reported in the records, never fatal), 1 indexing error (missing or symlinked root, I/O error
//! on stdout). Exit code 2 was the WP1 skeleton's "not implemented" and is no longer produced.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let root = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/work/src"));
    let stdout = std::io::stdout();
    let mut out = std::io::BufWriter::new(stdout.lock());
    match indexer::index_tree(&root, &mut out) {
        Ok(_) => match out.flush() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("css-indexer: {e}");
                ExitCode::from(1)
            }
        },
        Err(e @ indexer::IndexError::NotImplemented { .. }) => {
            eprintln!("css-indexer: {e}");
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("css-indexer: {e}");
            ExitCode::from(1)
        }
    }
}
