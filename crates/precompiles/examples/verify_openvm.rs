// SPDX-License-Identifier: Apache-2.0
use std::{env, fs, io};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = env::args_os()
        .nth(1)
        .ok_or("expected a binary calldata file")?;
    let data = fs::read(path)?;
    let output = arc_precompiles::openvm::run(u64::MAX, &data, 0)
        .map_err(|e| io::Error::other(e.to_string()))?;
    if !output.is_success() {
        return Err("OpenVM verification failed".into());
    }
    println!(
        "public_output=0x{} precompile_gas={} calldata_bytes={}",
        alloy_primitives::hex::encode(output.bytes),
        output.gas_used,
        data.len()
    );
    Ok(())
}
