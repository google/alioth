// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use std::fs::File;
use std::os::unix::fs::FileExt;
use std::panic::resume_unwind;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use alioth::blk::qcow2::{QCOW2_MAX_BACKING_DEPTH, Qcow2, Qcow2Options};
use alioth::blk::{Error as BlkError, ImageFormat};
use alioth::errors::{DebugTrace, trace_error};
use clap::{Args, Subcommand};
use snafu::{ResultExt, Snafu};

const ZERO_CHECK_BLOCK: usize = 1024;
const MAX_CONVERT_WORKERS: usize = 8;
/// Number of consecutive guest clusters a worker converts at a time.
const CONVERT_BATCH: u64 = 16;

#[derive(Args, Debug)]
pub struct ImgArgs {
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Convert an image from one format to another.
    Convert(ConvertArgs),
}

#[derive(Args, Debug)]
struct ConvertArgs {
    /// Input file format
    #[arg(short = 'f', long, default_value = "qcow2")]
    source_format: Box<str>,

    /// Output file format
    #[arg(short = 'O', long, default_value = "raw")]
    target_format: Box<str>,

    /// Allow opening QCOW2 backing files
    #[arg(long)]
    backing_files: bool,

    /// Input file
    input: Box<Path>,

    /// Output file
    output: Box<Path>,
}

#[trace_error]
#[derive(Snafu, DebugTrace)]
#[snafu(module, context(suffix(false)))]
pub enum Error {
    #[snafu(display("Error from OS"), context(false))]
    System { error: std::io::Error },
    #[snafu(display("Failed to access block image"), context(false))]
    Blk { source: BlkError },
    #[snafu(display("Failed to parse {arg}"))]
    ParseArg {
        arg: String,
        error: serde_aco::Error,
    },
    #[snafu(display("Failed to convert image from {from:?} to {to:?}"))]
    Conversion { from: ImageFormat, to: ImageFormat },
}

type Result<T, E = Error> = std::result::Result<T, E>;

pub fn exec(args: ImgArgs) -> Result<()> {
    match args.cmd {
        Command::Convert(args) => convert(args),
    }
}

fn convert(args: ConvertArgs) -> Result<()> {
    let from: ImageFormat = serde_aco::from_arg(&args.source_format).context(error::ParseArg {
        arg: args.source_format,
    })?;
    let to: ImageFormat = serde_aco::from_arg(&args.target_format).context(error::ParseArg {
        arg: args.target_format,
    })?;
    if from == ImageFormat::Qcow2 && to == ImageFormat::Raw {
        convert_qcow2_to_raw(&args.input, &args.output, args.backing_files)
    } else {
        error::Conversion { from, to }.fail()
    }
}

fn convert_qcow2_to_raw(input: &Path, output: &Path, backing_files: bool) -> Result<()> {
    let open = || {
        Qcow2::open(
            input,
            Qcow2Options {
                readonly: true,
                max_backing_depth: backing_files.then_some(QCOW2_MAX_BACKING_DEPTH),
            },
        )
    };
    let img = open()?;
    let num_clusters = img.size().div_ceil(img.cluster_size());
    let num_workers = thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(MAX_CONVERT_WORKERS)
        .min(num_clusters.div_ceil(CONVERT_BATCH) as usize);
    // Every worker has its own reader. All of them are opened before any
    // work starts, so that a failure to open one fails the whole conversion
    // right away.
    let other_imgs = (1..num_workers)
        .map(|_| open())
        .collect::<Result<Vec<_>, _>>()?;
    let output = File::create(output)?;
    output.set_len(img.size())?;

    let next_cluster = AtomicU64::new(0);
    thread::scope(|s| {
        let (output, next_cluster) = (&output, &next_cluster);
        let workers: Vec<_> = other_imgs
            .into_iter()
            .map(|img| s.spawn(move || convert_clusters(img, output, next_cluster)))
            .collect();
        let mut ret = convert_clusters(img, output, next_cluster);
        for worker in workers {
            ret = ret.and(worker.join().unwrap_or_else(|e| resume_unwind(e)));
        }
        ret
    })
}

/// Copies batches of guest clusters from `img` to `output`, until
/// `next_cluster`, which all workers share, reaches the end of the image.
fn convert_clusters(mut img: Qcow2, output: &File, next_cluster: &AtomicU64) -> Result<()> {
    let virtual_size = img.size();
    let cluster_size = img.cluster_size();
    let num_clusters = virtual_size.div_ceil(cluster_size);
    let mut buf = vec![0u8; cluster_size as usize];
    loop {
        let start = next_cluster.fetch_add(CONVERT_BATCH, Ordering::Relaxed);
        if start >= num_clusters {
            return Ok(());
        }
        for cluster in start..num_clusters.min(start + CONVERT_BATCH) {
            let offset = cluster * cluster_size;
            let len = (virtual_size - offset).min(cluster_size) as usize;
            let slice = &mut buf[..len];
            let copied = img.read_at(slice, offset).and_then(|()| {
                if is_zero(slice) {
                    Ok(())
                } else {
                    output.write_all_at(slice, offset)
                }
            });
            if let Err(e) = copied {
                // The conversion has failed, so stop the other workers too.
                next_cluster.store(num_clusters, Ordering::Relaxed);
                return Err(e.into());
            }
        }
    }
}

/// Returns `true` if all bytes of `buf` are zero.
///
/// It checks a block at a time instead of stopping at the first non-zero byte,
/// so that the compiler can vectorize the loop.
fn is_zero(buf: &[u8]) -> bool {
    buf.chunks(ZERO_CHECK_BLOCK)
        .all(|block| block.iter().fold(0, |acc, b| acc | b) == 0)
}

#[cfg(test)]
#[path = "img_test.rs"]
mod tests;
