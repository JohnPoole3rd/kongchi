use std::path::PathBuf;
use std::process::ExitCode;

use kongchi_sandbox::{probe, run_command};

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(command) = args.next() else {
        usage();
        return ExitCode::FAILURE;
    };
    match command.as_str() {
        "probe" => {
            println!("{:#?}", probe());
            ExitCode::SUCCESS
        }
        "__enter" => {
            let mut rootfs: Option<PathBuf> = None;
            let mut worktree: Option<PathBuf> = None;
            let mut command: Vec<String> = Vec::new();
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--root" => rootfs = args.next().map(PathBuf::from),
                    "--worktree" => worktree = args.next().map(PathBuf::from),
                    "--" => {
                        command.extend(args);
                        break;
                    }
                    _ => {
                        eprintln!("unknown __enter argument: {arg}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            let (Some(rootfs), Some(worktree)) = (rootfs, worktree) else {
                eprintln!("__enter needs --root and --worktree");
                return ExitCode::FAILURE;
            };
            match kongchi_sandbox::run::enter(&rootfs, &worktree, &command) {
                Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
                Err(error) => {
                    eprintln!("kongchi-sandbox: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        "run" => {
            let mut root: Option<PathBuf> = None;
            let mut timeout_secs = 300u64;
            let mut command: Vec<String> = Vec::new();
            while let Some(arg) = args.next() {
                if arg == "--root" {
                    let Some(value) = args.next() else {
                        eprintln!("--root needs a path");
                        return ExitCode::FAILURE;
                    };
                    root = Some(PathBuf::from(value));
                } else if arg == "--timeout" {
                    let Some(value) = args.next() else {
                        eprintln!("--timeout needs seconds");
                        return ExitCode::FAILURE;
                    };
                    match value.parse::<u64>() {
                        Ok(value) => timeout_secs = value.clamp(1, 900),
                        Err(_) => {
                            eprintln!("--timeout must be an integer number of seconds");
                            return ExitCode::FAILURE;
                        }
                    }
                } else if arg == "--" {
                    command.extend(args);
                    break;
                } else {
                    eprintln!("unknown argument: {arg}");
                    return ExitCode::FAILURE;
                }
            }
            let Some(root) = root else {
                eprintln!("run needs --root <task-worktree>");
                return ExitCode::FAILURE;
            };
            match run_command(&root, &command, timeout_secs) {
                Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
                Err(error) => {
                    eprintln!("kongchi-sandbox: {error}");
                    ExitCode::FAILURE
                }
            }
        }
        _ => {
            usage();
            ExitCode::FAILURE
        }
    }
}

fn usage() {
    eprintln!("usage: kongchi-sandbox probe");
    eprintln!(
        "       kongchi-sandbox run --root <task-worktree> [--timeout seconds] -- <command...>"
    );
}
