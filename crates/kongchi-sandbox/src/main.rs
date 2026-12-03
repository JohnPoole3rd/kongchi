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
            let mut limits = kongchi_sandbox::CgroupLimits::default();
            let mut command: Vec<String> = Vec::new();
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--root" => {
                        let Some(value) = args.next() else {
                            eprintln!("--root needs a path");
                            return ExitCode::FAILURE;
                        };
                        root = Some(PathBuf::from(value));
                    }
                    "--timeout" => {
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
                    }
                    "--env-file" => {
                        let Some(value) = args.next() else {
                            eprintln!("--env-file needs a path");
                            return ExitCode::FAILURE;
                        };
                        std::env::set_var(kongchi_sandbox::SandboxExtras::ENV_FILE, value);
                    }
                    "--no-cgroup" => limits.enabled = false,
                    "--cgroup-manager" => limits.manager = true,
                    "--memory-max" => {
                        let Some(value) = args.next() else {
                            eprintln!("--memory-max needs bytes");
                            return ExitCode::FAILURE;
                        };
                        match value.parse::<u64>() {
                            Ok(value) => limits.memory_max_bytes = value,
                            Err(_) => {
                                eprintln!("--memory-max must be an integer number of bytes");
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    "--pids-max" => {
                        let Some(value) = args.next() else {
                            eprintln!("--pids-max needs a count");
                            return ExitCode::FAILURE;
                        };
                        match value.parse::<u64>() {
                            Ok(value) => limits.pids_max = value,
                            Err(_) => {
                                eprintln!("--pids-max must be an integer");
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    "--cpu-max" => {
                        let Some(value) = args.next() else {
                            eprintln!("--cpu-max needs \"quota period\" in microseconds");
                            return ExitCode::FAILURE;
                        };
                        let parts: Vec<&str> = value.split_whitespace().collect();
                        let parsed = match parts.as_slice() {
                            [quota, period] => {
                                quota.parse::<u64>().ok().zip(period.parse::<u64>().ok())
                            }
                            _ => None,
                        };
                        match parsed {
                            Some((quota, period)) => {
                                limits.cpu_quota_us = quota;
                                limits.cpu_period_us = period;
                            }
                            None => {
                                eprintln!("--cpu-max must be \"quota period\" in microseconds");
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    "--" => {
                        command.extend(args);
                        break;
                    }
                    other => {
                        eprintln!("unknown argument: {other}");
                        return ExitCode::FAILURE;
                    }
                }
            }
            let Some(root) = root else {
                eprintln!("run needs --root <task-worktree>");
                return ExitCode::FAILURE;
            };
            match run_command(&root, &command, timeout_secs, &limits) {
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
        "       kongchi-sandbox run --root <task-worktree> [--timeout seconds] \\\n\
         \x20           [--no-cgroup] [--cgroup-manager] [--memory-max bytes] \\\n\
         \x20           [--pids-max count] [--cpu-max \"quota_us period_us\"] \\\n\
         \x20           [--env-file path] -- <command...>"
    );
}
