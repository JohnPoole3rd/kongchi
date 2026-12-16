use std::path::PathBuf;
use std::process::ExitCode;

use kongchi_sandbox::{probe, run_command};

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let Some(command) = args.next() else {
        usage();
        return ExitCode::FAILURE;
    };
    let Some(command) = command.to_str() else {
        eprintln!("command must be valid UTF-8");
        return ExitCode::FAILURE;
    };
    match command {
        "probe" => {
            println!("{:#?}", probe());
            ExitCode::SUCCESS
        }
        "__enter" => {
            let mut rootfs: Option<PathBuf> = None;
            let mut worktree: Option<PathBuf> = None;
            let mut cache: Option<PathBuf> = None;
            let mut command: Vec<String> = Vec::new();
            while let Some(arg) = args.next() {
                let Some(arg) = arg.to_str() else {
                    eprintln!("__enter arguments must be valid UTF-8");
                    return ExitCode::FAILURE;
                };
                match arg {
                    "--root" => rootfs = args.next().map(PathBuf::from),
                    "--worktree" => worktree = args.next().map(PathBuf::from),
                    "--cache" => cache = args.next().map(PathBuf::from),
                    "--" => {
                        for rest in args.by_ref() {
                            let Ok(rest) = rest.into_string() else {
                                eprintln!("__enter command arguments must be valid UTF-8");
                                return ExitCode::FAILURE;
                            };
                            command.push(rest);
                        }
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
            match kongchi_sandbox::run::enter(&rootfs, &worktree, &command, cache.as_deref()) {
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
            let mut cache: Option<PathBuf> = None;
            let mut limits = kongchi_sandbox::CgroupLimits::default();
            let mut command: Vec<String> = Vec::new();
            while let Some(arg) = args.next() {
                let Some(arg) = arg.to_str() else {
                    eprintln!("arguments must be valid UTF-8");
                    return ExitCode::FAILURE;
                };
                match arg {
                    "--root" => {
                        let Some(value) = args.next() else {
                            eprintln!("--root needs a path");
                            return ExitCode::FAILURE;
                        };
                        root = Some(PathBuf::from(value));
                    }
                    "--cache" => {
                        let Some(value) = args.next() else {
                            eprintln!("--cache needs a path");
                            return ExitCode::FAILURE;
                        };
                        cache = Some(PathBuf::from(value));
                    }
                    "--timeout" => {
                        let Some(value) = args.next() else {
                            eprintln!("--timeout needs seconds");
                            return ExitCode::FAILURE;
                        };
                        let Ok(value) = value.into_string() else {
                            eprintln!("--timeout needs valid UTF-8");
                            return ExitCode::FAILURE;
                        };
                        match value.parse::<u64>() {
                            // Cold builds of large workspaces can run for many
                            // minutes, so the ceiling is generous; the build
                            // queue keeps only a bounded number concurrent.
                            Ok(value) => timeout_secs = value.clamp(1, 7200),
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
                        let Ok(value) = value.into_string() else {
                            eprintln!("--memory-max needs valid UTF-8");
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
                        let Ok(value) = value.into_string() else {
                            eprintln!("--pids-max needs valid UTF-8");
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
                        let Ok(value) = value.into_string() else {
                            eprintln!("--cpu-max needs valid UTF-8");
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
                        for rest in args.by_ref() {
                            let Ok(rest) = rest.into_string() else {
                                eprintln!("command arguments must be valid UTF-8");
                                return ExitCode::FAILURE;
                            };
                            command.push(rest);
                        }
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
            match run_command(&root, &command, timeout_secs, &limits, cache.as_deref()) {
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
         \x20           [--cache <build-cache-dir>] [--no-cgroup] [--cgroup-manager] \\\n\
         \x20           [--memory-max bytes] [--pids-max count] \\\n\
         \x20           [--cpu-max \"quota_us period_us\"] [--env-file path] -- <command...>"
    );
}
