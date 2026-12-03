use std::process::{Command, ExitCode};

use kongchi_core::{KongchiConfig, Paths};
use kongchi_opencode::{discover, OpencodeClient};
use kongchi_sandbox::{Probe, MIN_LANDLOCK_ABI};
use serde::Serialize;

use crate::cli::DoctorArgs;
use crate::output::print_json;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Status {
    Ok,
    Warn,
    Fail,
}

impl Status {
    fn label(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Warn => "WARN",
            Self::Fail => "FAIL",
        }
    }
}

#[derive(Debug, Serialize)]
struct Check {
    name: String,
    status: Status,
    detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<String>,
}

#[derive(Debug, Serialize)]
struct Report {
    strict: bool,
    ok: bool,
    checks: Vec<Check>,
    sandbox: Probe,
}

pub async fn run(args: DoctorArgs) -> anyhow::Result<ExitCode> {
    let paths = Paths::discover();
    let config_path = paths.config_file();

    let (config, config_existed) = match KongchiConfig::load_or_default(&config_path) {
        Ok((config, existed)) => {
            let mut checks = Vec::new();
            checks.push(Check {
                name: "config".into(),
                status: if existed { Status::Ok } else { Status::Warn },
                detail: if existed {
                    config_path.display().to_string()
                } else {
                    format!("{} (defaults in use)", config_path.display())
                },
                hint: (!existed).then(|| "run `kongchi init --repo .` to create it".into()),
            });
            (config, checks)
        }
        Err(err) => {
            let mut checks = Vec::new();
            checks.push(Check {
                name: "config".into(),
                status: Status::Fail,
                detail: format!("{}: {err}", config_path.display()),
                hint: Some("fix the TOML or move the file aside to use defaults".into()),
            });
            (KongchiConfig::default(), checks)
        }
    };

    let mut checks = config_existed;
    checks.extend(git_check());
    checks.extend(nix_check(&config.nix));

    let limits = super::sandbox_limits(&config);
    let sandbox = kongchi_sandbox::probe_with_cgroup_limits(&limits);
    checks.extend(sandbox_checks(&sandbox, config.sandbox.require_cgroup_v2));

    checks.extend(opencode_checks(args.server.as_deref(), &config).await);

    let failed = checks.iter().any(|c| c.status == Status::Fail);
    let warned = checks.iter().any(|c| c.status == Status::Warn);
    let ok = !failed && !(args.strict && warned);

    let report = Report {
        strict: args.strict,
        ok,
        checks,
        sandbox,
    };

    if args.json {
        print_json(&report)?;
    } else {
        print_human(&report);
    }

    Ok(if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn nix_check(config: &kongchi_core::NixConfig) -> Vec<Check> {
    match kongchi_nix::check_runtime(config) {
        Ok(runtime) => vec![Check {
            name: "nix".into(),
            status: Status::Ok,
            detail: format!("{} · nixpkgs {}", runtime.binary, runtime.nixpkgs.display()),
            hint: None,
        }],
        Err(error) => vec![Check {
            name: "nix".into(),
            status: if config.required {
                Status::Fail
            } else {
                Status::Warn
            },
            detail: format!("{error:#}"),
            hint: Some(
                "install Nix and set [nix].nixpkgs or KONGCHI_NIXPKGS to a nixpkgs source".into(),
            ),
        }],
    }
}

fn git_check() -> Vec<Check> {
    match Command::new("git").arg("--version").output() {
        Ok(output) if output.status.success() => {
            let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
            vec![Check {
                name: "git".into(),
                status: Status::Ok,
                detail: version,
                hint: None,
            }]
        }
        Ok(output) => vec![Check {
            name: "git".into(),
            status: Status::Fail,
            detail: format!("git exited with {}", output.status),
            hint: Some("install git".into()),
        }],
        Err(err) => vec![Check {
            name: "git".into(),
            status: Status::Fail,
            detail: err.to_string(),
            hint: Some("install git".into()),
        }],
    }
}

fn sandbox_checks(probe: &Probe, require_cgroup_limits: bool) -> Vec<Check> {
    let mut checks = Vec::new();

    checks.push(Check {
        name: "kernel".into(),
        status: Status::Ok,
        detail: format!("{} ({})", probe.kernel, probe.target_os),
        hint: None,
    });

    checks.push(Check {
        name: "nix store".into(),
        status: if probe.nix_store {
            Status::Ok
        } else {
            Status::Fail
        },
        detail: if probe.nix_store {
            "/nix/store is available for the read-only system view".into()
        } else {
            "/nix/store is missing".into()
        },
        hint: (!probe.nix_store).then(|| {
            "the current sandbox launcher requires a NixOS-style /nix/store system view".into()
        }),
    });

    let landlock_status = if probe.landlock_lsm
        && probe
            .landlock_abi
            .is_some_and(|abi| abi >= MIN_LANDLOCK_ABI)
    {
        Status::Ok
    } else {
        Status::Fail
    };
    checks.push(Check {
        name: "landlock".into(),
        status: landlock_status,
        detail: match (probe.landlock_lsm, probe.landlock_abi) {
            (true, Some(abi)) => format!("ABI {abi} (minimum {MIN_LANDLOCK_ABI})"),
            (true, None) => "LSM present but ABI query failed".into(),
            (false, _) => "not enabled in the kernel LSM list".into(),
        },
        hint: (landlock_status == Status::Fail).then(|| {
            "enable Landlock in the kernel; do not run production agents without it".into()
        }),
    });

    checks.push(Check {
        name: "user namespaces".into(),
        status: if probe.user_namespaces {
            Status::Ok
        } else {
            Status::Fail
        },
        detail: probe.user_namespaces_detail.clone(),
        hint: (!probe.user_namespaces).then(|| {
            "enable unprivileged user namespaces; the jail cannot start without them".into()
        }),
    });

    checks.push(Check {
        name: "cgroup v2".into(),
        status: if probe.cgroup_limits {
            Status::Ok
        } else if require_cgroup_limits {
            Status::Fail
        } else {
            Status::Warn
        },
        detail: format!(
            "{}; per-jail limits: {}",
            probe.cgroup_detail, probe.cgroup_limits_detail
        ),
        hint: (!probe.cgroup_limits).then(|| {
            if require_cgroup_limits {
                "require_cgroup_v2 is set but memory/pids/cpu limits cannot be applied; delegate the controllers through systemd or disable the requirement".into()
            } else {
                "rlimits still apply; delegating cgroup controllers through systemd enables memory/pids/cpu limits without Kongchi running as root".into()
            }
        }),
    });

    checks
}

async fn opencode_checks(server: Option<&str>, config: &KongchiConfig) -> Vec<Check> {
    let mut checks = Vec::new();

    let endpoint = match discover(server) {
        Ok(endpoint) => endpoint,
        Err(err) => {
            checks.push(Check {
                name: "opencode service".into(),
                status: Status::Fail,
                detail: err.to_string(),
                hint: Some("start OpenCode or pass --server".into()),
            });
            return checks;
        }
    };

    checks.push(Check {
        name: "opencode service".into(),
        status: Status::Ok,
        detail: endpoint.url.to_string(),
        hint: None,
    });

    checks.push(Check {
        name: "opencode auth".into(),
        status: if endpoint.password.is_some() {
            Status::Ok
        } else {
            Status::Warn
        },
        detail: if endpoint.password.is_some() {
            "Basic auth password discovered".into()
        } else {
            "no password discovered".into()
        },
        hint: endpoint.password.is_none().then(|| {
            "set OPENCODE_PASSWORD or let OpenCode write ~/.config/opencode/service.json".into()
        }),
    });

    let client = match OpencodeClient::new(&endpoint) {
        Ok(client) => client,
        Err(err) => {
            checks.push(Check {
                name: "opencode client".into(),
                status: Status::Fail,
                detail: err.to_string(),
                hint: None,
            });
            return checks;
        }
    };

    match client.info().await {
        Ok(info) => {
            checks.push(Check {
                name: "opencode api".into(),
                status: Status::Ok,
                detail: format!("version {} (pid {})", info.version, info.pid.unwrap_or(0)),
                hint: None,
            });

            let status = match version_at_least(&info.version, &config.opencode.min_version) {
                Some(true) => Status::Ok,
                Some(false) => Status::Warn,
                None => Status::Warn,
            };
            checks.push(Check {
                name: "opencode version".into(),
                status,
                detail: format!(
                    "running {}; production floor {}",
                    info.version, config.opencode.min_version
                ),
                hint: (status == Status::Warn).then(|| {
                    "policy-based lockdown needs OpenCode >= 2.2.6; older versions are spike-only".into()
                }),
            });
        }
        Err(err) => {
            checks.push(Check {
                name: "opencode api".into(),
                status: Status::Fail,
                detail: err.to_string(),
                hint: Some("check the service URL and Basic-auth password".into()),
            });
        }
    }

    checks
}

fn version_at_least(actual: &str, minimum: &str) -> Option<bool> {
    let actual = parse_version(actual)?;
    let minimum = parse_version(minimum)?;
    Some(actual >= minimum)
}

fn parse_version(value: &str) -> Option<(u64, u64, u64)> {
    let core = value.trim().trim_start_matches('v');
    let core = core.split(['-', '+']).next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts
        .next()
        .and_then(|part| {
            let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().ok()
        })
        .unwrap_or(0);
    Some((major, minor, patch))
}

fn print_human(report: &Report) {
    println!(
        "Kongchi doctor{}",
        if report.strict { " (strict)" } else { "" }
    );
    for check in &report.checks {
        println!(
            "  {:<4}  {:<18} {}",
            check.status.label(),
            check.name,
            check.detail
        );
        if let Some(hint) = &check.hint {
            println!("        {:<18} hint: {hint}", "");
        }
    }

    let ok = report
        .checks
        .iter()
        .filter(|c| c.status == Status::Ok)
        .count();
    let warn = report
        .checks
        .iter()
        .filter(|c| c.status == Status::Warn)
        .count();
    let fail = report
        .checks
        .iter()
        .filter(|c| c.status == Status::Fail)
        .count();
    println!("\n{ok} ok, {warn} warn, {fail} fail");
    if !report.ok {
        println!("result: not ready");
    } else {
        println!("result: ready");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_compares_versions() {
        assert_eq!(parse_version("2.1.1"), Some((2, 1, 1)));
        assert_eq!(parse_version("v2.2.6"), Some((2, 2, 6)));
        assert_eq!(parse_version("2.2.6-beta.1"), Some((2, 2, 6)));
        assert_eq!(version_at_least("2.2.6", "2.2.6"), Some(true));
        assert_eq!(version_at_least("2.1.1", "2.2.6"), Some(false));
        assert_eq!(version_at_least("garbage", "2.2.6"), None);
    }
}
