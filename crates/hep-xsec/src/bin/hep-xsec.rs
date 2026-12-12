#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    let code = hep_xsec::cli::run_cli_os(std::env::args_os());
    std::process::ExitCode::from(u8::try_from(code).unwrap_or(1))
}
