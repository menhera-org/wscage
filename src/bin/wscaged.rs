#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    wscaged::main()
}

#[cfg(not(target_os = "linux"))]
compile_error!("wscaged runs on Linux only");
