fn main() {
    let code = match panda_rpki::cli::run(std::env::args().skip(1)) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("panda-rpki: {error}");
            2
        }
    };
    std::process::exit(code);
}
