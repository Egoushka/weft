fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(err) = weft::cli::run(args) {
        eprintln!("weft: {err}");
        std::process::exit(1);
    }
}
