use colored::Colorize;

pub fn log_ok(msg: &str) {
    println!("{} {}", "[+]".magenta().bold(), msg);
}

pub fn log_info(msg: &str) {
    println!("{} {}", "[*]".blue().bold(), msg);
}

pub fn log_error(msg: &str) {
    println!("{} {}", "[-]".red().bold(), msg);
}

pub fn log_warn(msg: &str) {
    println!("{} {}", "[!]".yellow().bold(), msg);
}

pub fn log_ghost(msg: &str) {
    println!("{} {}", "[~]".bright_magenta().bold(), msg);
}

pub fn log_step(step: u32, msg: &str) {
    println!("{} {}", format!("[{}]", step).cyan().bold(), msg);
}

pub fn log_stealth(msg: &str) {
    println!("{} {}", "[#]".bright_green().bold(), msg);
}