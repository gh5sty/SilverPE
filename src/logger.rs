use colored::Colorize;
use std::sync::atomic::{AtomicU8, Ordering};

pub const LEVEL_QUIET: u8 = 0;
pub const LEVEL_NORMAL: u8 = 1;
pub const LEVEL_VERBOSE: u8 = 2;

static LOG_LEVEL: AtomicU8 = AtomicU8::new(LEVEL_NORMAL);

pub fn set_level(level: u8) {
    LOG_LEVEL.store(level, Ordering::Relaxed);
}

pub fn level() -> u8 {
    LOG_LEVEL.load(Ordering::Relaxed)
}

pub fn log_ok(msg: &str) {
    if level() >= LEVEL_NORMAL {
        println!("{} {}", "[+]".magenta().bold(), msg);
    }
}

pub fn log_info(msg: &str) {
    if level() >= LEVEL_NORMAL {
        println!("{} {}", "[*]".blue().bold(), msg);
    }
}

pub fn log_debug(msg: &str) {
    if level() >= LEVEL_VERBOSE {
        println!("{} {}", "[.]".dimmed(), msg);
    }
}

pub fn log_error(msg: &str) {
    println!("{} {}", "[-]".red().bold(), msg);
}

pub fn log_warn(msg: &str) {
    if level() >= LEVEL_NORMAL {
        println!("{} {}", "[!]".yellow().bold(), msg);
    }
}

pub fn log_ghost(msg: &str) {
    if level() >= LEVEL_NORMAL {
        println!("{} {}", "[~]".bright_magenta().bold(), msg);
    }
}

pub fn log_step(step: u32, msg: &str) {
    if level() >= LEVEL_NORMAL {
        println!("{} {}", format!("[{}]", step).cyan().bold(), msg);
    }
}

pub fn log_stealth(msg: &str) {
    if level() >= LEVEL_NORMAL {
        println!("{} {}", "[#]".bright_green().bold(), msg);
    }
}