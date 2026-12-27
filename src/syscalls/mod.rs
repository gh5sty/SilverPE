#![allow(dead_code)]

pub mod resolver;
pub mod stubs;
pub mod unhook;

pub use resolver::find_syscall_gadget;
pub use stubs::{nt_allocate_virtual_memory, nt_create_thread_ex, nt_write_virtual_memory};
pub use unhook::unhook_ntdll;