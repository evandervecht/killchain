#[repr(u8)]
enum Command {
    Read = 0,
    Write = 1,
}

fn parse(tag: u8) -> Command {
    // any tag other than 0 or 1 is undefined behavior
    unsafe { std::mem::transmute::<u8, Command>(tag) }
}
