#[repr(u8)]
enum Command {
    Read = 0,
    Write = 1,
}

impl TryFrom<u8> for Command {
    type Error = &'static str;

    fn try_from(tag: u8) -> Result<Self, Self::Error> {
        match tag {
            0 => Ok(Command::Read),
            1 => Ok(Command::Write),
            _ => Err("unknown command"),
        }
    }
}

fn parse(tag: u8) -> Result<Command, &'static str> {
    Command::try_from(tag)
}
