//! How long a program can hold up all others for the disk.

/// What to do when the disk has to be asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Patience {
    /// Hold up everything until it answers.
    Wait,
    /// Give up after a quarter of a millisecond, to try again later.
    Retry,
    /// Give up at once.
    Never,
}
