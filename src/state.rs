//! The file in which an installation keeps what it put into the system, so that the next one
//! can remove what a program that ended early left behind. The file is text: a first line
//! that names it, then one line for each thing, made of words.

use std::fs;
use std::io;
use std::path::Path;

/// The first line of every such file.
const HEADER: &str = "hostnet-divert 1";

/// The lines of the file at `path` as their words, or none if there is no such file.
pub(crate) fn read(path: &Path) -> io::Result<Vec<Vec<String>>> {
    let text = match fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    parse(&text).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("{} is not a file that keeps what was installed", path.display())))
}

/// The lines of such a file as their words, or none for a text that is no such file.
pub(crate) fn parse(text: &str) -> Option<Vec<Vec<String>>> {
    let mut lines = text.lines();
    if lines.next() != Some(HEADER) {
        return None;
    }
    Some(lines.map(|line| line.split_whitespace().map(str::to_owned).collect()).collect())
}

/// The text of such a file with these lines.
pub(crate) fn text(lines: &[String]) -> String {
    let mut text = String::from(HEADER);
    for line in lines {
        text.push('\n');
        text.push_str(line);
    }
    text.push('\n');
    text
}

/// Writes the file at `path` with these lines, in place of what was there. The file is whole
/// or as it was: it is written next to its place and moved there.
pub(crate) fn write(path: &Path, lines: &[String]) -> io::Result<()> {
    let mut beside = path.as_os_str().to_owned();
    beside.push(".new");
    fs::write(&beside, text(lines))?;
    fs::rename(&beside, path)
}

/// Removes the file at `path` if it is there.
pub(crate) fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    }
}

/// The error for a line that says nothing the library wrote.
pub(crate) fn unknown(line: &[String]) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("a line that names nothing that is installed: {}", line.join(" ")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("hostnet-state-test-{}-{name}", std::process::id()))
    }

    #[test]
    fn what_was_written_is_read() {
        let path = place("written");
        assert_eq!(read(&path).unwrap(), Vec::<Vec<String>>::new());
        write(&path, &["linux 2023 9000".to_owned(), "route 10.0.0.0/8 7".to_owned()]).unwrap();
        assert_eq!(read(&path).unwrap(), [vec!["linux", "2023", "9000"], vec!["route", "10.0.0.0/8", "7"]]);
        write(&path, &[]).unwrap();
        assert_eq!(read(&path).unwrap(), Vec::<Vec<String>>::new());
        remove(&path).unwrap();
        remove(&path).unwrap();
        assert_eq!(read(&path).unwrap(), Vec::<Vec<String>>::new());
    }

    #[test]
    fn another_file_is_refused() {
        let path = place("other");
        fs::write(&path, "something else\n").unwrap();
        assert_eq!(read(&path).unwrap_err().kind(), io::ErrorKind::InvalidData);
        fs::remove_file(&path).unwrap();
    }
}
