//! The installed apps, from the files that describe them (freedesktop.org's "Desktop Entry").

use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct App {
    /// The name of its file, which its windows normally have too.
    pub id: String,
    pub name: String,
    pub command: Vec<String>,
    pub icon: String,
    /// The name of its windows, where that is another one.
    window: String,
}

impl App {
    /// Whether windows with this name are the app's.
    pub fn owns(&self, window: &str) -> bool {
        !window.is_empty() && (self.id.eq_ignore_ascii_case(window) || self.window.eq_ignore_ascii_case(window))
    }

    fn parse(id: &str, text: &str) -> Option<App> {
        let mut app = App { id: id.into(), ..App::default() };
        let mut ours = false;
        for line in text.lines() {
            if line.starts_with('[') {
                ours = line.trim_end() == "[Desktop Entry]";
            }
            let Some((key, value)) = line.split_once('=').filter(|_| ours) else { continue };
            let value = value.trim();
            match key.trim_end() {
                "Name" => app.name = value.into(),
                "Exec" => app.command = command(value),
                "Icon" => app.icon = value.into(),
                "StartupWMClass" => app.window = value.into(),
                "Type" if value != "Application" => return None,
                // There is no terminal window.
                "NoDisplay" | "Hidden" | "Terminal" if value == "true" => return None,
                _ => {}
            }
        }
        (!app.name.is_empty() && !app.command.is_empty()).then_some(app)
    }

    /// The largest picture of this app that is no larger than needed twice.
    pub fn picture(&self, shared: &[PathBuf]) -> Option<PathBuf> {
        if self.icon.starts_with('/') {
            return Some(PathBuf::from(&self.icon));
        }
        let name = format!("{}.png", self.icon);
        shared.iter().flat_map(|shared| {
            ["64x64", "48x48", "128x128", "256x256", "32x32"].map(|size| shared.join("icons/hicolor").join(size).join("apps").join(&name))
                .into_iter().chain([shared.join("pixmaps").join(&name)])
        }).find(|path| path.is_file())
    }
}

/// The arguments of a command. A `%` and a letter stand for files to open, of which there are none.
fn command(line: &str) -> Vec<String> {
    let (mut arguments, mut argument, mut quoted) = (Vec::new(), None::<String>, false);
    let mut letters = line.chars();
    while let Some(letter) = letters.next() {
        match letter {
            '"' => {
                quoted = !quoted;
                argument.get_or_insert_default();
            }
            '\\' => argument.get_or_insert_default().extend(letters.next()),
            '%' => match letters.next() {
                Some('%') => argument.get_or_insert_default().push('%'),
                _ => continue,
            },
            ' ' if !quoted => arguments.extend(argument.take()),
            _ => argument.get_or_insert_default().push(letter),
        }
    }
    arguments.extend(argument);
    arguments
}

/// All apps in these directories, sorted by name. An app in an earlier one hides the same in others.
pub fn installed(shared: &[PathBuf]) -> Vec<App> {
    let mut apps: Vec<App> = Vec::new();
    for directory in shared {
        for entry in fs::read_dir(directory.join("applications")).into_iter().flatten().flatten() {
            let path = entry.path();
            let id = path.file_stem().unwrap_or_default().to_string_lossy();
            if path.extension().is_some_and(|kind| kind == "desktop") && !apps.iter().any(|app| app.id == id) {
                apps.extend(fs::read_to_string(&path).ok().and_then(|text| App::parse(&id, &text)));
            }
        }
    }
    apps.sort_by_cached_key(|app| app.name.to_lowercase());
    apps
}

/// Where apps are described.
pub fn directories() -> Vec<PathBuf> {
    let home = std::env::var_os("HOME").map(|home| Path::new(&home).join(".local/share"));
    home.into_iter().chain(["/usr/local/share", "/usr/share"].map(PathBuf::from)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_app_is_read_from_its_file() {
        let text = "[Desktop Entry]\nType=Application\nName=Files\nName[de]=Dateien\nExec=\"/opt/my files/run\" --new %U a\\ b 100%%\n\
                    Icon=files\nStartupWMClass=Filer\n[Desktop Action new]\nName=Other\nExec=other\n";
        let app = App::parse("org.files", text).unwrap();
        assert_eq!((app.name.as_str(), app.icon.as_str()), ("Files", "files"));
        assert_eq!(app.command, ["/opt/my files/run", "--new", "a b", "100%"]);
        assert!(app.owns("filer") && app.owns("org.files") && !app.owns("") && !app.owns("other"));
        for hidden in ["NoDisplay=true", "Terminal=true", "Type=Link"] {
            assert_eq!(App::parse("a", &format!("[Desktop Entry]\nName=A\nExec=a\n{hidden}\n")), None);
        }
        assert_eq!(App::parse("a", "[Desktop Entry]\nName=A\n"), None);
    }
}
