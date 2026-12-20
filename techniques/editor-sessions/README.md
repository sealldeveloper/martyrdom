# Text Editor Sessions and Search History (Notepad++ and Sublime Text)

`org.martyrdom.editor.sessions` is an opt-in offline forensic technique for parsing Notepad++ (`session.xml`, `config.xml`, `backup/*`) and Sublime Text (`Session.sublime_session`, `Auto Save Session.sublime_session`) artifacts.

## Capabilities

- **Notepad++ `session.xml`**:
  - Parses `<File>` entries across `<mainView>` and `<subView>` (`filename`, `backupFilePath`, `originalFileLastModifTimestamp`, `originalFileLastModifTimestampHigh`, `lang`, `firstVisibleLine`, `startFunc`, `encoding`).
  - Emits `editor.session_tab` (`category: "application"`, `sensitivity: "private"`).
- **Notepad++ `config.xml`**:
  - Parses `<FindHistory>` `<Find name="..."/>` and `<Replace name="..."/>` entries into `editor.search_history`.
  - Parses `<History>` recent `<File filename="..."/>` entries into `editor.session_tab`.
- **Notepad++ `backup/*`**:
  - Recovers unsaved scratch buffer content bounded to 64 KiB, preserving evidence text uncensored.
  - Extracts backup timestamps from filenames matching `@YYYY-MM-DD_HHMMSS` (for example `new 1@2026-05-01_143022`).
  - Emits `editor.session_tab` (`sensitivity: "private"`).
- **Sublime Text `Session.sublime_session` and `Auto Save Session.sublime_session`**:
  - Parses JSON `windows[].buffers[]` (unsaved `contents` bounded to 64 KiB, `file`, `settings.syntax`), `folder_history`, `file_history`, `find_state.find_history`, and `find_state.replace_history`.
  - Emits `editor.session_tab` and `editor.search_history` (`sensitivity: "private"`).

## Ephemeral configuration

Accepted `start.config` fields:

- `maxInputBytes` (optional integer, `1..=33554432`, default `33554432`)
- `maxRecords` (optional integer, `1..=100000`, default `100000`)
