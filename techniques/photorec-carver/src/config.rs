use std::{collections::BTreeSet, path::PathBuf};

use serde::Deserialize;
use serde_json::Value;

use crate::PluginError;

const HARD_MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024;
const HARD_MAX_RECOVERED_BYTES: u64 = 1024 * 1024 * 1024 * 1024;
const HARD_MAX_RECOVERED_FILES: u64 = 1_000_000;
const HARD_MAX_TIMEOUT_SECONDS: u64 = 24 * 60 * 60;
const HARD_MAX_REPORT_BYTES: u64 = 256 * 1024 * 1024;

/// PhotoRec file-family names published by Autopsy 4.23. They are deliberately
/// case-sensitive because PhotoRec's scripted `fileopt` menu is case-sensitive.
const SUPPORTED_FILE_TYPES: &str = r#"
1cd caf dwg gp2 max pdb rw2 vfb
3dm cam dxf gp5 mb pdf rx2 vib
7z catdrawing e01 gpg mcd pds sav vmdk
a cdt eCryptfs gpx mdb pf save vmg
ab che edb gsm mdf pfx ses wallet
abr chm elf gz mfa plist sgcta wdp
acb class emf hdf mfg plr shn wee
accdb comicdoc ess hdr mft plt sib wim
ace cow evt hds mid png sit win
ado cp_ evtx hfsp mig pnm skd wks
afdesign cpi exe hm mk5 prc skp wld
ahn crw exs hr9 mkv prd snag wmf
aif csh ext http mlv prt snz wnk
all ctg fat ibd mobi ps sp3 woff
als cwk fbf icc mov psb sparseimage wpb
amd d2s fbk icns mov/mdat psd spe wpd
amr dad fcp ico mp3 psf spf wtv
apa dar fcs idx mpg psp sqlite wv
ape dat fdb ifo mpl pst sqm x3f
apple DB fds imb mrw ptb steuer2014 x3i
ari db fh10 indd msa ptf stl x4a
arj dbf fh5 info mus pyc studio xar
asf dbn fit iso mxf pzf swf xcf
asl dcm fits it MYI pzh tar xfi
asm ddf flac itu myo qbb tax xfs
atd dex flp jks nd2 qdf tg xm
au diskimage flv jpg nds qkt tib xml
axp djv fm jsonlz4 nes qxd tif xpt
axx dmp fob kdb njx r3d TiVo xsv
bac doc fos kdbx nk2 ra torrent xv
bdm dpx fp5 key nsf raf tph xz
bim drw fp7 ldf oci rar tpl z2d
bin ds2 freeway lit ogg raw ts zcode
binvox DS_Store frm lnk one rdc ttf zip
bkf dsc fs logic orf reg tx? zpr
blend dss fwd lso paf res txt
bmp dst gam luks pap rfp tz
bpg dta gct lxo par2 riff v2i
bvr dump gho lzh pcap rlv vault
bz2 dv gi lzo pcb rm vdi
c4d dvi gif m2ts pct rns vdj
cab dvr gm* mat pcx rpm veg
"#;

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FileTypeFilterMode {
    All,
    Include,
    Exclude,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FileTypeFilter {
    #[serde(default = "default_filter_mode")]
    pub mode: FileTypeFilterMode,
    #[serde(default)]
    pub types: Vec<String>,
}

const fn default_filter_mode() -> FileTypeFilterMode {
    FileTypeFilterMode::All
}

impl Default for FileTypeFilter {
    fn default() -> Self {
        Self {
            mode: FileTypeFilterMode::All,
            types: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CarverConfig {
    #[serde(default)]
    pub output_directory: Option<PathBuf>,
    #[serde(default)]
    pub backend_executable: Option<PathBuf>,
    #[serde(default)]
    pub keep_corrupted_files: bool,
    #[serde(default)]
    pub file_type_filter: FileTypeFilter,
    #[serde(default = "default_max_input_bytes")]
    pub max_input_bytes: u64,
    #[serde(default = "default_max_recovered_bytes")]
    pub max_recovered_bytes: u64,
    #[serde(default = "default_max_recovered_files")]
    pub max_recovered_files: u64,
    #[serde(default = "default_timeout_seconds")]
    pub timeout_seconds: u64,
    #[serde(default = "default_min_free_bytes")]
    pub min_free_bytes: u64,
    #[serde(default = "default_max_report_bytes")]
    pub max_report_bytes: u64,
    #[serde(default)]
    pub keep_failed_output: bool,
}

const fn default_max_input_bytes() -> u64 {
    HARD_MAX_INPUT_BYTES
}
const fn default_max_recovered_bytes() -> u64 {
    64 * 1024 * 1024 * 1024
}
const fn default_max_recovered_files() -> u64 {
    100_000
}
const fn default_timeout_seconds() -> u64 {
    60 * 60
}
const fn default_min_free_bytes() -> u64 {
    1024 * 1024 * 1024
}
const fn default_max_report_bytes() -> u64 {
    64 * 1024 * 1024
}

impl Default for CarverConfig {
    fn default() -> Self {
        Self {
            output_directory: None,
            backend_executable: None,
            keep_corrupted_files: false,
            file_type_filter: FileTypeFilter::default(),
            max_input_bytes: default_max_input_bytes(),
            max_recovered_bytes: default_max_recovered_bytes(),
            max_recovered_files: default_max_recovered_files(),
            timeout_seconds: default_timeout_seconds(),
            min_free_bytes: default_min_free_bytes(),
            max_report_bytes: default_max_report_bytes(),
            keep_failed_output: false,
        }
    }
}

impl CarverConfig {
    pub fn from_json(value: &Value) -> Result<Self, PluginError> {
        let config = if value.is_null() {
            Self::default()
        } else {
            serde_json::from_value(value.clone())
                .map_err(|error| PluginError::Config(error.to_string()))?
        };
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), PluginError> {
        bounded(
            "maxInputBytes",
            self.max_input_bytes,
            1,
            HARD_MAX_INPUT_BYTES,
        )?;
        bounded(
            "maxRecoveredBytes",
            self.max_recovered_bytes,
            1,
            HARD_MAX_RECOVERED_BYTES,
        )?;
        bounded(
            "maxRecoveredFiles",
            self.max_recovered_files,
            1,
            HARD_MAX_RECOVERED_FILES,
        )?;
        bounded(
            "timeoutSeconds",
            self.timeout_seconds,
            1,
            HARD_MAX_TIMEOUT_SECONDS,
        )?;
        bounded(
            "maxReportBytes",
            self.max_report_bytes,
            1,
            HARD_MAX_REPORT_BYTES,
        )?;
        if let Some(path) = &self.backend_executable
            && !path.is_absolute()
        {
            return Err(PluginError::Config(
                "backendExecutable must be an absolute path".into(),
            ));
        }
        if let Some(path) = &self.output_directory
            && !path.is_absolute()
        {
            return Err(PluginError::Config(
                "outputDirectory must be an absolute path".into(),
            ));
        }
        let supported: BTreeSet<&str> = SUPPORTED_FILE_TYPES.split_whitespace().collect();
        let mut unique = BTreeSet::new();
        for file_type in &self.file_type_filter.types {
            if !supported.contains(file_type.as_str()) {
                return Err(PluginError::Config(format!(
                    "unsupported or incorrectly cased PhotoRec file type {file_type:?}"
                )));
            }
            if !unique.insert(file_type) {
                return Err(PluginError::Config(format!(
                    "duplicate PhotoRec file type {file_type:?}"
                )));
            }
        }
        match self.file_type_filter.mode {
            FileTypeFilterMode::All if !self.file_type_filter.types.is_empty() => {
                return Err(PluginError::Config(
                    "fileTypeFilter.types must be empty when mode is all".into(),
                ));
            }
            FileTypeFilterMode::Include if self.file_type_filter.types.is_empty() => {
                return Err(PluginError::Config(
                    "include mode requires at least one PhotoRec file type".into(),
                ));
            }
            _ => {}
        }
        Ok(())
    }

    pub fn photorec_commands(&self) -> String {
        let mut commands = Vec::new();
        if self.keep_corrupted_files {
            commands.extend(["options".to_string(), "keep_corrupted_file".to_string()]);
        }
        match self.file_type_filter.mode {
            FileTypeFilterMode::All => {}
            FileTypeFilterMode::Include | FileTypeFilterMode::Exclude => {
                commands.push("fileopt".into());
                let include = self.file_type_filter.mode == FileTypeFilterMode::Include;
                commands.push("everything".into());
                commands.push(if include { "disable" } else { "enable" }.into());
                for file_type in &self.file_type_filter.types {
                    commands.push(file_type.clone());
                    commands.push(if include { "enable" } else { "disable" }.into());
                }
            }
        }
        // The staged input is already a contiguous unallocated-space range, so
        // scanning its whole byte stream matches Autopsy's extracted-layout-file
        // invocation. `freespace` would incorrectly try to interpret it as a file system.
        commands.push("search".into());
        commands.join(",")
    }
}

fn bounded(name: &str, value: u64, minimum: u64, maximum: u64) -> Result<(), PluginError> {
    if !(minimum..=maximum).contains(&value) {
        return Err(PluginError::Config(format!(
            "{name} must be between {minimum} and {maximum}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn builds_autopsy_compatible_filter_commands() {
        let config = CarverConfig::from_json(&json!({
            "fileTypeFilter":{"mode":"include","types":["jpg","pdf"]},
            "keepCorruptedFiles":true
        }))
        .unwrap();
        assert_eq!(
            config.photorec_commands(),
            "options,keep_corrupted_file,fileopt,everything,disable,jpg,enable,pdf,enable,search"
        );
    }

    #[test]
    fn file_type_names_are_case_sensitive() {
        let error = CarverConfig::from_json(&json!({
            "fileTypeFilter":{"mode":"include","types":["JPG"]}
        }))
        .unwrap_err();
        assert!(error.to_string().contains("incorrectly cased"));
        CarverConfig::from_json(&json!({
            "fileTypeFilter":{"mode":"include","types":["DB","TiVo","DS_Store"]}
        }))
        .unwrap();
    }
}
