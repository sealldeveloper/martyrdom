//! Recoverable deletion of application state ONLY. Original evidence paths are
//! comparison-only; filesystem targets are reconstructed from validated IDs.
use crate::{
    analytics::DynAnalyticsStore,
    config::Config,
    control::SqliteControlStore,
    error::{AppError, AppResult},
    events::DynEventBus,
    favicon::FaviconCache,
    models::CaseEvent,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeleteScope {
    pub case_id: String,
    pub source_id: Option<String>,
}
impl DeleteScope {
    pub fn case(case_id: String) -> Self {
        Self {
            case_id,
            source_id: None,
        }
    }
    pub fn source(case_id: String, source_id: String) -> Self {
        Self {
            case_id,
            source_id: Some(source_id),
        }
    }
    pub fn matches(&self, case: &str, source: Option<&str>) -> bool {
        self.case_id == case
            && (self.source_id.is_none() || source.is_none() || self.source_id.as_deref() == source)
    }
    pub fn validate(&self) -> AppResult<()> {
        for s in std::iter::once(&self.case_id).chain(self.source_id.iter()) {
            if s.is_empty()
                || s.len() > 128
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err(AppError::BadRequest("invalid deletion identity".into()));
            }
        }
        Ok(())
    }
}
#[derive(Debug, Clone)]
pub struct DeleteIntent {
    pub id: String,
    pub scope: DeleteScope,
    pub phase: String,
}
#[derive(Default)]
struct Activity {
    work: HashMap<(String, Option<String>), usize>,
    deleting: Vec<DeleteScope>,
}
#[derive(Default)]
pub struct ActivityRegistry(Mutex<Activity>);
pub struct WorkLease {
    registry: Arc<ActivityRegistry>,
    key: (String, Option<String>),
}
impl Drop for WorkLease {
    fn drop(&mut self) {
        if let Ok(mut state) = self.registry.0.lock() {
            if let Some(n) = state.work.get_mut(&self.key) {
                *n -= 1;
                if *n == 0 {
                    state.work.remove(&self.key);
                }
            }
        }
    }
}
pub(crate) struct DeleteLease {
    registry: Arc<ActivityRegistry>,
    scope: DeleteScope,
}
impl Drop for DeleteLease {
    fn drop(&mut self) {
        if let Ok(mut state) = self.registry.0.lock() {
            state.deleting.retain(|s| s != &self.scope);
        }
    }
}
impl ActivityRegistry {
    pub fn track(self: &Arc<Self>, case: &str, source: Option<&str>) -> AppResult<WorkLease> {
        let mut state = self
            .0
            .lock()
            .map_err(|_| AppError::Unavailable("lifecycle registry unavailable".into()))?;
        if state.deleting.iter().any(|s| s.matches(case, source)) {
            return Err(AppError::Conflict("deletion is in progress".into()));
        }
        let key = (case.to_owned(), source.map(str::to_owned));
        *state.work.entry(key.clone()).or_default() += 1;
        Ok(WorkLease {
            registry: self.clone(),
            key,
        })
    }
    pub(crate) fn reserve(self: &Arc<Self>, scope: &DeleteScope) -> AppResult<DeleteLease> {
        let mut state = self
            .0
            .lock()
            .map_err(|_| AppError::Unavailable("lifecycle registry unavailable".into()))?;
        if state
            .work
            .iter()
            .any(|((case, source), n)| *n > 0 && scope.matches(case, source.as_deref()))
            || state
                .deleting
                .iter()
                .any(|s| s.matches(&scope.case_id, scope.source_id.as_deref()))
        {
            return Err(AppError::Conflict(
                "active or queued work prevents deletion; wait for it to finish".into(),
            ));
        }
        state.deleting.push(scope.clone());
        Ok(DeleteLease {
            registry: self.clone(),
            scope: scope.clone(),
        })
    }
}
#[derive(Clone)]
pub struct DeletionService {
    pub admission: Arc<tokio::sync::Mutex<()>>,
    pub activity: Arc<ActivityRegistry>,
    config: Arc<Config>,
    store: Arc<SqliteControlStore>,
    analytics: DynAnalyticsStore,
    favicon_cache: Arc<FaviconCache>,
    supported: bool,
}
impl DeletionService {
    pub fn new(
        config: Arc<Config>,
        store: Arc<SqliteControlStore>,
        analytics: DynAnalyticsStore,
        favicon_cache: Arc<FaviconCache>,
    ) -> AppResult<Self> {
        store.initialize_deletions()?;
        let supported = filesystem_available(&config.data_dir);
        Ok(Self {
            admission: Arc::new(tokio::sync::Mutex::new(())),
            activity: Arc::new(ActivityRegistry::default()),
            config,
            store,
            analytics,
            favicon_cache,
            supported,
        })
    }
    pub fn capable(&self) -> bool {
        self.supported
    }
    pub fn pending(&self, case: &str, source: Option<&str>) -> AppResult<bool> {
        self.store.deletion_pending(case, source)
    }
    pub fn recover(&self) -> AppResult<()> {
        for intent in self.store.pending_deletions()? {
            self.favicon_cache.evict_scope(&intent.scope);
            self.execute(&intent, None, None, true)?;
        }
        Ok(())
    }
    pub async fn delete(self: Arc<Self>, scope: DeleteScope, events: DynEventBus) -> AppResult<()> {
        let admission = self.admission.clone().lock_owned().await;
        scope.validate()?;
        if !self.supported {
            return Err(AppError::Conflict(
                "safe deletion is unavailable on this platform or filesystem".into(),
            ));
        }
        let lease = self.activity.reserve(&scope)?;
        let service = self.clone();
        tokio::task::spawn_blocking(move||{
            // A disconnected caller cannot cancel spawn_blocking. The actual
            // cleanup, not its awaiting HTTP future, owns both fences.
            let _admission=admission;
            let _lease=lease;
            // Evict cached favicon previews and staged SQLite handles for this
            // scope before preflight/removal so no staged directory or open fd
            // blocks deletion or leaks across scopes.
            service.favicon_cache.evict_scope(&scope);
            // Both checks happen before the durable intent: unsafe trees and
            // cross-source dependencies are never partially deleted.
            service.store.check_delete_target(&scope)?;
            service.preflight(&scope)?;service.analytics.check_delete_scope(&scope)?;
            let intent=service.store.begin_deletion(&scope)?;
            service.execute(&intent,Some(&events),None,false).map_err(|_|AppError::Conflict("deletion cleanup remains pending; resolve the storage problem and retry the same DELETE".into()))
        }).await.map_err(|_|AppError::Task("deletion task failed; inspect pending cleanup".into()))?
    }
    fn preflight(&self, scope: &DeleteScope) -> AppResult<()> {
        scope.validate()?;
        let target = owned_relative(scope);
        let base = canonical_base(&self.config.data_dir)?;
        crate::image_representation::ensure_quiescent(
            &base,
            &scope.case_id,
            scope.source_id.as_deref(),
        )?;
        let candidate = base.join(&target);
        for original in self.store.evidence_roots()? {
            if original.starts_with("portable://detached/") {
                continue;
            }
            let original = PathBuf::from(original);
            if !original.is_absolute()
                || candidate.starts_with(&original)
                || original.starts_with(&candidate)
            {
                return Err(AppError::Conflict(
                    "workspace overlaps registered evidence; deletion refused".into(),
                ));
            }
        }
        inspect_owned(&base, &target)?;
        Ok(())
    }
    // Durable phase changes are separate transactions. A crash may repeat any
    // phase; all operations below are idempotent and no DB transaction nests.
    fn execute(
        &self,
        intent: &DeleteIntent,
        events: Option<&DynEventBus>,
        fault: Option<&str>,
        run_initial_preflight: bool,
    ) -> AppResult<()> {
        if run_initial_preflight {
            self.preflight(&intent.scope)?;
        }
        checkpoint(fault, "intent")?;
        self.analytics.delete_scope(&intent.scope)?;
        self.store.deletion_phase(&intent.id, "analytics")?;
        checkpoint(fault, "analytics")?;
        self.preflight(&intent.scope)?;
        let base = canonical_base(&self.config.data_dir)?;
        remove_owned(&base, &owned_relative(&intent.scope))?;
        self.store.deletion_phase(&intent.id, "workspace")?;
        checkpoint(fault, "workspace")?;
        let finish = || self.store.finish_deletion(intent);
        if let Some(events) = events {
            events.finish_deletion(&intent.scope.case_id, finish)?;
        } else {
            let _ = finish()?;
        }
        checkpoint(fault, "complete")?;
        Ok(())
    }
    pub fn event_visible(&self, case: &str, event: &CaseEvent) -> AppResult<bool> {
        self.store
            .deletion_event_visible(case, &event.event_type, &event.payload)
    }
}
fn checkpoint(fault: Option<&str>, phase: &str) -> AppResult<()> {
    if fault == Some(phase) {
        return Err(AppError::Conflict(
            "injected interruption; cleanup remains pending".into(),
        ));
    }
    Ok(())
}
fn owned_relative(scope: &DeleteScope) -> PathBuf {
    let mut p = PathBuf::from("cases").join(&scope.case_id);
    if let Some(source) = &scope.source_id {
        p = p.join("sources").join(source);
    }
    p
}
fn canonical_base(base: &Path) -> AppResult<PathBuf> {
    // Config roots can be absolute or relative, but no component may be a
    // symlink. This is a local storage root, never an evidence locator.
    let absolute = if base.is_absolute() {
        base.to_path_buf()
    } else {
        std::env::current_dir()?.join(base)
    };
    let mut walked = PathBuf::new();
    for component in absolute.components() {
        use std::path::Component;
        match component {
            Component::RootDir => walked.push(component.as_os_str()),
            Component::Normal(name) => {
                walked.push(name);
                if fs::symlink_metadata(&walked)?.file_type().is_symlink() {
                    return Err(AppError::Conflict(
                        "symlinked application storage refused".into(),
                    ));
                }
            }
            Component::CurDir => {}
            _ => return Err(AppError::Conflict("unsafe application storage root".into())),
        }
    }
    Ok(walked)
}

#[cfg(target_os = "linux")]
mod owned {
    use super::*;
    use std::{
        ffi::{CStr, CString},
        os::{
            fd::{AsRawFd, FromRawFd, OwnedFd},
            unix::ffi::OsStrExt,
        },
    };
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    fn open(dir: i32, name: &std::ffi::OsStr) -> AppResult<Option<OwnedFd>> {
        let name = CString::new(name.as_bytes())
            .map_err(|_| AppError::Conflict("invalid owned path".into()))?;
        let how = OpenHow {
            flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64,
            mode: 0,
            resolve: 0x01 | 0x04 | 0x08,
        }; // NO_XDEV | NO_SYMLINKS | BENEATH
        let fd = unsafe {
            libc::syscall(
                libc::SYS_openat2,
                dir,
                name.as_ptr(),
                &how,
                std::mem::size_of::<OpenHow>(),
            )
        } as i32;
        if fd >= 0 {
            return Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }));
        }
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        Err(AppError::Conflict(
            "owned workspace is unsafe, mounted, or cannot be opened without following links"
                .into(),
        ))
    }
    fn root(base: &Path) -> AppResult<OwnedFd> {
        let start = CString::new("/").unwrap();
        let fd = unsafe {
            libc::open(
                start.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut root = unsafe { OwnedFd::from_raw_fd(fd) };
        for part in base.components() {
            match part {
                std::path::Component::RootDir | std::path::Component::CurDir => continue,
                std::path::Component::Normal(name) => {
                    let name = CString::new(name.as_bytes())
                        .map_err(|_| AppError::Conflict("unsafe storage root".into()))?;
                    let fd = unsafe {
                        libc::openat(
                            root.as_raw_fd(),
                            name.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                        )
                    };
                    if fd < 0 {
                        return Err(AppError::Conflict(
                            "storage root cannot be opened without symlinks".into(),
                        ));
                    }
                    root = unsafe { OwnedFd::from_raw_fd(fd) };
                }
                _ => return Err(AppError::Conflict("unsafe storage root".into())),
            }
        }
        Ok(root)
    }
    pub fn available(base: &Path) -> bool {
        root(base)
            .and_then(|fd| open(fd.as_raw_fd(), std::ffi::OsStr::new(".")))
            .is_ok()
    }
    fn entries(dir: &OwnedFd, budget: &mut usize) -> AppResult<Vec<std::ffi::OsString>> {
        let fd = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let stream = unsafe { libc::fdopendir(fd) };
        if stream.is_null() {
            unsafe { libc::close(fd) };
            return Err(std::io::Error::last_os_error().into());
        }
        struct Stream(*mut libc::DIR);
        impl Drop for Stream {
            fn drop(&mut self) {
                unsafe { libc::closedir(self.0) };
            }
        }
        let stream = Stream(stream);
        let mut names = Vec::new();
        loop {
            unsafe {
                *libc::__errno_location() = 0;
            }
            let entry = unsafe { libc::readdir(stream.0) };
            if entry.is_null() {
                if unsafe { *libc::__errno_location() } != 0 {
                    return Err(std::io::Error::last_os_error().into());
                }
                break;
            }
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            if name.to_bytes() != b"." && name.to_bytes() != b".." {
                if *budget == 0 {
                    return Err(AppError::Conflict(
                        "owned tree exceeds cleanup entry limit".into(),
                    ));
                }
                *budget -= 1;
                names.push(std::ffi::OsStr::from_bytes(name.to_bytes()).to_owned());
            }
        }
        Ok(names)
    }
    fn stat(dir: i32, name: &std::ffi::OsStr) -> AppResult<Option<libc::stat>> {
        let name = CString::new(name.as_bytes())
            .map_err(|_| AppError::Conflict("invalid owned name".into()))?;
        let mut st = std::mem::MaybeUninit::uninit();
        if unsafe {
            libc::fstatat(
                dir,
                name.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
        {
            return Ok(Some(unsafe { st.assume_init() }));
        }
        if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        Err(std::io::Error::last_os_error().into())
    }
    fn walk(dir: &OwnedFd, remove: bool, depth: usize, budget: &mut usize) -> AppResult<()> {
        if depth > 128 {
            return Err(AppError::Conflict(
                "owned workspace nesting exceeds cleanup limit".into(),
            ));
        }
        for name in entries(dir, budget)? {
            let Some(st) = stat(dir.as_raw_fd(), &name)? else {
                continue;
            };
            let directory = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
            if directory {
                if let Some(child) = open(dir.as_raw_fd(), &name)? {
                    walk(&child, remove, depth + 1, budget)?;
                }
            } else if st.st_mode & libc::S_IFMT != libc::S_IFREG
                && st.st_mode & libc::S_IFMT != libc::S_IFLNK
            {
                return Err(AppError::Conflict(
                    "nonregular owned workspace entry refused".into(),
                ));
            }
            if remove {
                let name = CString::new(name.as_bytes()).unwrap();
                if unsafe {
                    libc::unlinkat(
                        dir.as_raw_fd(),
                        name.as_ptr(),
                        if directory { libc::AT_REMOVEDIR } else { 0 },
                    )
                } < 0
                    && std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT)
                {
                    return Err(std::io::Error::last_os_error().into());
                }
            }
        }
        Ok(())
    }
    pub fn tree(base: &Path, relative: &Path, remove: bool) -> AppResult<()> {
        let root = root(base)?;
        let parts: Vec<_> = relative.components().collect();
        let mut parent: Option<OwnedFd> = None;
        for (i, part) in parts.iter().enumerate() {
            let std::path::Component::Normal(name) = part else {
                return Err(AppError::Conflict("unsafe owned scope".into()));
            };
            let fd = parent
                .as_ref()
                .map(AsRawFd::as_raw_fd)
                .unwrap_or(root.as_raw_fd());
            let Some(child) = open(fd, name)? else {
                return Ok(());
            };
            if i + 1 == parts.len() {
                walk(&child, remove, 0, &mut 100_000)?;
                if remove {
                    let name = CString::new(name.as_bytes()).unwrap();
                    if unsafe { libc::unlinkat(fd, name.as_ptr(), libc::AT_REMOVEDIR) } < 0
                        && std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT)
                    {
                        return Err(std::io::Error::last_os_error().into());
                    }
                }
                return Ok(());
            }
            parent = Some(child);
        }
        Ok(())
    }
}
#[cfg(target_os = "linux")]
fn filesystem_available(base: &Path) -> bool {
    canonical_base(base).is_ok_and(|p| owned::available(&p))
}
#[cfg(not(target_os = "linux"))]
fn filesystem_available(_: &Path) -> bool {
    false
}
#[cfg(target_os = "linux")]
fn inspect_owned(base: &Path, path: &Path) -> AppResult<()> {
    owned::tree(base, path, false)
}
#[cfg(target_os = "linux")]
fn remove_owned(base: &Path, path: &Path) -> AppResult<()> {
    owned::tree(base, path, true)
}
#[cfg(not(target_os = "linux"))]
fn inspect_owned(_: &Path, _: &Path) -> AppResult<()> {
    Err(AppError::Conflict(
        "safe owned cleanup requires Linux openat2 support".into(),
    ))
}
#[cfg(not(target_os = "linux"))]
fn remove_owned(_: &Path, _: &Path) -> AppResult<()> {
    Err(AppError::Conflict(
        "safe owned cleanup requires Linux openat2 support".into(),
    ))
}
