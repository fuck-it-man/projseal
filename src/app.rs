//! Application state and update logic.
//!
//! The GUI is intentionally thin: every security-relevant action (scan, seal,
//! open, shred) delegates to the library modules. The UI decides *when* those
//! actions run, shows progress while they do, and always requires an explicit
//! confirmation before a plaintext file is encrypted and deleted.

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use iced::futures::SinkExt;
use iced::{Element, Subscription, Task};
use zeroize::Zeroizing;

use crate::build_runner::guard::{unlock_project, ShredGuardSet, ShredStats};
use crate::crypto::aead::{hash_hex, seal_path, DEK_LEN, HASH_LEN};
use crate::crypto::algo::Algorithm;
use crate::crypto::bench::{self, BenchReport};
use crate::crypto::kdf::{KdfParams, PRESETS};
use crate::scanner::allowlist::{Matcher, ScanPatterns};
use crate::scanner::walk::{scan, Candidate, CandidateState};
use crate::ui;
use crate::vault::config::{
    self, config_dir, load_registry, save_registry, VaultConfig, VAULT_VERSION,
};
use crate::vault::index::{BuildMode, PROJSEAL_DIR, VaultIndex};
use crate::vault::legacy;
use crate::vault::session::Session;

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const APP_NAME: &str = "projseal";
pub const MIN_PASSWORD_LEN: usize = 10;
pub const MIN_STRENGTH_SCORE: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Onboarding,
    Locked,
    Dashboard,
    Detail(usize),
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnboardStep {
    Welcome,
    Password,
    Cipher,
    FirstProject,
    Build,
}

impl OnboardStep {
    pub fn index(self) -> usize {
        match self {
            OnboardStep::Welcome => 0,
            OnboardStep::Password => 1,
            OnboardStep::Cipher => 2,
            OnboardStep::FirstProject => 3,
            OnboardStep::Build => 4,
        }
    }

    pub const COUNT: usize = 5;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Files,
    Patterns,
    Build,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsTab {
    General,
    Crypto,
    Security,
}

/// What long-running operation currently owns the UI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    CreatingVault,
    Unlocking,
    Scanning,
    Sealing,
    UnlockingProject,
    PreparingBuild,
    Building,
    Locking,
    Rekeying,
    Benchmarking,
    DeletingVault,
}

impl Busy {
    pub fn label(self) -> &'static str {
        match self {
            Busy::CreatingVault => "Deriving your key with Argon2id…",
            Busy::Unlocking => "Verifying your master password…",
            Busy::Scanning => "Scanning the project for sensitive files…",
            Busy::Sealing => "Sealing files…",
            Busy::UnlockingProject => "Decrypting sealed files into place…",
            Busy::PreparingBuild => "Unlocking secrets for the build…",
            Busy::Building => "Build running…",
            Busy::Locking => "Locking and shredding…",
            Busy::Rekeying => "Re-wrapping your vault key…",
            Busy::Benchmarking => "Benchmarking this machine…",
            Busy::DeletingVault => "Deleting the vault…",
        }
    }

    pub fn is_build(self) -> bool {
        matches!(self, Busy::Building)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dialog {
    Seal { encrypt: usize, reuse: usize },
    RemoveProject { index: usize },
    ChangePassword,
    DeleteVault,
}

/// Key material produced by create/unlock; travels back from a worker task.
#[derive(Clone)]
pub struct SessionBoot {
    pub dek: Zeroizing<[u8; DEK_LEN]>,
    pub secret: Zeroizing<Vec<u8>>,
    pub vault: VaultConfig,
    pub migrated: bool,
}

#[derive(Debug, Clone)]
pub struct SealOutcome {
    pub rel: PathBuf,
    pub cipher: Algorithm,
    pub result: Result<SealedFile, String>,
}

#[derive(Debug, Clone)]
pub struct SealedFile {
    pub hash: [u8; HASH_LEN],
    pub size: u64,
    pub reused: bool,
}

#[derive(Clone)]
pub enum Message {
    Tick,

    // Onboarding
    OnboardNext,
    OnboardBack,
    SkipFirstProject,
    PasswordChanged(String),
    PasswordConfirmChanged(String),
    TogglePasswordVisible,
    CreateVault,
    VaultCreated(Result<Box<SessionBoot>, String>),

    // Unlock
    UnlockSubmitted,
    UnlockFinished(Result<Box<SessionBoot>, String>),

    // Dashboard
    SearchChanged(String),
    BrowseProject,
    AddProjectPath(PathBuf),
    OpenProject(usize),
    RequestRemoveProject(usize),
    DismissNotice,

    // Project detail
    BackToDashboard,
    SelectTab(Tab),
    Scan,
    ScanFinished {
        index: usize,
        result: Result<Vec<Candidate>, String>,
    },
    ToggleCandidate(usize),
    SelectAll(bool),
    RequestSeal,
    Seal,
    SealFinished {
        index: usize,
        results: Vec<SealOutcome>,
    },
    GlobsChanged(String),
    RegexesChanged(String),
    SavePatterns,
    BuildModeChanged(BuildMode),
    BuildCommandChanged(String),
    UseBuildPreset(String),
    RunBuild,
    BuildReady {
        index: usize,
        error: Option<String>,
    },
    BuildLine {
        index: usize,
        line: String,
    },
    BuildDone {
        index: usize,
        result: Result<Option<i32>, String>,
    },
    UnlockProject,
    UnlockProjectFinished {
        index: usize,
        error: Option<String>,
    },
    LockProject,
    Locked {
        index: usize,
        stats: ShredStats,
    },

    // Dialogs
    DialogSubmit,
    CancelDialog,
    DialogCurrentPassword(String),
    DialogNewPassword(String),
    DialogConfirmPassword(String),
    ToggleDeleteBlobs(bool),
    RequestChangePassword,
    RequestDeleteVault,

    // Settings
    OpenSettings,
    CloseSettings,
    SelectSettingsTab(SettingsTab),
    ChooseCipher(Algorithm),
    ChooseKdf(KdfParams),
    KdfChanged(Box<VaultConfig>),
    KdfChangeFailed(String),
    RunBenchmark,
    BenchmarkFinished(Box<BenchReport>),
    ApplyBenchmarkedKdf,
    UseFastestCipher,
    ChangePasswordFinished(Result<(VaultConfig, Zeroizing<Vec<u8>>, usize), String>),
    DeleteVaultFinished(Result<(), String>),
    FinishOnboarding,

    // Global
    Escape,
    OpenVaultFolder,
    LockVault,
    VaultLocked,
}

/// Persisted master-password strength model used by the onboarding meter.
#[derive(Debug, Clone, PartialEq)]
pub struct Strength {
    pub score: u8,
    pub label: &'static str,
    pub crack_time: String,
    pub warning: Option<String>,
    pub suggestions: Vec<String>,
    pub checks: Vec<(&'static str, bool)>,
}

impl Strength {
    pub fn empty() -> Self {
        Strength {
            score: 0,
            label: "Empty",
            crack_time: "—".into(),
            warning: None,
            suggestions: Vec::new(),
            checks: checklist(""),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProjectItem {
    pub index: VaultIndex,
    pub unlocked: bool,
}

impl ProjectItem {
    pub fn name(&self) -> String {
        self.index
            .root
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.index.root.to_string_lossy().into_owned())
    }

    pub fn sealed_count(&self) -> usize {
        self.index.sealed_count()
    }

    pub fn sealed_bytes(&self) -> u64 {
        self.index.sealed_bytes()
    }

    pub fn status(&self) -> ProjectStatus {
        if self.unlocked {
            ProjectStatus::Unlocked
        } else if self.sealed_count() == 0 {
            ProjectStatus::Empty
        } else {
            ProjectStatus::Sealed
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectStatus {
    Sealed,
    Unlocked,
    Empty,
}

#[derive(Debug, Clone)]
pub struct DetailState {
    pub project: usize,
    pub tab: Tab,
    pub candidates: Vec<Candidate>,
    pub selected: Vec<bool>,
    pub scan_status: Option<String>,
    pub globs_input: String,
    pub regexes_input: String,
    pub patterns_status: Option<String>,
    pub build_mode: BuildMode,
    pub command_input: String,
    pub build_log: Vec<String>,
    pub build_status: Option<String>,
    pub manual_status: Option<String>,
    pub presets: Vec<(String, String)>,
}

impl DetailState {
    fn from_project(position: usize, project: &ProjectItem) -> Self {
        DetailState {
            project: position,
            tab: Tab::Files,
            candidates: Vec::new(),
            selected: Vec::new(),
            scan_status: None,
            globs_input: project.index.patterns.extra_globs.join(", "),
            regexes_input: project.index.patterns.extra_regexes.join(", "),
            patterns_status: None,
            build_mode: project.index.build.mode,
            command_input: project.index.build.command.clone(),
            build_log: Vec::new(),
            build_status: None,
            manual_status: None,
            presets: build_presets(&project.index.root),
        }
    }

    /// Files on disk that still need encryption (new or modified).
    pub fn pending_count(&self) -> usize {
        self.candidates
            .iter()
            .filter(|c| c.state.needs_encryption())
            .count()
    }

    /// Files on disk whose bytes are already sealed byte-for-byte, so the only
    /// work left is shredding the plaintext copy.
    pub fn identical_count(&self) -> usize {
        self.candidates
            .iter()
            .filter(|c| c.state == CandidateState::Sealed)
            .count()
    }

    pub fn new_count(&self) -> usize {
        self.candidates
            .iter()
            .filter(|c| c.state == CandidateState::New)
            .count()
    }

    pub fn changed_count(&self) -> usize {
        self.candidates
            .iter()
            .filter(|c| c.state == CandidateState::Changed)
            .count()
    }

    pub fn sealed_count(&self) -> usize {
        self.candidates
            .iter()
            .filter(|c| c.state == CandidateState::Sealed)
            .count()
    }

    pub fn selected_counts(&self) -> (usize, usize) {
        let mut encrypt = 0;
        let mut reuse = 0;
        for (candidate, selected) in self.candidates.iter().zip(self.selected.iter()) {
            if *selected {
                if candidate.state.needs_encryption() {
                    encrypt += 1;
                } else {
                    reuse += 1;
                }
            }
        }
        (encrypt, reuse)
    }

    pub fn needs_sealing(&self) -> bool {
        self.candidates.iter().any(|c| c.state.needs_encryption())
    }
}

pub struct App {
    pub screen: Screen,
    pub busy: Option<Busy>,
    pub tick: usize,
    pub error: Option<String>,
    pub notice: Option<String>,
    pub dialog: Option<Dialog>,

    // Onboarding / unlock
    pub onboard_step: OnboardStep,
    pub password: String,
    pub password_confirm: String,
    pub show_password: bool,
    pub has_vault: bool,
    pub registered_count: usize,
    pub strength: Strength,

    // Dashboard
    pub projects: Vec<ProjectItem>,
    pub search: String,
    pub vault_path: PathBuf,

    // Detail
    pub detail: Option<DetailState>,

    // Settings
    pub settings_tab: SettingsTab,
    pub bench: Option<BenchReport>,
    pub vault: Option<VaultConfig>,

    /// Widget id of the master-password field, focused on boot and on lock.
    pub password_input: iced::widget::Id,

    // Dialog inputs
    pub dialog_current: String,
    pub dialog_new: String,
    pub dialog_confirm: String,
    pub dialog_strength: Strength,
    pub delete_blobs: bool,
    pub dialog_error: Option<String>,

    session: Option<Session>,
    guards: HashMap<usize, ShredGuardSet>,
    /// Hand-off slot for a freshly built shred guard (messages must stay Clone).
    pending_guard: Arc<Mutex<Option<ShredGuardSet>>>,
}

impl App {
    pub fn boot() -> (Self, Task<Message>) {
        let vault_path = config_dir();
        // Keep the stored config while locked so the unlock screen can show the
        // real cipher and KDF profile instead of a hard-coded guess.
        let stored = VaultConfig::load(&vault_path).ok().flatten();
        let has_vault = stored.is_some() || config::legacy_verifier_path(&vault_path).exists();
        let registered_count = load_registry(&vault_path).len();
        let app = App {
            screen: if has_vault {
                Screen::Locked
            } else {
                Screen::Onboarding
            },
            busy: None,
            tick: 0,
            error: None,
            notice: None,
            dialog: None,
            onboard_step: OnboardStep::Welcome,
            password: String::new(),
            password_confirm: String::new(),
            show_password: false,
            has_vault,
            registered_count,
            strength: Strength::empty(),
            projects: Vec::new(),
            search: String::new(),
            vault_path,
            detail: None,
            settings_tab: SettingsTab::General,
            bench: None,
            vault: stored,
            password_input: iced::widget::Id::new("master-password"),
            dialog_current: String::new(),
            dialog_new: String::new(),
            dialog_confirm: String::new(),
            dialog_strength: Strength::empty(),
            delete_blobs: true,
            dialog_error: None,
            session: None,
            guards: HashMap::new(),
            pending_guard: Arc::new(Mutex::new(None)),
        };
        let focus = iced::widget::operation::focus(app.password_input.clone());
        (app, focus)
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let tick = if self.busy.is_some() {
            iced::time::every(Duration::from_millis(90)).map(|_| Message::Tick)
        } else {
            Subscription::none()
        };
        let keys = iced::keyboard::listen().filter_map(|event| match event {
            iced::keyboard::Event::KeyPressed {
                key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Escape),
                ..
            } => Some(Message::Escape),
            _ => None,
        });
        Subscription::batch([tick, keys])
    }

    pub fn view(&self) -> Element<'_, Message> {
        if let Some(dialog) = self.dialog {
            return ui::dialog::view(self, dialog);
        }
        match self.screen {
            Screen::Onboarding => ui::onboarding::view(self),
            Screen::Locked => ui::unlock::view(self),
            Screen::Dashboard => ui::projects::view(self),
            Screen::Detail(index) => ui::project::view(self, index),
            Screen::Settings => ui::settings::view(self),
        }
    }

    // ---------------------------------------------------------------- helpers

    pub fn is_unlocked(&self) -> bool {
        self.session.is_some()
    }

    pub fn is_busy(&self) -> bool {
        self.busy.is_some()
    }

    pub fn busy_label(&self) -> Option<&'static str> {
        self.busy.map(Busy::label)
    }

    pub fn total_sealed(&self) -> usize {
        self.projects.iter().map(ProjectItem::sealed_count).sum()
    }

    /// Projects currently holding decrypted plaintext on disk.
    pub fn open_projects(&self) -> usize {
        self.guards.len()
    }

    /// Individual plaintext files currently on disk because of projseal.
    pub fn open_plaintext(&self) -> usize {
        self.guards.values().map(|guard| guard.open.len()).sum()
    }

    pub fn total_sealed_bytes(&self) -> u64 {
        self.projects.iter().map(ProjectItem::sealed_bytes).sum()
    }

    pub fn cipher(&self) -> Algorithm {
        self.vault
            .as_ref()
            .map(VaultConfig::cipher)
            .unwrap_or_default()
    }

    pub fn kdf(&self) -> KdfParams {
        self.vault.as_ref().map(|v| v.kdf).unwrap_or_default()
    }

    pub fn filtered_projects(&self) -> Vec<(usize, &ProjectItem)> {
        let needle = self.search.trim().to_lowercase();
        self.projects
            .iter()
            .enumerate()
            .filter(|(_, project)| {
                needle.is_empty()
                    || project.name().to_lowercase().contains(&needle)
                    || project
                        .index
                        .root
                        .to_string_lossy()
                        .to_lowercase()
                        .contains(&needle)
            })
            .collect()
    }

    /// Name of the project currently open, for dialog context.
    pub fn detail_project_name(&self) -> Option<String> {
        self.detail
            .as_ref()
            .and_then(|detail| self.projects.get(detail.project))
            .map(ProjectItem::name)
    }

    pub fn current_index(&self) -> Option<usize> {
        self.detail.as_ref().map(|detail| detail.project)
    }

    fn take_pending_guard(&self) -> Option<ShredGuardSet> {
        self.pending_guard
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
    }

    fn spend(&mut self, busy: Busy) -> bool {
        if self.busy.is_some() {
            return false;
        }
        self.busy = Some(busy);
        self.error = None;
        self.notice = None;
        true
    }

    fn fail(&mut self, message: impl Into<String>) {
        self.busy = None;
        self.error = Some(message.into());
    }

    fn open_project(&mut self, position: usize) -> Task<Message> {
        let Some(project) = self.projects.get(position) else {
            return Task::none();
        };
        self.detail = Some(DetailState::from_project(position, project));
        self.screen = Screen::Detail(position);
        self.notice = None;
        self.scan(position)
    }

    fn scan(&mut self, position: usize) -> Task<Message> {
        let Some(project) = self.projects.get(position) else {
            return Task::none();
        };
        let root = project.index.root.clone();
        let patterns = project.index.patterns.clone();

        // Snapshot the sealed hashes so the worker can classify every candidate
        // without touching the app state.
        let sealed: HashMap<PathBuf, [u8; HASH_LEN]> = project
            .index
            .files
            .values()
            .filter_map(|entry| Some((entry.rel_path.clone(), entry.hash()?)))
            .collect();

        if !self.spend(Busy::Scanning) {
            return Task::none();
        }
        if let Some(detail) = &mut self.detail {
            detail.scan_status = None;
        }
        Task::perform(
            async move {
                let matcher = Matcher::compile(&patterns).map_err(|error| error.to_string())?;
                let lookup = move |rel: &Path| sealed.get(rel).copied();
                scan(&root, &matcher, &lookup).map_err(|error| error.to_string())
            },
            move |result| Message::ScanFinished {
                index: position,
                result,
            },
        )
    }

    fn add_project(&mut self, path: &Path) -> Result<usize, String> {
        let root = dunce::canonicalize(path).map_err(|error| format!("Invalid path: {error}"))?;
        if !root.is_dir() {
            return Err("That path is not a directory.".into());
        }
        if self
            .projects
            .iter()
            .any(|project| project.index.root == root)
        {
            return Err("That project is already registered.".into());
        }

        let mut index = match VaultIndex::load(&root) {
            Ok(mut existing) => {
                existing.root = root.clone();
                existing
            }
            Err(_) => {
                let mut fresh = VaultIndex::default();
                fresh.root = root.clone();
                if let Some((_, command)) = build_presets(&root).first().cloned() {
                    fresh.build.command = command;
                }
                fresh
                    .save()
                    .map_err(|error| format!("Cannot create the project vault: {error}"))?;
                fresh
            }
        };
        index.version = VAULT_VERSION;
        let _ = index.save();

        self.projects.push(ProjectItem {
            index,
            unlocked: false,
        });
        let roots: Vec<PathBuf> = self
            .projects
            .iter()
            .map(|project| project.index.root.clone())
            .collect();
        save_registry(&self.vault_path, &roots)
            .map_err(|error| format!("Cannot save the project list: {error}"))?;
        Ok(self.projects.len() - 1)
    }

    fn apply_session(&mut self, boot: SessionBoot) {
        self.vault = Some(boot.vault);
        self.session = Some(Session::new(boot.dek, boot.secret));
        self.projects = load_projects(&self.vault_path);
        self.detail = None;
        self.settings_tab = SettingsTab::General;
        self.screen = Screen::Dashboard;
        self.password.clear();
        self.password_confirm.clear();
        self.strength = Strength::empty();
        self.has_vault = true;
        if boot.migrated {
            self.notice = Some(
                "Your vault was upgraded to the new key layout. Everything still opens with your existing password."
                    .into(),
            );
        }
    }

    fn persist_registry(&mut self) {
        let roots: Vec<PathBuf> = self
            .projects
            .iter()
            .map(|project| project.index.root.clone())
            .collect();
        if let Err(error) = save_registry(&self.vault_path, &roots) {
            self.error = Some(format!("Cannot save the project list: {error}"));
        }
    }

    fn save_project(&mut self, position: usize) {
        if let Some(project) = self.projects.get_mut(position) {
            if let Err(error) = project.index.save() {
                self.error = Some(format!("Cannot save project metadata: {error}"));
            }
        }
    }

    // ---------------------------------------------------------------- update

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Tick => {
                self.tick = self.tick.wrapping_add(1);
                Task::none()
            }
            Message::DismissNotice => {
                self.notice = None;
                self.error = None;
                Task::none()
            }

            // ----------------------------------------------------- onboarding
            Message::OnboardNext => {
                self.onboard_step = match self.onboard_step {
                    OnboardStep::Welcome => OnboardStep::Password,
                    OnboardStep::Password => OnboardStep::Cipher,
                    OnboardStep::Cipher => OnboardStep::FirstProject,
                    OnboardStep::FirstProject => OnboardStep::Build,
                    OnboardStep::Build => OnboardStep::Build,
                };
                self.error = None;
                Task::none()
            }
            Message::OnboardBack => {
                self.onboard_step = match self.onboard_step {
                    OnboardStep::Welcome => OnboardStep::Welcome,
                    OnboardStep::Password => OnboardStep::Welcome,
                    OnboardStep::Cipher => OnboardStep::Password,
                    OnboardStep::FirstProject => OnboardStep::Cipher,
                    OnboardStep::Build => OnboardStep::FirstProject,
                };
                self.error = None;
                Task::none()
            }
            Message::PasswordChanged(value) => {
                self.strength = password_strength(&value);
                self.password = value;
                self.error = None;
                Task::none()
            }
            Message::PasswordConfirmChanged(value) => {
                self.password_confirm = value;
                self.error = None;
                Task::none()
            }
            Message::TogglePasswordVisible => {
                self.show_password = !self.show_password;
                Task::none()
            }
            Message::SkipFirstProject => {
                self.onboard_step = OnboardStep::Build;
                Task::none()
            }
            Message::CreateVault => {
                if let Err(problem) = check_password(&self.password, &self.password_confirm) {
                    self.error = Some(problem);
                    return Task::none();
                }
                if !self.spend(Busy::CreatingVault) {
                    return Task::none();
                }
                let password = std::mem::take(&mut self.password);
                self.password_confirm.clear();
                let dir = self.vault_path.clone();
                let cipher = self.cipher();
                Task::perform(
                    async move { create_vault(dir, password, cipher).await },
                    |result| Message::VaultCreated(result.map(Box::new)),
                )
            }
            Message::VaultCreated(result) => {
                self.busy = None;
                match result {
                    Ok(boot) => {
                        self.apply_session(*boot);
                        self.notice = None;
                        self.onboard_step = OnboardStep::Cipher;
                        self.screen = Screen::Onboarding;
                    }
                    Err(error) => self.fail(error),
                }
                Task::none()
            }

            // --------------------------------------------------------- unlock
            Message::UnlockSubmitted => {
                if self.password.is_empty() {
                    self.error = Some("Enter your master password.".into());
                    return Task::none();
                }
                if !self.spend(Busy::Unlocking) {
                    return Task::none();
                }
                let password = std::mem::take(&mut self.password);
                let dir = self.vault_path.clone();
                Task::perform(async move { unlock_vault(dir, password).await }, |result| {
                    Message::UnlockFinished(result.map(Box::new))
                })
            }
            Message::UnlockFinished(result) => {
                self.busy = None;
                match result {
                    Ok(boot) => self.apply_session(*boot),
                    Err(error) => {
                        self.password.clear();
                        self.strength = Strength::empty();
                        self.fail(error);
                    }
                }
                Task::none()
            }

            // ------------------------------------------------------ dashboard
            Message::SearchChanged(value) => {
                self.search = value;
                Task::none()
            }
            Message::BrowseProject => {
                if let Some(folder) = pick_folder("Choose a project folder to protect") {
                    return self.update(Message::AddProjectPath(folder));
                }
                Task::none()
            }
            Message::AddProjectPath(path) => {
                match self.add_project(&path) {
                    Ok(position) => {
                        self.search.clear();
                        self.registered_count = self.projects.len();
                        if self.screen == Screen::Onboarding {
                            // Keep the walkthrough going: the next step explains builds.
                            let project = &self.projects[position];
                            self.detail = Some(DetailState::from_project(position, project));
                            self.onboard_step = OnboardStep::Build;
                            return Task::none();
                        }
                        return self.open_project(position);
                    }
                    Err(error) => self.error = Some(error),
                }
                Task::none()
            }
            Message::OpenProject(position) => self.open_project(position),
            Message::RequestRemoveProject(position) => {
                self.dialog = Some(Dialog::RemoveProject { index: position });
                Task::none()
            }

            // --------------------------------------------------------- detail
            Message::BackToDashboard => {
                self.detail = None;
                self.screen = Screen::Dashboard;
                self.notice = None;
                Task::none()
            }
            Message::SelectTab(tab) => {
                if let Some(detail) = &mut self.detail {
                    detail.tab = tab;
                }
                Task::none()
            }
            Message::Scan => match self.current_index() {
                Some(position) => self.scan(position),
                None => Task::none(),
            },
            Message::ScanFinished { index, result } => {
                self.busy = None;
                if self.current_index() != Some(index) {
                    return Task::none();
                }
                match result {
                    Ok(candidates) => {
                        let total = candidates.len();
                        let pending = candidates
                            .iter()
                            .filter(|c| c.state.needs_encryption())
                            .count();
                        if let Some(detail) = &mut self.detail {
                            // Identical-to-sealed files are pre-selected too: the
                            // only thing sealing them does is shred the copy.
                            detail.selected = vec![true; total];
                            detail.candidates = candidates;
                            detail.scan_status = Some(match (total, pending) {
                                (0, _) => {
                                    "No unprotected secret files on disk.".to_string()
                                }
                                (_, 0) => format!(
                                    "{total} secret file(s) on disk are byte-identical to what is already sealed."
                                ),
                                (_, pending) => format!(
                                    "{pending} secret file(s) on disk still need sealing."
                                ),
                            });
                        }
                    }
                    Err(error) => {
                        if let Some(detail) = &mut self.detail {
                            detail.scan_status = Some(format!("Scan failed: {error}"));
                        }
                    }
                }
                Task::none()
            }
            Message::ToggleCandidate(position) => {
                if let Some(detail) = &mut self.detail {
                    if let Some(selected) = detail.selected.get_mut(position) {
                        *selected = !*selected;
                    }
                }
                Task::none()
            }
            Message::SelectAll(value) => {
                if let Some(detail) = &mut self.detail {
                    for selected in &mut detail.selected {
                        *selected = value;
                    }
                }
                Task::none()
            }
            Message::RequestSeal => {
                let Some(detail) = &self.detail else {
                    return Task::none();
                };
                let (encrypt, reuse) = detail.selected_counts();
                if encrypt + reuse == 0 {
                    return Task::none();
                }
                self.dialog = Some(Dialog::Seal { encrypt, reuse });
                Task::none()
            }
            Message::Seal => {
                self.dialog = None;
                let Some(detail) = &self.detail else {
                    return Task::none();
                };
                let position = detail.project;
                let chosen: Vec<Candidate> = detail
                    .candidates
                    .iter()
                    .zip(detail.selected.iter())
                    .filter(|(_, selected)| **selected)
                    .map(|(candidate, _)| candidate.clone())
                    .collect();
                if chosen.is_empty() {
                    return Task::none();
                }
                let Some(project) = self.projects.get(position) else {
                    return Task::none();
                };
                let Some(session) = &self.session else {
                    return Task::none();
                };
                let dek = session.dek.clone();
                let root = project.index.root.clone();
                let blob_dir = project.index.blob_dir();
                let cipher = self.cipher();
                if !self.spend(Busy::Sealing) {
                    return Task::none();
                }
                if let Some(detail) = &mut self.detail {
                    detail.scan_status = Some(format!("Sealing {} file(s)…", chosen.len()));
                }
                Task::perform(
                    async move { seal_candidates(root, dek, blob_dir, cipher, chosen) },
                    move |results| Message::SealFinished {
                        index: position,
                        results,
                    },
                )
            }
            Message::SealFinished { index, results } => {
                self.busy = None;
                let mut sealed = 0usize;
                let mut reused = 0usize;
                let mut sealed_bytes = 0u64;
                let mut failed: Vec<String> = Vec::new();
                // Only files that really left the disk are retracted from the
                // on-disk list, so the numbers the user sees stay truthful.
                let mut done: Vec<PathBuf> = Vec::new();

                for outcome in results {
                    match outcome.result {
                        Ok(file) => {
                            if file.reused {
                                reused += 1;
                            } else {
                                sealed += 1;
                            }
                            sealed_bytes += file.size;
                            done.push(outcome.rel.clone());
                            if let Some(project) = self.projects.get_mut(index) {
                                project.index.record_sealed(
                                    &outcome.rel,
                                    file.size,
                                    file.hash,
                                    outcome.cipher,
                                );
                            }
                        }
                        Err(error) => {
                            failed.push(format!("{}: {error}", outcome.rel.to_string_lossy()))
                        }
                    }
                }
                self.save_project(index);
                if let Some(guard) = self.guards.get_mut(&index) {
                    guard.forget(&done);
                }

                if let Some(detail) = &mut self.detail {
                    if detail.project == index {
                        let remaining: Vec<(Candidate, bool)> = detail
                            .candidates
                            .iter()
                            .cloned()
                            .zip(detail.selected.iter().copied())
                            .filter(|(candidate, _)| !done.contains(&candidate.rel))
                            .collect();
                        detail.candidates = remaining.iter().map(|(c, _)| c.clone()).collect();
                        detail.selected = remaining.iter().map(|(_, s)| *s).collect();
                        let inventory = self
                            .projects
                            .get(index)
                            .map(ProjectItem::sealed_count)
                            .unwrap_or(0);
                        detail.scan_status = Some(if sealed + reused == 0 {
                            "Nothing was sealed.".to_string()
                        } else {
                            format!(
                                "Sealed {sealed} file(s){} — {inventory} secret(s) now protected, {} of plaintext shredded.",
                                if reused > 0 {
                                    format!(" and shredded {reused} identical copy(ies)")
                                } else {
                                    String::new()
                                },
                                format_bytes(sealed_bytes)
                            )
                        });
                    }
                }

                let inventory = self
                    .projects
                    .get(index)
                    .map(ProjectItem::sealed_count)
                    .unwrap_or(0);
                let mut summary = if sealed + reused == 0 {
                    "Sealing finished: nothing was changed.".to_string()
                } else {
                    format!(
                        "Sealed {sealed} file(s); {inventory} secret(s) protected in this project."
                    )
                };
                if reused > 0 {
                    summary.push_str(&format!(
                        " {reused} identical copy(ies) were shredded without re-encrypting."
                    ));
                }
                if !failed.is_empty() {
                    summary.push_str(&format!(" {} file(s) failed.", failed.len()));
                    self.error = Some(format!("{} failed — {}", failed.len(), failed.join("; ")));
                }
                self.notice = Some(summary);
                Task::none()
            }
            Message::GlobsChanged(value) => {
                if let Some(detail) = &mut self.detail {
                    detail.globs_input = value;
                    detail.patterns_status = None;
                }
                Task::none()
            }
            Message::RegexesChanged(value) => {
                if let Some(detail) = &mut self.detail {
                    detail.regexes_input = value;
                    detail.patterns_status = None;
                }
                Task::none()
            }
            Message::SavePatterns => {
                let Some(detail) = &self.detail else {
                    return Task::none();
                };
                let position = detail.project;
                let patterns = ScanPatterns {
                    extra_globs: split_list(&detail.globs_input),
                    extra_regexes: split_list(&detail.regexes_input),
                };
                let result = Matcher::compile(&patterns)
                    .map_err(|error| error.to_string())
                    .and_then(|_| match self.projects.get_mut(position) {
                        Some(project) => {
                            project.index.patterns = patterns;
                            project.index.save().map_err(|error| error.to_string())
                        }
                        None => Err("Project is no longer registered.".to_string()),
                    });
                if let Some(detail) = &mut self.detail {
                    detail.patterns_status = Some(match &result {
                        Ok(()) => "Saved. Run a scan to apply the new patterns.".into(),
                        Err(error) => format!("Invalid pattern: {error}"),
                    });
                }
                Task::none()
            }
            Message::BuildModeChanged(mode) => {
                let Some(position) = self.current_index() else {
                    return Task::none();
                };
                if let Some(project) = self.projects.get_mut(position) {
                    project.index.build.mode = mode;
                }
                self.save_project(position);
                if let Some(detail) = &mut self.detail {
                    detail.build_mode = mode;
                    detail.manual_status = None;
                }
                Task::none()
            }
            Message::BuildCommandChanged(command) => {
                let Some(position) = self.current_index() else {
                    return Task::none();
                };
                if let Some(project) = self.projects.get_mut(position) {
                    project.index.build.command = command.clone();
                }
                if let Some(detail) = &mut self.detail {
                    detail.command_input = command;
                }
                Task::none()
            }
            Message::UseBuildPreset(command) => {
                let Some(position) = self.current_index() else {
                    return Task::none();
                };
                if let Some(project) = self.projects.get_mut(position) {
                    project.index.build.command = command.clone();
                }
                self.save_project(position);
                if let Some(detail) = &mut self.detail {
                    detail.command_input = command;
                }
                Task::none()
            }
            Message::RunBuild => {
                let Some(detail) = &self.detail else {
                    return Task::none();
                };
                let position = detail.project;
                let command = detail.command_input.trim().to_string();
                let Some(project) = self.projects.get(position) else {
                    return Task::none();
                };
                if project.index.build.mode != BuildMode::Auto {
                    if let Some(detail) = &mut self.detail {
                        detail.manual_status =
                            Some("Manual mode: unlock the project, build yourself, then lock.".into());
                    }
                    return Task::none();
                }
                if command.is_empty() {
                    self.error = Some("Set a build command first.".into());
                    return Task::none();
                }
                if self.guards.contains_key(&position) {
                    self.error = Some("This project is already unlocked. Lock it first.".into());
                    return Task::none();
                }
                if project.sealed_count() == 0 {
                    self.error = Some(
                        "Nothing is sealed in this project yet, so there is nothing to unlock."
                            .into(),
                    );
                    return Task::none();
                }
                let Some(session) = &self.session else {
                    return Task::none();
                };
                let dek = session.dek.clone();
                let secret = session.secret.clone();
                let root = project.index.root.clone();
                let files = project.index.sealed_paths();
                if !self.spend(Busy::PreparingBuild) {
                    return Task::none();
                }
                if let Some(detail) = &mut self.detail {
                    detail.build_log.clear();
                    detail.build_status = Some("Decrypting blobs into place…".into());
                }
                let slot = self.pending_guard.clone();
                Task::perform(
                    async move {
                        match unlock_project(&root, &dek, &secret, &files) {
                            Ok(guard) => {
                                // Guards cannot travel inside a Clone message, so
                                // they are handed over through this slot.
                                if let Ok(mut pending) = slot.lock() {
                                    *pending = Some(guard);
                                }
                                Ok(())
                            }
                            Err(error) => Err(format!("Could not unlock: {error}")),
                        }
                    },
                    move |result| Message::BuildReady {
                        index: position,
                        error: result.err(),
                    },
                )
            }
            Message::BuildReady { index, error } => {
                let guard = self.take_pending_guard();
                if let Some(error) = error {
                    self.busy = None;
                    if let Some(detail) = &mut self.detail {
                        if detail.project == index {
                            detail.build_status = Some(error);
                        }
                    }
                    return Task::none();
                }
                let Some(guard) = guard else {
                    self.fail("The build could not be prepared.");
                    return Task::none();
                };
                let root = guard.root.clone();
                self.guards.insert(index, guard);
                if let Some(session) = &mut self.session {
                    session.mark_open(root);
                }
                if let Some(project) = self.projects.get_mut(index) {
                    project.unlocked = true;
                }
                let Some(detail) = &self.detail else {
                    self.busy = None;
                    return Task::none();
                };
                let command = detail.command_input.trim().to_string();
                let Some(root) = self.projects.get(index).map(|p| p.index.root.clone()) else {
                    self.busy = None;
                    self.error = Some("That project is no longer registered.".into());
                    return Task::none();
                };
                self.busy = Some(Busy::Building);
                if let Some(detail) = &mut self.detail {
                    detail.build_status = Some("Running build…".into());
                }
                Task::stream(build_stream(index, root, command))
            }
            Message::BuildLine { index, line } => {
                if let Some(detail) = &mut self.detail {
                    if detail.project == index {
                        detail.build_log.push(line);
                        if detail.build_log.len() > 4000 {
                            detail.build_log.drain(0..1000);
                        }
                    }
                }
                Task::none()
            }
            Message::BuildDone { index, result } => {
                self.busy = Some(Busy::Locking);
                let summary = match &result {
                    Ok(Some(0)) => "Build succeeded. Shredding secrets…".to_string(),
                    Ok(Some(code)) => format!("Build failed (exit {code}). Shredding secrets…"),
                    Ok(None) => "Build ended. Shredding secrets…".to_string(),
                    Err(error) => format!("{error}. Shredding secrets…"),
                };
                if let Some(detail) = &mut self.detail {
                    if detail.project == index {
                        detail.build_status = Some(summary);
                    }
                }
                let guard = self.guards.remove(&index);
                Task::perform(
                    async move {
                        guard.map(|guard| guard.shred_now()).unwrap_or_default()
                    },
                    move |stats| Message::Locked { index, stats },
                )
            }
            Message::UnlockProject => {
                let Some(detail) = &self.detail else {
                    return Task::none();
                };
                let position = detail.project;
                if self.guards.contains_key(&position) {
                    return Task::none();
                }
                let Some(project) = self.projects.get(position) else {
                    return Task::none();
                };
                if project.sealed_count() == 0 {
                    if let Some(detail) = &mut self.detail {
                        detail.manual_status = Some("Nothing is sealed in this project yet.".into());
                    }
                    return Task::none();
                }
                let Some(session) = &self.session else {
                    return Task::none();
                };
                let dek = session.dek.clone();
                let secret = session.secret.clone();
                let root = project.index.root.clone();
                let files = project.index.sealed_paths();
                if !self.spend(Busy::UnlockingProject) {
                    return Task::none();
                }
                if let Some(detail) = &mut self.detail {
                    detail.manual_status = Some("Decrypting…".into());
                }
                let slot = self.pending_guard.clone();
                Task::perform(
                    async move {
                        match unlock_project(&root, &dek, &secret, &files) {
                            Ok(guard) => {
                                if let Ok(mut pending) = slot.lock() {
                                    *pending = Some(guard);
                                }
                                Ok(())
                            }
                            Err(error) => Err(format!("Unlock failed: {error}")),
                        }
                    },
                    move |result| Message::UnlockProjectFinished {
                        index: position,
                        error: result.err(),
                    },
                )
            }
            Message::UnlockProjectFinished { index, error } => {
                self.busy = None;
                if let Some(error) = error {
                    if let Some(detail) = &mut self.detail {
                        if detail.project == index {
                            detail.manual_status = Some(error);
                        }
                    }
                    return Task::none();
                }
                let Some(guard) = self.take_pending_guard() else {
                    return Task::none();
                };
                let root = guard.root.clone();
                let count = guard.open.len();
                self.guards.insert(index, guard);
                if let Some(session) = &mut self.session {
                    session.mark_open(root);
                }
                if let Some(project) = self.projects.get_mut(index) {
                    project.unlocked = true;
                }
                if let Some(detail) = &mut self.detail {
                    if detail.project == index {
                        detail.manual_status = Some(format!(
                            "Unlocked {count} file(s). Build now, then lock to shred."
                        ));
                    }
                }
                Task::none()
            }
            Message::LockProject => {
                let Some(position) = self.current_index() else {
                    return Task::none();
                };
                let Some(guard) = self.guards.remove(&position) else {
                    return Task::none();
                };
                if !self.spend(Busy::Locking) {
                    self.guards.insert(position, guard);
                    return Task::none();
                }
                if let Some(detail) = &mut self.detail {
                    detail.manual_status = Some("Shredding plaintext…".into());
                }
                Task::perform(async move { guard.shred_now() }, move |stats| Message::Locked {
                    index: position,
                    stats,
                })
            }
            Message::Locked { index, stats } => {
                self.busy = None;
                if let Some(project) = self.projects.get_mut(index) {
                    project.unlocked = false;
                    let root = project.index.root.clone();
                    for (rel, hash) in &stats.updated {
                        if let Some(entry) = project.index.files.get_mut(&crate::crypto::aead::blob_key(rel)) {
                            entry.content_hash = hash_hex(hash);
                            entry.sealed_at = crate::vault::index::now_unix();
                        }
                    }
                    if let Some(session) = &mut self.session {
                        session.mark_closed(&root);
                    }
                }
                self.save_project(index);
                if let Some(detail) = &mut self.detail {
                    if detail.project == index {
                        detail.manual_status = Some(stats.describe());
                    }
                }
                if !stats.failures.is_empty() {
                    self.error = Some(format!(
                        "{} file(s) could not be locked: {}",
                        stats.failures.len(),
                        stats.failures.join("; ")
                    ));
                } else {
                    self.notice = Some(stats.describe());
                }
                Task::none()
            }

            // -------------------------------------------------------- dialogs
            Message::DialogCurrentPassword(value) => {
                self.dialog_current = value;
                self.dialog_error = None;
                Task::none()
            }
            Message::DialogNewPassword(value) => {
                self.dialog_strength = password_strength(&value);
                self.dialog_new = value;
                self.dialog_error = None;
                Task::none()
            }
            Message::DialogConfirmPassword(value) => {
                self.dialog_confirm = value;
                self.dialog_error = None;
                Task::none()
            }
            Message::ToggleDeleteBlobs(value) => {
                self.delete_blobs = value;
                Task::none()
            }
            Message::RequestChangePassword => {
                self.dialog = Some(Dialog::ChangePassword);
                self.dialog_current.clear();
                self.dialog_new.clear();
                self.dialog_confirm.clear();
                self.dialog_strength = Strength::empty();
                self.dialog_error = None;
                Task::none()
            }
            Message::RequestDeleteVault => {
                self.dialog = Some(Dialog::DeleteVault);
                self.dialog_current.clear();
                self.dialog_error = None;
                Task::none()
            }
            Message::DialogSubmit => self.submit_dialog(),
            Message::CancelDialog => {
                self.dialog = None;
                self.dialog_current.clear();
                self.dialog_new.clear();
                self.dialog_confirm.clear();
                self.dialog_strength = Strength::empty();
                self.dialog_error = None;
                Task::none()
            }

            // -------------------------------------------------------- settings
            Message::OpenSettings => {
                self.screen = Screen::Settings;
                self.notice = None;
                Task::none()
            }
            Message::CloseSettings => {
                self.screen = Screen::Dashboard;
                Task::none()
            }
            Message::SelectSettingsTab(tab) => {
                self.settings_tab = tab;
                Task::none()
            }
            Message::ChooseCipher(cipher) => {
                if let Some(config) = &mut self.vault {
                    config.cipher = cipher;
                    if let Err(error) = config.save(&self.vault_path) {
                        self.error = Some(format!("Could not save the cipher choice: {error}"));
                    } else {
                        self.notice = Some(format!(
                            "New files will be sealed with {}.",
                            cipher.label()
                        ));
                    }
                }
                Task::none()
            }
            Message::ChooseKdf(params) => {
                let Some(config) = self.vault.clone() else {
                    return Task::none();
                };
                let Some(session) = &self.session else {
                    return Task::none();
                };
                let secret = session.secret.clone();
                let dir = self.vault_path.clone();
                if !self.spend(Busy::Rekeying) {
                    return Task::none();
                }
                Task::perform(
                    async move {
                        let updated = config
                            .rewrap(&secret, &secret, params)
                            .map_err(|error| error.to_string())?;
                        updated.save(&dir).map_err(|error| error.to_string())?;
                        Ok(updated)
                    },
                    |result: Result<VaultConfig, String>| match result {
                        Ok(config) => Message::KdfChanged(Box::new(config)),
                        Err(error) => Message::KdfChangeFailed(error),
                    },
                )
            }
            Message::KdfChangeFailed(error) => {
                self.fail(error);
                Task::none()
            }
            Message::KdfChanged(config) => {
                self.busy = None;
                self.vault = Some(*config);
                let params = self.vault.as_ref().map(|vault| vault.kdf).unwrap_or_default();
                self.notice = Some(format!(
                    "Key derivation updated: {} MiB · {} passes.",
                    params.memory_mib(),
                    params.t_cost
                ));
                Task::none()
            }
            Message::RunBenchmark => {
                if !self.spend(Busy::Benchmarking) {
                    return Task::none();
                }
                Task::perform(async { bench::run(b"projseal-benchmark") }, |report| {
                    Message::BenchmarkFinished(Box::new(report))
                })
            }
            Message::BenchmarkFinished(report) => {
                self.busy = None;
                self.bench = Some(*report);
                Task::none()
            }
            Message::ChangePasswordFinished(result) => {
                self.busy = None;
                match result {
                    Ok((config, secret, migrated)) => {
                        self.vault = Some(config);
                        if let Some(session) = &mut self.session {
                            session.secret = secret;
                        }
                        self.dialog_current.clear();
                        self.dialog_new.clear();
                        self.dialog_confirm.clear();
                        self.dialog_strength = Strength::empty();
                        self.notice = Some(if migrated > 0 {
                            format!(
                                "Master password changed. {migrated} older blob(s) were upgraded to the new key layout."
                            )
                        } else {
                            "Master password changed. Your sealed files were not re-encrypted."
                                .to_string()
                        });
                    }
                    Err(error) => {
                        self.dialog = Some(Dialog::ChangePassword);
                        self.dialog_error = Some(error);
                    }
                }
                Task::none()
            }
            Message::DeleteVaultFinished(result) => {
                self.busy = None;
                match result {
                    Ok(()) => {
                        self.session = None;
                        self.vault = None;
                        self.projects.clear();
                        self.detail = None;
                        self.has_vault = false;
                        self.registered_count = 0;
                        self.screen = Screen::Onboarding;
                        self.onboard_step = OnboardStep::Welcome;
                        self.password.clear();
                        self.strength = Strength::empty();
                        self.notice = None;
                        self.error = None;
                    }
                    Err(error) => self.fail(error),
                }
                Task::none()
            }
            Message::FinishOnboarding => match self.detail.as_ref().map(|d| d.project) {
                Some(position) => self.open_project(position),
                None => {
                    self.screen = Screen::Dashboard;
                    Task::none()
                }
            },
            Message::ApplyBenchmarkedKdf => {
                let Some(report) = &self.bench else {
                    return Task::none();
                };
                let params = report.recommended_params();
                self.update(Message::ChooseKdf(params))
            }
            Message::UseFastestCipher => {
                let Some(cipher) = self.bench.as_ref().and_then(BenchReport::fastest) else {
                    return Task::none();
                };
                self.update(Message::ChooseCipher(cipher))
            }

            // ---------------------------------------------------------- global
            Message::Escape => {
                if self.dialog.is_some() {
                    return self.update(Message::CancelDialog);
                }
                match self.screen {
                    Screen::Detail(_) => self.update(Message::BackToDashboard),
                    Screen::Settings => self.update(Message::CloseSettings),
                    _ => Task::none(),
                }
            }
            Message::OpenVaultFolder => {
                let _ = std::fs::create_dir_all(&self.vault_path);
                open_in_file_manager(&self.vault_path);
                Task::none()
            }
            Message::LockVault => {
                if !self.spend(Busy::Locking) {
                    return Task::none();
                }
                let guards: Vec<ShredGuardSet> = self.guards.drain().map(|(_, g)| g).collect();
                self.session = None;
                self.detail = None;
                self.projects.clear();
                self.password.clear();
                self.strength = Strength::empty();
                Task::perform(
                    async move {
                        guards
                            .into_iter()
                            .map(ShredGuardSet::shred_now)
                            .collect::<Vec<_>>()
                    },
                    |_| Message::VaultLocked,
                )
            }
            Message::VaultLocked => {
                self.busy = None;
                self.screen = Screen::Locked;
                self.password.clear();
                self.strength = Strength::empty();
                self.registered_count = load_registry(&self.vault_path).len();
                iced::widget::operation::focus(self.password_input.clone())
            }
        }
    }

    fn submit_dialog(&mut self) -> Task<Message> {
        match self.dialog {
            Some(Dialog::Seal { .. }) => self.update(Message::Seal),
            Some(Dialog::RemoveProject { index }) => {
                self.dialog = None;
                if let Some(guard) = self.guards.remove(&index) {
                    drop(guard);
                }
                if index < self.projects.len() {
                    let root = self.projects[index].index.root.clone();
                    if let Some(session) = &mut self.session {
                        session.mark_closed(&root);
                    }
                    self.projects.remove(index);
                }
                if matches!(self.screen, Screen::Detail(_)) {
                    self.detail = None;
                    self.screen = Screen::Dashboard;
                }
                self.persist_registry();
                self.registered_count = self.projects.len();
                Task::none()
            }
            Some(Dialog::ChangePassword) => {
                let Some(config) = self.vault.clone() else {
                    return Task::none();
                };
                if self.dialog_current.is_empty() {
                    self.dialog_error = Some("Enter your current master password.".into());
                    return Task::none();
                }
                if let Err(problem) = check_password(&self.dialog_new, &self.dialog_confirm) {
                    self.dialog_error = Some(problem);
                    return Task::none();
                }
                let current = std::mem::take(&mut self.dialog_current);
                let new = std::mem::take(&mut self.dialog_new);
                self.dialog_confirm.clear();
                let dir = self.vault_path.clone();
                self.dialog = None;
                let project_roots: Vec<PathBuf> = self
                    .projects
                    .iter()
                    .map(|project| project.index.root.clone())
                    .collect();
                let dek = self.session.as_ref().map(|s| s.dek.clone());
                if !self.spend(Busy::Rekeying) {
                    return Task::none();
                }
                Task::perform(
                    async move {
                        let old = Zeroizing::new(current.into_bytes());
                        let new_secret = Zeroizing::new(new.into_bytes());
                        let rotated = config
                            .rewrap(&old, &new_secret, config.kdf)
                            .map_err(|error| error.to_string())?;

                        // Legacy blobs were sealed against the old password, so
                        // they must be re-sealed under the vault key before the
                        // old password stops working.
                        let mut migrated = 0usize;
                        if let Some(dek) = &dek {
                            for root in &project_roots {
                                migrated += legacy::migrate_project(
                                    root,
                                    dek,
                                    old.as_slice(),
                                    rotated.cipher,
                                )
                                .migrated;
                            }
                        }
                        rotated.save(&dir).map_err(|error| error.to_string())?;
                        Ok((rotated, new_secret, migrated))
                    },
                    |result: Result<(VaultConfig, Zeroizing<Vec<u8>>, usize), String>| {
                        Message::ChangePasswordFinished(result)
                    },
                )
            }
            Some(Dialog::DeleteVault) => {
                let Some(config) = self.vault.clone() else {
                    return Task::none();
                };
                if self.dialog_current.is_empty() {
                    self.dialog_error = Some("Type your master password to confirm.".into());
                    return Task::none();
                }
                let password = std::mem::take(&mut self.dialog_current);
                self.dialog = None;
                let dir = self.vault_path.clone();
                let delete_blobs = self.delete_blobs;
                let guards: Vec<ShredGuardSet> = self.guards.drain().map(|(_, g)| g).collect();
                let projects: Vec<PathBuf> = self
                    .projects
                    .iter()
                    .map(|project| project.index.root.clone())
                    .collect();
                if !self.spend(Busy::DeletingVault) {
                    return Task::none();
                }
                Task::perform(
                    async move {
                        let secret = Zeroizing::new(password.into_bytes());
                        config
                            .unlock(&secret)
                            .map_err(|_| "Wrong master password.".to_string())?;

                        // Shred anything that is currently open first.
                        for guard in guards {
                            guard.shred_now();
                        }
                        if delete_blobs {
                            for root in projects {
                                let _ = std::fs::remove_dir_all(root.join(PROJSEAL_DIR));
                            }
                        }
                        config::delete_vault_files(&dir).map_err(|error| error.to_string())
                    },
                    |result: Result<(), String>| Message::DeleteVaultFinished(result),
                )
            }
            None => Task::none(),
        }
    }
}

fn load_projects(dir: &Path) -> Vec<ProjectItem> {
    load_registry(dir)
        .into_iter()
        .filter_map(|root| {
            let index = VaultIndex::load(&root).ok()?;
            Some(ProjectItem {
                index,
                unlocked: false,
            })
        })
        .collect()
}

/// Validate a new master password against both length and dictionary strength.
pub fn check_password(password: &str, confirm: &str) -> Result<(), String> {
    if password.len() < MIN_PASSWORD_LEN {
        return Err(format!(
            "Use at least {MIN_PASSWORD_LEN} characters for your master password."
        ));
    }
    if password != confirm {
        return Err("The two passwords do not match.".into());
    }
    let strength = password_strength(password);
    if strength.score < MIN_STRENGTH_SCORE {
        return Err(format!(
            "That password is too easy to guess ({}). {}",
            strength.label,
            strength
                .warning
                .clone()
                .unwrap_or_else(|| "Add more words or length.".into())
        ));
    }
    Ok(())
}

pub fn password_strength(password: &str) -> Strength {
    if password.is_empty() {
        return Strength::empty();
    }
    let entropy = zxcvbn::zxcvbn(password, &["projseal"]);
    let score = entropy.score() as u8;
    let label = match score {
        0 => "Very weak",
        1 => "Weak",
        2 => "Fair",
        3 => "Strong",
        _ => "Excellent",
    };
    let crack_time = entropy
        .crack_times()
        .offline_slow_hashing_1e4_per_second()
        .to_string();
    let (warning, suggestions) = match entropy.feedback() {
        Some(feedback) => (
            feedback.warning().map(|warning| warning.to_string()),
            feedback
                .suggestions()
                .iter()
                .map(|suggestion| suggestion.to_string())
                .collect(),
        ),
        None => (None, Vec::new()),
    };
    Strength {
        score,
        label,
        crack_time,
        warning,
        suggestions,
        checks: checklist(password),
    }
}

fn checklist(password: &str) -> Vec<(&'static str, bool)> {
    vec![
        ("At least 10 characters", password.chars().count() >= 10),
        ("Two or more words", password.split_whitespace().count() >= 2),
        (
            "A symbol or digit",
            password.chars().any(|c| !c.is_alphanumeric()),
        ),
        (
            "Not a single repeated character",
            password.chars().any(|c| c != password.chars().next().unwrap_or(c)),
        ),
    ]
}

fn split_list(input: &str) -> Vec<String> {
    input
        .split(',')
        .map(|item| item.trim().to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

/// Seal the chosen candidates. Identical content already in a blob skips all
/// crypto: only the plaintext is shredded.
fn seal_candidates(
    root: PathBuf,
    dek: Zeroizing<[u8; DEK_LEN]>,
    blob_dir: PathBuf,
    cipher: Algorithm,
    chosen: Vec<Candidate>,
) -> Vec<SealOutcome> {
    chosen
        .into_iter()
        .map(|candidate| {
            let result = seal_path(&root, &candidate.path, &dek, &blob_dir, cipher)
                .map(|sealed| SealedFile {
                    hash: sealed.content_hash,
                    size: sealed.plaintext_len,
                    reused: sealed.reused,
                })
                .map_err(|error| error.to_string());
            SealOutcome {
                rel: candidate.rel,
                cipher,
                result,
            }
        })
        .collect()
}

async fn create_vault(
    dir: PathBuf,
    password: String,
    cipher: Algorithm,
) -> Result<SessionBoot, String> {
    let secret = Zeroizing::new(password.into_bytes());
    let kdf = KdfParams::default();
    let (vault, dek) = config::create_vault(&dir, secret.as_slice(), kdf, cipher)
        .map_err(|error| error.to_string())?;
    Ok(SessionBoot {
        dek,
        secret,
        vault,
        migrated: false,
    })
}

async fn unlock_vault(dir: PathBuf, password: String) -> Result<SessionBoot, String> {
    let secret = Zeroizing::new(password.into_bytes());
    let unlocked = config::unlock_vault(&dir, secret.as_slice()).map_err(|error| error.to_string())?;
    Ok(SessionBoot {
        dek: unlocked.dek,
        secret,
        vault: unlocked.config,
        migrated: unlocked.migrated_from_v1,
    })
}

pub fn build_presets(root: &Path) -> Vec<(String, String)> {
    let mut presets: Vec<(String, String)> = Vec::new();
    let mut add = |label: &str, command: &str| {
        if !presets.iter().any(|(_, existing)| existing == command) {
            presets.push((label.to_string(), command.to_string()));
        }
    };

    if root.join("Cargo.toml").is_file() {
        add("Cargo", "cargo build");
        add("Cargo (release)", "cargo build --release");
    }
    if root.join("package.json").is_file() {
        let script = std::fs::read(root.join("package.json"))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .and_then(|json| {
                json.get("scripts")?
                    .get("build")
                    .and_then(|value| value.as_str())
                    .map(|_| "npm run build".to_string())
            });
        match script {
            Some(command) => add("npm", &command),
            None => add("npm install", "npm install"),
        }
    }
    if root.join("pnpm-lock.yaml").is_file() {
        add("pnpm", "pnpm build");
    }
    if root.join("yarn.lock").is_file() {
        add("Yarn", "yarn build");
    }
    if root.join("pyproject.toml").is_file() || root.join("setup.py").is_file() {
        add("Python build", "python -m build");
    }
    if root.join("go.mod").is_file() {
        add("Go", "go build ./...");
    }
    if root.join("Makefile").is_file() || root.join("makefile").is_file() {
        add("Make", "make");
    }
    if root.join("pom.xml").is_file() {
        add("Maven", "mvn -q package -DskipTests");
    }
    if root.join("build.gradle").is_file() || root.join("build.gradle.kts").is_file() {
        add("Gradle", "./gradlew build");
    }
    if root.join("composer.json").is_file() {
        add("Composer", "composer install");
    }
    if root.join("docker-compose.yml").is_file() || root.join("compose.yaml").is_file() {
        add("Docker Compose", "docker compose build");
    }
    presets
}

fn build_stream(
    index: usize,
    root: PathBuf,
    command: String,
) -> impl iced::futures::Stream<Item = Message> {
    iced::stream::channel(
        64,
        move |mut sender: iced::futures::channel::mpsc::Sender<Message>| async move {
            let _ = sender
                .send(Message::BuildLine {
                    index,
                    line: format!("$ {command}"),
                })
                .await;

            let spawned = if cfg!(windows) {
                std::process::Command::new("cmd")
                    .args(["/C", &command])
                    .current_dir(&root)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
            } else {
                std::process::Command::new("sh")
                    .args(["-c", &command])
                    .current_dir(&root)
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
            };

            let mut child = match spawned {
                Ok(child) => child,
                Err(error) => {
                    let _ = sender
                        .send(Message::BuildDone {
                            index,
                            result: Err(format!("could not start the build: {error}")),
                        })
                        .await;
                    return;
                }
            };

            // Drain stderr on its own thread so a chatty build cannot deadlock.
            let stderr_reader = child.stderr.take().map(|stderr| {
                std::thread::spawn(move || {
                    BufReader::new(stderr)
                        .lines()
                        .map_while(|line| line.ok())
                        .collect::<Vec<String>>()
                })
            });

            if let Some(stdout) = child.stdout.take() {
                for line in BufReader::new(stdout).lines().map_while(|line| line.ok()) {
                    if sender
                        .send(Message::BuildLine { index, line })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }

            let status = child.wait().ok();
            if let Some(reader) = stderr_reader {
                for line in reader.join().unwrap_or_default() {
                    let _ = sender.send(Message::BuildLine { index, line }).await;
                }
            }

            let _ = sender
                .send(Message::BuildDone {
                    index,
                    result: Ok(status.and_then(|status| status.code())),
                })
                .await;
        },
    )
}

pub fn pick_folder(title: &str) -> Option<PathBuf> {
    rfd::FileDialog::new().set_title(title).pick_folder()
}

pub fn open_in_file_manager(path: &Path) {
    let _ = std::fs::create_dir_all(path);
    #[cfg(windows)]
    {
        let _ = std::process::Command::new("explorer").arg(path).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(path).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(path).spawn();
    }
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

pub fn kdf_presets() -> &'static [crate::crypto::kdf::Preset] {
    &PRESETS
}

#[cfg(test)]
mod tests {
    use super::*;

    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn temp_config() -> tempfile::TempDir {
        let config = tempfile::tempdir().unwrap();
        std::env::set_var("PROJSEAL_CONFIG_DIR", config.path());
        config
    }

    fn open_test_vault(app: &mut App) -> String {
        let password = "correct horse battery staple".to_string();
        let boot = iced::futures::executor::block_on(create_vault(
            app.vault_path.clone(),
            password.clone(),
            Algorithm::default(),
        ))
        .unwrap();
        app.apply_session(boot);
        app.has_vault = true;
        password
    }

    fn scan_now(app: &mut App) {
        let detail = app.detail.as_ref().unwrap();
        let index = detail.project;
        let project = &app.projects[index];
        let matcher = Matcher::compile(&project.index.patterns).unwrap();
        let sealed = |rel: &Path| project.index.sealed_hash(rel);
        let candidates = scan(&project.index.root, &matcher, &sealed).unwrap();
        let _ = app.update(Message::ScanFinished {
            index,
            result: Ok(candidates),
        });
    }

    fn seal_selected(app: &mut App) -> Vec<SealOutcome> {
        let detail = app.detail.as_ref().unwrap();
        let index = detail.project;
        let chosen: Vec<Candidate> = detail
            .candidates
            .iter()
            .zip(detail.selected.iter())
            .filter(|(_, selected)| **selected)
            .map(|(candidate, _)| candidate.clone())
            .collect();
        let project = &app.projects[index];
        let outcomes = seal_candidates(
            project.index.root.clone(),
            app.session.as_ref().unwrap().dek.clone(),
            project.index.blob_dir(),
            Algorithm::default(),
            chosen,
        );
        let _ = app.update(Message::SealFinished {
            index,
            results: outcomes.clone(),
        });
        outcomes
    }

    #[test]
    fn onboarding_refuses_weak_passwords() {
        let _env = ENV_LOCK.lock().unwrap();
        let _config = temp_config();
        let (mut app, _task) = App::boot();
        assert_eq!(app.screen, Screen::Onboarding);

        app.password = "password".into();
        app.password_confirm = "password".into();
        let _ = app.update(Message::CreateVault);
        assert!(app.error.is_some(), "a dictionary password must be refused");
        assert!(!app.has_vault);
    }

    #[test]
    fn seal_reuses_unchanged_blobs_and_shreds_on_lock() {
        let _env = ENV_LOCK.lock().unwrap();
        let _config = temp_config();

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        std::fs::write(root.join(".env"), b"SECRET=1").unwrap();
        std::fs::write(root.join("main.rs"), b"fn main() {}").unwrap();

        let (mut app, _task) = App::boot();
        open_test_vault(&mut app);
        let _ = app.update(Message::AddProjectPath(root.clone()));
        assert_eq!(app.projects.len(), 1, "{:?}", app.error);

        scan_now(&mut app);
        assert_eq!(app.detail.as_ref().unwrap().candidates.len(), 1);
        assert!(root.join(".env").exists(), "scanning must delete nothing");

        // Confirmation is mandatory before anything is destroyed.
        let _ = app.update(Message::RequestSeal);
        assert_eq!(
            app.dialog,
            Some(Dialog::Seal {
                encrypt: 1,
                reuse: 0
            })
        );
        assert!(root.join(".env").exists());

        let outcomes = seal_selected(&mut app);
        assert!(outcomes[0].result.is_ok());
        assert!(!root.join(".env").exists());
        assert_eq!(app.projects[0].sealed_count(), 1);
        let blob_dir = app.projects[0].index.blob_dir();
        let blob = std::fs::read_dir(&blob_dir).unwrap().next().unwrap().unwrap().path();

        // Unlock, then lock again: nothing changed, so no re-encryption.
        let guard = unlock_project(
            &root,
            &app.session.as_ref().unwrap().dek.clone(),
            b"correct horse battery staple",
            &app.projects[0].index.sealed_paths(),
        )
        .unwrap();
        app.guards.insert(0, guard);
        assert!(root.join(".env").exists());

        // While the plaintext is back on disk, a rescan recognises identical
        // bytes as already sealed instead of offering to encrypt them again.
        scan_now(&mut app);
        let detail = app.detail.as_ref().unwrap();
        assert_eq!(detail.candidates.len(), 1);
        assert_eq!(detail.candidates[0].state, CandidateState::Sealed);
        assert_eq!(detail.new_count(), 0);

        let guard = app.guards.remove(&0).unwrap();
        let stats = guard.shred_now();
        assert_eq!(stats.reencrypted, 0, "unchanged content must not be re-encrypted");
        assert_eq!(stats.shredded, 1, "failures: {:?}", stats.failures);
        let notice = stats.describe();
        assert!(
            notice.contains("no re-encryption"),
            "lock notice must be honest about the fast path: {notice}"
        );
        let _ = app.update(Message::Locked { index: 0, stats });
        assert!(!root.join(".env").exists());
        let before = std::fs::read(&blob).unwrap();

        // Once locked, no plaintext secret is left on disk to report at all —
        // the sealed inventory is what the UI shows, so the counts agree.
        scan_now(&mut app);
        assert_eq!(app.detail.as_ref().unwrap().candidates.len(), 0);

        // And the content is still recoverable.
        let restored = crate::crypto::aead::unseal_blob(
            &root,
            Path::new(".env"),
            &blob,
            &app.session.as_ref().unwrap().dek.clone(),
            b"correct horse battery staple",
        )
        .unwrap();
        assert_eq!(std::fs::read(restored).unwrap(), b"SECRET=1");
        assert_eq!(std::fs::read(&blob).unwrap(), before);
    }

    #[test]
    fn sealing_while_unlocked_keeps_the_guard_consistent() {
        let _env = ENV_LOCK.lock().unwrap();
        let _config = temp_config();

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        std::fs::write(root.join(".env"), b"FIRST=1").unwrap();

        let (mut app, _task) = App::boot();
        open_test_vault(&mut app);
        let _ = app.update(Message::AddProjectPath(root.clone()));
        scan_now(&mut app);
        seal_selected(&mut app);

        // Unlock, then add and seal a brand-new secret while still unlocked.
        let guard = unlock_project(
            &root,
            &app.session.as_ref().unwrap().dek.clone(),
            b"correct horse battery staple",
            &app.projects[0].index.sealed_paths(),
        )
        .unwrap();
        app.guards.insert(0, guard);
        assert!(root.join(".env").exists());

        std::fs::write(root.join(".env.local"), b"SECOND=2").unwrap();
        scan_now(&mut app);
        {
            let detail = app.detail.as_mut().unwrap();
            assert_eq!(detail.pending_count(), 1);
            // Leave the still-open .env deselected: only .env.local seals.
            let position = detail
                .candidates
                .iter()
                .position(|candidate| candidate.rel == std::path::Path::new(".env"))
                .expect(".env is listed while its plaintext is on disk");
            detail.selected[position] = false;
        }
        seal_selected(&mut app);
        assert!(!root.join(".env.local").exists());
        assert!(root.join(".env").exists(), "a deselected file is untouched");
        assert_eq!(
            app.open_plaintext(),
            1,
            "the guard forgets only the paths that were sealed"
        );

        // Locking must shred the still-open file and report no failures for
        // the one that sealing already removed.
        let stats = app.guards.remove(&0).unwrap().shred_now();
        assert!(stats.failures.is_empty(), "{:?}", stats.failures);
        assert!(!root.join(".env").exists());
        assert_eq!(app.projects[0].sealed_count(), 2);
    }

    #[test]
    fn auto_build_shreds_secrets() {
        let _env = ENV_LOCK.lock().unwrap();
        let _config = temp_config();

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        std::fs::write(root.join("id_rsa"), b"KEY").unwrap();

        let (mut app, _task) = App::boot();
        let password = open_test_vault(&mut app);
        let _ = app.update(Message::AddProjectPath(root.clone()));
        scan_now(&mut app);
        seal_selected(&mut app);

        let _ = app.update(Message::BuildModeChanged(BuildMode::Auto));
        let _ = app.update(Message::BuildCommandChanged("echo built".into()));

        let guard = unlock_project(
            &root,
            &app.session.as_ref().unwrap().dek.clone(),
            &Zeroizing::new(password.into_bytes()),
            &app.projects[0].index.sealed_paths(),
        )
        .unwrap();
        assert!(root.join("id_rsa").exists());
        app.guards.insert(0, guard);
        let stats = app.guards.remove(&0).unwrap().shred_now();
        let _ = app.update(Message::Locked { index: 0, stats });
        assert!(!root.join("id_rsa").exists());
        assert!(!app.projects[0].unlocked);
    }

    #[test]
    fn password_change_keeps_blobs_readable() {
        let _env = ENV_LOCK.lock().unwrap();
        let _config = temp_config();

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        std::fs::write(root.join(".env"), b"SECRET=change").unwrap();

        let (mut app, _task) = App::boot();
        let old = open_test_vault(&mut app);
        let _ = app.update(Message::AddProjectPath(root.clone()));
        scan_now(&mut app);
        seal_selected(&mut app);

        let config = app.vault.clone().unwrap();
        let rotated = config
            .rewrap(old.as_bytes(), b"a much better passphrase", config.kdf)
            .unwrap();
        rotated.save(&app.vault_path).unwrap();
        app.vault = Some(rotated);

        // The data key is untouched, so the sealed file still opens.
        let dek = app.session.as_ref().unwrap().dek.clone();
        let paths = app.projects[0].index.sealed_paths();
        let guard = unlock_project(&root, &dek, b"a much better passphrase", &paths).unwrap();
        assert_eq!(std::fs::read(root.join(".env")).unwrap(), b"SECRET=change");
        drop(guard);

        let reopened = iced::futures::executor::block_on(unlock_vault(
            app.vault_path.clone(),
            "a much better passphrase".into(),
        ))
        .unwrap();
        assert_eq!(*reopened.dek, *dek);
    }

    #[test]
    fn delete_vault_removes_configuration() {
        let _env = ENV_LOCK.lock().unwrap();
        let _config = temp_config();
        let (mut app, _task) = App::boot();
        open_test_vault(&mut app);
        assert!(config::vault_path(&app.vault_path).exists());

        config::delete_vault_files(&app.vault_path).unwrap();
        assert!(!config::vault_path(&app.vault_path).exists());
        assert!(!config::registry_path(&app.vault_path).exists());
    }

    #[test]
    fn strength_meter_ranks_passwords_sensibly() {
        let empty = password_strength("");
        assert_eq!(empty.score, 0);
        let weak = password_strength("password");
        let strong = password_strength("correct horse battery staple");
        assert!(weak.score < strong.score);
        assert!(strong.score >= 2, "score was {}", strong.score);
    }

    #[test]
    fn build_presets_detect_cargo_and_npm() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), b"[package]").unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            br#"{"scripts":{"build":"tsc"}}"#,
        )
        .unwrap();
        let presets = build_presets(dir.path());
        let commands: Vec<&str> = presets.iter().map(|(_, cmd)| cmd.as_str()).collect();
        assert!(commands.contains(&"cargo build"));
        assert!(commands.contains(&"npm run build"));
    }
}
