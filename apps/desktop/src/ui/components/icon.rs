use gpui::{App, Hsla, IntoElement, Pixels, RenderOnce, Styled, Window, svg};

use crate::theme::metrics;

/// Icônes embarquées dans `assets/icons`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum IconName {
    ArrowRight,
    Bell,
    Check,
    ChevronDown,
    ChevronLeft,
    ChevronRight,
    Close,
    Export,
    Flag,
    FolderUp,
    GitBranch,
    GitHub,
    Lock,
    #[allow(dead_code)]
    Pencil,
    Play,
    Plus,
    Refresh,
    Sparkles,
    AlertCircle,
    AlertTriangle,
    Bug,
    CheckCircle,
    Circle,
    CloudOff,
    Code,
    Cpu,
    Database,
    EyeOff,
    FileText,
    Folder,
    Globe,
    Home,
    Hourglass,
    Info,
    Key,
    Layers,
    Map,
    Menu,
    MinusCircle,
    Package,
    Puzzle,
    Search,
    Settings,
    Shield,
    ShieldCheck,
    Sliders,
    User,
    XCircle,
}

impl IconName {
    fn path(self) -> &'static str {
        match self {
            Self::ArrowRight => "icons/arrow-right.svg",
            Self::Bell => "icons/bell.svg",
            Self::Check => "icons/check.svg",
            Self::ChevronDown => "icons/chevron-down.svg",
            Self::ChevronLeft => "icons/chevron-left.svg",
            Self::ChevronRight => "icons/chevron-right.svg",
            Self::Close => "icons/close.svg",
            Self::Export => "icons/export.svg",
            Self::Flag => "icons/flag.svg",
            Self::FolderUp => "icons/folder-up.svg",
            Self::GitBranch => "icons/git-branch.svg",
            Self::GitHub => "icons/github.svg",
            Self::Lock => "icons/lock.svg",
            Self::Pencil => "icons/pencil.svg",
            Self::Play => "icons/play.svg",
            Self::Plus => "icons/plus.svg",
            Self::Refresh => "icons/refresh.svg",
            Self::Sparkles => "icons/sparkles.svg",
            Self::AlertCircle => "icons/alert-circle.svg",
            Self::AlertTriangle => "icons/alert-triangle.svg",
            Self::Bug => "icons/bug.svg",
            Self::CheckCircle => "icons/check-circle.svg",
            Self::Circle => "icons/circle.svg",
            Self::CloudOff => "icons/cloud-off.svg",
            Self::Code => "icons/code.svg",
            Self::Cpu => "icons/cpu.svg",
            Self::Database => "icons/database.svg",
            Self::EyeOff => "icons/eye-off.svg",
            Self::FileText => "icons/file-text.svg",
            Self::Folder => "icons/folder.svg",
            Self::Globe => "icons/globe.svg",
            Self::Home => "icons/home.svg",
            Self::Hourglass => "icons/hourglass.svg",
            Self::Info => "icons/info.svg",
            Self::Key => "icons/key.svg",
            Self::Layers => "icons/layers.svg",
            Self::Map => "icons/map.svg",
            Self::Menu => "icons/menu.svg",
            Self::MinusCircle => "icons/minus-circle.svg",
            Self::Package => "icons/package.svg",
            Self::Puzzle => "icons/puzzle.svg",
            Self::Search => "icons/search.svg",
            Self::Settings => "icons/settings.svg",
            Self::Shield => "icons/shield.svg",
            Self::ShieldCheck => "icons/shield-check.svg",
            Self::Sliders => "icons/sliders.svg",
            Self::User => "icons/user.svg",
            Self::XCircle => "icons/x-circle.svg",
        }
    }
}

/// Icône monochrome teintée avec `color`.
#[derive(IntoElement)]
pub struct Icon {
    name: IconName,
    size: Pixels,
    color: Hsla,
}

impl Icon {
    pub fn new(name: IconName, color: Hsla) -> Self {
        Self {
            name,
            size: metrics::ICON,
            color,
        }
    }

    pub fn size(mut self, size: Pixels) -> Self {
        self.size = size;
        self
    }
}

impl RenderOnce for Icon {
    fn render(self, _window: &mut Window, _cx: &mut App) -> impl IntoElement {
        svg()
            .path(self.name.path())
            .flex_none()
            .size(self.size)
            .text_color(self.color)
    }
}
