use std::collections::HashSet;
use std::fs;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use crate::hasher::open_regular_file_nofollow;
use crate::versioning::ensure_no_symlink_ancestors;

const MAX_INCLUDE_DEPTH: usize = 16;
const MAX_INCLUDE_FILES: usize = 64;
const MAX_IGNORE_TOTAL_BYTES: usize = 1024 * 1024; // 1 MiB total across .stignore + #includes

/// Match result for a path against `.stignore` rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgnoreMatch {
    /// File/dir should be synced.
    Include,
    /// File/dir is ignored. `deletable` is true when `(?d)` prefix was present.
    Ignore { deletable: bool },
}

impl IgnoreMatch {
    #[inline]
    pub fn is_ignored(self) -> bool {
        matches!(self, Self::Ignore { .. })
    }

    #[inline]
    pub fn is_deletable(self) -> bool {
        matches!(self, Self::Ignore { deletable: true })
    }
}

#[derive(Debug, Clone)]
struct Pattern {
    negated: bool,
    deletable: bool,
    case_insensitive: bool,
    anchored: bool,
    /// Normalized pattern segments (consecutive `**` collapsed).
    segments: Vec<String>,
}

/// Full Syncthing-compatible `.stignore` matcher with `#include`, `(?d)`, `(?i)`, `!`,
/// rooted `/path`, unrooted patterns, globs (`*`, `**`, `?`, `[...]`), fast directory pruning,
/// strict `#include` folder containment, and O(P*N) polynomial matching (no `**` ReDoS).
#[derive(Debug, Clone, Default)]
pub struct IgnoreMatcher {
    patterns: Vec<Pattern>,
    /// Canonicalized paths of `.stignore` plus all `#include`d files.
    source_files: Vec<PathBuf>,
    /// BLAKE3 fingerprint computed from the EXACT byte snapshot parsed into `patterns`.
    snapshot_fp: [u8; 32],
}

impl IgnoreMatcher {
    /// Load `.stignore` (and all `#include`d files) from `folder_root`.
    /// - Confines every `#include` strictly inside `folder_root` (no absolute paths, no `..`,
    ///   no symlinks, regular files only, depth <= 16, total bytes <= 1 MiB).
    /// - If `.stignore` does not exist, succeeds with empty patterns.
    /// - If `.stignore` exists but cannot be read, or any `#include` fails validation/reading,
    ///   returns `Err` so the caller NEVER scans with silently weakened exclusions.
    pub fn load_for_folder(folder_root: &Path) -> Result<Self, io::Error> {
        let canon_root = fs::canonicalize(folder_root).unwrap_or_else(|_| folder_root.to_path_buf());
        let mut matcher = Self::default();
        let mut visited = HashSet::new();
        let mut hasher = blake3::Hasher::new();
        let mut total_bytes = 0usize;
        matcher.load_rel_file(
            &canon_root,
            ".stignore",
            true,
            0,
            &mut visited,
            &mut total_bytes,
            &mut hasher,
        )?;
        matcher.snapshot_fp = *hasher.finalize().as_bytes();
        Ok(matcher)
    }

    pub fn from_lines(lines: &[&str]) -> Self {
        let mut matcher = Self::default();
        let mut hasher = blake3::Hasher::new();
        for line in lines {
            hasher.update(line.as_bytes());
            hasher.update(b"\n");
            if let Some(pat) = parse_pattern_line(line) {
                matcher.patterns.push(pat);
            }
        }
        matcher.snapshot_fp = *hasher.finalize().as_bytes();
        matcher
    }

    pub fn source_files(&self) -> &[PathBuf] {
        &self.source_files
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.snapshot_fp
    }

    #[allow(clippy::too_many_arguments)]
    fn load_rel_file(
        &mut self,
        canon_root: &Path,
        rel_path: &str,
        optional_if_missing: bool,
        depth: usize,
        visited: &mut HashSet<PathBuf>,
        total_bytes: &mut usize,
        hasher: &mut blake3::Hasher,
    ) -> Result<(), io::Error> {
        if depth > MAX_INCLUDE_DEPTH {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(".stignore #include nesting exceeds limit ({MAX_INCLUDE_DEPTH})"),
            ));
        }
        if visited.len() >= MAX_INCLUDE_FILES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(".stignore #include file count exceeds limit ({MAX_INCLUDE_FILES})"),
            ));
        }

        // Strict relative path validation: no absolute paths, no `..`, no empty/root segments.
        let clean_rel = validate_include_rel_path(rel_path)?;
        ensure_no_symlink_ancestors(canon_root, &clean_rel)?;

        let abs_path = canon_root.join(&clean_rel);
        let key = abs_path.clone();
        if !visited.insert(key.clone()) {
            return Ok(());
        }
        self.source_files.push(key);

        let file = match open_regular_file_nofollow(&abs_path) {
            Ok(f) => f,
            Err(e) if optional_if_missing && e.kind() == io::ErrorKind::NotFound => {
                hasher.update(clean_rel.as_bytes());
                hasher.update(&[0, 0xFE]);
                return Ok(());
            }
            Err(e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!("failed to open ignore file {}: {e}", abs_path.display()),
                ));
            }
        };

        let remaining = MAX_IGNORE_TOTAL_BYTES.saturating_sub(*total_bytes);
        let mut buf = Vec::new();
        file.take((remaining + 1) as u64).read_to_end(&mut buf)?;
        if buf.len() > remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "ignore files exceed maximum total size ({MAX_IGNORE_TOTAL_BYTES} bytes)"
                ),
            ));
        }
        *total_bytes += buf.len();

        let content = String::from_utf8(buf).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("non-UTF8 ignore file {}: {e}", abs_path.display()),
            )
        })?;

        hasher.update(clean_rel.as_bytes());
        hasher.update(&[0]);
        hasher.update(content.as_bytes());
        hasher.update(&[0xFF]);

        let parent_rel = Path::new(&clean_rel).parent().unwrap_or_else(|| Path::new(""));

        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with("//") {
                continue;
            }
            if let Some(rest) = line.strip_prefix("#include ") {
                let inc_raw = rest.trim();
                if inc_raw.is_empty() {
                    continue;
                }
                if Path::new(inc_raw).is_absolute() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("refusing absolute #include path outside folder: {inc_raw}"),
                    ));
                }
                let joined = parent_rel.join(inc_raw);
                let joined_str = joined.to_string_lossy().replace('\\', "/");
                self.load_rel_file(
                    canon_root,
                    &joined_str,
                    false,
                    depth + 1,
                    visited,
                    total_bytes,
                    hasher,
                )?;
                continue;
            }
            if let Some(pat) = parse_pattern_line(line) {
                self.patterns.push(pat);
            }
        }
        Ok(())
    }

    /// Evaluate a folder-relative POSIX path (e.g. `docs/foo.md`, `.config/app.toml`).
    /// First matching rule wins (exact Syncthing order).
    pub fn match_path(&self, rel_path: &str) -> IgnoreMatch {
        let rel = rel_path.trim_matches('/');
        if rel.is_empty() {
            return IgnoreMatch::Include;
        }
        if is_internal_path(rel) {
            return IgnoreMatch::Ignore { deletable: false };
        }

        let segs: Vec<&str> = rel.split('/').collect();
        for pat in &self.patterns {
            if pat.matches(&segs) {
                return if pat.negated {
                    IgnoreMatch::Include
                } else {
                    IgnoreMatch::Ignore {
                        deletable: pat.deletable,
                    }
                };
            }
        }
        IgnoreMatch::Include
    }

    /// Returns `true` if directory `rel_dir` is ignored AND no earlier negation rule (`!`)
    /// could possibly match any descendant inside `rel_dir`.
    pub fn can_skip_dir(&self, rel_dir: &str) -> bool {
        let rel = rel_dir.trim_matches('/');
        if rel.is_empty() {
            return false;
        }
        if is_internal_path(rel) {
            return true;
        }
        let segs: Vec<&str> = rel.split('/').collect();

        let mut negations_before: Vec<&Pattern> = Vec::new();
        for pat in &self.patterns {
            if pat.matches(&segs) {
                if pat.negated {
                    return false;
                }
                for neg in negations_before {
                    if neg.could_match_descendant(&segs) {
                        return false;
                    }
                }
                return true;
            } else if pat.negated {
                negations_before.push(pat);
            }
        }
        false
    }
}

fn validate_include_rel_path(rel: &str) -> Result<String, io::Error> {
    let p = Path::new(rel);
    if p.is_absolute() || rel.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("invalid #include path: {rel}"),
        ));
    }
    let mut parts = Vec::new();
    for comp in p.components() {
        match comp {
            Component::Normal(os) => {
                let s = os.to_str().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "non-UTF8 #include component")
                })?;
                parts.push(s);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refusing parent/root traversal in #include: {rel}"),
                ));
            }
        }
    }
    if parts.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "empty #include path",
        ));
    }
    Ok(parts.join("/"))
}

/// Case-insensitive internal path filter so macOS case-insensitive APFS cannot bypass
/// `.stignore`, `.stfolder`, `.stversions`, or temp files via `.STIGNORE`/`.STVERSIONS/sub`/`.stignore/x`.
pub fn is_internal_path(rel: &str) -> bool {
    let trimmed = rel.trim_matches('/');
    let first = trimmed.split('/').next().unwrap_or("");
    if first.eq_ignore_ascii_case(".stignore")
        || first.eq_ignore_ascii_case(".stfolder")
        || first.eq_ignore_ascii_case(".stversions")
    {
        return true;
    }
    let last = trimmed.rsplit('/').next().unwrap_or("");
    let last_lc = last.to_ascii_lowercase();
    (last_lc.starts_with(".syncthing.") && last_lc.ends_with(".tmp"))
        || (last_lc.starts_with(".syncthing-rs.") && last_lc.ends_with(".tmp"))
}

fn parse_pattern_line(line: &str) -> Option<Pattern> {
    let mut s = line.trim();
    if s.is_empty() || s.starts_with("//") {
        return None;
    }

    let mut negated = false;
    let mut deletable = false;
    let mut case_insensitive = cfg!(target_os = "macos");

    loop {
        if let Some(rest) = s.strip_prefix('!') {
            negated = !negated;
            s = rest;
        } else if let Some(rest) = s.strip_prefix("(?d)") {
            deletable = true;
            s = rest;
        } else if let Some(rest) = s.strip_prefix("(?i)") {
            case_insensitive = true;
            s = rest;
        } else {
            break;
        }
    }

    let anchored = s.starts_with('/');
    let trimmed = s.trim_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let raw = if case_insensitive {
        trimmed.to_lowercase()
    } else {
        trimmed.to_string()
    };

    // Collapse consecutive `**` segments so pathological patterns cannot blow up matching.
    let mut segments: Vec<String> = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "**" && segments.last().is_some_and(|p| p == "**") {
            continue;
        }
        segments.push(seg.to_string());
    }
    if segments.is_empty() {
        return None;
    }

    Some(Pattern {
        negated,
        deletable,
        case_insensitive,
        anchored,
        segments,
    })
}

impl Pattern {
    fn matches(&self, path_segs: &[&str]) -> bool {
        if !self.case_insensitive {
            return self.matches_segments(path_segs);
        }
        let owned: Vec<String> = path_segs.iter().map(|s| s.to_lowercase()).collect();
        let cmp_segs: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
        self.matches_segments(&cmp_segs)
    }

    fn matches_segments(&self, cmp_segs: &[&str]) -> bool {
        if self.anchored {
            match_segments_prefix(&self.segments, cmp_segs)
        } else {
            for start in 0..cmp_segs.len() {
                if match_segments_prefix(&self.segments, &cmp_segs[start..]) {
                    return true;
                }
            }
            false
        }
    }

    fn could_match_descendant(&self, dir_segs: &[&str]) -> bool {
        let owned: Vec<String>;
        let cmp_segs: Vec<&str> = if self.case_insensitive {
            owned = dir_segs.iter().map(|s| s.to_lowercase()).collect();
            owned.iter().map(|s| s.as_str()).collect()
        } else {
            dir_segs.to_vec()
        };

        if self.anchored {
            prefix_could_extend(&self.segments, &cmp_segs)
        } else {
            let _ = &cmp_segs;
            true
        }
    }
}

/// Iterative O(pat.len() * path.len()) DP matcher with prefix-ancestry semantics
/// (matches if pattern matches the full path OR any directory prefix of `path`).
/// Completely immune to exponential `**` backtracking DoS.
fn match_segments_prefix(pat: &[String], path: &[&str]) -> bool {
    let m = pat.len();
    let n = path.len();
    // `dp[j]` = whether `pat[..i]` matches `path[..j]`.
    let mut prev = vec![false; n + 1];
    let mut curr = vec![false; n + 1];
    prev[0] = true;

    for seg in pat {
        curr.fill(false);
        if seg == "**" {
            let mut any = false;
            for j in 0..=n {
                if prev[j] {
                    any = true;
                }
                curr[j] = any;
            }
        } else {
            for j in 1..=n {
                if prev[j - 1] && glob_match_segment(seg, path[j - 1]) {
                    curr[j] = true;
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    let _ = m;
    // Prefix-match: pattern matched `path[..j]` for ANY `j` in `0..=n` (e.g. `.git` matches `.git/HEAD`).
    prev.into_iter().any(|b| b)
}

fn prefix_could_extend(pat: &[String], dir: &[&str]) -> bool {
    let mut pi = 0;
    let mut di = 0;
    while di < dir.len() {
        if pi >= pat.len() {
            return true;
        }
        if pat[pi] == "**" {
            return true;
        }
        if !glob_match_segment(&pat[pi], dir[di]) {
            return false;
        }
        pi += 1;
        di += 1;
    }
    true
}

fn glob_match_segment(pat: &str, text: &str) -> bool {
    // Most rules are plain names (`node_modules`, `.git`): compare them without allocating.
    if !pat.contains(['*', '?', '[']) {
        return pat == text;
    }
    let mut p: Vec<char> = Vec::with_capacity(pat.len());
    p.extend(pat.chars());
    let mut t: Vec<char> = Vec::with_capacity(text.len());
    t.extend(text.chars());
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if pi < p.len() && p[pi] == '?' {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '[' {
            if let Some((matched, next_pi)) = match_char_class(&p[pi..], t[ti]) {
                if matched {
                    pi += next_pi;
                    ti += 1;
                } else if let Some(sp) = star_pi {
                    star_ti += 1;
                    ti = star_ti;
                    pi = sp + 1;
                } else {
                    return false;
                }
            } else if p[pi] == t[ti] {
                pi += 1;
                ti += 1;
            } else {
                return false;
            }
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some(sp) = star_pi {
            star_ti += 1;
            ti = star_ti;
            pi = sp + 1;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn match_char_class(p: &[char], ch: char) -> Option<(bool, usize)> {
    let mut i = 1;
    let mut negate = false;
    if i < p.len() && (p[i] == '!' || p[i] == '^') {
        negate = true;
        i += 1;
    }
    let mut matched = false;
    let start = i;
    while i < p.len() {
        if p[i] == ']' && i > start {
            return Some((if negate { !matched } else { matched }, i + 1));
        }
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            if ch >= p[i] && ch <= p[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if ch == p[i] {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn workspace_stignore_include_and_negation_semantics() {
        let dir = tempdir().unwrap();
        fs::write(
            dir.path().join(".stignore"),
            "#include .stignore.local\n#include .stignore.shared\n",
        )
        .unwrap();
        fs::write(
            dir.path().join(".stignore.local"),
            "// Host-local exclusions\n(?d).Trash\n(?d)/outputs\n(?d)/docs/heavy-dataset\n",
        )
        .unwrap();
        fs::write(
            dir.path().join(".stignore.shared"),
            "(?d).git\n(?d)node_modules\n(?d).agents/mcp\n*.pyc\n.DS_Store\n.stignore\n.stignore.local\n/project/build\n!.config/settings.toml\n(?d).config\n",
        )
        .unwrap();

        let m = IgnoreMatcher::load_for_folder(dir.path()).unwrap();
        assert_eq!(m.match_path(".git"), IgnoreMatch::Ignore { deletable: true });
        assert_eq!(m.match_path("sub/.git/HEAD"), IgnoreMatch::Ignore { deletable: true });
        assert!(m.can_skip_dir(".git"));
        assert!(m.can_skip_dir("sub/node_modules"));
        assert!(m.can_skip_dir("outputs"));
        assert!(!m.match_path("sub/outputs").is_ignored());
        assert!(m.can_skip_dir("docs/heavy-dataset"));
        assert_eq!(m.match_path("foo/bar.pyc"), IgnoreMatch::Ignore { deletable: false });
        assert_eq!(m.match_path(".stignore"), IgnoreMatch::Ignore { deletable: false });
        assert_eq!(m.match_path(".stignore.shared"), IgnoreMatch::Include);

        assert_eq!(m.match_path(".config/settings.toml"), IgnoreMatch::Include);
        assert_eq!(m.match_path(".config/secret.json"), IgnoreMatch::Ignore { deletable: true });
        assert!(!m.can_skip_dir(".config"));

        // Case-insensitive internal path protection (macOS APFS hardening)
        assert!(m.match_path(".STIGNORE").is_ignored());
        assert!(m.match_path(".stignore/child").is_ignored());
        assert!(m.match_path(".STVERSIONS/sub/a").is_ignored());
        assert!(m.match_path(".STFOLDER/marker").is_ignored());
        assert!(m.match_path("dir/.SYNCTHING-RS.foo.123.TMP").is_ignored());
    }

    #[test]
    fn include_security_and_globstar_redos_protection() {
        let dir = tempdir().unwrap();
        // Absolute include rejected
        fs::write(dir.path().join(".stignore"), "#include /dev/zero\n").unwrap();
        assert!(IgnoreMatcher::load_for_folder(dir.path()).is_err());

        // Parent traversal rejected
        fs::write(dir.path().join(".stignore"), "#include ../secret\n").unwrap();
        assert!(IgnoreMatcher::load_for_folder(dir.path()).is_err());

        // Pathological repeated `**` finishes in microseconds (no exponential blowup)
        let pathological = format!("/{}z", "**/".repeat(30));
        let m = IgnoreMatcher::from_lines(&[&pathological]);
        let deep_path = "a/".repeat(40) + "y";
        assert_eq!(m.match_path(&deep_path), IgnoreMatch::Include);
    }

    #[test]
    fn rooted_and_deletable_stignore_semantics() {
        let m = IgnoreMatcher::from_lines(&[
            ".DS_Store",
            "._*",
            "*.partial",
            "/archive/cache.sqlite3*",
            "(?d)/archive",
        ]);
        assert!(m.match_path(".DS_Store").is_ignored());
        assert!(m.match_path("notes/._foo").is_ignored());
        assert!(m.match_path("archive/cache.sqlite3-wal").is_ignored());
        assert_eq!(
            m.match_path("archive/2026.json"),
            IgnoreMatch::Ignore { deletable: true }
        );
        assert!(m.can_skip_dir("archive"));
        assert_eq!(m.match_path("notes/daily.md"), IgnoreMatch::Include);
    }

    #[test]
    fn plain_and_wildcard_segments_match() {
        let plain = IgnoreMatcher::from_lines(&["node_modules", "(?i)Straße"]);
        assert!(plain.match_path("a/node_modules/b.js").is_ignored());
        assert!(!plain.match_path("a/node_modules2").is_ignored());
        assert!(!plain.match_path("a/node_module").is_ignored());
        assert!(plain.match_path("docs/STRAße/x").is_ignored());

        let wild = IgnoreMatcher::from_lines(&["*.log", "v?", "[ab]c", "é*", "lit[eral"]);
        for path in ["x/debug.log", "v1", "bc", "été", "lit[eral"] {
            assert!(wild.match_path(path).is_ignored(), "{path}");
        }
        for path in ["x/debug.logs", "v12", "cc", "ete", "literal"] {
            assert!(!wild.match_path(path).is_ignored(), "{path}");
        }
    }
}
