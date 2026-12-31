// SPDX-License-Identifier: AGPL-3.0-only

//! Version-control directory exclusion predicate for filesystem walks.

/// Returns `true` for VCS metadata directory names (`.git`, `.hg`, `.svn`, `.jj`).
pub fn is_vcs_dir(name: &str) -> bool {
    matches!(name, ".git" | ".hg" | ".svn" | ".jj")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_directories_are_the_ones_the_tools_name() {
        for name in [".git", ".hg", ".svn", ".jj"] {
            assert!(is_vcs_dir(name), "{name}");
        }
    }

    #[test]
    fn a_dotfile_that_is_not_a_state_directory_is_not_one() {
        for name in [".gitignore", ".gitmodules", ".gitattributes", ".jjignore"] {
            assert!(!is_vcs_dir(name), "{name}");
        }
    }

    #[test]
    fn an_ordinary_name_is_not_a_state_directory() {
        for name in ["git", "gitignore", "a.git", ".github", "sub.git"] {
            assert!(!is_vcs_dir(name), "{name}");
        }
    }
}
