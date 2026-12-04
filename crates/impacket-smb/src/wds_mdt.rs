//! WDS / MDT Deployment Share Credential Extractor (`wds_mdt`).
//!
//! Parses `Bootstrap.ini`, `CustomSettings.ini`, and `Unattend.xml` files
//! commonly found on `REMINST` and `DeploymentShare$` SMB shares for
//! hardcoded domain-join and local administrator credentials.

/// Extracted credential from a WDS/MDT configuration file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WdsMdtCredential {
    pub source_file: String,
    pub domain: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
}

/// Parses `Bootstrap.ini` or `CustomSettings.ini` content for `UserID`, `UserDomain`, and `UserPassword`.
pub fn parse_mdt_ini_credentials(source_file: &str, content: &str) -> Option<WdsMdtCredential> {
    let mut domain = None;
    let mut username = None;
    let mut password = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') || trimmed.starts_with('[') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if val.is_empty() {
                continue;
            }
            if key.eq_ignore_ascii_case("UserID") || key.eq_ignore_ascii_case("DomainAdmin") {
                username = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("UserDomain") || key.eq_ignore_ascii_case("DomainAdminDomain") || key.eq_ignore_ascii_case("JoinDomain") {
                domain = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("UserPassword") || key.eq_ignore_ascii_case("DomainAdminPassword") {
                password = Some(val.to_string());
            }
        }
    }

    if username.is_some() || password.is_some() {
        Some(WdsMdtCredential {
            source_file: source_file.to_string(),
            domain,
            username,
            password,
        })
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_mdt_ini_credentials() {
        let ini = r#"
[Settings]
Priority=Default

[Default]
DeployRoot=\\MDT01\DeploymentShare$
UserDomain=CONTOSO
UserID=svc_mdt_join
UserPassword=Summer2026!Password
"#;
        let cred = parse_mdt_ini_credentials("Bootstrap.ini", ini).expect("should extract cred");
        assert_eq!(cred.domain.as_deref(), Some("CONTOSO"));
        assert_eq!(cred.username.as_deref(), Some("svc_mdt_join"));
        assert_eq!(cred.password.as_deref(), Some("Summer2026!Password"));
    }
}
