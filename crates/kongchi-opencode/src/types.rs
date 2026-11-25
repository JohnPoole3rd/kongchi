use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerInfo {
    pub version: String,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub paths: ServerPaths,
    #[serde(default)]
    pub capabilities: Capabilities,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerPaths {
    #[serde(default)]
    pub tmp: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Capabilities {
    #[serde(default, rename = "persistentPty")]
    pub persistent_pty: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_info_payload() {
        let info: ServerInfo = serde_json::from_str(
            r#"{
                "version": "2.1.1",
                "pid": 872023,
                "urls": ["http://127.0.0.1:49374"],
                "paths": { "tmp": "/tmp/opencode" },
                "capabilities": { "persistentPty": true }
            }"#,
        )
        .unwrap();
        assert_eq!(info.version, "2.1.1");
        assert_eq!(info.pid, Some(872023));
        assert_eq!(info.urls, vec!["http://127.0.0.1:49374"]);
        assert!(info.capabilities.persistent_pty);
    }
}
