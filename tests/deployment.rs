const CADDYFILE: &str = include_str!("../deploy/caddy/Caddyfile");
const JOURNAL_RETENTION: &str = include_str!("../deploy/systemd/journald/60-pallog-retention.conf");
const GOOGLE_OIDC_PROVISION: &str = include_str!("../deploy/systemd/provision-google-oidc.sh");

#[test]
fn caddy_deployment_forwards_only_to_the_loopback_application() {
    assert!(CADDYFILE.contains("pallog.example.com {"));
    assert!(CADDYFILE.contains("reverse_proxy 127.0.0.1:3000"));
    assert!(CADDYFILE.contains("X-Content-Type-Options nosniff"));
    assert!(CADDYFILE.contains("Referrer-Policy strict-origin-when-cross-origin"));
    assert!(CADDYFILE.contains("X-Frame-Options DENY"));
    assert!(CADDYFILE.contains("Strict-Transport-Security"));
    assert!(CADDYFILE.contains("log http.log.error {"));
    assert!(CADDYFILE.contains("request delete"));
    assert!(!CADDYFILE.lines().any(|line| {
        let directive = line.trim();
        directive.starts_with("file_server") || directive == "log {"
    }));
    assert!(!CADDYFILE.contains("/var/lib/pallog"));
    assert!(!CADDYFILE.contains("/etc/pallog"));
}

#[test]
fn journal_policy_rotates_daily_and_keeps_logs_for_at_most_thirty_days() {
    assert!(JOURNAL_RETENTION.contains("Storage=persistent"));
    assert!(JOURNAL_RETENTION.contains("SystemMaxUse=200M"));
    assert!(JOURNAL_RETENTION.contains("MaxFileSec=1day"));
    assert!(JOURNAL_RETENTION.contains("MaxRetentionSec=30day"));
}

#[test]
fn google_oidc_provisioning_script_enforces_root_mode_0600_and_dry_run() {
    assert!(!GOOGLE_OIDC_PROVISION.contains('\r'));
    assert!(GOOGLE_OIDC_PROVISION.contains("umask 077"));
    assert!(GOOGLE_OIDC_PROVISION.contains("chmod 0600"));
    assert!(GOOGLE_OIDC_PROVISION.contains("chown root:root"));
    assert!(GOOGLE_OIDC_PROVISION.contains("-L "));
    assert!(GOOGLE_OIDC_PROVISION.contains("--dry-run"));
    assert!(GOOGLE_OIDC_PROVISION.contains("PALLOG_AUTH_METHODS=passcode,google"));
    assert!(GOOGLE_OIDC_PROVISION.contains("PALLOG_GOOGLE_CLIENT_ID"));
    assert!(GOOGLE_OIDC_PROVISION.contains("PALLOG_GOOGLE_CLIENT_SECRET"));
    assert!(GOOGLE_OIDC_PROVISION.contains("PALLOG_GOOGLE_REDIRECT_URI"));
    assert!(GOOGLE_OIDC_PROVISION.contains("/api/auth/google/callback"));
    assert!(!GOOGLE_OIDC_PROVISION.contains("--client-secret"));
}

const DEPLOY_SCRIPT: &str = include_str!("../scripts/deploy-vps.ps1");

#[test]
fn caddy_strips_the_client_ip_header_from_non_cloudflare_peers() {
    assert!(CADDYFILE.contains("@not_cloudflare not remote_ip "));
    assert!(CADDYFILE.contains("request_header @not_cloudflare -CF-Connecting-IP"));
    assert!(CADDYFILE.contains("173.245.48.0/20"));
    assert!(CADDYFILE.contains("2c0f:f248::/32"));
}

#[test]
fn deploy_snapshots_the_database_before_installing_and_never_overwrites_it() {
    let backup = DEPLOY_SCRIPT
        .find("/usr/local/bin/pallog backup --output /var/lib/pallog/backups/pre-deploy-")
        .expect("the deploy must create a new snapshot file");
    let install = DEPLOY_SCRIPT
        .find("sudo install -o root -g root -m 0755")
        .expect("the deploy installs the binary");
    assert!(backup < install);
    assert!(!DEPLOY_SCRIPT.contains("pallog restore"));
    assert!(!DEPLOY_SCRIPT.lines().any(|line| {
        let line = line.trim();
        (line.starts_with("scp ") || line.contains(" cp ") || line.contains("rm "))
            && line.contains("pallog.sqlite3")
    }));
}

#[test]
fn deploy_prunes_old_snapshots_and_updates_caddy_only_on_request() {
    assert!(DEPLOY_SCRIPT.contains("-name 'pre-deploy-*.sqlite3'"));
    assert!(DEPLOY_SCRIPT.contains("tail -n +15"));
    let ready = DEPLOY_SCRIPT.find("/readyz").expect("health check");
    let prune = DEPLOY_SCRIPT.find("tail -n +15").expect("pruning");
    assert!(
        ready < prune,
        "old snapshots are removed only after a healthy restart"
    );

    assert!(DEPLOY_SCRIPT.contains("[switch]$UpdateCaddy"));
    let validate = DEPLOY_SCRIPT.find("caddy validate").expect("validation");
    let install = DEPLOY_SCRIPT
        .find("/tmp/Caddyfile.new.$ts /etc/caddy/Caddyfile")
        .expect("installation");
    assert!(validate < install);
    assert!(DEPLOY_SCRIPT.contains("Caddyfile.before"));
    assert!(DEPLOY_SCRIPT.contains("other site blocks"));
}

#[test]
fn caddy_blocks_sensitive_file_paths_with_404() {
    assert!(CADDYFILE.contains("@blocked_sensitive"));
    assert!(CADDYFILE.contains("path_regexp (?i)"));
    assert!(CADDYFILE.contains("respond @blocked_sensitive 404"));
    assert!(CADDYFILE.contains("env"));
    assert!(CADDYFILE.contains("tfvars"));
    assert!(CADDYFILE.contains("git"));
    assert!(CADDYFILE.contains("config"));
    assert!(CADDYFILE.contains("bak"));
    assert!(CADDYFILE.contains("sql"));

    let respond = CADDYFILE
        .find("respond @blocked_sensitive 404")
        .expect("blocked_sensitive respond 404");
    let proxy = CADDYFILE
        .find("reverse_proxy 127.0.0.1:3000")
        .expect("reverse_proxy 127.0.0.1:3000");
    assert!(
        respond < proxy,
        "sensitive path 404 response must be evaluated before reverse_proxy"
    );
}
