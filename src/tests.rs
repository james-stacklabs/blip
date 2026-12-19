use rusqlite::Connection;
use tempfile::TempDir;

use crate::config::{load_config, resolve_settings, CliOverrides};
use crate::constants::{
    build_logo_lines, format_edge_node, parse_colo_info, render_sparkline, render_thick_bar,
    set_unicode, split_legacy_iface_vpn, to_ascii,
};
use crate::doctor::run_doctor;
use crate::history::HistoryStore;
use crate::theme::{next_theme, normalize_theme_name};
use crate::update::{
    channel_label, is_newer, parse_update_interval, parse_version, remember_update_prompt,
    should_auto_prompt_update, update_badge_text, upgrade_command, UpdateInfo,
};

#[test]
fn test_parse_colo_info_variants() {
    let (code, disp) = parse_colo_info(None);
    assert_eq!(code, "--");
    assert_eq!(disp, "Detecting...");

    let json_val: serde_json::Value =
        serde_json::json!({"iata": "hyd", "city": "Hyderabad", "cca2": "in"});
    let (code, disp) = parse_colo_info(Some(&json_val));
    assert_eq!(code, "HYD");
    assert_eq!(disp, "HYD (Hyderabad, IN)");

    let s_val = serde_json::Value::String("SIN".to_string());
    let (code, disp) = parse_colo_info(Some(&s_val));
    assert_eq!(code, "SIN");
    assert_eq!(disp, "SIN (Singapore, SG)");

    assert_eq!(format_edge_node("HYD", true), "░░░ (░░░░░░░░░░)");
}

#[test]
fn test_split_legacy_iface_vpn() {
    let (iface, vpn) = split_legacy_iface_vpn("Wi-Fi (en0) + VPN(utun0)", "");
    assert_eq!(iface, "Wi-Fi (en0)");
    assert_eq!(vpn, "utun0");

    let (iface2, vpn2) = split_legacy_iface_vpn("Ethernet (eth0)", "wg0");
    assert_eq!(iface2, "Ethernet (eth0)");
    assert_eq!(vpn2, "wg0");
}

#[test]
fn test_unicode_and_ascii_rendering() {
    set_unicode(true);
    let bar_u = render_thick_bar(10, 0.5);
    assert_eq!(bar_u.chars().count(), 10);
    assert!(bar_u.contains('█'));

    let spark_u = render_sparkline(&[10.0, 20.0, 30.0, 40.0], Some(40.0), 0.0);
    assert_eq!(spark_u.chars().count(), 2);

    set_unicode(false);
    let bar_a = render_thick_bar(10, 0.5);
    assert_eq!(bar_a, "#####-----");
    assert_eq!(to_ascii("╭─●─♥─🔒─╮"), "+-*-<3-[LOCK]-+");
    let logo_a = build_logo_lines("●");
    assert_eq!(logo_a.len(), 5);
    assert!(logo_a[0].contains('*'));
    set_unicode(true);
}

#[test]
fn test_theme_helpers() {
    assert_eq!(normalize_theme_name("  DRACULA "), "dracula");
    assert_eq!(normalize_theme_name("nonexistent"), "default");
    assert_eq!(next_theme("default"), "catppuccin");
    assert_eq!(next_theme("solarized-light"), "default");
}

#[test]
fn test_config_load_and_resolve() {
    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("config.json");
    std::fs::write(
        &cfg_path,
        r#"{
            "size": 50,
            "privacy": true,
            "color": false,
            "unicode": false,
            "theme": "nord",
            "update_interval": "6h",
            "unknown_key": 123
        }"#,
    )
    .unwrap();

    let (cfg, issues) = load_config(Some(&cfg_path));
    assert_eq!(cfg.size, Some(50));
    assert_eq!(cfg.privacy, Some(true));
    assert_eq!(cfg.color, Some(false));
    assert_eq!(cfg.unicode, Some(false));
    assert_eq!(cfg.theme.as_deref(), Some("nord"));
    assert_eq!(cfg.update_interval.as_deref(), Some("6h"));
    assert_eq!(issues.len(), 1);

    let cli = CliOverrides {
        size: Some(100),
        privacy: Some(false),
        ..Default::default()
    };
    let resolved = resolve_settings(&cli, &cfg);
    assert_eq!(resolved.size, 100);
    assert!(!resolved.privacy);
    assert!(resolved.no_color);
    assert!(!resolved.unicode);
    assert_eq!(resolved.theme, "nord");
}

#[test]
fn test_history_store_crud_and_migration() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("history.db");

    // Create legacy minimal table first
    {
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "CREATE TABLE results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tested_at TEXT NOT NULL,
                ping_ms REAL NOT NULL,
                download_mbps REAL NOT NULL,
                upload_mbps REAL NOT NULL
            )",
            [],
        )
        .unwrap();
    }

    let store = HistoryStore::open(&db_path).unwrap();
    store
        .save(
            12.34,
            150.567,
            45.123,
            "TestISP",
            "Bengaluru, IN",
            "1.2.3.4",
            "Wi-Fi (en0)",
            "",
            25.0,
            10.0,
            "BLR (Bengaluru, IN)",
            "hetzner-nbg1",
        )
        .unwrap();

    assert_eq!(store.count().unwrap(), 1);
    let rows = store.fetch_all().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].ping_ms, 12.3);
    assert_eq!(rows[0].download_mbps, 150.57);
    assert_eq!(rows[0].isp, "TestISP");
    assert_eq!(rows[0].server, "hetzner-nbg1");

    store.delete(rows[0].id).unwrap();
    assert_eq!(store.count().unwrap(), 0);

    // Preferences persistence across reopen
    assert_eq!(store.get_pref("theme"), None);
    store.set_pref("theme", "catppuccin").unwrap();
    store.set_pref("privacy", "true").unwrap();
    store.set_pref("theme", "nord").unwrap();
    drop(store);

    let reopened = HistoryStore::open(&db_path).unwrap();
    assert_eq!(reopened.get_pref("theme").as_deref(), Some("nord"));
    assert_eq!(reopened.get_pref("privacy").as_deref(), Some("true"));
}

#[test]
fn test_update_version_and_prompt_logic() {
    assert!(parse_version("v0.6.0") > parse_version("v0.6.0-rc1"));
    assert!(is_newer("v0.7.0", "0.6.0"));
    assert!(!is_newer("v0.6.0", "0.6.0"));
    assert_eq!(parse_update_interval(Some("15m")), 900);
    assert_eq!(parse_update_interval(Some("0")), 0);
    assert_eq!(parse_update_interval(Some("bad")), 86400);

    let dir = TempDir::new().unwrap();
    let cache_path = dir.path().join("update.json");
    remember_update_prompt("v0.7.0", false, &cache_path);

    let info = UpdateInfo {
        installed: "0.6.0".to_string(),
        latest: Some("v0.7.0".to_string()),
        url: Some("https://example.com".to_string()),
        update_available: true,
        checked_at: Some(100),
        stale: false,
        cached: true,
        prompted: Some("v0.7.0".to_string()),
        remind: false,
        error: None,
    };
    assert_eq!(
        update_badge_text(Some(&info)),
        "↑ v0.7.0 available · [U] upgrade"
    );
    assert!(!should_auto_prompt_update(
        Some(&info),
        false,
        false,
        false,
        30,
        100
    ));

    let mut info_remind = info.clone();
    info_remind.remind = true;
    assert!(should_auto_prompt_update(
        Some(&info_remind),
        false,
        false,
        false,
        30,
        100
    ));
    assert!(!should_auto_prompt_update(
        Some(&info_remind),
        false,
        true,
        false,
        30,
        100
    ));
    assert_eq!(channel_label("npm"), "npm");
    assert_eq!(upgrade_command("npm"), "npm install -g @picogeeks/blip-speedtest@latest");
    assert_eq!(upgrade_command("cargo"), "cargo install blip-speedtest --force");
    assert_eq!(upgrade_command("homebrew"), "brew upgrade blip-speedtest");
    assert_eq!(upgrade_command("aur"), "yay -Syu blip-speedtest-bin");
}

#[test]
fn test_doctor_offline() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("history.db");
    let (cfg, issues) = load_config(Some(&dir.path().join("missing.json")));
    let code = run_doctor(&db_path, &cfg, &issues, true, true, true);
    assert_eq!(code, 0);
}

#[test]
fn test_man_page_renders_and_parses() {
    use crate::cli::{render_man_page, CliArgs};
    use crate::constants::VERSION;
    use clap::Parser;

    let args = CliArgs::try_parse_from(["blip", "--man"]).unwrap();
    assert!(args.man);

    let page = render_man_page();
    assert!(!page.contains("@VERSION@"));
    assert!(page.contains(&format!("blip {VERSION}")));
    assert!(page.contains(".SH NAME"));
    assert!(page.contains(".SH OPTIONS"));
    assert!(page.contains(".SH TUI KEYBINDINGS"));
    assert!(page.contains("\\-\\-man"));
    assert!(page.contains("\\-\\-doctor"));
    assert!(page.contains("\\-\\-privacy"));
    assert!(page.contains("\\-\\-cli"));
    assert!(page.contains("\\-\\-simple"));
    assert!(page.contains("\\-\\-csv"));
    assert!(page.contains("\\-\\-format"));
}

#[test]
fn test_cli_format_flags_and_formatters() {
    use crate::cli::{
        format_csv_result, format_simple_result, resolve_cli_format, CliArgs, OutputFormat,
        ProfileFields,
    };
    use clap::Parser;

    assert!(CliArgs::try_parse_from(["blip", "--run"]).is_err());

    let cli = CliArgs::try_parse_from(["blip", "--cli"]).unwrap();
    assert!(cli.cli);
    assert_eq!(resolve_cli_format(&cli), OutputFormat::Pretty);

    let simple = CliArgs::try_parse_from(["blip", "--simple"]).unwrap();
    assert_eq!(resolve_cli_format(&simple), OutputFormat::Simple);

    let csv = CliArgs::try_parse_from(["blip", "--csv"]).unwrap();
    assert_eq!(resolve_cli_format(&csv), OutputFormat::Csv);

    let json = CliArgs::try_parse_from(["blip", "--json"]).unwrap();
    assert_eq!(resolve_cli_format(&json), OutputFormat::Json);

    let fmt = CliArgs::try_parse_from(["blip", "--cli", "--format", "csv"]).unwrap();
    assert_eq!(resolve_cli_format(&fmt), OutputFormat::Csv);

    assert_eq!(
        format_simple_result(14.23, 245.678, 89.1),
        "Ping: 14.2 ms\nDownload: 245.68 Mbps\nUpload: 89.10 Mbps"
    );

    let profile = ProfileFields {
        isp: "Acme \"Fiber\" ISP".to_string(),
        location: "City, CC".to_string(),
        ip: "203.0.113.10".to_string(),
        lan_ip: "192.0.2.20".to_string(),
        iface: "Wi-Fi (en0)".to_string(),
        vpn: String::new(),
        edge: "DEL (New Delhi, IN)".to_string(),
        server: "speed.cloudflare.com".to_string(),
        protocol: "HTTP/1.1".to_string(),
    };
    let csv_out = format_csv_result("2026-12-16 02:20", 14.2, 245.67, 89.12, 25.0, 10.0, &profile);
    let lines: Vec<&str> = csv_out.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].starts_with("tested_at,ping_ms,download_mbps,upload_mbps"));
    assert!(lines[1].contains("\"Acme \"\"Fiber\"\" ISP\",\"City, CC\""));
}

#[test]
fn test_desktop_entry_install_and_uninstall() {
    use crate::cli::{
        desktop_icon_path, install_desktop_entry, render_desktop_entry, uninstall_desktop_entry,
        CliArgs,
    };
    use clap::Parser;
    use std::path::Path;

    let rendered = render_desktop_entry(Path::new("/usr/local/bin/blip"));
    assert!(rendered.contains("Type=Application"));
    assert!(rendered.contains("Terminal=true"));
    assert!(rendered.contains("Icon=blip"));
    assert!(rendered.contains("Exec=/usr/local/bin/blip"));

    let quoted = render_desktop_entry(Path::new("/tmp/my dir/blip"));
    assert!(quoted.contains("Exec=\"/tmp/my dir/blip\""));

    let dir = TempDir::new().unwrap();
    let app_dir = dir.path().join("applications");
    let installed =
        install_desktop_entry(Some(&app_dir), Some(Path::new("/usr/local/bin/blip"))).unwrap();
    assert_eq!(installed, app_dir.join("blip.desktop"));
    assert!(installed.exists());
    let icon_file = desktop_icon_path(Some(&app_dir));
    assert!(icon_file.exists());

    let removed = uninstall_desktop_entry(Some(&app_dir)).unwrap();
    assert_eq!(removed.as_deref(), Some(installed.as_path()));
    assert!(!installed.exists());
    assert!(!icon_file.exists());
    assert_eq!(uninstall_desktop_entry(Some(&app_dir)).unwrap(), None);

    let inst_cli = CliArgs::try_parse_from(["blip", "--install-desktop"]).unwrap();
    assert!(inst_cli.install_desktop);
    let uninst_cli = CliArgs::try_parse_from(["blip", "--uninstall-desktop"]).unwrap();
    assert!(uninst_cli.uninstall_desktop);
}

#[test]
fn test_server_catalog_and_resolution() {
    use crate::cli::CliArgs;
    use crate::servers::{
        builtin_servers, filter_servers, load_server_catalog, parse_librespeed_json,
        resolve_server, ProviderKind,
    };
    use clap::Parser;

    let sample = r#"[
        {
            "id": 42,
            "name": "Brussels, Belgium (BE)",
            "server": "//speed.example.be/backend/",
            "dlURL": "garbage.php",
            "ulURL": "empty.php",
            "pingURL": "empty.php"
        },
        {
            "id": 99,
            "name": "Plain HTTP",
            "server": "http://insecure.example.com/"
        }
    ]"#;
    let parsed = parse_librespeed_json(sample);
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].id, "ls-42");
    assert_eq!(parsed[0].country, "BE");
    assert_eq!(parsed[0].provider, ProviderKind::LibreSpeed);
    assert_eq!(
        parsed[0].down_url,
        "https://speed.example.be/backend/garbage.php"
    );

    let dir = TempDir::new().unwrap();
    let cache = dir.path().join("servers.json");
    std::fs::write(&cache, sample).unwrap();
    let catalog = load_server_catalog(&cache, false);
    assert!(catalog.len() > builtin_servers().len());

    let by_cc = resolve_server(None, Some("be"), &catalog).unwrap();
    assert_eq!(by_cc.id, "ls-42");

    let by_id = resolve_server(Some("hetzner-nbg1"), None, &catalog).unwrap();
    assert_eq!(by_id.country, "DE");

    let custom = resolve_server(Some("https://speed.example.org/100MB.bin"), None, &catalog)
        .unwrap();
    assert_eq!(custom.host, "speed.example.org");
    assert_eq!(custom.provider, ProviderKind::StaticHttp);

    assert!(resolve_server(None, Some("ZZ"), &catalog).is_err());
    assert_eq!(filter_servers(&catalog, "brussels").len(), 1);

    let cli = CliArgs::try_parse_from([
        "blip",
        "--list-servers",
        "--country",
        "BE",
        "--server",
        "ls-42",
    ])
    .unwrap();
    assert!(cli.list_servers);
    assert_eq!(cli.country.as_deref(), Some("BE"));
    assert_eq!(cli.server.as_deref(), Some("ls-42"));
}

#[test]
fn test_generic_country_urls_and_custom_config_servers() {
    use crate::config::load_config;
    use crate::servers::{
        load_server_catalog_with_custom, normalize_country_input, resolve_server, ProviderKind,
    };

    assert_eq!(normalize_country_input("Germany").as_deref(), Some("DE"));
    assert_eq!(normalize_country_input("India").as_deref(), Some("IN"));
    assert_eq!(normalize_country_input("Indonesia").as_deref(), Some("ID"));
    assert_eq!(normalize_country_input("be").as_deref(), Some("BE"));
    assert_eq!(normalize_country_input("Atlantis"), None);

    let dir = TempDir::new().unwrap();
    let cfg_path = dir.path().join("config.json");
    std::fs::write(
        &cfg_path,
        r#"{
            "server": "Office LibreSpeed",
            "country": "Germany",
            "servers": [
                { "name": "Office LibreSpeed", "country": "Germany", "url": "https://speed.office.local/" },
                { "name": "NAS File", "country": "US", "type": "http", "down_url": "https://nas.local/100MB.bin" },
                { "name": "Bad Entry", "url": "ftp://invalid" }
            ]
        }"#,
    )
    .unwrap();
    let (cfg, issues) = load_config(Some(&cfg_path));
    assert_eq!(cfg.servers.len(), 2);
    assert_eq!(issues.len(), 1);

    let cache = dir.path().join("servers.json");
    let catalog = load_server_catalog_with_custom(&cache, false, &cfg.servers);
    assert_eq!(catalog[0].name, "Office LibreSpeed");
    assert_eq!(catalog[0].country, "DE");
    assert_eq!(catalog[0].provider, ProviderKind::LibreSpeed);
    assert_eq!(catalog[1].name, "NAS File");
    assert_eq!(catalog[1].provider, ProviderKind::StaticHttp);

    // Resolve by country name prefers user's custom server first
    let by_name = resolve_server(None, Some("Germany"), &catalog).unwrap();
    assert_eq!(by_name.name, "Office LibreSpeed");

    // Resolve by bare host & LibreSpeed base URL
    let by_host = resolve_server(Some("nbg1-speed.hetzner.com"), None, &catalog).unwrap();
    assert_eq!(by_host.id, "hetzner-nbg1");

    let ls_url = resolve_server(Some("https://speed.example.org/"), None, &catalog).unwrap();
    assert_eq!(ls_url.provider, ProviderKind::LibreSpeed);
    assert_eq!(ls_url.down_url, "https://speed.example.org/garbage.php");
    assert_eq!(ls_url.id, "speed.example.org");
}

#[test]
fn test_parse_cf_server_timing_and_ping_adjustment() {
    use crate::engine::{adjust_cf_ping_ms, parse_cf_l4_rtt_ms, parse_cf_worker_dur_ms};

    let l4 = r#"cfL4;desc="?proto=TCP&rtt=14357&min_rtt=12226&rtt_var=6050&lost=0&retrans=2""#;
    let worker = "cfSpeedEdge;dur=4, cfSpeedWorker;dur=1206";

    assert_eq!(parse_cf_l4_rtt_ms(l4), Some(14.357));
    assert_eq!(parse_cf_l4_rtt_ms(worker), None);
    assert_eq!(parse_cf_worker_dur_ms(worker), Some(1206.0));
    assert_eq!(parse_cf_worker_dur_ms(l4), None);

    // Prefer cfL4 RTT when present
    let adjusted_l4 = adjust_cf_ping_ms(1250.0, &[worker, l4]);
    assert!((adjusted_l4 - 14.357).abs() < 0.001);

    // Fall back to wall_ms - cfSpeedWorker dur when cfL4 is missing
    let adjusted_worker = adjust_cf_ping_ms(1230.0, &[worker]);
    assert!((adjusted_worker - 24.0).abs() < 0.001);

    // Clamp at 0.5 ms floor when server duration exceeds wall time
    assert_eq!(adjust_cf_ping_ms(10.0, &[worker]), 0.5);
    // Preserve raw wall time when headers are absent
    assert!((adjust_cf_ping_ms(19.5, &[]) - 19.5).abs() < 0.001);
}

#[test]
fn test_stall_guard_grace_and_window() {
    use crate::engine::StallGuard;
    use std::time::Duration;

    let mut guard = StallGuard::new(Duration::from_secs(2), Duration::from_secs(4), 0.5);
    // Inside grace period: never stalled
    assert!(!guard.is_stalled(Duration::from_secs(1), 0));
    // Window just opened (0s elapsed since grace): not stalled yet
    assert!(!guard.is_stalled(Duration::from_secs(2), 100_000));
    // Mid window (2s < 4s): not stalled yet
    assert!(!guard.is_stalled(Duration::from_secs(4), 100_000));
    // Full window with 0 bytes delta: stalled
    assert!(guard.is_stalled(Duration::from_secs(6), 100_000));
    // Next full window with 2 MB in 4s (4 Mbps >= 0.5 Mbps): healthy
    assert!(!guard.is_stalled(Duration::from_secs(10), 2_100_000));
}
