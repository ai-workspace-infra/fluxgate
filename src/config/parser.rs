use crate::config::ast::*;
use crate::config::import::{resolve_imports, ImportTracker};
use crate::config::lexer::{Lexer, Token, TokenKind};
use crate::error::{FluxgateError, Result};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Default)]
pub struct Parser {
    import_tracker: ImportTracker,
}

impl Parser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn parse_file(&mut self, path: &Path) -> Result<FluxgateConfig> {
        let mut global = GlobalConfig::default();
        let mut sites = Vec::new();

        self.parse_recursive(path, 0, &mut global, &mut sites)?;

        Ok(FluxgateConfig { global, sites })
    }

    fn parse_recursive(
        &mut self,
        path: &Path,
        depth: usize,
        global: &mut GlobalConfig,
        sites: &mut Vec<SiteConfig>,
    ) -> Result<()> {
        let canonical = self.import_tracker.enter_file(path, depth)?;
        let content = fs::read_to_string(&canonical).map_err(|e| {
            FluxgateError::ConfigValidation(format!(
                "Failed to read file {}: {}",
                canonical.display(),
                e
            ))
        })?;

        let lexer = Lexer::new(&canonical, &content);
        let tokens = lexer.tokenize();
        let mut cursor = TokenCursor::new(tokens);

        while !cursor.is_eof() {
            cursor.skip_newlines();
            if cursor.is_eof() {
                break;
            }

            // Check if top-level directive is 'import'
            if let Some(TokenKind::Word(word)) = cursor.peek_kind() {
                if word == "import" {
                    cursor.next(); // consume 'import'
                    let pattern_token = cursor.expect_word("import pattern")?;
                    let pattern = pattern_token.kind_word();
                    let matched_files = resolve_imports(&canonical, &pattern)?;
                    if matched_files.is_empty() && !pattern.contains('*') {
                        return Err(FluxgateError::ConfigSyntax {
                            file: pattern_token.file,
                            line: pattern_token.line,
                            msg: format!("Imported file '{}' not found", pattern),
                        });
                    }
                    for imported in matched_files {
                        self.parse_recursive(&imported, depth + 1, global, sites)?;
                    }
                    continue;
                }
            }

            // Check for global options block: starts with '{' directly
            if cursor.peek_kind() == Some(&TokenKind::OpenBrace) {
                cursor.next(); // consume '{'
                self.parse_global_block(&mut cursor, global)?;
                continue;
            }

            // Otherwise, it's a Site block: `host1 [host2...] { ... }`
            let mut hosts = Vec::new();
            while let Some(kind) = cursor.peek_kind() {
                if *kind == TokenKind::OpenBrace {
                    break;
                }
                if let TokenKind::Word(w) = kind {
                    hosts.push(w.clone());
                    cursor.next();
                } else {
                    let tok = cursor.current().unwrap();
                    return Err(FluxgateError::ConfigSyntax {
                        file: tok.file.clone(),
                        line: tok.line,
                        msg: format!("Unexpected token in site block header: {:?}", kind),
                    });
                }
            }

            if hosts.is_empty() {
                let (err_file, err_line) = if let Some(tok) = cursor.current() {
                    (tok.file.clone(), tok.line)
                } else {
                    (path.to_path_buf(), 1)
                };
                return Err(FluxgateError::ConfigSyntax {
                    file: err_file,
                    line: err_line,
                    msg: "Expected site address before '{'".to_string(),
                });
            }

            cursor.expect(TokenKind::OpenBrace, "open brace '{' for site block")?;
            let site = self.parse_site_block(&mut cursor, hosts)?;
            sites.push(site);
        }

        self.import_tracker.leave_file(&canonical);
        Ok(())
    }

    fn parse_global_block(
        &self,
        cursor: &mut TokenCursor,
        global: &mut GlobalConfig,
    ) -> Result<()> {
        while let Some(kind) = cursor.peek_kind() {
            if *kind == TokenKind::CloseBrace {
                cursor.next();
                return Ok(());
            }
            if *kind == TokenKind::Newline {
                cursor.next();
                continue;
            }

            let tok = cursor.next().unwrap();
            let directive = tok.kind_word();
            match directive.as_str() {
                "grace_period" => {
                    let val_tok = cursor.expect_word("grace_period value (e.g. 15s)")?;
                    let val_str = val_tok.kind_word();
                    let secs = val_str.trim_end_matches('s').parse::<u64>().map_err(|_| {
                        FluxgateError::ConfigSyntax {
                            file: val_tok.file,
                            line: val_tok.line,
                            msg: format!("Invalid grace_period duration '{}'", val_str),
                        }
                    })?;
                    global.grace_period_secs = secs;
                }
                "http_port" => {
                    let val_tok = cursor.expect_word("http_port number (1..65535)")?;
                    let raw = val_tok.kind_word();
                    let port = raw.parse::<u16>().ok().filter(|&p| p > 0).ok_or_else(|| {
                        FluxgateError::ConfigSyntax {
                            file: val_tok.file,
                            line: val_tok.line,
                            msg: format!("Invalid http_port '{}'", raw),
                        }
                    })?;
                    global.http_port = port;
                }
                "https_port" => {
                    let val_tok = cursor.expect_word("https_port number (1..65535)")?;
                    let raw = val_tok.kind_word();
                    let port = raw.parse::<u16>().ok().filter(|&p| p > 0).ok_or_else(|| {
                        FluxgateError::ConfigSyntax {
                            file: val_tok.file,
                            line: val_tok.line,
                            msg: format!("Invalid https_port '{}'", raw),
                        }
                    })?;
                    global.https_port = port;
                }
                "log" => {
                    // skip/parse log block: log [name] { level INFO }
                    if cursor.peek_kind() == Some(&TokenKind::OpenBrace)
                        || cursor
                            .peek_kind()
                            .is_some_and(|k| matches!(k, TokenKind::Word(_)))
                    {
                        if let Some(TokenKind::Word(_)) = cursor.peek_kind() {
                            cursor.next();
                        }
                        if cursor.peek_kind() == Some(&TokenKind::OpenBrace) {
                            cursor.next();
                            while let Some(k) = cursor.peek_kind() {
                                if *k == TokenKind::CloseBrace {
                                    cursor.next();
                                    break;
                                }
                                if let TokenKind::Word(sub) = k {
                                    if sub == "level" {
                                        cursor.next();
                                        let lvl = cursor.expect_word("log level")?;
                                        global.log_level = lvl.kind_word();
                                    } else {
                                        cursor.next();
                                    }
                                } else {
                                    cursor.next();
                                }
                            }
                        }
                    }
                }
                "metrics" => {
                    let mut addr = "127.0.0.1:9102".to_string();
                    if let Some(TokenKind::Word(w)) = cursor.peek_kind() {
                        addr = w.clone();
                        cursor.next();
                    }
                    if cursor.peek_kind() == Some(&TokenKind::OpenBrace) {
                        cursor.next();
                        while let Some(k) = cursor.peek_kind() {
                            if *k == TokenKind::CloseBrace {
                                cursor.next();
                                break;
                            }
                            if let TokenKind::Word(sub) = k {
                                if sub == "listen" {
                                    cursor.next();
                                    addr =
                                        cursor.expect_word("metrics listen address")?.kind_word();
                                    continue;
                                }
                            }
                            cursor.next();
                        }
                    }
                    global.metrics_addr = Some(addr);
                }
                "l4_split" => {
                    if global.l4.is_some() {
                        return Err(FluxgateError::ConfigSyntax {
                            file: tok.file.clone(),
                            line: tok.line,
                            msg: "Duplicate l4_split block".to_string(),
                        });
                    }
                    cursor.expect(TokenKind::OpenBrace, "open brace '{' for l4_split")?;
                    global.l4 = Some(self.parse_l4_split(cursor, &tok)?);
                }
                "vault" => {
                    cursor.expect(TokenKind::OpenBrace, "open brace '{' for vault block")?;
                    global.vault = Some(self.parse_vault_block(cursor, &tok)?);
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: tok.file,
                        line: tok.line,
                        msg: format!("Unrecognized global directive '{}'", other),
                    });
                }
            }
        }

        let tok = cursor.current().unwrap();
        Err(FluxgateError::ConfigSyntax {
            file: tok.file.clone(),
            line: tok.line,
            msg: "Unclosed global block, expected '}'".to_string(),
        })
    }

    fn parse_l4_split(&self, cursor: &mut TokenCursor, start: &Token) -> Result<L4Config> {
        let mut cfg = L4Config::default();
        while let Some(kind) = cursor.peek_kind() {
            if *kind == TokenKind::CloseBrace {
                cursor.next();
                if cfg.rules.is_empty() {
                    return Err(FluxgateError::ConfigSyntax {
                        file: start.file.clone(),
                        line: start.line,
                        msg: "l4_split requires at least one sni_passthrough rule".to_string(),
                    });
                }
                return Ok(cfg);
            }
            if *kind == TokenKind::Newline {
                cursor.next();
                continue;
            }
            let tok = cursor.next().unwrap();
            let directive = tok.kind_word();
            match directive.as_str() {
                "listen" => {
                    cfg.listen = cursor.expect_word("l4_split listen address")?.kind_word();
                }
                "hello_timeout" => {
                    let val_tok = cursor.expect_word("hello_timeout duration")?;
                    cfg.hello_timeout_secs = parse_duration_secs(&val_tok)?;
                }
                "max_client_hello" => {
                    let val_tok = cursor.expect_word("max_client_hello size")?;
                    cfg.max_client_hello = parse_byte_size_u32(&val_tok)? as usize;
                }
                "https_handoff" => {
                    let raw = cursor.expect_word("https_handoff mode")?.kind_word();
                    cfg.https_handoff = match raw.as_str() {
                        "loopback" => L4HttpsHandoff::Loopback,
                        "in_process" => L4HttpsHandoff::InProcess,
                        other => {
                            return Err(FluxgateError::ConfigSyntax {
                                file: tok.file,
                                line: tok.line,
                                msg: format!(
                                    "Invalid https_handoff '{}', expected loopback|in_process",
                                    other
                                ),
                            });
                        }
                    };
                }
                "https_loopback" => {
                    cfg.https_loopback = cursor.expect_word("https_loopback address")?.kind_word();
                }
                "https_connect_timeout" => {
                    let val_tok = cursor.expect_word("https_connect_timeout duration")?;
                    cfg.https_connect_timeout_secs = parse_duration_secs(&val_tok)?;
                }
                "https_idle_timeout" => {
                    let val_tok = cursor.expect_word("https_idle_timeout duration")?;
                    cfg.https_idle_timeout_secs = parse_duration_secs(&val_tok)?;
                }
                "default" => {
                    let mode = cursor.expect_word("default action")?.kind_word();
                    cfg.default_action = match mode.as_str() {
                        "https" => L4DefaultAction::Https,
                        "close" => L4DefaultAction::Close,
                        "reality" => {
                            let name = cursor.expect_word("reality rule name")?.kind_word();
                            L4DefaultAction::Reality(name)
                        }
                        other => {
                            return Err(FluxgateError::ConfigSyntax {
                                file: tok.file,
                                line: tok.line,
                                msg: format!(
                                    "Invalid default '{}', expected https|close|reality <name>",
                                    other
                                ),
                            });
                        }
                    };
                }
                "non_tls" => {
                    let mode = cursor.expect_word("non_tls action")?.kind_word();
                    cfg.non_tls = match mode.as_str() {
                        "close" => L4NonTlsAction::Close,
                        "https" => L4NonTlsAction::Https,
                        other => {
                            return Err(FluxgateError::ConfigSyntax {
                                file: tok.file,
                                line: tok.line,
                                msg: format!("Invalid non_tls '{}', expected close|https", other),
                            });
                        }
                    };
                }
                "max_connections" => {
                    let raw = cursor.expect_word("max_connections")?.kind_word();
                    cfg.max_connections =
                        raw.parse::<u32>()
                            .map_err(|_| FluxgateError::ConfigSyntax {
                                file: tok.file.clone(),
                                line: tok.line,
                                msg: format!("Invalid max_connections '{}'", raw),
                            })?;
                }
                "sni_passthrough" => {
                    let name = cursor.expect_word("sni_passthrough rule name")?.kind_word();
                    cursor.expect(TokenKind::OpenBrace, "open brace '{' for sni_passthrough")?;
                    cfg.rules
                        .push(self.parse_sni_passthrough(cursor, &tok, name)?);
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: tok.file,
                        line: tok.line,
                        msg: format!("Unrecognized l4_split directive '{}'", other),
                    });
                }
            }
        }
        Err(FluxgateError::ConfigSyntax {
            file: start.file.clone(),
            line: start.line,
            msg: "Unclosed l4_split block, expected '}'".to_string(),
        })
    }

    fn parse_sni_passthrough(
        &self,
        cursor: &mut TokenCursor,
        start: &Token,
        name: String,
    ) -> Result<L4SniPassthroughRule> {
        let mut rule = L4SniPassthroughRule {
            name,
            server_names: Vec::new(),
            local: String::new(),
            connect_timeout_secs: 2,
            idle_timeout_secs: 3600,
            health: None,
            swarm_ingress: None,
            swarm_spillover: None,
        };
        while let Some(kind) = cursor.peek_kind() {
            if *kind == TokenKind::CloseBrace {
                cursor.next();
                if rule.server_names.is_empty() {
                    return Err(FluxgateError::ConfigSyntax {
                        file: start.file.clone(),
                        line: start.line,
                        msg: format!("sni_passthrough '{}' requires server_names", rule.name),
                    });
                }
                if rule.local.is_empty() {
                    return Err(FluxgateError::ConfigSyntax {
                        file: start.file.clone(),
                        line: start.line,
                        msg: format!("sni_passthrough '{}' requires local", rule.name),
                    });
                }
                return Ok(rule);
            }
            if *kind == TokenKind::Newline {
                cursor.next();
                continue;
            }
            let tok = cursor.next().unwrap();
            let directive = tok.kind_word();
            match directive.as_str() {
                "server_names" => {
                    if cursor.peek_kind() == Some(&TokenKind::OpenBrace) {
                        cursor.next();
                        while let Some(k) = cursor.peek_kind() {
                            if *k == TokenKind::CloseBrace {
                                cursor.next();
                                break;
                            }
                            if *k == TokenKind::Newline {
                                cursor.next();
                                continue;
                            }
                            if let TokenKind::Word(w) = k {
                                rule.server_names.push(w.clone());
                                cursor.next();
                            } else {
                                cursor.next();
                            }
                        }
                    } else {
                        // Inline list until a known next directive or end-of-line block keyword.
                        const STOP: &[&str] = &[
                            "local",
                            "connect_timeout",
                            "idle_timeout",
                            "health",
                            "swarm_ingress",
                            "swarm_spillover",
                        ];
                        while let Some(TokenKind::Word(w)) = cursor.peek_kind() {
                            if STOP.contains(&w.as_str()) {
                                break;
                            }
                            rule.server_names.push(cursor.next().unwrap().kind_word());
                        }
                    }
                }
                "local" => {
                    rule.local = cursor.expect_word("local upstream address")?.kind_word();
                }
                "connect_timeout" => {
                    let val_tok = cursor.expect_word("connect_timeout")?;
                    rule.connect_timeout_secs = parse_duration_secs(&val_tok)?;
                }
                "idle_timeout" => {
                    let val_tok = cursor.expect_word("idle_timeout")?;
                    rule.idle_timeout_secs = parse_duration_secs(&val_tok)?;
                }
                "health" => {
                    cursor.expect(TokenKind::OpenBrace, "open brace '{' for health")?;
                    rule.health = Some(self.parse_l4_health(cursor, &tok)?);
                }
                "swarm_ingress" => {
                    cursor.expect(TokenKind::OpenBrace, "open brace '{' for swarm_ingress")?;
                    rule.swarm_ingress = Some(self.parse_l4_swarm_ingress(cursor, &tok)?);
                }
                "swarm_spillover" => {
                    cursor.expect(TokenKind::OpenBrace, "open brace '{' for swarm_spillover")?;
                    rule.swarm_spillover = Some(self.parse_l4_swarm_spillover(cursor, &tok)?);
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: tok.file,
                        line: tok.line,
                        msg: format!("Unrecognized sni_passthrough directive '{}'", other),
                    });
                }
            }
        }
        Err(FluxgateError::ConfigSyntax {
            file: start.file.clone(),
            line: start.line,
            msg: "Unclosed sni_passthrough block, expected '}'".to_string(),
        })
    }

    fn parse_l4_health(&self, cursor: &mut TokenCursor, start: &Token) -> Result<L4HealthConfig> {
        let mut health = L4HealthConfig::default();
        while let Some(kind) = cursor.peek_kind() {
            if *kind == TokenKind::CloseBrace {
                cursor.next();
                return Ok(health);
            }
            if *kind == TokenKind::Newline {
                cursor.next();
                continue;
            }
            let tok = cursor.next().unwrap();
            match tok.kind_word().as_str() {
                "tcp" => {
                    // tcp interval 10s timeout 3s
                    while let Some(TokenKind::Word(_)) = cursor.peek_kind() {
                        let key = cursor.next().unwrap().kind_word();
                        match key.as_str() {
                            "interval" => {
                                let val_tok = cursor.expect_word("tcp interval")?;
                                health.tcp_interval_secs = parse_duration_secs(&val_tok)?;
                            }
                            "timeout" => {
                                let val_tok = cursor.expect_word("tcp timeout")?;
                                health.tcp_timeout_secs = parse_duration_secs(&val_tok)?;
                            }
                            _ => break,
                        }
                    }
                }
                "xray_probe" => {
                    // xray_probe socks5 127.0.0.1:10999 url https://... interval 30s timeout 5s
                    while let Some(TokenKind::Word(_)) = cursor.peek_kind() {
                        let key = cursor.next().unwrap().kind_word();
                        match key.as_str() {
                            "socks5" => {
                                health.xray_probe_socks5 =
                                    Some(cursor.expect_word("socks5 addr")?.kind_word());
                            }
                            "url" => {
                                health.xray_probe_url =
                                    Some(cursor.expect_word("probe url")?.kind_word());
                            }
                            "interval" => {
                                let val_tok = cursor.expect_word("probe interval")?;
                                health.xray_probe_interval_secs = parse_duration_secs(&val_tok)?;
                            }
                            "timeout" => {
                                let val_tok = cursor.expect_word("probe timeout")?;
                                health.xray_probe_timeout_secs = parse_duration_secs(&val_tok)?;
                            }
                            _ => break,
                        }
                    }
                }
                "fail_threshold" => {
                    let raw = cursor.expect_word("fail_threshold")?.kind_word();
                    health.fail_threshold =
                        raw.parse::<u32>()
                            .map_err(|_| FluxgateError::ConfigSyntax {
                                file: tok.file.clone(),
                                line: tok.line,
                                msg: format!("Invalid fail_threshold '{}'", raw),
                            })?;
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: tok.file,
                        line: tok.line,
                        msg: format!("Unrecognized health directive '{}'", other),
                    });
                }
            }
        }
        Err(FluxgateError::ConfigSyntax {
            file: start.file.clone(),
            line: start.line,
            msg: "Unclosed health block, expected '}'".to_string(),
        })
    }

    fn parse_l4_swarm_ingress(
        &self,
        cursor: &mut TokenCursor,
        start: &Token,
    ) -> Result<L4SwarmIngressConfig> {
        let mut listen = String::new();
        let mut allow_peers = Vec::new();
        let mut proxy_protocol = false;
        while let Some(kind) = cursor.peek_kind() {
            if *kind == TokenKind::CloseBrace {
                cursor.next();
                if listen.is_empty() {
                    return Err(FluxgateError::ConfigSyntax {
                        file: start.file.clone(),
                        line: start.line,
                        msg: "swarm_ingress requires listen".to_string(),
                    });
                }
                return Ok(L4SwarmIngressConfig {
                    listen,
                    allow_peers,
                    proxy_protocol,
                });
            }
            if *kind == TokenKind::Newline {
                cursor.next();
                continue;
            }
            let tok = cursor.next().unwrap();
            match tok.kind_word().as_str() {
                "listen" => {
                    listen = cursor.expect_word("swarm_ingress listen")?.kind_word();
                }
                "allow_peers" => {
                    while let Some(TokenKind::Word(_)) = cursor.peek_kind() {
                        allow_peers.push(cursor.next().unwrap().kind_word());
                    }
                }
                "proxy_protocol" => {
                    let raw = cursor.expect_word("proxy_protocol on|off")?.kind_word();
                    proxy_protocol = match raw.as_str() {
                        "on" | "true" | "1" => true,
                        "off" | "false" | "0" => false,
                        other => {
                            return Err(FluxgateError::ConfigSyntax {
                                file: tok.file,
                                line: tok.line,
                                msg: format!("Invalid proxy_protocol '{}', expected on|off", other),
                            });
                        }
                    };
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: tok.file,
                        line: tok.line,
                        msg: format!("Unrecognized swarm_ingress directive '{}'", other),
                    });
                }
            }
        }
        Err(FluxgateError::ConfigSyntax {
            file: start.file.clone(),
            line: start.line,
            msg: "Unclosed swarm_ingress block, expected '}'".to_string(),
        })
    }

    fn parse_l4_swarm_spillover(
        &self,
        cursor: &mut TokenCursor,
        start: &Token,
    ) -> Result<L4SwarmSpilloverConfig> {
        let mut cfg = L4SwarmSpilloverConfig::default();
        while let Some(kind) = cursor.peek_kind() {
            if *kind == TokenKind::CloseBrace {
                cursor.next();
                return Ok(cfg);
            }
            if *kind == TokenKind::Newline {
                cursor.next();
                continue;
            }
            let tok = cursor.next().unwrap();
            match tok.kind_word().as_str() {
                "enabled" => {
                    let raw = cursor.expect_word("enabled true|false")?.kind_word();
                    cfg.enabled = match raw.as_str() {
                        "true" | "on" | "1" => true,
                        "false" | "off" | "0" => false,
                        other => {
                            return Err(FluxgateError::ConfigSyntax {
                                file: tok.file,
                                line: tok.line,
                                msg: format!("Invalid enabled '{}'", other),
                            });
                        }
                    };
                }
                "peer_port" => {
                    let raw = cursor.expect_word("peer_port")?.kind_word();
                    cfg.peer_port =
                        raw.parse::<u16>().ok().filter(|&p| p > 0).ok_or_else(|| {
                            FluxgateError::ConfigSyntax {
                                file: tok.file.clone(),
                                line: tok.line,
                                msg: format!("Invalid peer_port '{}'", raw),
                            }
                        })?;
                }
                "retry_other_peer" => {
                    let raw = cursor.expect_word("retry_other_peer")?.kind_word();
                    cfg.retry_other_peer =
                        raw.parse::<u32>()
                            .map_err(|_| FluxgateError::ConfigSyntax {
                                file: tok.file.clone(),
                                line: tok.line,
                                msg: format!("Invalid retry_other_peer '{}'", raw),
                            })?;
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: tok.file,
                        line: tok.line,
                        msg: format!("Unrecognized swarm_spillover directive '{}'", other),
                    });
                }
            }
        }
        Err(FluxgateError::ConfigSyntax {
            file: start.file.clone(),
            line: start.line,
            msg: "Unclosed swarm_spillover block, expected '}'".to_string(),
        })
    }

    fn parse_site_block(&self, cursor: &mut TokenCursor, hosts: Vec<String>) -> Result<SiteConfig> {
        let mut tls = None;
        let mut matchers = Vec::new();
        let mut directives = Vec::new();

        while let Some(kind) = cursor.peek_kind() {
            if *kind == TokenKind::CloseBrace {
                cursor.next();
                return Ok(SiteConfig {
                    hosts,
                    tls,
                    matchers,
                    directives,
                });
            }
            if *kind == TokenKind::Newline {
                cursor.next();
                continue;
            }

            let tok = cursor.next().unwrap();
            let directive = tok.kind_word();

            if directive.starts_with('@') {
                // Named matcher: e.g. `@xhttp { path /split /split/* }` or `@xhttp_root path /split`
                let matcher = self.parse_named_matcher(directive, cursor)?;
                matchers.push(matcher);
                continue;
            }

            match directive.as_str() {
                "tls" => {
                    if cursor.peek_kind() == Some(&TokenKind::OpenBrace) {
                        cursor.next(); // consume '{'
                        tls = Some(TlsConfig::Acme(self.parse_tls_block(cursor, &tok)?));
                    } else {
                        let cert = cursor.expect_word("TLS certificate path")?;
                        let key = cursor.expect_word("TLS private key path")?;
                        tls = Some(TlsConfig::Static {
                            cert_path: PathBuf::from(cert.kind_word()),
                            key_path: PathBuf::from(key.kind_word()),
                        });
                    }
                }
                "handle_path" => {
                    let prefix = cursor.expect_word("handle_path prefix")?.kind_word();
                    cursor.expect(TokenKind::OpenBrace, "open brace '{' for handle_path")?;
                    let inner = self.parse_inner_directives(cursor)?;
                    directives.push(Directive::HandlePath {
                        prefix,
                        directives: inner,
                    });
                }
                "handle" => {
                    let matcher = if let Some(TokenKind::Word(w)) = cursor.peek_kind() {
                        if w.starts_with('@') {
                            let m = w.clone();
                            cursor.next();
                            Some(m)
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    cursor.expect(TokenKind::OpenBrace, "open brace '{' for handle")?;
                    let inner = self.parse_inner_directives(cursor)?;
                    directives.push(Directive::Handle {
                        matcher,
                        directives: inner,
                    });
                }
                "rewrite" => {
                    let (matcher, target) = if let Some(TokenKind::Word(w)) = cursor.peek_kind() {
                        if w.starts_with('@') {
                            let m = w.clone();
                            cursor.next();
                            let tgt = cursor.expect_word("rewrite target path")?.kind_word();
                            (Some(m), tgt)
                        } else {
                            let tgt = cursor.expect_word("rewrite target path")?.kind_word();
                            (None, tgt)
                        }
                    } else {
                        let tgt = cursor.expect_word("rewrite target path")?.kind_word();
                        (None, tgt)
                    };
                    directives.push(Directive::Rewrite { matcher, target });
                }
                "uri" => {
                    let sub = cursor
                        .expect_word("uri sub-directive (e.g. query)")?
                        .kind_word();
                    if sub == "query" {
                        let op = cursor
                            .expect_word("uri query operation (e.g. -param)")?
                            .kind_word();
                        if let Some(param) = op.strip_prefix('-') {
                            directives.push(Directive::UriQueryRemove {
                                param: param.to_string(),
                            });
                        } else {
                            return Err(FluxgateError::ConfigSyntax {
                                file: tok.file,
                                line: tok.line,
                                msg: format!(
                                    "Unsupported uri query operation '{}', expected -param",
                                    op
                                ),
                            });
                        }
                    } else {
                        return Err(FluxgateError::ConfigSyntax {
                            file: tok.file,
                            line: tok.line,
                            msg: format!("Unsupported uri directive '{}'", sub),
                        });
                    }
                }
                "reverse_proxy" => {
                    let rp = self.parse_reverse_proxy(cursor, tok)?;
                    directives.push(Directive::ReverseProxy(rp));
                }
                "hybrid_proxy" => {
                    let hp = self.parse_hybrid_proxy(cursor, tok)?;
                    directives.push(Directive::HybridProxy(hp));
                }
                "surface_guard" => {
                    let sg = self.parse_surface_guard(cursor, tok)?;
                    directives.push(Directive::SurfaceGuard(sg));
                }
                "oidc_jwks" => {
                    let jwks = self.parse_oidc_jwks(cursor, tok)?;
                    directives.push(Directive::OidcJwks(jwks));
                }
                "rate_limit" => {
                    let rl = self.parse_rate_limit(cursor, tok)?;
                    directives.push(Directive::RateLimit(rl));
                }
                "error_envelope" => {
                    let ee = self.parse_error_envelope(cursor, tok)?;
                    directives.push(Directive::ErrorEnvelope(ee));
                }
                "otel_trace" => {
                    let ot = self.parse_otel_trace(cursor, tok)?;
                    directives.push(Directive::OtelTrace(ot));
                }
                "respond" => {
                    let body = cursor.expect_word("respond body")?.kind_word();
                    let status = if let Some(TokenKind::Word(s)) = cursor.peek_kind() {
                        if let Ok(code) = s.parse::<u16>() {
                            cursor.next();
                            code
                        } else {
                            200
                        }
                    } else {
                        200
                    };
                    directives.push(Directive::Respond(RespondConfig { body, status }));
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: tok.file,
                        line: tok.line,
                        msg: format!("Unrecognized site directive '{}'", other),
                    });
                }
            }
        }

        let tok = cursor.current().unwrap();
        Err(FluxgateError::ConfigSyntax {
            file: tok.file.clone(),
            line: tok.line,
            msg: "Unclosed site block, expected '}'".to_string(),
        })
    }

    fn parse_named_matcher(&self, name: String, cursor: &mut TokenCursor) -> Result<NamedMatcher> {
        let mut paths = Vec::new();
        let mut headers = Vec::new();
        let mut cookies = Vec::new();

        fn parse_matcher_clause(
            matcher_type: &str,
            cursor: &mut TokenCursor,
            paths: &mut Vec<String>,
            headers: &mut Vec<HeaderMatcher>,
            cookies: &mut Vec<CookieMatcher>,
        ) -> Result<()> {
            match matcher_type {
                "path" => {
                    while let Some(k) = cursor.peek_kind() {
                        if *k == TokenKind::Newline || *k == TokenKind::CloseBrace {
                            break;
                        }
                        if let TokenKind::Word(p) = k {
                            paths.push(p.clone());
                            cursor.next();
                        } else {
                            break;
                        }
                    }
                }
                "header" => {
                    let h_name = cursor.expect_word("header matcher name")?.kind_word();
                    let h_val = cursor.expect_word("header matcher value")?.kind_word();
                    headers.push(HeaderMatcher {
                        name: h_name,
                        value: h_val,
                    });
                }
                "cookie" => {
                    let c_tok = cursor.expect_word("cookie matcher (name=value or name value)")?;
                    let raw = c_tok.kind_word();
                    if let Some((cn, cv)) = raw.split_once('=') {
                        let cn = cn.trim();
                        if cn.is_empty() {
                            return Err(FluxgateError::ConfigSyntax {
                                file: c_tok.file,
                                line: c_tok.line,
                                msg: format!("Invalid cookie matcher '{}': empty cookie name", raw),
                            });
                        }
                        cookies.push(CookieMatcher {
                            name: cn.to_string(),
                            value: cv.trim().to_string(),
                        });
                    } else {
                        let cv = cursor.expect_word("cookie matcher value")?.kind_word();
                        cookies.push(CookieMatcher {
                            name: raw,
                            value: cv,
                        });
                    }
                }
                _ => {}
            }
            Ok(())
        }

        if cursor.peek_kind() == Some(&TokenKind::OpenBrace) {
            cursor.next(); // consume '{'
            while let Some(k) = cursor.peek_kind() {
                if *k == TokenKind::CloseBrace {
                    cursor.next();
                    break;
                }
                if *k == TokenKind::Newline {
                    cursor.next();
                    continue;
                }
                if let TokenKind::Word(w) = k {
                    let clause = w.clone();
                    cursor.next();
                    parse_matcher_clause(&clause, cursor, &mut paths, &mut headers, &mut cookies)?;
                } else {
                    cursor.next();
                }
            }
        } else {
            // single line matcher: @xhttp_root path /split | @canary header X-Canary 1 | @canary cookie canary=1
            let matcher_type = cursor
                .expect_word("matcher type (path|header|cookie)")?
                .kind_word();
            parse_matcher_clause(
                &matcher_type,
                cursor,
                &mut paths,
                &mut headers,
                &mut cookies,
            )?;
        }

        Ok(NamedMatcher {
            name,
            paths,
            headers,
            cookies,
        })
    }

    fn parse_inner_directives(&self, cursor: &mut TokenCursor) -> Result<Vec<Directive>> {
        let mut directives = Vec::new();

        while let Some(kind) = cursor.peek_kind() {
            if *kind == TokenKind::CloseBrace {
                cursor.next();
                return Ok(directives);
            }
            if *kind == TokenKind::Newline {
                cursor.next();
                continue;
            }

            let tok = cursor.next().unwrap();
            let directive = tok.kind_word();

            match directive.as_str() {
                "reverse_proxy" => {
                    let rp = self.parse_reverse_proxy(cursor, tok)?;
                    directives.push(Directive::ReverseProxy(rp));
                }
                "hybrid_proxy" => {
                    let hp = self.parse_hybrid_proxy(cursor, tok)?;
                    directives.push(Directive::HybridProxy(hp));
                }
                "rewrite" => {
                    let target = cursor.expect_word("rewrite target path")?.kind_word();
                    directives.push(Directive::Rewrite {
                        matcher: None,
                        target,
                    });
                }
                "uri" => {
                    let sub = cursor.expect_word("uri sub-directive")?.kind_word();
                    if sub == "query" {
                        let op = cursor.expect_word("uri query op")?.kind_word();
                        if let Some(param) = op.strip_prefix('-') {
                            directives.push(Directive::UriQueryRemove {
                                param: param.to_string(),
                            });
                        }
                    }
                }
                "respond" => {
                    let body = cursor.expect_word("respond body")?.kind_word();
                    let status = if let Some(TokenKind::Word(s)) = cursor.peek_kind() {
                        if let Ok(code) = s.parse::<u16>() {
                            cursor.next();
                            code
                        } else {
                            200
                        }
                    } else {
                        200
                    };
                    directives.push(Directive::Respond(RespondConfig { body, status }));
                }
                "surface_guard" => {
                    let sg = self.parse_surface_guard(cursor, tok)?;
                    directives.push(Directive::SurfaceGuard(sg));
                }
                "oidc_jwks" => {
                    let jwks = self.parse_oidc_jwks(cursor, tok)?;
                    directives.push(Directive::OidcJwks(jwks));
                }
                "rate_limit" => {
                    let rl = self.parse_rate_limit(cursor, tok)?;
                    directives.push(Directive::RateLimit(rl));
                }
                "error_envelope" => {
                    let ee = self.parse_error_envelope(cursor, tok)?;
                    directives.push(Directive::ErrorEnvelope(ee));
                }
                "otel_trace" => {
                    let ot = self.parse_otel_trace(cursor, tok)?;
                    directives.push(Directive::OtelTrace(ot));
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: tok.file,
                        line: tok.line,
                        msg: format!("Unrecognized inner directive '{}'", other),
                    });
                }
            }
        }

        let tok = cursor.current().unwrap();
        Err(FluxgateError::ConfigSyntax {
            file: tok.file.clone(),
            line: tok.line,
            msg: "Unclosed block, expected '}'".to_string(),
        })
    }

    fn parse_reverse_proxy(
        &self,
        cursor: &mut TokenCursor,
        _tok: Token,
    ) -> Result<ReverseProxyConfig> {
        let addr_tok = cursor.expect_word("reverse_proxy upstream address")?;
        let upstream_str = addr_tok.kind_word();
        let mut transport = TransportConfig::default();
        let mut upstream = parse_upstream_target(&upstream_str, &addr_tok, &mut transport)?;
        let mut rewrite_host = match &upstream {
            UpstreamTarget::Https { rewrite_host, .. } => rewrite_host.clone(),
            _ => None,
        };

        let mut flush_interval = -1;

        if cursor.peek_kind() == Some(&TokenKind::OpenBrace) {
            cursor.next(); // consume '{'
            while let Some(k) = cursor.peek_kind() {
                if *k == TokenKind::CloseBrace {
                    cursor.next();
                    break;
                }
                if *k == TokenKind::Newline {
                    cursor.next();
                    continue;
                }

                let sub_tok = cursor.next().unwrap();
                let sub_word = sub_tok.kind_word();
                match sub_word.as_str() {
                    "flush_interval" => {
                        let val = cursor.expect_word("flush_interval value")?.kind_word();
                        flush_interval = val.parse::<i32>().unwrap_or(-1);
                    }
                    "rewrite_host" => {
                        let host_val = cursor.expect_word("rewrite_host hostname")?.kind_word();
                        rewrite_host = Some(host_val.clone());
                        if let UpstreamTarget::Https {
                            rewrite_host: ref mut rh,
                            ..
                        } = upstream
                        {
                            *rh = Some(host_val);
                        }
                    }
                    "sni" => {
                        let sni_val = cursor.expect_word("TLS SNI server name")?.kind_word();
                        if let UpstreamTarget::Https { ref mut sni, .. } = upstream {
                            *sni = sni_val;
                        } else {
                            return Err(FluxgateError::ConfigSyntax {
                                file: sub_tok.file,
                                line: sub_tok.line,
                                msg: "'sni' is only valid for https:// upstreams".to_string(),
                            });
                        }
                    }
                    "transport" => {
                        self.parse_transport_http_block(cursor, &mut transport)?;
                    }
                    other => {
                        return Err(FluxgateError::ConfigSyntax {
                            file: sub_tok.file,
                            line: sub_tok.line,
                            msg: format!("Unrecognized reverse_proxy sub-directive '{}'", other),
                        });
                    }
                }
            }
        }

        Ok(ReverseProxyConfig {
            upstream,
            flush_interval,
            transport,
            rewrite_host,
        })
    }

    fn parse_transport_http_block(
        &self,
        cursor: &mut TokenCursor,
        transport: &mut TransportConfig,
    ) -> Result<()> {
        let proto_tok = cursor.expect_word("transport protocol (e.g. http)")?;
        let proto = proto_tok.kind_word();
        if proto != "http" {
            return Err(FluxgateError::ConfigSyntax {
                file: proto_tok.file,
                line: proto_tok.line,
                msg: format!(
                    "Unsupported transport protocol '{}' (expected 'http')",
                    proto
                ),
            });
        }
        cursor.expect(TokenKind::OpenBrace, "open brace '{' for transport")?;
        while let Some(tk) = cursor.peek_kind() {
            if *tk == TokenKind::CloseBrace {
                cursor.next();
                break;
            }
            if *tk == TokenKind::Newline {
                cursor.next();
                continue;
            }
            let t_tok = cursor.next().unwrap();
            match t_tok.kind_word().as_str() {
                "versions" => {
                    while let Some(vk) = cursor.peek_kind() {
                        if *vk == TokenKind::Newline || *vk == TokenKind::CloseBrace {
                            break;
                        }
                        if let TokenKind::Word(ver) = vk {
                            if ver == "h2c" {
                                transport.h2c = true;
                            }
                            transport.versions.push(ver.clone());
                            cursor.next();
                        } else {
                            break;
                        }
                    }
                }
                "h2_stream_window_size" => {
                    let val_tok = cursor.expect_word("h2_stream_window_size value")?;
                    transport.h2_stream_window_size = parse_byte_size_u32(&val_tok)?;
                }
                "h2_connection_window_size" => {
                    let val_tok = cursor.expect_word("h2_connection_window_size value")?;
                    transport.h2_connection_window_size = parse_byte_size_u32(&val_tok)?;
                }
                "h2_ping_interval" | "h2_ping_interval_secs" => {
                    let val_tok = cursor.expect_word("h2_ping_interval value")?;
                    transport.h2_ping_interval_secs = parse_duration_secs(&val_tok)?;
                }
                "max_h2_streams" => {
                    let val_tok = cursor.expect_word("max_h2_streams value")?;
                    let raw = val_tok.kind_word();
                    transport.max_h2_streams =
                        raw.parse::<usize>()
                            .map_err(|_| FluxgateError::ConfigSyntax {
                                file: val_tok.file,
                                line: val_tok.line,
                                msg: format!("Invalid max_h2_streams '{}' (expected integer)", raw),
                            })?;
                }
                "read_timeout" | "read_timeout_secs" => {
                    let val_tok = cursor.expect_word("read_timeout value")?;
                    transport.read_timeout_secs = parse_duration_secs(&val_tok)?;
                }
                "idle_timeout" | "idle_timeout_secs" => {
                    let val_tok = cursor.expect_word("idle_timeout value")?;
                    transport.idle_timeout_secs = parse_duration_secs(&val_tok)?;
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: t_tok.file,
                        line: t_tok.line,
                        msg: format!("Unrecognized transport http sub-directive '{}'", other),
                    });
                }
            }
        }
        Ok(())
    }

    fn parse_surface_guard(
        &self,
        cursor: &mut TokenCursor,
        open_tok: Token,
    ) -> Result<SurfaceGuardConfig> {
        cursor.expect(TokenKind::OpenBrace, "open brace '{' for surface_guard")?;
        let mut cfg = SurfaceGuardConfig::default();

        while let Some(kind) = cursor.peek_kind() {
            if *kind == TokenKind::CloseBrace {
                cursor.next();
                return Ok(cfg);
            }
            if *kind == TokenKind::Newline {
                cursor.next();
                continue;
            }
            let sub_tok = cursor.next().unwrap();
            match sub_tok.kind_word().as_str() {
                "preset" => {
                    cfg.preset = Some(cursor.expect_word("surface_guard preset")?.kind_word());
                }
                "deny_prefix" => {
                    let mut count = 0usize;
                    while let Some(pk) = cursor.peek_kind() {
                        if *pk == TokenKind::Newline || *pk == TokenKind::CloseBrace {
                            break;
                        }
                        if let TokenKind::Word(p) = pk {
                            cfg.deny_prefixes.push(p.clone());
                            cursor.next();
                            count += 1;
                        } else {
                            break;
                        }
                    }
                    if count == 0 {
                        return Err(FluxgateError::ConfigSyntax {
                            file: sub_tok.file,
                            line: sub_tok.line,
                            msg: "deny_prefix requires at least one path prefix".to_string(),
                        });
                    }
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: sub_tok.file,
                        line: sub_tok.line,
                        msg: format!("Unrecognized surface_guard sub-directive '{}'", other),
                    });
                }
            }
        }

        Err(FluxgateError::ConfigSyntax {
            file: open_tok.file,
            line: open_tok.line,
            msg: "Unclosed surface_guard block, expected '}'".to_string(),
        })
    }

    fn parse_oidc_jwks(&self, cursor: &mut TokenCursor, open_tok: Token) -> Result<OidcJwksConfig> {
        cursor.expect(TokenKind::OpenBrace, "open brace '{' for oidc_jwks")?;
        let mut cfg = OidcJwksConfig::default();

        while let Some(kind) = cursor.peek_kind() {
            if *kind == TokenKind::CloseBrace {
                cursor.next();
                return Ok(cfg);
            }
            if *kind == TokenKind::Newline {
                cursor.next();
                continue;
            }
            let sub_tok = cursor.next().unwrap();
            match sub_tok.kind_word().as_str() {
                "jwks_url" => {
                    cfg.jwks_url = cursor.expect_word("oidc_jwks jwks_url")?.kind_word();
                }
                "issuer" => {
                    cfg.issuer = cursor.expect_word("oidc_jwks issuer")?.kind_word();
                }
                "audience" => {
                    let mut count = 0usize;
                    while let Some(ak) = cursor.peek_kind() {
                        if *ak == TokenKind::Newline || *ak == TokenKind::CloseBrace {
                            break;
                        }
                        if let TokenKind::Word(a) = ak {
                            cfg.audiences.push(a.clone());
                            cursor.next();
                            count += 1;
                        } else {
                            break;
                        }
                    }
                    if count == 0 {
                        return Err(FluxgateError::ConfigSyntax {
                            file: sub_tok.file,
                            line: sub_tok.line,
                            msg: "audience requires at least one value".to_string(),
                        });
                    }
                }
                "cache_ttl" => {
                    let dur_tok = cursor.expect_word("oidc_jwks cache_ttl (e.g. 300s, 5m)")?;
                    cfg.cache_ttl_secs = parse_duration_secs(&dur_tok)?;
                }
                "clock_skew" => {
                    let dur_tok = cursor.expect_word("oidc_jwks clock_skew (e.g. 30s)")?;
                    cfg.clock_skew_secs = parse_duration_secs(&dur_tok)?;
                }
                "include_prefix" => {
                    let mut count = 0usize;
                    while let Some(pk) = cursor.peek_kind() {
                        if *pk == TokenKind::Newline || *pk == TokenKind::CloseBrace {
                            break;
                        }
                        if let TokenKind::Word(p) = pk {
                            cfg.include_prefixes.push(p.clone());
                            cursor.next();
                            count += 1;
                        } else {
                            break;
                        }
                    }
                    if count == 0 {
                        return Err(FluxgateError::ConfigSyntax {
                            file: sub_tok.file,
                            line: sub_tok.line,
                            msg: "include_prefix requires at least one path prefix".to_string(),
                        });
                    }
                }
                "exclude_prefix" => {
                    let mut count = 0usize;
                    while let Some(pk) = cursor.peek_kind() {
                        if *pk == TokenKind::Newline || *pk == TokenKind::CloseBrace {
                            break;
                        }
                        if let TokenKind::Word(p) = pk {
                            cfg.exclude_prefixes.push(p.clone());
                            cursor.next();
                            count += 1;
                        } else {
                            break;
                        }
                    }
                    if count == 0 {
                        return Err(FluxgateError::ConfigSyntax {
                            file: sub_tok.file,
                            line: sub_tok.line,
                            msg: "exclude_prefix requires at least one path prefix".to_string(),
                        });
                    }
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: sub_tok.file,
                        line: sub_tok.line,
                        msg: format!("Unrecognized oidc_jwks sub-directive '{}'", other),
                    });
                }
            }
        }

        Err(FluxgateError::ConfigSyntax {
            file: open_tok.file,
            line: open_tok.line,
            msg: "Unclosed oidc_jwks block, expected '}'".to_string(),
        })
    }

    fn parse_rate_limit(
        &self,
        cursor: &mut TokenCursor,
        open_tok: Token,
    ) -> Result<RateLimitConfig> {
        cursor.expect(TokenKind::OpenBrace, "open brace '{' for rate_limit")?;
        let mut cfg = RateLimitConfig::default();
        let mut burst_explicit: Option<u64> = None;

        while let Some(kind) = cursor.peek_kind() {
            if *kind == TokenKind::CloseBrace {
                cursor.next();
                cfg.burst = burst_explicit.unwrap_or_else(|| {
                    if cfg.rps.is_finite() && cfg.rps > 0.0 {
                        cfg.rps.ceil().max(1.0) as u64
                    } else {
                        0
                    }
                });
                return Ok(cfg);
            }
            if *kind == TokenKind::Newline {
                cursor.next();
                continue;
            }
            let sub_tok = cursor.next().unwrap();
            match sub_tok.kind_word().as_str() {
                "key" => {
                    let k_tok =
                        cursor.expect_word("rate_limit key (ip|tenant|ip_route|tenant_route)")?;
                    cfg.key = match k_tok.kind_word().as_str() {
                        "ip" => RateLimitKey::Ip,
                        "tenant" => RateLimitKey::Tenant,
                        "ip_route" => RateLimitKey::IpRoute,
                        "tenant_route" => RateLimitKey::TenantRoute,
                        other => {
                            return Err(FluxgateError::ConfigSyntax {
                                file: k_tok.file,
                                line: k_tok.line,
                                msg: format!(
                                    "Invalid rate_limit key '{}', expected ip|tenant|ip_route|tenant_route",
                                    other
                                ),
                            });
                        }
                    };
                }
                "rps" => {
                    let val_tok = cursor.expect_word("rate_limit rps (> 0)")?;
                    let raw = val_tok.kind_word();
                    cfg.rps = raw
                        .parse::<f64>()
                        .map_err(|_| FluxgateError::ConfigSyntax {
                            file: val_tok.file,
                            line: val_tok.line,
                            msg: format!("Invalid rate_limit rps '{}'", raw),
                        })?;
                }
                "burst" => {
                    let val_tok = cursor.expect_word("rate_limit burst (positive integer)")?;
                    let raw = val_tok.kind_word();
                    let val = raw
                        .parse::<u64>()
                        .map_err(|_| FluxgateError::ConfigSyntax {
                            file: val_tok.file,
                            line: val_tok.line,
                            msg: format!("Invalid rate_limit burst '{}'", raw),
                        })?;
                    burst_explicit = Some(val);
                }
                "prefix" => {
                    let mut count = 0usize;
                    while let Some(pk) = cursor.peek_kind() {
                        if *pk == TokenKind::Newline || *pk == TokenKind::CloseBrace {
                            break;
                        }
                        if let TokenKind::Word(p) = pk {
                            cfg.prefixes.push(p.clone());
                            cursor.next();
                            count += 1;
                        } else {
                            break;
                        }
                    }
                    if count == 0 {
                        return Err(FluxgateError::ConfigSyntax {
                            file: sub_tok.file,
                            line: sub_tok.line,
                            msg: "rate_limit prefix requires at least one path prefix".to_string(),
                        });
                    }
                }
                "max_entries" => {
                    let val_tok =
                        cursor.expect_word("rate_limit max_entries (positive integer)")?;
                    let raw = val_tok.kind_word();
                    cfg.max_entries =
                        raw.parse::<usize>()
                            .map_err(|_| FluxgateError::ConfigSyntax {
                                file: val_tok.file,
                                line: val_tok.line,
                                msg: format!("Invalid rate_limit max_entries '{}'", raw),
                            })?;
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: sub_tok.file,
                        line: sub_tok.line,
                        msg: format!("Unrecognized rate_limit sub-directive '{}'", other),
                    });
                }
            }
        }

        Err(FluxgateError::ConfigSyntax {
            file: open_tok.file,
            line: open_tok.line,
            msg: "Unclosed rate_limit block, expected '}'".to_string(),
        })
    }

    fn parse_error_envelope(
        &self,
        cursor: &mut TokenCursor,
        open_tok: Token,
    ) -> Result<ErrorEnvelopeConfig> {
        let mut cfg = ErrorEnvelopeConfig::default();

        if let Some(TokenKind::Word(mode)) = cursor.peek_kind().cloned() {
            let mode_tok = cursor.next().unwrap();
            match mode.to_ascii_lowercase().as_str() {
                "on" | "true" | "1" => {
                    cfg.enabled = true;
                    return Ok(cfg);
                }
                "off" | "false" | "0" => {
                    cfg.enabled = false;
                    return Ok(cfg);
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: mode_tok.file,
                        line: mode_tok.line,
                        msg: format!(
                            "Invalid error_envelope argument '{}', expected on|off or '{{ ... }}'",
                            other
                        ),
                    });
                }
            }
        }

        cursor.expect(TokenKind::OpenBrace, "open brace '{' for error_envelope")?;
        while let Some(kind) = cursor.peek_kind() {
            if *kind == TokenKind::CloseBrace {
                cursor.next();
                return Ok(cfg);
            }
            if *kind == TokenKind::Newline {
                cursor.next();
                continue;
            }
            let sub_tok = cursor.next().unwrap();
            match sub_tok.kind_word().as_str() {
                "enabled" => {
                    let b_tok = cursor.expect_word("error_envelope enabled (true|false|on|off)")?;
                    cfg.enabled = parse_bool_word(&b_tok)?;
                }
                "format" => {
                    cfg.format = cursor.expect_word("error_envelope format")?.kind_word();
                }
                "statuses" => {
                    cfg.statuses.clear();
                    let mut count = 0usize;
                    while let Some(sk) = cursor.peek_kind() {
                        if *sk == TokenKind::Newline || *sk == TokenKind::CloseBrace {
                            break;
                        }
                        if let TokenKind::Word(code_str) = sk {
                            let code = code_str.parse::<u16>().map_err(|_| {
                                let bad = cursor.current().unwrap();
                                FluxgateError::ConfigSyntax {
                                    file: bad.file.clone(),
                                    line: bad.line,
                                    msg: format!(
                                        "Invalid HTTP status code '{}' in error_envelope statuses",
                                        code_str
                                    ),
                                }
                            })?;
                            cfg.statuses.push(code);
                            cursor.next();
                            count += 1;
                        } else {
                            break;
                        }
                    }
                    if count == 0 {
                        return Err(FluxgateError::ConfigSyntax {
                            file: sub_tok.file,
                            line: sub_tok.line,
                            msg: "error_envelope statuses requires at least one HTTP status code"
                                .to_string(),
                        });
                    }
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: sub_tok.file,
                        line: sub_tok.line,
                        msg: format!("Unrecognized error_envelope sub-directive '{}'", other),
                    });
                }
            }
        }

        Err(FluxgateError::ConfigSyntax {
            file: open_tok.file,
            line: open_tok.line,
            msg: "Unclosed error_envelope block, expected '}'".to_string(),
        })
    }

    fn parse_otel_trace(
        &self,
        cursor: &mut TokenCursor,
        open_tok: Token,
    ) -> Result<OtelTraceConfig> {
        cursor.expect(TokenKind::OpenBrace, "open brace '{' for otel_trace")?;
        let mut cfg = OtelTraceConfig::default();

        while let Some(kind) = cursor.peek_kind() {
            if *kind == TokenKind::CloseBrace {
                cursor.next();
                return Ok(cfg);
            }
            if *kind == TokenKind::Newline {
                cursor.next();
                continue;
            }
            let sub_tok = cursor.next().unwrap();
            match sub_tok.kind_word().as_str() {
                "enabled" => {
                    let b_tok = cursor.expect_word("otel_trace enabled (true|false|on|off)")?;
                    cfg.enabled = parse_bool_word(&b_tok)?;
                }
                "sample_ratio" => {
                    let r_tok = cursor.expect_word("otel_trace sample_ratio (0.0..=1.0)")?;
                    let raw = r_tok.kind_word();
                    cfg.sample_ratio =
                        raw.parse::<f64>()
                            .map_err(|_| FluxgateError::ConfigSyntax {
                                file: r_tok.file,
                                line: r_tok.line,
                                msg: format!("Invalid otel_trace sample_ratio '{}'", raw),
                            })?;
                }
                "exclude_prefix" => {
                    let mut count = 0usize;
                    while let Some(pk) = cursor.peek_kind() {
                        if *pk == TokenKind::Newline || *pk == TokenKind::CloseBrace {
                            break;
                        }
                        if let TokenKind::Word(p) = pk {
                            cfg.exclude_prefixes.push(p.clone());
                            cursor.next();
                            count += 1;
                        } else {
                            break;
                        }
                    }
                    if count == 0 {
                        return Err(FluxgateError::ConfigSyntax {
                            file: sub_tok.file,
                            line: sub_tok.line,
                            msg: "otel_trace exclude_prefix requires at least one path prefix"
                                .to_string(),
                        });
                    }
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: sub_tok.file,
                        line: sub_tok.line,
                        msg: format!("Unrecognized otel_trace sub-directive '{}'", other),
                    });
                }
            }
        }

        Err(FluxgateError::ConfigSyntax {
            file: open_tok.file,
            line: open_tok.line,
            msg: "Unclosed otel_trace block, expected '}'".to_string(),
        })
    }

    fn parse_hybrid_proxy(
        &self,
        cursor: &mut TokenCursor,
        open_tok: Token,
    ) -> Result<HybridProxyConfig> {
        cursor.expect(TokenKind::OpenBrace, "open brace '{' for hybrid_proxy")?;
        let mut pool_name = None;
        let mut mode = HybridMode::WeightedFailover;
        let mut sticky_key = None;
        let mut retry_safe_methods = Vec::new();
        let mut latency_target_ms = DEFAULT_HYBRID_LATENCY_TARGET_MS;
        let mut health_check = None;
        let mut upstreams = Vec::new();

        while let Some(kind) = cursor.peek_kind() {
            if *kind == TokenKind::CloseBrace {
                cursor.next();
                return Ok(HybridProxyConfig {
                    pool_name,
                    mode,
                    sticky_key,
                    retry_safe_methods,
                    latency_target_ms,
                    health_check,
                    upstreams,
                });
            }
            if *kind == TokenKind::Newline {
                cursor.next();
                continue;
            }

            let sub_tok = cursor.next().unwrap();
            let sub_word = sub_tok.kind_word();
            match sub_word.as_str() {
                "pool_name" => {
                    let name_tok = cursor.expect_word("hybrid_proxy pool_name")?;
                    pool_name = Some(name_tok.kind_word());
                }
                "mode" => {
                    let mode_tok = cursor.expect_word(
                        "hybrid_proxy mode (weighted_failover|dynamic_weighted|p2c_ewma)",
                    )?;
                    match mode_tok.kind_word().as_str() {
                        "weighted_failover" => mode = HybridMode::WeightedFailover,
                        "dynamic_weighted" => mode = HybridMode::DynamicWeighted,
                        "p2c_ewma" => mode = HybridMode::P2cEwma,
                        other => {
                            return Err(FluxgateError::ConfigSyntax {
                                file: mode_tok.file,
                                line: mode_tok.line,
                                msg: format!(
                                    "Unsupported hybrid_proxy mode '{}', expected 'weighted_failover', 'dynamic_weighted', or 'p2c_ewma'",
                                    other
                                ),
                            });
                        }
                    }
                }
                "latency_target" => {
                    let d_tok = cursor.expect_word("latency_target (e.g. 200ms, 1s)")?;
                    latency_target_ms = parse_duration_millis(&d_tok)?;
                }
                "health_check" => {
                    health_check = Some(self.parse_hybrid_health_check(cursor, &sub_tok)?);
                }
                "sticky_key" => {
                    let sk_tok = cursor.expect_word(
                        "sticky_key spec (header(<Name>)|cookie(<Name>)|client_ip|path)",
                    )?;
                    sticky_key = Some(parse_sticky_key(&sk_tok)?);
                }
                "retry_safe_methods" => {
                    retry_safe_methods.clear();
                    while let Some(mk) = cursor.peek_kind() {
                        if *mk == TokenKind::Newline || *mk == TokenKind::CloseBrace {
                            break;
                        }
                        if let TokenKind::Word(m) = mk {
                            retry_safe_methods.push(m.to_ascii_uppercase());
                            cursor.next();
                        } else {
                            break;
                        }
                    }
                    if retry_safe_methods.is_empty() {
                        return Err(FluxgateError::ConfigSyntax {
                            file: sub_tok.file,
                            line: sub_tok.line,
                            msg: "retry_safe_methods requires at least one HTTP method".to_string(),
                        });
                    }
                }
                "upstream" => {
                    let up = self.parse_hybrid_upstream(cursor)?;
                    upstreams.push(up);
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: sub_tok.file,
                        line: sub_tok.line,
                        msg: format!("Unrecognized hybrid_proxy sub-directive '{}'", other),
                    });
                }
            }
        }

        Err(FluxgateError::ConfigSyntax {
            file: open_tok.file,
            line: open_tok.line,
            msg: "Unclosed hybrid_proxy block, expected '}'".to_string(),
        })
    }

    fn parse_hybrid_health_check(
        &self,
        cursor: &mut TokenCursor,
        open_tok: &Token,
    ) -> Result<HybridHealthCheckConfig> {
        if let Some(TokenKind::Word(w)) = cursor.peek_kind() {
            if w.eq_ignore_ascii_case("off") || w.eq_ignore_ascii_case("disabled") {
                cursor.next();
                return Ok(HybridHealthCheckConfig::disabled());
            }
        }

        cursor.expect(
            TokenKind::OpenBrace,
            "open brace '{' or 'off' for health_check",
        )?;
        let mut hc = HybridHealthCheckConfig::default();

        while let Some(kind) = cursor.peek_kind() {
            if *kind == TokenKind::CloseBrace {
                cursor.next();
                return Ok(hc);
            }
            if *kind == TokenKind::Newline {
                cursor.next();
                continue;
            }

            let h_tok = cursor.next().unwrap();
            match h_tok.kind_word().as_str() {
                "path" => {
                    let p_tok = cursor.expect_word("health_check path (e.g. /healthz)")?;
                    hc.path = Some(p_tok.kind_word());
                }
                "method" => {
                    let m_tok = cursor.expect_word("health_check method (GET|HEAD)")?;
                    match m_tok.kind_word().to_ascii_uppercase().as_str() {
                        "GET" => hc.method = HealthCheckMethod::Get,
                        "HEAD" => hc.method = HealthCheckMethod::Head,
                        other => {
                            return Err(FluxgateError::ConfigSyntax {
                                file: m_tok.file,
                                line: m_tok.line,
                                msg: format!(
                                    "Unsupported health_check method '{}', expected GET or HEAD",
                                    other
                                ),
                            });
                        }
                    }
                }
                "interval" => {
                    let d_tok = cursor.expect_word("health_check interval (e.g. 10s, 60s)")?;
                    hc.interval_ms = parse_duration_millis(&d_tok)?;
                }
                "timeout" => {
                    let d_tok = cursor.expect_word("health_check timeout (e.g. 2s, 1500ms)")?;
                    hc.timeout_ms = parse_duration_millis(&d_tok)?;
                }
                "unhealthy_threshold" => {
                    let n_tok = cursor.expect_word("unhealthy_threshold integer")?;
                    let raw = n_tok.kind_word();
                    hc.unhealthy_threshold =
                        raw.parse::<u32>()
                            .map_err(|_| FluxgateError::ConfigSyntax {
                                file: n_tok.file,
                                line: n_tok.line,
                                msg: format!("Invalid unhealthy_threshold '{}'", raw),
                            })?;
                }
                "healthy_threshold" => {
                    let n_tok = cursor.expect_word("healthy_threshold integer")?;
                    let raw = n_tok.kind_word();
                    hc.healthy_threshold =
                        raw.parse::<u32>()
                            .map_err(|_| FluxgateError::ConfigSyntax {
                                file: n_tok.file,
                                line: n_tok.line,
                                msg: format!("Invalid healthy_threshold '{}'", raw),
                            })?;
                }
                "expected_status" => {
                    hc.expected_status.clear();
                    while let Some(sk) = cursor.peek_kind() {
                        if *sk == TokenKind::Newline || *sk == TokenKind::CloseBrace {
                            break;
                        }
                        if let TokenKind::Word(code_str) = sk {
                            let code = code_str.parse::<u16>().map_err(|_| {
                                let bad = cursor.current().unwrap();
                                FluxgateError::ConfigSyntax {
                                    file: bad.file.clone(),
                                    line: bad.line,
                                    msg: format!(
                                        "Invalid HTTP status code '{}' in expected_status",
                                        code_str
                                    ),
                                }
                            })?;
                            hc.expected_status.push(code);
                            cursor.next();
                        } else {
                            break;
                        }
                    }
                }
                "passive_fail_threshold" => {
                    let n_tok = cursor.expect_word("passive_fail_threshold integer")?;
                    let raw = n_tok.kind_word();
                    hc.passive_fail_threshold =
                        raw.parse::<u32>()
                            .map_err(|_| FluxgateError::ConfigSyntax {
                                file: n_tok.file,
                                line: n_tok.line,
                                msg: format!("Invalid passive_fail_threshold '{}'", raw),
                            })?;
                }
                "slow_start" => {
                    let d_tok = cursor.expect_word("health_check slow_start (e.g. 30s)")?;
                    hc.slow_start_ms = parse_duration_millis(&d_tok)?;
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: h_tok.file,
                        line: h_tok.line,
                        msg: format!("Unrecognized health_check directive '{}'", other),
                    });
                }
            }
        }

        Err(FluxgateError::ConfigSyntax {
            file: open_tok.file.clone(),
            line: open_tok.line,
            msg: "Unclosed health_check block, expected '}'".to_string(),
        })
    }

    fn parse_hybrid_upstream(&self, cursor: &mut TokenCursor) -> Result<HybridUpstreamConfig> {
        let name = cursor.expect_word("hybrid upstream name")?.kind_word();
        let target_tok = cursor.expect_word("hybrid upstream address or URL")?;
        let target_raw = target_tok.kind_word();

        let mut transport = TransportConfig::default();
        let mut target = parse_upstream_target(&target_raw, &target_tok, &mut transport)?;
        let mut rewrite_host = match &target {
            UpstreamTarget::Https { rewrite_host, .. } => rewrite_host.clone(),
            _ => None,
        };

        let mut weight: u32 = 100;
        let mut role = HybridUpstreamRole::Primary;
        let mut connect_timeout_ms = DEFAULT_CONNECT_TIMEOUT_MS;
        let mut read_timeout_ms = DEFAULT_READ_TIMEOUT_SECS * 1000;
        let mut daily_budget = None;
        let mut fallback_on_status = Vec::new();
        let mut fallback_on_headers = Vec::new();
        let mut headers_up = Vec::new();
        let mut flush_interval = -1;
        let mut health_check = None;

        if cursor.peek_kind() == Some(&TokenKind::OpenBrace) {
            cursor.next(); // consume '{'
            while let Some(k) = cursor.peek_kind() {
                if *k == TokenKind::CloseBrace {
                    cursor.next();
                    break;
                }
                if *k == TokenKind::Newline {
                    cursor.next();
                    continue;
                }

                let u_tok = cursor.next().unwrap();
                match u_tok.kind_word().as_str() {
                    "weight" => {
                        let w_tok = cursor.expect_word("upstream weight (non-negative integer)")?;
                        let w_raw = w_tok.kind_word();
                        weight = w_raw.parse::<u32>().map_err(|_| FluxgateError::ConfigSyntax {
                            file: w_tok.file,
                            line: w_tok.line,
                            msg: format!(
                                "Invalid upstream weight '{}' (weights are non-sensitive GitOps integers; do not store weights in Vault KV)",
                                w_raw
                            ),
                        })?;
                    }
                    "role" => {
                        let r_tok = cursor.expect_word("upstream role (primary|fallback)")?;
                        match r_tok.kind_word().as_str() {
                            "primary" => role = HybridUpstreamRole::Primary,
                            "fallback" => role = HybridUpstreamRole::Fallback,
                            other => {
                                return Err(FluxgateError::ConfigSyntax {
                                    file: r_tok.file,
                                    line: r_tok.line,
                                    msg: format!(
                                        "Invalid upstream role '{}', expected 'primary' or 'fallback'",
                                        other
                                    ),
                                });
                            }
                        }
                    }
                    "rewrite_host" => {
                        let h = cursor.expect_word("rewrite_host hostname")?.kind_word();
                        rewrite_host = Some(h.clone());
                        if let UpstreamTarget::Https {
                            rewrite_host: ref mut rh,
                            ..
                        } = target
                        {
                            *rh = Some(h);
                        }
                    }
                    "sni" => {
                        let sni_val = cursor.expect_word("TLS SNI hostname")?.kind_word();
                        if let UpstreamTarget::Https { ref mut sni, .. } = target {
                            *sni = sni_val;
                        } else {
                            return Err(FluxgateError::ConfigSyntax {
                                file: u_tok.file,
                                line: u_tok.line,
                                msg: "'sni' is only valid for https:// upstreams".to_string(),
                            });
                        }
                    }
                    "connect_timeout" => {
                        let d_tok = cursor.expect_word("connect_timeout (e.g. 800ms, 2s)")?;
                        connect_timeout_ms = parse_duration_millis(&d_tok)?;
                    }
                    "read_timeout" | "timeout" => {
                        let d_tok = cursor.expect_word("read_timeout (e.g. 2000ms, 15s)")?;
                        read_timeout_ms = parse_duration_millis(&d_tok)?;
                    }
                    "daily_budget" => {
                        let b_tok = cursor.expect_word("daily_budget request count")?;
                        let raw = b_tok.kind_word();
                        let val = raw
                            .parse::<u64>()
                            .map_err(|_| FluxgateError::ConfigSyntax {
                                file: b_tok.file,
                                line: b_tok.line,
                                msg: format!("Invalid daily_budget '{}'", raw),
                            })?;
                        daily_budget = Some(val);
                    }
                    "fallback_on_status" => {
                        while let Some(sk) = cursor.peek_kind() {
                            if *sk == TokenKind::Newline || *sk == TokenKind::CloseBrace {
                                break;
                            }
                            if let TokenKind::Word(code_str) = sk {
                                let code = code_str.parse::<u16>().map_err(|_| {
                                    let bad = cursor.current().unwrap();
                                    FluxgateError::ConfigSyntax {
                                        file: bad.file.clone(),
                                        line: bad.line,
                                        msg: format!(
                                            "Invalid HTTP status code '{}' in fallback_on_status",
                                            code_str
                                        ),
                                    }
                                })?;
                                fallback_on_status.push(code);
                                cursor.next();
                            } else {
                                break;
                            }
                        }
                    }
                    "fallback_on_header" => {
                        let h_tok = cursor.expect_word("fallback_on_header (Header=Value)")?;
                        let raw = h_tok.kind_word();
                        let Some((hk, hv)) = raw.split_once('=') else {
                            return Err(FluxgateError::ConfigSyntax {
                                file: h_tok.file,
                                line: h_tok.line,
                                msg: format!(
                                    "Expected Header=Value in fallback_on_header, got '{}'",
                                    raw
                                ),
                            });
                        };
                        fallback_on_headers.push((hk.trim().to_string(), hv.trim().to_string()));
                    }
                    "header_up" => {
                        let h_name = cursor.expect_word("header_up header name")?.kind_word();
                        let h_val = cursor
                            .expect_word("header_up value or {vault.*}")?
                            .kind_word();
                        headers_up.push((h_name, parse_secret_ref(&h_val)));
                    }
                    "flush_interval" => {
                        let val = cursor.expect_word("flush_interval value")?.kind_word();
                        flush_interval = val.parse::<i32>().unwrap_or(-1);
                    }
                    "transport" => {
                        self.parse_transport_http_block(cursor, &mut transport)?;
                    }
                    "health_check" => {
                        health_check = Some(self.parse_hybrid_health_check(cursor, &u_tok)?);
                    }
                    other => {
                        return Err(FluxgateError::ConfigSyntax {
                            file: u_tok.file,
                            line: u_tok.line,
                            msg: format!("Unrecognized hybrid upstream directive '{}'", other),
                        });
                    }
                }
            }
        }

        Ok(HybridUpstreamConfig {
            name,
            target,
            weight,
            role,
            connect_timeout_ms,
            read_timeout_ms,
            daily_budget,
            fallback_on_status,
            fallback_on_headers,
            headers_up,
            flush_interval,
            transport,
            rewrite_host,
            health_check,
        })
    }

    fn parse_vault_block(&self, cursor: &mut TokenCursor, open_tok: &Token) -> Result<VaultConfig> {
        let mut addr = SecretRef::Env("VAULT_ADDR".to_string());
        let mut namespace = None;
        let mut auth = VaultAuthMode::AppRole;
        let mut ca_cert = None;
        let mut syncs = Vec::new();

        while let Some(kind) = cursor.peek_kind() {
            if *kind == TokenKind::CloseBrace {
                cursor.next();
                return Ok(VaultConfig {
                    addr,
                    namespace,
                    auth,
                    ca_cert,
                    syncs,
                });
            }
            if *kind == TokenKind::Newline {
                cursor.next();
                continue;
            }

            let sub_tok = cursor.next().unwrap();
            if !matches!(sub_tok.kind, TokenKind::Word(_)) {
                return Err(FluxgateError::ConfigSyntax {
                    file: sub_tok.file,
                    line: sub_tok.line,
                    msg: format!("Expected vault directive, found {:?}", sub_tok.kind),
                });
            }
            let sub_word = sub_tok.kind_word();
            match sub_word.as_str() {
                "addr" => {
                    let val = cursor.expect_word("vault addr")?.kind_word();
                    addr = parse_secret_ref(&val);
                }
                "namespace" => {
                    let val = cursor.expect_word("vault namespace")?.kind_word();
                    namespace = Some(parse_secret_ref(&val));
                }
                "auth" => {
                    let mode_tok = cursor.expect_word("vault auth mode (approle|token)")?;
                    match mode_tok.kind_word().to_ascii_lowercase().as_str() {
                        "approle" => auth = VaultAuthMode::AppRole,
                        "token" => auth = VaultAuthMode::Token,
                        other => {
                            return Err(FluxgateError::ConfigSyntax {
                                file: mode_tok.file,
                                line: mode_tok.line,
                                msg: format!(
                                    "Unsupported vault auth mode '{}': expected approle or token",
                                    other
                                ),
                            });
                        }
                    }
                }
                "ca_cert" => {
                    let path_tok = cursor.expect_word("vault ca_cert path")?;
                    ca_cert = Some(PathBuf::from(path_tok.kind_word()));
                }
                "sync" => {
                    let alias = cursor.expect_word("vault sync alias")?.kind_word();
                    let kv_path = cursor.expect_word("vault sync kv_path")?.kind_word();
                    let dur_tok = cursor.expect_word("vault sync interval (e.g. 5m, 30s, 1h)")?;
                    let interval_secs = parse_duration_secs(&dur_tok)?;
                    syncs.push(VaultSyncSpec {
                        alias,
                        kv_path,
                        interval_secs,
                    });
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: sub_tok.file,
                        line: sub_tok.line,
                        msg: format!("Unrecognized vault directive '{}'", other),
                    });
                }
            }
        }

        Err(FluxgateError::ConfigSyntax {
            file: open_tok.file.clone(),
            line: open_tok.line,
            msg: "Unclosed vault block, expected '}'".to_string(),
        })
    }

    fn parse_tls_block(&self, cursor: &mut TokenCursor, open_tok: &Token) -> Result<AcmeTlsConfig> {
        let mut email = String::new();
        let mut ca_url = LETSENCRYPT_PROD_DIRECTORY.to_string();
        let mut dns_provider: Option<DnsProviderConfig> = None;
        let mut renew_before_days: u64 = 30;
        let mut storage_dir = PathBuf::from(DEFAULT_ACME_STORAGE_DIR);
        let mut vault_storage_path: Option<String> = None;

        while let Some(kind) = cursor.peek_kind() {
            if *kind == TokenKind::CloseBrace {
                cursor.next();
                let dns_provider = dns_provider.ok_or_else(|| FluxgateError::ConfigSyntax {
                    file: open_tok.file.clone(),
                    line: open_tok.line,
                    msg: "tls block requires a 'dns' provider directive".to_string(),
                })?;
                return Ok(AcmeTlsConfig {
                    email,
                    ca_url,
                    dns_provider,
                    renew_before_days,
                    storage_dir,
                    vault_storage_path,
                });
            }
            if *kind == TokenKind::Newline {
                cursor.next();
                continue;
            }

            let sub_tok = cursor.next().unwrap();
            if !matches!(sub_tok.kind, TokenKind::Word(_)) {
                return Err(FluxgateError::ConfigSyntax {
                    file: sub_tok.file,
                    line: sub_tok.line,
                    msg: format!("Expected tls directive, found {:?}", sub_tok.kind),
                });
            }
            let sub_word = sub_tok.kind_word();
            match sub_word.as_str() {
                "issuer" => {
                    let kind_tok = cursor.expect_word("TLS issuer type (acme)")?;
                    let kind_word = kind_tok.kind_word();
                    if kind_word != "acme" {
                        return Err(FluxgateError::ConfigSyntax {
                            file: kind_tok.file,
                            line: kind_tok.line,
                            msg: format!("Unsupported TLS issuer '{}', expected 'acme'", kind_word),
                        });
                    }
                    cursor.expect(TokenKind::OpenBrace, "open brace '{' for issuer acme")?;
                    self.parse_issuer_acme_block(cursor, &kind_tok, &mut email, &mut ca_url)?;
                }
                "dns" => {
                    let prov_tok = cursor.expect_word("DNS provider (cloudflare|alidns)")?;
                    match prov_tok.kind_word().to_ascii_lowercase().as_str() {
                        "cloudflare" => {
                            let tok_ref = cursor
                                .expect_word("Cloudflare API token reference")?
                                .kind_word();
                            dns_provider = Some(DnsProviderConfig::Cloudflare {
                                api_token: parse_secret_ref(&tok_ref),
                            });
                        }
                        "alidns" => {
                            let ak_ref = cursor
                                .expect_word("AliDNS access_key_id reference")?
                                .kind_word();
                            let sk_ref = cursor
                                .expect_word("AliDNS access_key_secret reference")?
                                .kind_word();
                            dns_provider = Some(DnsProviderConfig::AliDns {
                                access_key_id: parse_secret_ref(&ak_ref),
                                access_key_secret: parse_secret_ref(&sk_ref),
                            });
                        }
                        other => {
                            return Err(FluxgateError::ConfigSyntax {
                                file: prov_tok.file,
                                line: prov_tok.line,
                                msg: format!(
                                    "Unsupported DNS provider '{}': expected cloudflare or alidns",
                                    other
                                ),
                            });
                        }
                    }
                }
                "renew_before" => {
                    let dur_tok = cursor.expect_word("renew_before duration (e.g. 30d, 720h)")?;
                    renew_before_days = parse_renew_before_days(&dur_tok)?;
                }
                "storage" => {
                    let backend_tok = cursor.expect_word("tls storage backend (vault)")?;
                    match backend_tok.kind_word().as_str() {
                        "vault" => {
                            let kv_path = cursor
                                .expect_word("Vault KV path for certificate storage")?
                                .kind_word();
                            vault_storage_path = Some(kv_path);
                        }
                        other => {
                            return Err(FluxgateError::ConfigSyntax {
                                file: backend_tok.file,
                                line: backend_tok.line,
                                msg: format!(
                                    "Unsupported tls storage backend '{}', expected 'vault'",
                                    other
                                ),
                            });
                        }
                    }
                }
                "storage_dir" => {
                    let dir_tok = cursor.expect_word("ACME storage_dir path")?;
                    storage_dir = PathBuf::from(dir_tok.kind_word());
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: sub_tok.file,
                        line: sub_tok.line,
                        msg: format!("Unrecognized tls directive '{}'", other),
                    });
                }
            }
        }

        Err(FluxgateError::ConfigSyntax {
            file: open_tok.file.clone(),
            line: open_tok.line,
            msg: "Unclosed tls block, expected '}'".to_string(),
        })
    }

    fn parse_issuer_acme_block(
        &self,
        cursor: &mut TokenCursor,
        open_tok: &Token,
        email: &mut String,
        ca_url: &mut String,
    ) -> Result<()> {
        while let Some(kind) = cursor.peek_kind() {
            if *kind == TokenKind::CloseBrace {
                cursor.next();
                return Ok(());
            }
            if *kind == TokenKind::Newline {
                cursor.next();
                continue;
            }

            let sub_tok = cursor.next().unwrap();
            if !matches!(sub_tok.kind, TokenKind::Word(_)) {
                return Err(FluxgateError::ConfigSyntax {
                    file: sub_tok.file,
                    line: sub_tok.line,
                    msg: format!("Expected issuer acme directive, found {:?}", sub_tok.kind),
                });
            }
            match sub_tok.kind_word().as_str() {
                "email" => {
                    *email = cursor.expect_word("ACME account email")?.kind_word();
                }
                "ca" => {
                    let ca_raw = cursor.expect_word("ACME CA directory")?.kind_word();
                    *ca_url = match ca_raw.as_str() {
                        "letsencrypt" => LETSENCRYPT_PROD_DIRECTORY.to_string(),
                        "letsencrypt-staging" => LETSENCRYPT_STAGING_DIRECTORY.to_string(),
                        custom => custom.to_string(),
                    };
                }
                other => {
                    return Err(FluxgateError::ConfigSyntax {
                        file: sub_tok.file,
                        line: sub_tok.line,
                        msg: format!("Unrecognized issuer acme directive '{}'", other),
                    });
                }
            }
        }

        Err(FluxgateError::ConfigSyntax {
            file: open_tok.file.clone(),
            line: open_tok.line,
            msg: "Unclosed issuer acme block, expected '}'".to_string(),
        })
    }
}

pub fn parse_secret_ref(s: &str) -> SecretRef {
    if let Some(inner) = s
        .strip_prefix("env(")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        return SecretRef::Env(inner.trim().to_string());
    }
    if let Some(inner) = s
        .strip_prefix("{env.")
        .and_then(|rest| rest.strip_suffix('}'))
    {
        return SecretRef::Env(inner.trim().to_string());
    }
    if let Some(inner) = s
        .strip_prefix("{vault.")
        .and_then(|rest| rest.strip_suffix('}'))
    {
        return if let Some((alias, key)) = inner.split_once('.') {
            SecretRef::Vault {
                alias: alias.to_string(),
                key: key.to_string(),
            }
        } else {
            SecretRef::Vault {
                alias: inner.to_string(),
                key: String::new(),
            }
        };
    }
    SecretRef::Literal(s.to_string())
}

fn parse_byte_size_u32(tok: &Token) -> Result<u32> {
    let raw = tok.kind_word();
    let lower = raw.to_ascii_lowercase();
    let (num_str, mult): (&str, u64) = if let Some(n) = lower.strip_suffix("mib") {
        (n, 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix("mb") {
        (n, 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix('m') {
        (n, 1024 * 1024)
    } else if let Some(n) = lower.strip_suffix("kib") {
        (n, 1024)
    } else if let Some(n) = lower.strip_suffix("kb") {
        (n, 1024)
    } else if let Some(n) = lower.strip_suffix('k') {
        (n, 1024)
    } else if let Some(n) = lower.strip_suffix('b') {
        (n, 1)
    } else {
        (lower.as_str(), 1)
    };

    let val = num_str
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult))
        .and_then(|n| u32::try_from(n).ok());
    val.ok_or_else(|| FluxgateError::ConfigSyntax {
        file: tok.file.clone(),
        line: tok.line,
        msg: format!(
            "Invalid byte size '{}' (expected e.g. 4194304, 4MiB, 16m)",
            raw
        ),
    })
}

fn parse_upstream_target(
    upstream_str: &str,
    tok: &Token,
    transport: &mut TransportConfig,
) -> Result<UpstreamTarget> {
    if let Some(rest) = upstream_str.strip_prefix("unix+h2c/") {
        let abs = format!("/{}", rest.trim_start_matches('/'));
        transport.h2c = true;
        transport.versions = vec!["h2c".to_string(), "2".to_string()];
        return Ok(UpstreamTarget::Uds(PathBuf::from(abs)));
    }
    if let Some(rest) = upstream_str.strip_prefix("unix/") {
        let abs = format!("/{}", rest.trim_start_matches('/'));
        return Ok(UpstreamTarget::Uds(PathBuf::from(abs)));
    }
    if let Some(rest) = upstream_str.strip_prefix("unix:") {
        return Ok(UpstreamTarget::Uds(PathBuf::from(rest)));
    }
    if upstream_str.starts_with("https://") || upstream_str.starts_with("http://") {
        let parsed = url::Url::parse(upstream_str).map_err(|e| FluxgateError::ConfigSyntax {
            file: tok.file.clone(),
            line: tok.line,
            msg: format!("Invalid upstream URL '{}': {}", upstream_str, e),
        })?;
        let host = parsed
            .host_str()
            .ok_or_else(|| FluxgateError::ConfigSyntax {
                file: tok.file.clone(),
                line: tok.line,
                msg: format!("Upstream URL '{}' missing host", upstream_str),
            })?;
        if parsed.path() != "/" && !parsed.path().is_empty() {
            return Err(FluxgateError::ConfigSyntax {
                file: tok.file.clone(),
                line: tok.line,
                msg: format!(
                    "Upstream URL '{}' must not include a path ('{}'); use rewrite instead",
                    upstream_str,
                    parsed.path()
                ),
            });
        }
        let port = parsed.port_or_known_default().unwrap_or(80);
        let addr = if host.starts_with('[') {
            format!("{}:{}", host, port)
        } else if host.contains(':') {
            format!("[{}]:{}", host, port)
        } else {
            format!("{}:{}", host, port)
        };
        return if parsed.scheme() == "https" {
            let clean_host = host.trim_matches(|c| c == '[' || c == ']').to_string();
            Ok(UpstreamTarget::Https {
                addr,
                sni: clean_host.clone(),
                rewrite_host: Some(clean_host),
            })
        } else {
            Ok(UpstreamTarget::Tcp(addr))
        };
    }

    Ok(UpstreamTarget::Tcp(upstream_str.to_string()))
}

fn parse_sticky_key(tok: &Token) -> Result<StickyKeySpec> {
    let raw = tok.kind_word();
    if raw == "client_ip" {
        return Ok(StickyKeySpec::ClientIp);
    }
    if raw == "path" {
        return Ok(StickyKeySpec::Path);
    }
    if let Some(inner) = raw
        .strip_prefix("header(")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        let h = inner.trim();
        if h.is_empty() {
            return Err(FluxgateError::ConfigSyntax {
                file: tok.file.clone(),
                line: tok.line,
                msg: "header(...) sticky_key requires a non-empty header name".to_string(),
            });
        }
        return Ok(StickyKeySpec::Header(h.to_string()));
    }
    if let Some(inner) = raw
        .strip_prefix("cookie(")
        .and_then(|rest| rest.strip_suffix(')'))
    {
        let c = inner.trim();
        if c.is_empty() {
            return Err(FluxgateError::ConfigSyntax {
                file: tok.file.clone(),
                line: tok.line,
                msg: "cookie(...) sticky_key requires a non-empty cookie name".to_string(),
            });
        }
        return Ok(StickyKeySpec::Cookie(c.to_string()));
    }
    Err(FluxgateError::ConfigSyntax {
        file: tok.file.clone(),
        line: tok.line,
        msg: format!(
            "Invalid sticky_key '{}': expected header(<Name>), cookie(<Name>), client_ip, or path",
            raw
        ),
    })
}

fn parse_duration_millis(tok: &Token) -> Result<u64> {
    let raw = tok.kind_word();
    let (num_str, mult) = if let Some(n) = raw.strip_suffix("ms") {
        (n, 1u64)
    } else if let Some(n) = raw.strip_suffix('s') {
        (n, 1000u64)
    } else if let Some(n) = raw.strip_suffix('m') {
        (n, 60_000u64)
    } else if let Some(n) = raw.strip_suffix('h') {
        (n, 3_600_000u64)
    } else {
        (raw.as_str(), 1000u64)
    };

    let val = num_str
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult));
    val.ok_or_else(|| FluxgateError::ConfigSyntax {
        file: tok.file.clone(),
        line: tok.line,
        msg: format!("Invalid duration '{}' (expected e.g. 800ms, 2s, 1m)", raw),
    })
}

fn parse_bool_word(tok: &Token) -> Result<bool> {
    let raw = tok.kind_word();
    match raw.to_ascii_lowercase().as_str() {
        "true" | "on" | "1" | "yes" => Ok(true),
        "false" | "off" | "0" | "no" => Ok(false),
        _ => Err(FluxgateError::ConfigSyntax {
            file: tok.file.clone(),
            line: tok.line,
            msg: format!(
                "Invalid boolean value '{}', expected true|false|on|off",
                raw
            ),
        }),
    }
}

fn parse_duration_secs(tok: &Token) -> Result<u64> {
    let raw = tok.kind_word();
    let (num_str, mult) = if let Some(n) = raw.strip_suffix('s') {
        (n, 1u64)
    } else if let Some(n) = raw.strip_suffix('m') {
        (n, 60u64)
    } else if let Some(n) = raw.strip_suffix('h') {
        (n, 3600u64)
    } else {
        (raw.as_str(), 1u64)
    };

    let val = num_str
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mult));
    val.ok_or_else(|| FluxgateError::ConfigSyntax {
        file: tok.file.clone(),
        line: tok.line,
        msg: format!("Invalid duration '{}' (expected e.g. 30s, 5m, 1h)", raw),
    })
}

fn parse_renew_before_days(tok: &Token) -> Result<u64> {
    let raw = tok.kind_word();
    if let Some(n) = raw.strip_suffix('d') {
        if let Ok(days) = n.parse::<u64>() {
            return Ok(days);
        }
    } else if let Some(n) = raw.strip_suffix('h') {
        if let Ok(hours) = n.parse::<u64>() {
            return Ok(if hours == 0 {
                0
            } else {
                hours.saturating_add(23) / 24
            });
        }
    }
    Err(FluxgateError::ConfigSyntax {
        file: tok.file.clone(),
        line: tok.line,
        msg: format!(
            "Invalid renew_before duration '{}' (expected <N>d or <N>h)",
            raw
        ),
    })
}

pub struct TokenCursor {
    tokens: Vec<Token>,
    index: usize,
}

impl TokenCursor {
    pub fn new(tokens: Vec<Token>) -> Self {
        Self { tokens, index: 0 }
    }

    pub fn current(&self) -> Option<&Token> {
        self.tokens.get(self.index)
    }

    pub fn peek_kind(&self) -> Option<&TokenKind> {
        self.tokens.get(self.index).map(|t| &t.kind)
    }

    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Option<Token> {
        if self.index < self.tokens.len() {
            let tok = self.tokens[self.index].clone();
            self.index += 1;
            Some(tok)
        } else {
            None
        }
    }

    pub fn is_eof(&self) -> bool {
        self.index >= self.tokens.len()
    }

    pub fn skip_newlines(&mut self) {
        while let Some(TokenKind::Newline) = self.peek_kind() {
            self.index += 1;
        }
    }

    pub fn expect(&mut self, expected: TokenKind, desc: &str) -> Result<Token> {
        self.skip_newlines();
        if let Some(tok) = self.next() {
            if tok.kind == expected {
                return Ok(tok);
            }
            return Err(FluxgateError::ConfigSyntax {
                file: tok.file,
                line: tok.line,
                msg: format!("Expected {}, found {:?}", desc, tok.kind),
            });
        }
        Err(FluxgateError::ConfigSyntax {
            file: PathBuf::from("config"),
            line: 0,
            msg: format!("Unexpected EOF, expected {}", desc),
        })
    }

    pub fn expect_word(&mut self, desc: &str) -> Result<Token> {
        self.skip_newlines();
        if let Some(tok) = self.next() {
            if matches!(tok.kind, TokenKind::Word(_)) {
                return Ok(tok);
            }
            return Err(FluxgateError::ConfigSyntax {
                file: tok.file,
                line: tok.line,
                msg: format!("Expected {}, found {:?}", desc, tok.kind),
            });
        }
        Err(FluxgateError::ConfigSyntax {
            file: PathBuf::from("config"),
            line: 0,
            msg: format!("Unexpected EOF, expected {}", desc),
        })
    }
}

impl Token {
    pub fn kind_word(&self) -> String {
        match &self.kind {
            TokenKind::Word(w) => w.clone(),
            _ => String::new(),
        }
    }
}
