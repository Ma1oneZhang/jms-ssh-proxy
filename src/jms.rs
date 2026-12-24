use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::{Hmac, Mac};
use reqwest::header::{ACCEPT, AUTHORIZATION, DATE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method, Proxy};
use serde_json::{Value, json};
use sha2::Sha256;
use tokio::sync::RwLock;
use tracing::debug;
use url::Url;

use crate::config::{AuthConfig, Config};

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct AssetRecord {
    pub asset_id: String,
    pub name: String,
    pub address: String,
    pub accounts: Vec<AccountInfo>,
    fetched_at: Instant,
}

#[derive(Debug, Clone)]
pub struct AccountInfo {
    pub username: String,
    pub alias: String,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct ConnectionToken {
    pub id: String,
    pub value: String,
    pub asset_id: String,
    pub account: String,
}

#[derive(Clone)]
pub struct JumpServerClient {
    cfg: Arc<Config>,
    http: Client,
    asset_cache: Arc<RwLock<HashMap<String, AssetRecord>>>,
}

impl JumpServerClient {
    pub fn new(cfg: Arc<Config>) -> Result<Self> {
        let mut builder = Client::builder()
            .timeout(cfg.connect_timeout)
            .danger_accept_invalid_certs(!cfg.verify_ssl);

        if let Some(proxy_url) = &cfg.socks_proxy {
            let proxy = Proxy::all(proxy_url)
                .with_context(|| format!("invalid JMS_SOCKS_PROXY {proxy_url:?}"))?;
            builder = builder.proxy(proxy);
        } else {
            builder = builder.no_proxy();
        }

        let http = builder.build().context("failed to build HTTP client")?;
        Ok(Self {
            cfg,
            http,
            asset_cache: Arc::new(RwLock::new(HashMap::new())),
        })
    }

    fn build_auth_headers(&self, method: &Method, path_and_query: &str) -> Result<HeaderMap> {
        let date_str = httpdate::fmt_http_date(SystemTime::now());
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(DATE, HeaderValue::from_str(&date_str)?);

        if !self.cfg.org_id.is_empty() {
            headers.insert(
                HeaderName::from_static("x-jms-org"),
                HeaderValue::from_str(&self.cfg.org_id)?,
            );
        }

        let auth_val = match &self.cfg.auth {
            AuthConfig::AccessKey { id, secret } => {
                let signing_string = format!(
                    "(request-target): {} {}\naccept: application/json\ndate: {}",
                    method.as_str().to_ascii_lowercase(),
                    path_and_query,
                    date_str
                );
                let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
                    .context("invalid HMAC key")?;
                mac.update(signing_string.as_bytes());
                let sig = BASE64.encode(mac.finalize().into_bytes());
                format!(
                    "Signature keyId=\"{id}\",algorithm=\"hmac-sha256\",headers=\"(request-target) accept date\",signature=\"{sig}\""
                )
            }
            AuthConfig::PrivateToken(tok) => format!("Token {tok}"),
            AuthConfig::BearerToken(tok) => format!("Bearer {tok}"),
            AuthConfig::None => {
                bail!(
                    "No JumpServer API credentials configured. Set JMS_ACCESS_KEY_ID + JMS_ACCESS_KEY_SECRET, or JMS_PRIVATE_TOKEN, or JMS_BEARER_TOKEN in ~/.jms.env"
                );
            }
        };

        headers.insert(AUTHORIZATION, HeaderValue::from_str(&auth_val)?);
        Ok(headers)
    }

    async fn request_json(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: Option<Value>,
    ) -> Result<Value> {
        let mut url = Url::parse(&format!("{}{}", self.cfg.base_url, path))
            .with_context(|| format!("invalid JumpServer URL path {path}"))?;
        if !query.is_empty() {
            let mut pairs = url.query_pairs_mut();
            for (k, v) in query {
                pairs.append_pair(k, v);
            }
        }

        let path_and_query = match url.query() {
            Some(q) => format!("{}?{}", url.path(), q),
            None => url.path().to_string(),
        };

        let headers = self.build_auth_headers(&method, &path_and_query)?;
        let mut req = self.http.request(method.clone(), url).headers(headers);
        if let Some(json_body) = body {
            req = req.json(&json_body);
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("HTTP request failed: {method} {path_and_query}"))?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();

        if !status.is_success() {
            let preview: String = text.trim().chars().take(400).collect();
            bail!("JumpServer API {method} {path_and_query} -> HTTP {status}: {preview}");
        }
        if status.as_u16() == 204 || text.trim().is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_str(&text)
            .with_context(|| format!("invalid JSON from {method} {path_and_query}"))
    }

    pub async fn profile(&self) -> Result<Value> {
        self.request_json(Method::GET, "/api/v1/users/profile/", &[], None)
            .await
    }

    pub async fn list_assets(&self, search: &str, limit: usize) -> Result<Vec<Value>> {
        let limit_s = limit.to_string();
        let mut query = vec![("limit", limit_s.as_str())];
        if !search.is_empty() {
            query.push(("search", search));
        }
        let val = self
            .request_json(Method::GET, "/api/v1/perms/users/self/assets/", &query, None)
            .await?;
        if let Some(arr) = val.get("results").and_then(Value::as_array) {
            return Ok(arr.clone());
        }
        if let Some(arr) = val.as_array() {
            return Ok(arr.clone());
        }
        Ok(Vec::new())
    }

    pub async fn resolve_asset(&self, target: &str) -> Result<AssetRecord> {
        {
            let cache = self.asset_cache.read().await;
            if let Some(rec) = cache.get(target)
                && rec.fetched_at.elapsed() < self.cfg.asset_cache_ttl
            {
                return Ok(rec.clone());
            }
        }

        let assets = self.list_assets(target, 50).await?;
        let pick = assets
            .iter()
            .find(|a| {
                a.get("address").and_then(Value::as_str) == Some(target)
                    || a.get("ip").and_then(Value::as_str) == Some(target)
            })
            .or_else(|| {
                assets.iter().find(|a| {
                    a.get("id").and_then(Value::as_str) == Some(target)
                        || a.get("name").and_then(Value::as_str) == Some(target)
                })
            })
            .or_else(|| if assets.len() == 1 { assets.first() } else { None })
            .ok_or_else(|| {
                anyhow!(
                    "Asset {target:?} not found in permitted JumpServer assets (candidates={})",
                    assets.len()
                )
            })?;

        let asset_id = pick
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| anyhow!("asset JSON missing id"))?
            .to_string();
        let name = pick
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let address = pick
            .get("address")
            .or_else(|| pick.get("ip"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let mut accounts = Vec::new();
        let detail_path = format!("/api/v1/perms/users/self/assets/{asset_id}/");
        match self
            .request_json(Method::GET, &detail_path, &[], None)
            .await
        {
            Ok(detail) => {
                if let Some(arr) = detail
                    .get("permed_accounts")
                    .or_else(|| detail.get("accounts"))
                    .and_then(Value::as_array)
                {
                    for acc in arr {
                        accounts.push(AccountInfo {
                            username: acc
                                .get("username")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            alias: acc
                                .get("alias")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                            name: acc
                                .get("name")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .to_string(),
                        });
                    }
                }
            }
            Err(e) => {
                debug!("failed to fetch asset detail for {asset_id}: {e}");
            }
        }

        let rec = AssetRecord {
            asset_id,
            name,
            address,
            accounts,
            fetched_at: Instant::now(),
        };
        self.asset_cache
            .write()
            .await
            .insert(target.to_string(), rec.clone());
        Ok(rec)
    }

    fn account_candidates(asset: &AssetRecord, requested: &str) -> Vec<String> {
        let mut out = Vec::new();
        for acc in &asset.accounts {
            if requested == acc.username || requested == acc.alias || requested == acc.name {
                for cand in [&acc.alias, &acc.username] {
                    if !cand.is_empty() && !out.iter().any(|x| x == cand) {
                        out.push(cand.clone());
                    }
                }
            }
        }
        if !out.iter().any(|x| x == requested) {
            out.push(requested.to_string());
        }
        out
    }

    pub async fn create_connection_token(
        &self,
        target: &str,
        account: &str,
        protocol: &str,
    ) -> Result<ConnectionToken> {
        let asset = self.resolve_asset(target).await?;
        let acc_candidates = Self::account_candidates(&asset, account);
        let methods: &[Option<&str>] = if protocol == "ssh" {
            &[Some("ssh_client"), Some("ssh"), None]
        } else {
            &[Some("sftp"), None]
        };

        let mut last_err = None;
        for acc_val in acc_candidates {
            for &connect_method in methods {
                let mut payload = json!({
                    "asset": asset.asset_id,
                    "account": acc_val,
                    "protocol": protocol,
                });
                if let Some(cm) = connect_method {
                    payload["connect_method"] = Value::String(cm.to_string());
                }

                match self
                    .request_json(
                        Method::POST,
                        "/api/v1/authentication/connection-token/",
                        &[],
                        Some(payload),
                    )
                    .await
                {
                    Ok(data) => {
                        let id = data
                            .get("id")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let value = data
                            .get("value")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if id.is_empty() || value.is_empty() {
                            bail!("connection-token response missing id/value");
                        }
                        return Ok(ConnectionToken {
                            id,
                            value,
                            asset_id: asset.asset_id,
                            account: acc_val,
                        });
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        if msg.contains("HTTP 401") || msg.contains("HTTP 403") {
                            return Err(e);
                        }
                        last_err = Some(e);
                    }
                }
            }
        }

        Err(last_err.unwrap_or_else(|| {
            anyhow!("failed to create connection token for {account}@{target}")
        }))
    }

    pub async fn expire_connection_token(&self, token_id: &str) {
        let path = format!("/api/v1/authentication/connection-token/{token_id}/expire/");
        if let Err(e) = self.request_json(Method::PATCH, &path, &[], None).await {
            debug!("best-effort token expire failed for {token_id}: {e}");
        }
    }
}
