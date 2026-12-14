use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use parking_lot::{Mutex, RwLock};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::db::{Database, StoredUser};

/// 24 horas de validade por token
const JWT_EXPIRY_SECS: u64 = 86400;
/// Tentativas por usuário + endereço antes do bloqueio temporário.
const MAX_LOGIN_ATTEMPTS: u32 = 10;
/// Tentativas por endereço, somando todos os nomes de usuário.
const MAX_ATTEMPTS_PER_IP: u32 = 30;
const MAX_PASSWORD_LEN: usize = 128;
/// Valores que já apareceram em documentação: qualquer pessoa os conhece.
const PUBLISHED_PASSWORDS: &[&str] = &["Sentinel@2024", "Blackhole@2024"];
/// Janela de lockout em segundos (5 minutos)
const LOCKOUT_WINDOW_SECS: u64 = 300;

// ─── utilidades ────────────────────────────────────────────────────────────

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Carrega o segredo JWT da variável de ambiente `SENTINEL_JWT_SECRET`.
/// Se não definida ou muito curta, gera um segredo aleatório e emite um warning —
/// nesse caso todos os tokens são invalidados ao reiniciar o serviço.
fn get_jwt_secret() -> Vec<u8> {
    match std::env::var("SENTINEL_JWT_SECRET")
        .map_err(|_| ())
        .and_then(|s| if s.is_empty() { Err(()) } else { Ok(s) })
    {
        Ok(secret) if secret.starts_with("mude_para") => {
            tracing::warn!(
                "SENTINEL_JWT_SECRET ainda é o texto de exemplo. Gerando um segredo aleatório."
            );
            generate_random_secret()
        }
        Ok(secret) if secret.len() >= 32 => {
            tracing::info!("JWT secret carregado de SENTINEL_JWT_SECRET.");
            secret.into_bytes()
        }
        Ok(_) => {
            tracing::warn!(
                "SENTINEL_JWT_SECRET é muito curto (mínimo 32 caracteres). \
                 Gerando segredo aleatório — configure esta variável para persistir sessões."
            );
            generate_random_secret()
        }
        Err(_) => {
            tracing::warn!(
                "SENTINEL_JWT_SECRET não definida. Usando segredo aleatório — \
                 tokens serão invalidados ao reiniciar. Defina SENTINEL_JWT_SECRET em produção."
            );
            generate_random_secret()
        }
    }
}

fn generate_random_secret() -> Vec<u8> {
    rand::thread_rng()
        .sample_iter(rand::distributions::Standard)
        .take(64)
        .collect()
}

/// Validates password complexity:
/// - Minimum 8 characters
/// - At least one uppercase letter
/// - At least one digit
/// - At least one special character
fn validate_password(password: &str) -> Result<(), String> {
    if password.len() < 8 {
        return Err("Senha deve ter pelo menos 8 caracteres".to_string());
    }
    if password.len() > MAX_PASSWORD_LEN {
        return Err(format!(
            "Senha deve ter no máximo {MAX_PASSWORD_LEN} caracteres"
        ));
    }
    if PUBLISHED_PASSWORDS.contains(&password) {
        return Err("Esta senha é pública. Escolha outra".to_string());
    }
    if !password.chars().any(|c| c.is_uppercase()) {
        return Err("Senha deve conter pelo menos uma letra maiúscula".to_string());
    }
    if !password.chars().any(|c| c.is_ascii_digit()) {
        return Err("Senha deve conter pelo menos um número".to_string());
    }
    if !password.chars().any(|c| !c.is_alphanumeric()) {
        return Err("Senha deve conter pelo menos um caractere especial".to_string());
    }
    Ok(())
}

/// Aleatória e já dentro das regras de `validate_password`.
fn random_password() -> String {
    let body: String = rand::rngs::OsRng
        .sample_iter(rand::distributions::Alphanumeric)
        .take(20)
        .map(char::from)
        .collect();
    format!("S7-{body}")
}

fn write_private_file(path: &std::path::Path, content: &str) -> std::io::Result<()> {
    use std::io::Write;
    let _ = std::fs::remove_file(path);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(content.as_bytes())
}

fn hash_password(password: &str) -> Result<String, String> {
    use argon2::{password_hash::SaltString, Argon2, PasswordHasher};
    use rand::rngs::OsRng;

    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();

    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| format!("Failed to hash password: {}", e))
}

fn verify_password(password: &str, hash: &str) -> bool {
    use argon2::{Argon2, PasswordHash, PasswordVerifier};

    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

// ─── tipos públicos ─────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UserRole {
    Admin,
    Viewer,
}

impl UserRole {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "admin" => Some(UserRole::Admin),
            "viewer" => Some(UserRole::Viewer),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            UserRole::Admin => "admin",
            UserRole::Viewer => "viewer",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub username: String,
    pub password_hash: String,
    pub role: UserRole,
    pub created_at: i64,
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Serialize)]
pub struct LoginResponse {
    pub token: String,
    pub expires_at: u64,
    pub user: UserInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    pub username: String,
    pub role: String,
    pub created_at: i64,
}

/// Claims armazenadas dentro do JWT.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtPayload {
    pub sub: String,
    pub role: String,
    pub exp: usize,
    pub iat: usize,
    /// Torna único cada token, mesmo dois emitidos no mesmo segundo.
    #[serde(default)]
    pub jti: String,
}

// ─── rate limiting ──────────────────────────────────────────────────────────

struct LoginAttemptRecord {
    count: u32,
    window_start: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginError {
    Invalid,
    /// Refused without looking at the password.
    Limited(String),
    Internal(String),
}

impl std::fmt::Display for LoginError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid => f.write_str("Credenciais inválidas"),
            Self::Limited(e) | Self::Internal(e) => f.write_str(e),
        }
    }
}

// ─── AuthManager ────────────────────────────────────────────────────────────

pub struct AuthManager {
    users: RwLock<HashMap<String, User>>,
    /// Uma mudança de usuário por vez: quem lê, decide e grava segura esta
    /// trava, para não gravar por cima de outra mudança.
    user_changes: Mutex<()>,
    /// Mapa de tokens ativos: token → claims.
    /// Usado para implementar logout real (revogação de token).
    sessions: RwLock<HashMap<String, JwtPayload>>,
    /// Falhas de login, por "usuário@endereço" e por endereço.
    login_attempts: RwLock<HashMap<String, LoginAttemptRecord>>,
    jwt_secret: Vec<u8>,
    db: Arc<Database>,
    /// Conferido quando o usuário não existe, para o tempo de resposta não
    /// revelar quais nomes são válidos.
    dummy_hash: String,
    initial_password_file: PathBuf,
}

/// Endereço usado no limite de tentativas. Em IPv6 vale a rede /64, porque
/// um único cliente costuma controlar a faixa inteira.
pub(crate) fn attempt_source(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        v4 => v4.to_string(),
    }
}

impl AuthManager {
    /// Carrega os usuários do banco. Na primeira execução cria o `admin` com
    /// `SENTINEL_ADMIN_PASSWORD` ou, sem ela, com uma senha aleatória gravada
    /// em um arquivo que só o dono lê.
    pub fn new(db: Arc<Database>) -> Result<Self, String> {
        let initial_password_file = db
            .path()
            .parent()
            .unwrap_or(std::path::Path::new("."))
            .join("senha-inicial-admin.txt");
        let users = db
            .load_users()?
            .into_iter()
            .map(|u| {
                let user = User {
                    role: UserRole::parse(&u.role).unwrap_or(UserRole::Viewer),
                    username: u.username.clone(),
                    password_hash: u.password_hash,
                    created_at: u.created_at,
                };
                (u.username, user)
            })
            .collect::<HashMap<_, _>>();
        let first_run = users.is_empty();

        let auth = Self {
            users: RwLock::new(users),
            user_changes: Mutex::new(()),
            sessions: RwLock::new(HashMap::new()),
            login_attempts: RwLock::new(HashMap::new()),
            jwt_secret: get_jwt_secret(),
            db,
            dummy_hash: hash_password(&random_password())?,
            initial_password_file,
        };

        let reset = std::env::var("SENTINEL_ADMIN_PASSWORD_RESET").is_ok_and(|v| v == "true");
        if first_run || reset {
            auth.set_initial_admin(std::env::var("SENTINEL_ADMIN_PASSWORD").ok())?;
        }
        Ok(auth)
    }

    fn set_initial_admin(&self, configured: Option<String>) -> Result<(), String> {
        let chosen = configured.filter(|p| !p.is_empty()).and_then(|p| {
            validate_password(&p)
                .inspect_err(|e| tracing::warn!("SENTINEL_ADMIN_PASSWORD recusada: {e}"))
                .ok()
                .map(|()| p)
        });
        let password = match chosen {
            Some(p) => p,
            None => {
                let p = random_password();
                write_private_file(&self.initial_password_file, &format!("{p}\n"))
                    .map_err(|e| format!("Falha ao gravar a senha inicial: {e}"))?;
                tracing::warn!(
                    "Senha inicial do usuário admin gravada em {:?}. Entre e troque a senha.",
                    self.initial_password_file
                );
                p
            }
        };
        self.store_user(User {
            username: "admin".to_string(),
            password_hash: hash_password(&password)?,
            role: UserRole::Admin,
            created_at: now_secs() as i64,
        })
    }

    /// Grava primeiro no banco: se falhar, a memória continua igual a ele.
    fn store_user(&self, user: User) -> Result<(), String> {
        self.db.save_user(&StoredUser {
            username: user.username.clone(),
            password_hash: user.password_hash.clone(),
            role: user.role.as_str().to_string(),
            created_at: user.created_at,
        })?;
        self.users.write().insert(user.username.clone(), user);
        Ok(())
    }

    fn revoke_sessions(&self, username: &str) {
        self.sessions.write().retain(|_, p| p.sub != username);
    }

    // ── rate limiting ──────────────────────────────────────────────────────

    fn check_rate_limit(&self, key: &str, max: u32) -> Result<(), String> {
        let attempts = self.login_attempts.read();
        if let Some(entry) = attempts.get(key) {
            let age = now_secs().saturating_sub(entry.window_start);
            if age <= LOCKOUT_WINDOW_SECS && entry.count >= max {
                return Err(format!(
                    "Muitas tentativas. Tente novamente em {} segundos.",
                    LOCKOUT_WINDOW_SECS - age
                ));
            }
        }
        Ok(())
    }

    fn record_failed_attempt(&self, key: String) {
        let now = now_secs();
        let mut attempts = self.login_attempts.write();
        let entry = attempts.entry(key).or_insert(LoginAttemptRecord {
            count: 0,
            window_start: now,
        });
        if now.saturating_sub(entry.window_start) > LOCKOUT_WINDOW_SECS {
            entry.count = 0;
            entry.window_start = now;
        }
        entry.count += 1;
    }

    // ── login / logout ─────────────────────────────────────────────────────

    /// Autentica um usuário. Calcula argon2: chame por
    /// `spawn_blocking` em código assíncrono.
    pub fn login(&self, request: LoginRequest, ip: IpAddr) -> Result<LoginResponse, LoginError> {
        let source = attempt_source(ip);
        self.check_rate_limit(&source, MAX_ATTEMPTS_PER_IP)
            .map_err(LoginError::Limited)?;
        if request.username.len() > 64 || request.password.len() > MAX_PASSWORD_LEN {
            self.record_failed_attempt(source);
            return Err(LoginError::Invalid);
        }
        let key = format!("{}@{source}", request.username);
        self.check_rate_limit(&key, MAX_LOGIN_ATTEMPTS)
            .map_err(LoginError::Limited)?;

        let user = self.users.read().get(&request.username).cloned();
        let hash = user.as_ref().map_or(&self.dummy_hash, |u| &u.password_hash);
        let matches = verify_password(&request.password, hash);
        match user {
            Some(user) if matches => {
                self.login_attempts.write().remove(&key);
                self.open_session(&user)
            }
            _ => {
                self.record_failed_attempt(key);
                self.record_failed_attempt(source);
                Err(LoginError::Invalid)
            }
        }
    }

    /// Abre a sessão de quem acabou de provar a senha. A conferência leva
    /// tempo, e nesse meio a conta pode ter mudado: com a lista de sessões
    /// travada, ou a mudança já aparece aqui, ou `revoke_sessions` vem depois
    /// e derruba esta sessão também.
    fn open_session(&self, verified: &User) -> Result<LoginResponse, LoginError> {
        let mut sessions = self.sessions.write();
        let unchanged =
            self.users.read().get(&verified.username).is_some_and(|u| {
                u.password_hash == verified.password_hash && u.role == verified.role
            });
        if !unchanged {
            return Err(LoginError::Invalid);
        }
        self.issue_token(&mut sessions, verified)
            .map_err(LoginError::Internal)
    }

    /// Cria o token e o registra entre as sessões ativas.
    fn issue_token(
        &self,
        sessions: &mut HashMap<String, JwtPayload>,
        user: &User,
    ) -> Result<LoginResponse, String> {
        let role = user.role.as_str().to_string();
        let now = now_secs() as usize;
        let expiry = now + JWT_EXPIRY_SECS as usize;

        let payload = JwtPayload {
            sub: user.username.clone(),
            role: role.clone(),
            exp: expiry,
            iat: now,
            jti: format!("{:032x}", rand::random::<u128>()),
        };

        let token = encode(
            &Header::default(), // HS256
            &payload,
            &EncodingKey::from_secret(&self.jwt_secret),
        )
        .map_err(|e| format!("Falha ao gerar token: {}", e))?;

        sessions.insert(token.clone(), payload);

        Ok(LoginResponse {
            token,
            expires_at: expiry as u64,
            user: UserInfo {
                created_at: user.created_at,
                username: user.username.clone(),
                role,
            },
        })
    }

    /// Verifica um token: checa se está na lista de sessões ativas E valida
    /// assinatura + expiração via `jsonwebtoken`.
    pub fn verify_token(&self, token: &str) -> Option<JwtPayload> {
        // Verificação rápida: token precisa estar na lista de sessões ativas.
        // Isso garante que tokens revogados via logout não passem.
        if !self.sessions.read().contains_key(token) {
            return None;
        }

        let mut validation = Validation::new(Algorithm::HS256);
        validation.validate_exp = true;

        decode::<JwtPayload>(
            token,
            &DecodingKey::from_secret(&self.jwt_secret),
            &validation,
        )
        .ok()
        .map(|data| data.claims)
    }

    /// Invalida o token (logout real — o token não poderá mais ser usado).
    pub fn logout(&self, token: &str) {
        self.sessions.write().remove(token);
    }

    /// Renova um token válido sem exigir senha novamente.
    /// Revoga o token antigo e emite um novo com expiração renovada.
    pub fn renew_token(&self, token: &str) -> Option<LoginResponse> {
        let payload = self.verify_token(token)?;

        // Troca feita com a lista travada: um token revogado neste instante não
        // dá origem a outro, e o papel é sempre o atual.
        let mut sessions = self.sessions.write();
        sessions.remove(token)?;
        let user = self.users.read().get(&payload.sub).cloned()?;
        self.issue_token(&mut sessions, &user).ok()
    }

    pub fn is_admin(&self, token: &str) -> bool {
        self.verify_token(token)
            .map(|p| p.role == "admin")
            .unwrap_or(false)
    }

    /// Remove expired sessions and stale login attempt records to prevent
    /// unbounded memory growth. Should be called periodically.
    pub fn cleanup_expired(&self) {
        let now = now_secs();

        // Remove expired session tokens
        let expired_sessions = {
            let mut sessions = self.sessions.write();
            let before = sessions.len();
            sessions.retain(|_, payload| payload.exp as u64 > now);
            before - sessions.len()
        };

        // Remove stale login attempt records outside their window
        let expired_attempts = {
            let mut attempts = self.login_attempts.write();
            let before = attempts.len();
            attempts
                .retain(|_, record| now.saturating_sub(record.window_start) <= LOCKOUT_WINDOW_SECS);
            before - attempts.len()
        };

        if expired_sessions > 0 || expired_attempts > 0 {
            tracing::debug!(
                "Auth cleanup: removed {} expired sessions, {} stale login records",
                expired_sessions,
                expired_attempts
            );
        }
    }

    // ── gerenciamento de usuários ──────────────────────────────────────────

    pub fn add_user(
        &self,
        username: String,
        password: String,
        role: UserRole,
    ) -> Result<bool, String> {
        // Validate username
        if username.len() < 3 || username.len() > 32 {
            return Err("Nome de usuário deve ter entre 3 e 32 caracteres".to_string());
        }
        if !username
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '-')
        {
            return Err("Nome de usuário deve conter apenas letras, números, _ ou -".to_string());
        }
        validate_password(&password)?;

        if self.users.read().contains_key(&username) {
            return Ok(false);
        }
        let password_hash = hash_password(&password)?;
        let _change = self.user_changes.lock();
        if self.users.read().contains_key(&username) {
            return Ok(false);
        }
        self.store_user(User {
            username,
            password_hash,
            role,
            created_at: now_secs() as i64,
        })?;
        Ok(true)
    }

    pub fn list_users(&self) -> Vec<UserInfo> {
        self.users
            .read()
            .values()
            .map(|u| UserInfo {
                username: u.username.clone(),
                role: u.role.as_str().to_string(),
                created_at: u.created_at,
            })
            .collect()
    }

    /// Confere a senha atual antes de uma troca, com o mesmo limite de
    /// tentativas do login: uma sessão esquecida aberta não serve para
    /// descobrir a senha.
    pub fn confirm_password(&self, username: &str, password: &str) -> Result<(), String> {
        let key = format!("confirm:{username}");
        self.check_rate_limit(&key, MAX_LOGIN_ATTEMPTS)?;
        let hash = self
            .users
            .read()
            .get(username)
            .map(|u| u.password_hash.clone());
        if password.len() <= MAX_PASSWORD_LEN && hash.is_some_and(|h| verify_password(password, &h))
        {
            self.login_attempts.write().remove(&key);
            return Ok(());
        }
        self.record_failed_attempt(key);
        Err("Senha atual incorreta".to_string())
    }

    /// Troca a senha e encerra todas as sessões abertas do usuário.
    pub fn change_password(&self, username: &str, new_password: &str) -> Result<bool, String> {
        validate_password(new_password)?;
        if !self.users.read().contains_key(username) {
            return Ok(false);
        }
        let password_hash = hash_password(new_password)?;
        // O cálculo demora: só agora se lê o usuário, que pode ter mudado de
        // papel ou sido removido nesse meio.
        let _change = self.user_changes.lock();
        let Some(mut user) = self.users.read().get(username).cloned() else {
            return Ok(false);
        };
        user.password_hash = password_hash;
        self.store_user(user)?;
        self.revoke_sessions(username);
        if username == "admin" {
            let _ = std::fs::remove_file(&self.initial_password_file);
        }
        Ok(true)
    }

    fn is_last_admin(&self, username: &str) -> bool {
        let users = self.users.read();
        users
            .get(username)
            .is_some_and(|u| u.role == UserRole::Admin)
            && users.values().filter(|u| u.role == UserRole::Admin).count() <= 1
    }

    /// Muda o papel do usuário e encerra as sessões dele.
    pub fn set_role(&self, username: &str, role: UserRole) -> Result<bool, String> {
        let _change = self.user_changes.lock();
        let Some(mut user) = self.users.read().get(username).cloned() else {
            return Ok(false);
        };
        if role != UserRole::Admin && self.is_last_admin(username) {
            return Err("Não é possível rebaixar o último administrador".to_string());
        }
        user.role = role;
        self.store_user(user)?;
        self.revoke_sessions(username);
        Ok(true)
    }

    pub fn delete_user(&self, username: &str) -> Result<bool, String> {
        let _change = self.user_changes.lock();
        if !self.users.read().contains_key(username) {
            return Ok(false);
        }
        if self.is_last_admin(username) {
            return Err("Não é possível remover o último administrador".to_string());
        }
        self.db.delete_stored_user(username)?;
        self.users.write().remove(username);
        self.revoke_sessions(username);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IP: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1));
    const PASSWORD: &str = "Correct#Horse9";

    fn auth() -> (AuthManager, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::new(&dir.path().join("t.db")).unwrap());
        let auth = AuthManager::new(db).unwrap();
        auth.change_password("admin", PASSWORD).unwrap();
        (auth, dir)
    }

    fn login(auth: &AuthManager, user: &str, password: &str) -> Result<LoginResponse, LoginError> {
        auth.login(
            LoginRequest {
                username: user.into(),
                password: password.into(),
            },
            IP,
        )
    }

    #[test]
    fn published_password_is_replaced_on_first_run() {
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Database::new(&dir.path().join("t.db")).unwrap());
        let auth = AuthManager::new(db).unwrap();
        auth.set_initial_admin(Some("Sentinel@2024".into()))
            .unwrap();
        assert!(login(&auth, "admin", "Sentinel@2024").is_err());
        let file = dir.path().join("senha-inicial-admin.txt");
        let password = std::fs::read_to_string(&file).unwrap();
        assert!(login(&auth, "admin", password.trim()).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn users_survive_restart() {
        let (first, _d) = auth();
        first
            .add_user("maria".into(), "Another#Pass9".into(), UserRole::Viewer)
            .unwrap();
        let second = AuthManager::new(first.db.clone()).unwrap();
        assert!(login(&second, "admin", PASSWORD).is_ok());
        assert_eq!(second.list_users().len(), 2);
    }

    #[test]
    fn password_and_role_changes_end_sessions() {
        let (auth, _d) = auth();
        auth.add_user("maria".into(), "Another#Pass9".into(), UserRole::Admin)
            .unwrap();
        let token = login(&auth, "maria", "Another#Pass9").unwrap().token;
        assert!(auth.verify_token(&token).is_some());
        auth.set_role("maria", UserRole::Viewer).unwrap();
        assert!(auth.verify_token(&token).is_none());
        let token = login(&auth, "maria", "Another#Pass9").unwrap().token;
        auth.change_password("maria", "Yet#Another7").unwrap();
        assert!(auth.verify_token(&token).is_none());
    }

    /// The account changes while the password is still being checked.
    #[test]
    fn a_sign_in_under_way_does_not_survive_a_change() {
        let (auth, _d) = auth();
        auth.add_user("maria".into(), "Another#Pass9".into(), UserRole::Admin)
            .unwrap();
        let current = || auth.users.read().get("maria").cloned().unwrap();

        let verified = current();
        auth.set_role("maria", UserRole::Viewer).unwrap();
        assert!(auth.open_session(&verified).is_err());

        let verified = current();
        auth.change_password("maria", "Yet#Another7").unwrap();
        assert!(auth.open_session(&verified).is_err());

        let verified = current();
        auth.delete_user("maria").unwrap();
        assert!(auth.open_session(&verified).is_err());
        assert!(auth.sessions.read().is_empty());
    }

    /// Real threads: someone signs in and renews without pause while the
    /// password is changed. Nothing they obtained may remain valid.
    #[test]
    fn changing_the_password_evicts_whoever_keeps_signing_in() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let (auth, _d) = auth();
        let stop = AtomicBool::new(false);
        let tokens = parking_lot::Mutex::new(Vec::new());
        std::thread::scope(|s| {
            for _ in 0..3 {
                s.spawn(|| {
                    while !stop.load(Ordering::Relaxed) {
                        let Ok(r) = login(&auth, "admin", PASSWORD) else {
                            continue;
                        };
                        let renewed = auth.renew_token(&r.token).map(|r| r.token);
                        tokens
                            .lock()
                            .extend([Some(r.token), renewed].into_iter().flatten());
                    }
                });
            }
            while tokens.lock().len() < 4 {
                std::thread::yield_now();
            }
            auth.change_password("admin", "Yet#Another7").unwrap();
            // Long enough for the sign-ins under way to finish.
            std::thread::sleep(std::time::Duration::from_millis(500));
            stop.store(true, Ordering::Relaxed);
        });
        assert!(tokens.lock().iter().all(|t| auth.verify_token(t).is_none()));
    }

    #[test]
    fn guessing_the_current_password_is_limited() {
        let (auth, _d) = auth();
        for _ in 0..MAX_LOGIN_ATTEMPTS {
            assert!(auth.confirm_password("admin", "wrong").is_err());
        }
        assert!(auth.confirm_password("admin", PASSWORD).is_err());
        // Signing in has its own count.
        assert!(login(&auth, "admin", PASSWORD).is_ok());
    }

    #[test]
    fn last_admin_is_kept() {
        let (auth, _d) = auth();
        assert!(auth.delete_user("admin").is_err());
        assert!(auth.set_role("admin", UserRole::Viewer).is_err());
    }

    #[test]
    fn lockout_is_per_address() {
        let (auth, _d) = auth();
        for _ in 0..MAX_LOGIN_ATTEMPTS {
            assert!(login(&auth, "admin", "wrong").is_err());
        }
        assert!(matches!(
            login(&auth, "admin", PASSWORD),
            Err(LoginError::Limited(_))
        ));
        // The real administrator, elsewhere, is not locked out.
        let request = LoginRequest {
            username: "admin".into(),
            password: PASSWORD.into(),
        };
        assert!(auth.login(request, "198.51.100.1".parse().unwrap()).is_ok());
    }
}
