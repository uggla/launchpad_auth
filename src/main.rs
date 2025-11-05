use axum::{
    Router,
    extract::{Query, State},
    http::{StatusCode, Uri},
    response::{IntoResponse, Redirect},
    routing::get,
};
use axum_extra::extract::Host;
use serde::Deserialize;
use std::{collections::HashMap, net::SocketAddr};
use tower_cookies::{Cookie, CookieManagerLayer, Cookies, cookie::SameSite};
use uuid::Uuid;

fn short_launchpad_identity(url: &str) -> String {
    url.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or(url)
        .to_string()
}

#[derive(Clone)]
struct AppState {
    // base URL de votre appli (adapter si reverse proxy)
    base_url: String,       // ex: "http://localhost:3000"
    base_authority: String, // ex: "localhost:3000"
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt().with_env_filter("info").init();

    let base_url = std::env::var("BASE_URL").unwrap_or_else(|_| "http://localhost:3000".into());
    let base_uri: Uri = base_url
        .parse()
        .expect("BASE_URL must be an absolute URI, e.g. http://localhost:3000");
    let authority = base_uri
        .authority()
        .expect("BASE_URL must include a host")
        .to_string();

    let state = AppState {
        base_url,
        base_authority: authority,
    };

    let app = Router::new()
        .route("/", get(home))
        .route("/login", get(login))
        .route("/openid/callback", get(openid_callback))
        .with_state(state)
        .layer(CookieManagerLayer::new());

    let addr: SocketAddr = "0.0.0.0:3000".parse().unwrap();
    let listener = tokio::net::TcpListener::bind(addr).await.unwrap();
    tracing::info!("listening on http://{}", listener.local_addr().unwrap());
    axum::serve(listener, app).await.unwrap();
}

async fn home(cookies: Cookies) -> impl IntoResponse {
    if let Some(c) = cookies.get("lp_user") {
        let user = c.value().to_string();
        let identity = cookies
            .get("lp_user_identity")
            .map(|c| c.value().to_string())
            .unwrap_or_else(|| user.clone());
        let short_id = short_launchpad_identity(&identity);
        return format!(
            "✅ Connecté via Launchpad: {}\nOpenID: {}\nShort ID: {}\n\n(En production, établissez une session serveur)",
            user, identity, short_id
        );
    }
    "Bonjour ! Visitez /login pour vous connecter via Launchpad OpenID.".to_string()
}

async fn login(
    State(state): State<AppState>,
    Host(host): Host,
    cookies: Cookies,
) -> impl IntoResponse {
    if host != state.base_authority {
        let canonical = format!("{}/login", state.base_url.trim_end_matches('/'));
        return Redirect::temporary(&canonical);
    }

    // Anti-CSRF simple : un nonce stocké en cookie et renvoyé via return_to
    let csrf = Uuid::new_v4().to_string();
    let mut csrf_cookie = Cookie::new("csrf", csrf.clone());
    csrf_cookie.set_path("/");
    csrf_cookie.set_http_only(true);
    csrf_cookie.set_same_site(Some(SameSite::Lax));
    cookies.add(csrf_cookie);

    // OpenID 2.0 params (directed identity)
    let provider = "https://login.launchpad.net/+openid";
    let ns = "http://specs.openid.net/auth/2.0";
    let identifier_select = "http://specs.openid.net/auth/2.0/identifier_select";

    let return_to = format!(
        "{}/openid/callback?csrf={}",
        state.base_url,
        urlencoding::encode(&csrf)
    );
    let realm = &state.base_url; // en prod, mettez votre domaine racine (schéma + host + port)

    let mut params: Vec<(&str, String)> = vec![
        ("openid.ns", ns.to_string()),
        ("openid.mode", "checkid_setup".to_string()),
        ("openid.claimed_id", identifier_select.to_string()),
        ("openid.identity", identifier_select.to_string()),
        ("openid.return_to", return_to),
        ("openid.realm", realm.to_string()),
    ];
    params.extend([
        (
            "openid.ns.sreg",
            "http://openid.net/extensions/sreg/1.1".to_string(),
        ),
        (
            "openid.sreg.optional",
            "nickname,email,fullname".to_string(),
        ),
    ]);

    // Construire l’URL de redirection
    let query = serde_urlencoded::to_string(&params).unwrap();
    let redirect_url = format!("{}?{}", provider, query);
    Redirect::to(&redirect_url)
}

#[derive(Deserialize, Debug)]
struct CallbackParams {
    #[serde(flatten)]
    rest: HashMap<String, String>,
    csrf: Option<String>,
}

async fn openid_callback(
    State(_state): State<AppState>,
    cookies: Cookies,
    Query(cb): Query<CallbackParams>,
) -> impl IntoResponse {
    // 1) Vérif rapide du CSRF
    let expected_csrf = cookies.get("csrf").map(|c| c.value().to_string());
    if expected_csrf.is_none() || cb.csrf != expected_csrf {
        return (StatusCode::BAD_REQUEST, "CSRF mismatch").into_response();
    }

    // 2) Vérifier la réponse avec openid.mode=check_authentication
    //    On renvoie **tous** les paramètres reçus au provider, en changeant le mode.
    let mut verify_params = cb.rest.clone();
    verify_params.insert("openid.mode".into(), "check_authentication".into());

    // Le provider pour Launchpad
    let verify_endpoint = "https://login.launchpad.net/+openid";

    let client = reqwest::Client::new();
    let resp_text = match client
        .post(verify_endpoint)
        .form(&verify_params)
        .send()
        .await
        .and_then(|r| r.error_for_status())
    {
        Ok(res) => res.text().await.unwrap_or_default(),
        Err(e) => {
            let body = format!("Verification request failed: {e}");
            return (StatusCode::BAD_GATEWAY, body).into_response();
        }
    };

    // La réponse “directe” de l’OP est un texte clé=valeur. On veut `is_valid:true`
    let is_valid = resp_text.lines().any(|l| l.trim() == "is_valid:true");

    if !is_valid {
        let body = format!("OpenID assertion NOT valid.\n\nVerifier response:\n{resp_text}");
        return (StatusCode::UNAUTHORIZED, body).into_response();
    }

    // 3) Si valide, récupérer l’identité (claimed_id ou identity)
    let claimed_id = cb
        .rest
        .get("openid.claimed_id")
        .or_else(|| cb.rest.get("openid.identity"))
        .cloned()
        .unwrap_or_else(|| "<inconnu>".into());
    let nickname = cb.rest.get("openid.sreg.nickname").cloned();

    // Ici on “connecte” l’utilisateur. Pour la démo, on met en cookie.
    // En prod : créez une session côté serveur (base + session id signé).
    let mut user_cookie = Cookie::new(
        "lp_user",
        nickname.clone().unwrap_or_else(|| claimed_id.clone()),
    );
    user_cookie.set_path("/");
    user_cookie.set_http_only(true);
    user_cookie.set_same_site(Some(SameSite::Lax));
    cookies.add(user_cookie);
    let mut identity_cookie = Cookie::new("lp_user_identity", claimed_id.clone());
    identity_cookie.set_path("/");
    identity_cookie.set_http_only(true);
    identity_cookie.set_same_site(Some(SameSite::Lax));
    cookies.add(identity_cookie);

    let mut drop_csrf = Cookie::from("csrf");
    drop_csrf.set_path("/");
    cookies.remove(drop_csrf);

    let mut out = String::new();
    out.push_str("✅ Authentification validée par Launchpad.\n");
    if let Some(nickname) = nickname {
        out.push_str(&format!("Pseudo Launchpad: {nickname}\n"));
    }
    out.push_str(&format!(
        "Identité OpenID: {}\nID court: {}\n\n",
        claimed_id,
        short_launchpad_identity(&claimed_id)
    ));
    out.push_str("Visitez / pour voir l’état de session.\n");
    out.into_response()
}
