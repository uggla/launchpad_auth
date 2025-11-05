use axum::{
    Router,
    extract::{Query, State},
    http::{StatusCode, Uri},
    response::{Html, IntoResponse, Redirect},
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

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[derive(Deserialize)]
struct LaunchpadProfileSummary {
    name: String,
    display_name: String,
    logo_link: Option<String>,
    mugshot_link: Option<String>,
}

struct LaunchpadIdentityDetail {
    slug: String,
    display_name: String,
    avatar_url: Option<String>,
}

async fn resolve_launchpad_identity(
    client: &reqwest::Client,
    identity_url: &str,
    nickname_hint: Option<&str>,
) -> Option<LaunchpadIdentityDetail> {
    let slug = if let Some(nickname) = nickname_hint {
        nickname.to_string()
    } else {
        let html = client
            .get(identity_url)
            .send()
            .await
            .ok()?
            .text()
            .await
            .ok()?;
        html.lines().find_map(|line| {
            let trimmed = line.trim();
            trimmed
                .strip_prefix("OpenID Identity URL for ")
                .map(|rest| rest.split_whitespace().next().unwrap_or("").to_string())
        })?
    };
    let api_url = format!("https://api.launchpad.net/1.0/~{}", slug);
    let profile: LaunchpadProfileSummary = client
        .get(api_url)
        .header("Accept", "application/json")
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json()
        .await
        .ok()?;

    Some(LaunchpadIdentityDetail {
        slug: profile.name,
        display_name: profile.display_name,
        avatar_url: profile.logo_link.or(profile.mugshot_link),
    })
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
        .route("/logout", get(logout))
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
        let slug = cookies
            .get("lp_user_slug")
            .map(|c| c.value().to_string())
            .unwrap_or_else(|| short_id.clone());
        let email = cookies
            .get("lp_user_email")
            .map(|c| c.value().to_string())
            .unwrap_or_else(|| "Email non fourni".to_string());
        let avatar = cookies.get("lp_user_avatar").map(|c| c.value().to_string());

        let body = format!(
            "<h1>✅ Connecté via Launchpad</h1>\
             <p><strong>Nom affiché :</strong> {user}</p>\
             <p><strong>Slug :</strong> {slug}</p>\
             <p><strong>OpenID :</strong> {identity}</p>\
             <p><strong>ID court :</strong> {short_id}</p>\
             <p><strong>Email :</strong> {email}</p>\
             {avatar_block}\
             <p><a href=\"/login\">Se reconnecter</a> · <a href=\"/logout\">Se déconnecter</a></p>",
            user = html_escape(&user),
            slug = html_escape(&slug),
            identity = html_escape(&identity),
            short_id = html_escape(&short_id),
            email = html_escape(&email),
            avatar_block = avatar
                .map(|url| {
                    format!(
                        "<p><img src=\"{}\" alt=\"Avatar Launchpad\" width=\"120\" height=\"120\" /></p>",
                        html_escape(&url)
                    )
                })
                .unwrap_or_default()
        );
        return Html(body);
    }
    Html(
        "Bonjour ! Visitez <a href=\"/login\">/login</a> pour vous connecter via Launchpad OpenID."
            .to_string(),
    )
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

async fn logout(cookies: Cookies) -> impl IntoResponse {
    for name in [
        "lp_user",
        "lp_user_identity",
        "lp_user_slug",
        "lp_user_email",
        "lp_user_avatar",
        "csrf",
    ] {
        let mut cookie = Cookie::from(name);
        cookie.set_path("/");
        cookies.remove(cookie);
    }

    Html(
        r#"<h1>👋 Déconnexion effectuée</h1>
           <p>Votre session locale a été nettoyée.</p>
           <p><a href="/login">Se reconnecter</a> · <a href="/">Retour à l'accueil</a></p>"#
            .to_string(),
    )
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
    let short_id = short_launchpad_identity(&claimed_id);
    let email = cb.rest.get("openid.sreg.email").cloned();
    let profile = resolve_launchpad_identity(&client, &claimed_id, nickname.as_deref()).await;
    let display_name = profile
        .as_ref()
        .map(|p| p.display_name.clone())
        .or(nickname.clone())
        .unwrap_or_else(|| claimed_id.clone());
    let slug = profile
        .as_ref()
        .map(|p| p.slug.clone())
        .or(nickname.clone());
    let avatar_url = profile
        .as_ref()
        .and_then(|p| p.avatar_url.clone())
        .or_else(|| cb.rest.get("openid.ax.value.ext1.value").cloned());

    // Ici on “connecte” l’utilisateur. Pour la démo, on met en cookie.
    // En prod : créez une session côté serveur (base + session id signé).
    let mut user_cookie = Cookie::new("lp_user", display_name.clone());
    user_cookie.set_path("/");
    user_cookie.set_http_only(true);
    user_cookie.set_same_site(Some(SameSite::Lax));
    cookies.add(user_cookie);
    let mut identity_cookie = Cookie::new("lp_user_identity", claimed_id.clone());
    identity_cookie.set_path("/");
    identity_cookie.set_http_only(true);
    identity_cookie.set_same_site(Some(SameSite::Lax));
    cookies.add(identity_cookie);
    if let Some(slug) = slug.clone() {
        let mut slug_cookie = Cookie::new("lp_user_slug", slug);
        slug_cookie.set_path("/");
        slug_cookie.set_http_only(true);
        slug_cookie.set_same_site(Some(SameSite::Lax));
        cookies.add(slug_cookie);
    } else {
        let mut remove = Cookie::from("lp_user_slug");
        remove.set_path("/");
        cookies.remove(remove);
    }
    if let Some(email) = email.clone() {
        let mut email_cookie = Cookie::new("lp_user_email", email);
        email_cookie.set_path("/");
        email_cookie.set_http_only(true);
        email_cookie.set_same_site(Some(SameSite::Lax));
        cookies.add(email_cookie);
    } else {
        let mut remove = Cookie::from("lp_user_email");
        remove.set_path("/");
        cookies.remove(remove);
    }
    if let Some(avatar_url) = avatar_url.clone() {
        let mut avatar_cookie = Cookie::new("lp_user_avatar", avatar_url);
        avatar_cookie.set_path("/");
        avatar_cookie.set_http_only(true);
        avatar_cookie.set_same_site(Some(SameSite::Lax));
        cookies.add(avatar_cookie);
    } else {
        let mut remove = Cookie::from("lp_user_avatar");
        remove.set_path("/");
        cookies.remove(remove);
    }

    let mut drop_csrf = Cookie::from("csrf");
    drop_csrf.set_path("/");
    cookies.remove(drop_csrf);

    let mut out = String::new();
    out.push_str("<h1>✅ Authentification validée par Launchpad</h1>");
    if let Some(nickname) = nickname {
        out.push_str(&format!(
            "<p><strong>Pseudo Launchpad :</strong> {}</p>",
            html_escape(&nickname)
        ));
    }
    if let Some(profile) = profile {
        out.push_str(&format!(
            "<p><strong>Identifiant Launchpad :</strong> {}</p>\
             <p><strong>Nom affiché :</strong> {}</p>",
            html_escape(&profile.slug),
            html_escape(&profile.display_name)
        ));
    }
    if let Some(email) = email {
        out.push_str(&format!(
            "<p><strong>Email :</strong> {}</p>",
            html_escape(&email)
        ));
    }
    if let Some(url) = avatar_url {
        out.push_str(&format!(
            r#"<p><img src="{}" alt="Avatar Launchpad" width="160" height="160" /></p>"#,
            html_escape(&url)
        ));
    }
    out.push_str(&format!(
        r#"<p><strong>Identité OpenID :</strong> {}</p>
         <p><strong>ID court :</strong> {}</p>
         <p>Visitez <a href="/">/</a> pour voir l’état de session.</p>
         <p><a href="/logout">Se déconnecter</a></p>"#,
        html_escape(&claimed_id),
        html_escape(&short_id)
    ));
    Html(out).into_response()
}
