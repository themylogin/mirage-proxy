use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use crate::redactor::PiiKind;
use crate::vault::Vault;

/// Generates plausible fake values that match the original's length and format.
/// The LLM never knows redaction happened — invisible substitution.
/// Consistent within a session — same input always gets same fake.
/// If a vault is provided, mappings persist encrypted at rest.
pub struct Faker {
    maps: Mutex<FakerMaps>,
    vault: Option<Arc<Vault>>,
    session_id: Option<String>,
}

struct FakerMaps {
    forward: HashMap<String, String>,  // original -> fake
    reverse: HashMap<String, String>,  // fake -> original
    counter: usize,
}

impl FakerMaps {
    fn new() -> Self {
        FakerMaps {
            forward: HashMap::new(),
            reverse: HashMap::new(),
            counter: 0,
        }
    }

    fn remember(&mut self, original: &str, fake: &str) {
        self.forward.insert(original.to_string(), fake.to_string());
        self.reverse.insert(fake.to_string(), original.to_string());
        add_connection_component_mappings(self, original, fake);
    }

    fn lookup(&self, fake: &str) -> Option<String> {
        self.reverse.get(fake).cloned()
    }

    fn rehydrate(&self, text: &str) -> String {
        let mut result = text.to_string();
        // Sort by length descending to avoid partial replacements
        let mut pairs: Vec<_> = self.reverse.iter().collect();
        pairs.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        for (fake, original) in pairs {
            if !should_allow_rehydrate_mapping(fake) {
                continue;
            }

            // For simple token-like strings, only replace at token boundaries.
            // This prevents accidental mid-word rewrites (e.g. "pattern" -> "p<secret>tern").
            if fake.chars().all(is_token_char) {
                result = replace_token_bounded(&result, fake, original);
            } else {
                result = result.replace(fake, original);
            }
        }
        result
    }

}

fn should_allow_rehydrate_mapping(fake: &str) -> bool {
    // Never rehydrate empty/tiny mappings; these are too collision-prone.
    // Real secrets/fakes are substantially longer.
    fake.len() >= 6
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'
}

fn replace_token_bounded(input: &str, needle: &str, replacement: &str) -> String {
    if needle.is_empty() || input.is_empty() || !input.contains(needle) {
        return input.to_string();
    }

    let mut out = String::with_capacity(input.len());
    let mut last = 0usize;

    for (start, _) in input.match_indices(needle) {
        let end = start + needle.len();

        let prev = input[..start].chars().next_back();
        let next = input[end..].chars().next();
        let left_ok = prev.map(|c| !is_token_char(c)).unwrap_or(true);
        let right_ok = next.map(|c| !is_token_char(c)).unwrap_or(true);

        if left_ok && right_ok {
            out.push_str(&input[last..start]);
            out.push_str(replacement);
            last = end;
        }
    }

    out.push_str(&input[last..]);
    out
}

static FAKE_DOMAINS: &[&str] = &[
    "mailbox.org", "proton.me", "fastmail.com", "outlook.com",
    "yahoo.com", "icloud.com", "gmail.com", "hotmail.com",
    "zoho.com", "aol.com", "mail.com", "yandex.com",
];

static FAKE_NAMES: &[&str] = &[
    "alex", "jordan", "taylor", "morgan", "casey", "riley",
    "avery", "quinn", "blake", "drew", "jamie", "robin",
    "sam", "pat", "chris", "lee", "kim", "dana", "jess", "max",
];

static FAKE_SURNAMES: &[&str] = &[
    "miller", "wilson", "moore", "taylor", "anderson", "thomas",
    "jackson", "white", "harris", "martin", "garcia", "clark",
    "lewis", "walker", "hall", "young", "king", "wright",
];

impl Faker {
    pub fn new(vault: Option<Arc<Vault>>, session_id: Option<String>) -> Self {
        let mut maps = FakerMaps::new();
        if let (Some(ref vault), Some(ref sid)) = (&vault, &session_id) {
            for (original, fake) in vault.get_session_mappings(sid) {
                maps.remember(&original, &fake);
                maps.counter += 1;
            }
        }

        Faker {
            maps: Mutex::new(maps),
            vault,
            session_id,
        }
    }

    /// `prefix` is the vendor prefix detection found in the original (`ghp_`, `AKIA`).
    /// The fake keeps it and reshapes the rest.
    pub fn fake(&self, original: &str, kind: &PiiKind, prefix: &str) -> String {
        let mut maps = self.maps.lock().unwrap();
        if let Some(fake) = maps.forward.get(original) {
            return fake.clone();
        }
        if let Some(fake) = self.vault.as_ref().and_then(|v| v.get_fake(original)) {
            maps.remember(original, &fake);
            return fake;
        }

        maps.counter += 1;
        let mut stream = ByteStream::new(maps.counter);
        let fake = match kind {
            PiiKind::Email => fake_email(&mut stream, original),
            PiiKind::IpAddress => fake_ip(&mut stream),
            PiiKind::ConnectionString => fake_connection_string(&mut stream, original),
            PiiKind::PrivateKey => fake_private_key(original),
            _ => fake_shaped(&mut stream, prefix, original),
        };
        maps.remember(original, &fake);

        if let Some(ref vault) = self.vault {
            let sid = self.session_id.as_deref().unwrap_or("default");
            vault.put_session(sid, original, &fake, kind.label());
        }

        fake
    }

    /// Rehydrate: restore fakes back to originals
    pub fn rehydrate(&self, text: &str) -> String {
        self.maps.lock().unwrap().rehydrate(text)
    }

    /// Look up the original value for a fake (used by `mirage why <decoy>`).
    /// Checks in-memory maps first, then falls back to the encrypted vault.
    pub fn lookup_original(&self, fake: &str) -> Option<String> {
        if let Some(orig) = self.maps.lock().unwrap().lookup(fake) {
            return Some(orig);
        }
        self.vault.as_ref().and_then(|v| v.get_original(fake))
    }

    #[allow(dead_code)]
    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }
}

/// Deterministic byte source: SHA-256 keystream over (counter, block).
/// Every counter yields an unrelated stream, so same-length values never collide.
struct ByteStream {
    counter: usize,
    block: u64,
    buf: [u8; 32],
    pos: usize,
}

impl ByteStream {
    fn new(counter: usize) -> Self {
        ByteStream { counter, block: 0, buf: [0; 32], pos: 32 }
    }

    fn next_byte(&mut self) -> u8 {
        if self.pos == self.buf.len() {
            let mut hasher = Sha256::new();
            hasher.update(self.counter.to_le_bytes());
            hasher.update(self.block.to_le_bytes());
            self.buf = hasher.finalize().into();
            self.block += 1;
            self.pos = 0;
        }
        let byte = self.buf[self.pos];
        self.pos += 1;
        byte
    }

    fn index(&mut self, len: usize) -> usize {
        self.next_byte() as usize % len
    }

    fn pick(&mut self, charset: &[u8]) -> char {
        charset[self.index(charset.len())] as char
    }

    fn alnum(&mut self, len: usize) -> String {
        (0..len)
            .map(|_| self.pick(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"))
            .collect()
    }
}

/// Keeps the prefix and every separator; swaps each alphanumeric for one of the same
/// class. Hex stays hex so `[a-f0-9]{64}` secrets keep their look.
fn fake_shaped(stream: &mut ByteStream, prefix: &str, original: &str) -> String {
    let body = &original[prefix.len()..];
    let hex_only = body
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .all(|c| c.is_ascii_hexdigit());
    let shaped: String = body
        .chars()
        .map(|c| {
            let class: &[u8] = match c {
                c if c.is_ascii_digit() => b"0123456789",
                c if c.is_ascii_lowercase() && hex_only => b"abcdef",
                c if c.is_ascii_uppercase() && hex_only => b"ABCDEF",
                c if c.is_ascii_lowercase() => b"abcdefghijklmnopqrstuvwxyz",
                c if c.is_ascii_uppercase() => b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                _ => return c,
            };
            stream.pick(class)
        })
        .collect();
    format!("{}{}", prefix, shaped)
}

fn fake_email(stream: &mut ByteStream, original: &str) -> String {
    let name = FAKE_NAMES[stream.index(FAKE_NAMES.len())];
    let surname = FAKE_SURNAMES[stream.index(FAKE_SURNAMES.len())];
    let domain = FAKE_DOMAINS[stream.index(FAKE_DOMAINS.len())];
    let fake = format!("{}.{}@{}", name, surname, domain);
    if fake.len() >= original.len() {
        return fake;
    }
    let padding: String = (0..original.len() - fake.len())
        .map(|_| stream.pick(b"0123456789"))
        .collect();
    format!("{}.{}{}@{}", name, surname, padding, domain)
}

fn fake_ip(stream: &mut ByteStream) -> String {
    format!(
        "{}.{}.{}.{}",
        10 + stream.index(246),
        stream.index(256),
        stream.index(256),
        1 + stream.index(254)
    )
}

fn fake_connection_string(stream: &mut ByteStream, original: &str) -> String {
    let protocol = ["postgresql://", "postgres://", "mysql://", "mongodb+srv://", "mongodb://", "redis://"]
        .into_iter()
        .find(|p| original.starts_with(p))
        .unwrap_or("postgres://");
    let port = match protocol {
        p if p.contains("mysql") => 3306,
        p if p.contains("mongo") => 27017,
        p if p.contains("redis") => 6379,
        _ => 5432,
    };
    format!(
        "{}{}:{}@db{}.internal:{}/app_{}",
        protocol,
        FAKE_NAMES[stream.index(FAKE_NAMES.len())],
        stream.alnum(12),
        stream.index(100),
        port,
        stream.index(50)
    )
}

#[derive(Debug)]
struct ConnParts {
    user: Option<String>,
    pass: Option<String>,
    host: Option<String>,
    db: Option<String>,
}

fn parse_connection_parts(s: &str) -> Option<ConnParts> {
    let (_scheme, rest) = s.split_once("://")?;

    let (auth_host, path_part) = match rest.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (rest, None),
    };

    let (auth_part, host_part) = match auth_host.rsplit_once('@') {
        Some((a, h)) => (Some(a), h),
        None => (None, auth_host),
    };

    let (user, pass) = match auth_part {
        Some(a) => match a.split_once(':') {
            Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
            None => (Some(a.to_string()), None),
        },
        None => (None, None),
    };

    let host = if host_part.is_empty() {
        None
    } else {
        // Strip optional :port
        Some(host_part.split(':').next().unwrap_or(host_part).to_string())
    };

    let db = path_part.and_then(|p| {
        let first = p.split('?').next().unwrap_or(p).split('/').next().unwrap_or("");
        if first.is_empty() { None } else { Some(first.to_string()) }
    });

    Some(ConnParts { user, pass, host, db })
}

fn add_connection_component_mappings(maps: &mut FakerMaps, original: &str, fake: &str) {
    let (Some(orig), Some(fk)) = (parse_connection_parts(original), parse_connection_parts(fake)) else {
        return;
    };

    // Add reverse component mappings so rehydration still works when model rewrites the URI
    // but preserves fake subcomponents (user/pass/host/db).
    let pairs = [
        (fk.user, orig.user),
        (fk.pass, orig.pass),
        (fk.host, orig.host),
        (fk.db, orig.db),
    ];

    for (f, o) in pairs {
        if let (Some(fake_comp), Some(orig_comp)) = (f, o) {
            if fake_comp.len() >= 6 && fake_comp != orig_comp {
                maps.reverse.entry(fake_comp).or_insert(orig_comp);
            }
        }
    }
}

fn fake_private_key(original: &str) -> String {
    // Preserve BEGIN/END markers, fake the content with matching length
    let header = if original.contains("RSA") {
        ("-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----")
    } else if original.contains("EC") {
        ("-----BEGIN EC PRIVATE KEY-----", "-----END EC PRIVATE KEY-----")
    } else {
        ("-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----")
    };

    // Count content length between markers
    let content_len = original.len().saturating_sub(header.0.len() + header.1.len() + 2);
    let fake_content: String = (0..content_len)
        .map(|i| {
            if i % 65 == 64 { '\n' }
            else {
                const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                B64[i % B64.len()] as char
            }
        })
        .collect();

    format!("{}\n{}\n{}", header.0, fake_content, header.1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redactor::detect;

    fn fake_detected(faker: &Faker, text: &str) -> String {
        let entities = detect(text);
        assert_eq!(entities.len(), 1, "expected one entity in {text}");
        let e = &entities[0];
        faker.fake(&e.original, &e.kind, &e.prefix)
    }

    #[test]
    fn same_length_tokens_get_distinct_fakes() {
        let faker = Faker::new(None, None);
        let fakes: Vec<String> = ["A", "B", "C", "D"]
            .iter()
            .map(|c| fake_detected(&faker, &format!("ghp_{}", c.repeat(36))))
            .collect();
        for (i, a) in fakes.iter().enumerate() {
            for b in &fakes[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }

    #[test]
    fn github_fine_grained_pat_keeps_prefix() {
        let faker = Faker::new(None, None);
        let token = format!("github_pat_{}", "A".repeat(82));
        let fake = fake_detected(&faker, &token);
        assert!(fake.starts_with("github_pat_"), "{fake}");
        assert_eq!(fake.len(), token.len());
        assert_ne!(fake, token);
        assert!(fake[11..].chars().all(|c| c.is_ascii_uppercase()));
    }

    #[test]
    fn shaped_keeps_separators_and_char_classes() {
        let mut stream = ByteStream::new(1);
        let fake = fake_shaped(&mut stream, "sk-", "sk-Ab3_x9-Z");
        assert_eq!(fake.len(), 11);
        assert!(fake.starts_with("sk-"));
        assert_eq!(&fake[6..7], "_");
        assert_eq!(&fake[9..10], "-");
        assert!(fake.chars().nth(3).unwrap().is_ascii_uppercase());
        assert!(fake.chars().nth(4).unwrap().is_ascii_lowercase());
        assert!(fake.chars().nth(5).unwrap().is_ascii_digit());
    }

    #[test]
    fn shaped_keeps_hex_hex() {
        let mut stream = ByteStream::new(1);
        let fake = fake_shaped(&mut stream, "", "deadbeef0123456789abcdef");
        assert!(fake.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(fake.chars().all(|c| !c.is_ascii_uppercase()));
    }

    #[test]
    fn test_consistent_fake() {
        let faker = Faker::new(None, None);
        let email = "real@company.com";
        let fake1 = faker.fake(email, &PiiKind::Email, "");
        let fake2 = faker.fake(email, &PiiKind::Email, "");
        assert_eq!(fake1, fake2);
        assert_ne!(fake1, email);
        assert!(fake1.contains('@'));
    }

    #[test]
    fn test_phone_format_preserved() {
        let faker = Faker::new(None, None);
        let fake = faker.fake("(555) 123-4567", &PiiKind::Phone, "");
        assert_eq!(fake.len(), 14);
        assert_eq!(&fake[0..1], "(");
        assert_eq!(&fake[4..6], ") ");
        assert_eq!(&fake[9..10], "-");
        assert_ne!(fake, "(555) 123-4567");
    }

    #[test]
    fn test_aws_key_format() {
        let faker = Faker::new(None, None);
        let key = ["AKIA", "IOSFODNN7EXAMPLE"].join("");
        let fake = fake_detected(&faker, &key);
        assert!(fake.starts_with("AKIA"), "{fake}");
        assert_eq!(fake.len(), key.len());
        assert_ne!(fake, key);
    }

    #[test]
    fn openai_project_key_keeps_full_prefix() {
        let faker = Faker::new(None, None);
        let key = format!("sk-proj-{}T3BlbkFJ{}", "a".repeat(60), "b".repeat(60));
        let fake = fake_detected(&faker, &key);
        assert!(fake.starts_with("sk-proj-"), "{fake}");
        assert_eq!(fake.len(), key.len());
    }

    #[test]
    fn bearer_keeps_scheme_word() {
        let faker = Faker::new(None, None);
        let header = format!("Bearer {}", "x".repeat(40));
        let fake = fake_detected(&faker, &header);
        assert!(fake.starts_with("Bearer "), "{fake}");
        assert_eq!(fake.len(), header.len());
        assert_ne!(fake, header);
    }

    #[test]
    fn test_high_entropy_length_match() {
        let faker = Faker::new(None, None);
        let secret = "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hI6kL9";
        let fake = faker.fake(secret, &PiiKind::HighEntropy, "");
        assert_eq!(fake.len(), secret.len());
        assert_ne!(fake, secret);
    }

    #[test]
    fn test_rehydrate() {
        let faker = Faker::new(None, None);
        let email = "real@company.com";
        let fake = faker.fake(email, &PiiKind::Email, "");
        let text = format!("Contact {}", fake);
        assert_eq!(faker.rehydrate(&text), format!("Contact {}", email));
    }

    #[test]
    fn test_ssn_format() {
        let faker = Faker::new(None, None);
        let fake = faker.fake("123-45-6789", &PiiKind::Ssn, "");
        assert_ne!(fake, "123-45-6789");
        assert_eq!(fake.len(), 11);
        assert_eq!(&fake[3..4], "-");
        assert_eq!(&fake[6..7], "-");
        assert!(fake.chars().filter(|c| *c != '-').all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn test_ip_format() {
        let faker = Faker::new(None, None);
        let fake = faker.fake("192.168.1.100", &PiiKind::IpAddress, "");
        assert_ne!(fake, "192.168.1.100");
        let octets: Vec<u32> = fake.split('.').map(|o| o.parse().unwrap()).collect();
        assert_eq!(octets.len(), 4);
        assert!(octets.iter().all(|o| *o <= 255));
    }

    #[test]
    fn test_connection_string_protocol_preserved() {
        let faker = Faker::new(None, None);
        let conn = "mongodb+srv://admin:secret@cluster0.abc.mongodb.net/mydb";
        let fake = faker.fake(conn, &PiiKind::ConnectionString, "");
        assert!(fake.starts_with("mongodb+srv://"));
        assert!(fake.contains(":27017/"));
    }

    #[test]
    fn test_connection_string_component_rehydrate() {
        let faker = Faker::new(None, None);
        let original = "postgresql://chandika:realSecretPass@db.prod.internal:5432/app_prod";
        let fake = faker.fake(original, &PiiKind::ConnectionString, "");

        let fake_parts = parse_connection_parts(&fake).unwrap();
        let rewritten = format!(
            "psql \"postgresql://{}:{}@{}:5432/{}\"",
            fake_parts.user.unwrap_or_default(),
            fake_parts.pass.unwrap_or_default(),
            fake_parts.host.unwrap_or_default(),
            fake_parts.db.unwrap_or_default(),
        );

        let rehydrated = faker.rehydrate(&rewritten);
        assert!(rehydrated.contains("chandika"));
        assert!(rehydrated.contains("realSecretPass"));
        assert!(rehydrated.contains("db.prod.internal"));
        assert!(rehydrated.contains("app_prod"));
    }

    #[test]
    fn test_rehydrate_does_not_replace_inside_identifiers() {
        let mut maps = FakerMaps::new();
        maps.reverse.insert("at".to_string(), "pscale_api_real".to_string());
        maps.reverse.insert("pscale_api_fake.abc123".to_string(), "pscale_api_real.abc123".to_string());

        let out = maps.rehydrate("pattern file_path pscale_api_fake.abc123");

        assert!(out.contains("pattern"));
        assert!(out.contains("file_path"));
        assert!(out.contains("pscale_api_real.abc123"));
    }
}
